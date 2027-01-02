#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cpa_account_injector.py — CLIProxyAPI 批量账号注入器

把 accounts.txt 每行的 (上游 base-url, api-key, 类型...) 注入 config.yaml 的
codex-api-key / claude-api-key 段，生成新配置文件。

设计约束（逐条对应已验证的事实，勿擅自放宽）：

1. 纯文本行级拼接，绝不做 YAML 重序列化。
   PyYAML 的 safe_load + safe_dump 往返会丢弃全部注释（已实测）。目标 config.yaml
   含大量实测结论注释，属不可再生的运维知识。本工具只做：原始文本 + 新增文本块拼接。
   yaml.safe_load 仅用于只读校验。

2. 上游探测默认全关，开启需逐站显式授权，且有永久禁探名单。
   默认行为与过去一致：只读写本地文件 + 从 GitHub 拉静态模型目录与参数契约，
   不请求任何上游 API。
   仅当用户为某站显式打开「线上检测」后，才对该站发探测请求（见 probe.py）。
   PROBE_DENY 里的站**任何情况下都不探测**，包括 jianzhile.vip、
   api.facai.cloudns.org、motomoto.lol。全局和单站开关均受此限制。

3. base-url 两段不对称，且这是正确的（源自 CLIProxyAPI 源码）：
   - codex: strings.TrimSuffix(baseURL,"/") + "/responses"
     → base-url 必须含 /v1，例 https://agentrouter.org/v1
   - claude: fmt.Sprintf("%s/v1/messages?beta=true", baseURL)
     → base-url 必须是裸 origin 且不能有尾斜杠（该路径不去尾斜杠，会产生双斜杠）

4. 同一类型 + 同一上游主机 → priority 必须一致。
   这是用户的运维策略，CLIProxyAPI 与 CPA-Manager-Plus 均不强制。本工具自己实现并自检。

5. 类型专有字段不可跨段填写（源自 config_types.go 的 struct 定义）：
   - codex 专有: websockets, alpha-search, disable-codex-cloaking
   - claude 专有: fingerprint-profile, cloak, rebuild-mid-system-message,
                  native-tool-search, experimental-cch-signing
   - openai-compatibility 专有: disabled, support-prompt-cache-key
   注：config 加载用的是不带 KnownFields 的 yaml.Unmarshal，未知键被静默忽略，
   不会报错也不生效 —— 所以写错段不会被发现，必须在本工具侧把住。

6. 模型清单在运行时从线上权威目录算出，不硬编码。
   源: https://github.com/router-for-me/models （CLIProxyAPI 自身的 catalog 源，
   见 .github/scripts/refresh-model-catalogs.sh 的 MODELS_REPOSITORY_URL）
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import datetime as _dt
import json
import os
import re
import secrets
import shutil
import sys
import time
import tempfile
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
import urllib.error
import urllib.request
from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Any, Iterable

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

CATALOG_URLS = (
    "https://raw.githubusercontent.com/router-for-me/models/main/models.json",
    "https://cdn.jsdelivr.net/gh/router-for-me/models@main/models.json",
    "https://api.github.com/repos/router-for-me/models/contents/models.json?ref=main",
)
VERSION = "2.11.2"
CLEANUP_ON_DIRECT_EVIDENCE = os.environ.get("CLEANUP_ON_DIRECT_EVIDENCE", "1") != "0"
RESTORE_ON_NEW_EVIDENCE = os.environ.get("RESTORE_ON_NEW_EVIDENCE", "1") != "0"
VERSION_DATE = "2026-11-26"
CLIENT_SOURCE_FACTS: dict[str, Any] = {}

# 低档模型：按独立词判断，避免误伤 slow/allow 等子串。
#   用户确认 low、lite、nano 都属于低质量，和 mini/flash/fast 同样排除。
#   haiku 不是低档：它是 Claude 独立家族，仍按两代规则保留。
LOW_TIER_RE = re.compile(
    r"(?<![a-z0-9])(mini|fast|nano|lite|low)(?![a-z0-9])", re.IGNORECASE
)
FLASH_RE = re.compile(r"(?<![a-z0-9])flash(?![a-z0-9])", re.IGNORECASE)
# 站点/目录内部的 Gemini 路由别名，不是官方模型 ID。
GEMINI_INTERNAL_ALIAS_RE = re.compile(r"-(request(?:-antigravity)?|antigravity)$", re.IGNORECASE)

# 探活只用于确认来源，不得把早已淘汰的官方旧代或非 Codex 的 OSS 型号
# 重新塞回号池。它们不在当前源配置里，也不在分档结果里；直接过滤。
LEGACY_OPENAI_RE = re.compile(r"^gpt-(3|4)(o|[.-]|$)", re.IGNORECASE)
GPT_OSS_RE = re.compile(r"^gpt-oss([.-]|$)", re.IGNORECASE)
CHAT_ONLY_RE = re.compile(r"^gpt-5[.-]\d+[.-]?chat$", re.IGNORECASE)


def is_probe_noise(kind: str, model_id: str) -> bool:
    if kind != "codex":
        return False
    return bool(LEGACY_OPENAI_RE.match(model_id) or GPT_OSS_RE.match(model_id)
                or CHAT_ONLY_RE.match(model_id))

# catalog 中 codex / claude / gemini 各自的供应商分组
CODEX_GROUPS = ("codex-pro", "codex-plus", "codex-team", "codex-free")
CLAUDE_GROUPS = ("claude", "antigravity")
GEMINI_GROUPS = ("gemini", "vertex", "aistudio", "gemini-cli", "antigravity")

SECTION_CODEX = "codex-api-key"
SECTION_CLAUDE = "claude-api-key"

# 需要按站点隔离 Codex encrypted_content 加密域的上游。其余站点保持普通
# 模型 ID，让 CPA 继续按 priority/weight 跨站 failover。
SPECIAL_SITE_SLUGS = {
    "anyrouter.top": "any",
    "agentrouter.org": "agt",
    # 2026-11-08: zzzcoding is a Kiro reverse-proxy pool, not an OpenAI OAuth
    # organization; its encrypted reasoning domain is separate as well.
    "api666.zzzcoding.org": "zcod",
}
# gemini 段不接收新账号（accounts.txt 的类型列只支持 codex / claude），
# 但合并相邻会扫它 —— 该段同样是「一把 Key 一个条目」，同站也会散。
SECTION_GEMINI = "gemini-api-key"
# xAI 原生段：XAIKey = CodexKey（CLIProxyAPI config_types.go）
SECTION_XAI = "xai-api-key"
# openai 类型落到这一段。结构与上面三段不同：**一站一个条目**，
# 多把 Key 嵌在条目内的 api-key-entries 数组里（config_types.go:891）。
# 所以新增 openai Key 是往现有站点条目内追加一行，不是新建平级条目。
SECTION_OPENAI = "openai-compatibility"
# 合并相邻要扫的全部段。
# 不含 openai-compatibility：该段一站一条目，天然不会出现同站分散。
REGROUP_SECTIONS = (SECTION_GEMINI, SECTION_CODEX, SECTION_CLAUDE, SECTION_XAI)
# 「一把 Key 一个条目」的段，条目以 `  - api-key:` 开头
FLAT_KEY_SECTIONS = (SECTION_GEMINI, SECTION_CODEX, SECTION_CLAUDE, SECTION_XAI)

# 类型列 -> 配置段。accounts.txt 第三列及以后是类型名。
TYPE_TO_SECTION = {
    "codex": SECTION_CODEX,
    "claude": SECTION_CLAUDE,
    "gemini": SECTION_GEMINI,
    "openai": SECTION_OPENAI,
    "xai": SECTION_XAI,
}
# 类型别名：用户可能写别的叫法
TYPE_ALIASES = {
    "openai-compatibility": "openai",
    "openai-compat": "openai",
    "compat": "openai",
    "oai": "openai",
    "gpt": "codex",
    "anthropic": "claude",
    "google": "gemini",
    "xai": "xai",
    "grok": "xai",
    "x-ai": "xai",
}
# 每个段用哪一套模型分档（见 select_models 的 tier_mode 说明）
# 已核对官网/检测的站点允许类型；只有这三个站允许“未来恢复”目录兜底。
SITE_TYPE_ALLOWLIST = {
    "agentrouter.org": {"codex", "claude", "gemini", "openai"},
    "ai.hybgzs.com": {"codex", "claude", "gemini", "openai"},
    "ai.venlacy.com": {"codex", "claude"},
    "anyrouter.top": {"codex", "claude", "gemini"},
    "api666.zzzcoding.org": {"codex"},
    "api.facai.cloudns.org": {"codex", "claude"},
    "ccll.xyz": {"codex", "openai"},
    "free.hiyo.top": {"codex", "openai"},
    "jianzhile.vip": {"codex"},
    "k40.shengqainbang.cn": {"codex", "claude"},
    "newapi.chiangma.com": {"codex", "claude", "gemini", "openai"},
    "runanytime.hxi.me": {"codex", "claude", "gemini", "openai"},
    "windhub.cc": {"openai"},
}

SECTION_ACCOUNT_TYPE = {
    SECTION_CODEX: "codex",
    SECTION_CLAUDE: "claude",
    SECTION_GEMINI: "gemini",
    SECTION_OPENAI: "openai",
    SECTION_XAI: "xai",
}
SECTION_KIND = {
    SECTION_CODEX: "codex",
    SECTION_CLAUDE: "claude",
    SECTION_GEMINI: "gemini",
    SECTION_OPENAI: "openai",
    # 目录里 xAI 模型组名是 grok；段名仍是 xai-api-key。
    SECTION_XAI: "grok",
}

# 每段允许的顶层字段（来自 config_types.go struct 定义，用于自检防止跨段污染）
CODEX_FIELDS = {
    "api-key", "priority", "weight", "prefix", "base-url", "websockets",
    "alpha-search", "proxy-url", "models", "headers", "excluded-models",
    "disable-cooling", "disable-codex-cloaking", "request-retry",
    "request-scoped-errors", "connection-pool",
}
CLAUDE_FIELDS = {
    "api-key", "priority", "weight", "prefix", "base-url", "proxy-url",
    "models", "headers", "excluded-models", "rebuild-mid-system-message",
    "native-tool-search", "disable-cooling", "request-retry",
    "request-scoped-errors", "cloak", "fingerprint-profile",
    "experimental-cch-signing", "connection-pool",
}
# GeminiKey struct（config_types.go）：12 个字段，无类型专有字段。
# 段根 internal/config/config.go:128 `GeminiKey []GeminiKey yaml:"gemini-api-key"`
GEMINI_FIELDS = {
    "api-key", "priority", "weight", "prefix", "base-url", "proxy-url",
    "models", "headers", "excluded-models", "disable-cooling",
    "request-retry", "request-scoped-errors", "connection-pool",
}
# OpenAICompatibility struct（config_types.go:873-912）：站点级 12 个字段。
# 注意 disabled 与 support-prompt-cache-key 是**本段专有**，另外三段没有。
OPENAI_FIELDS = {
    "name", "priority", "disabled", "prefix", "base-url", "api-key-entries",
    "models", "headers", "support-prompt-cache-key", "disable-cooling",
    "request-retry", "request-scoped-errors", "connection-pool",
}
# api-key-entries 的子条目只有三个字段（OpenAICompatibilityAPIKey）
OPENAI_KEY_ENTRY_FIELDS = {"api-key", "weight", "proxy-url", "connection-pool"}
# models 数组元素的合法字段（ClaudeModel / CodexModel / GeminiModel /
# OpenAICompatibilityModel，见 config_types.go）。
# 本工具只写 name 与 alias，其余都是可选项；这个集合用于自检，
# 防止将来扩展时写出不被识别的键（未知键会被静默忽略，不报错也不生效）。
MODEL_ENTRY_FIELDS = {
    "name", "alias", "display-name", "max-context-length", "force-mapping",
    "is-compat", "thinking", "support-configuration-update",
    "image", "input-modalities", "output-modalities", "use-max-completion-tokens",
}
# 按段细分的合法字段集。MODEL_ENTRY_FIELDS 是四段并集，用于宽松校验；
# 段专属字段写到别的段会被 CPA 静默忽略（不报错也不生效），所以自检要按段判。
MODEL_ENTRY_COMMON_FIELDS = {
    "name", "alias", "display-name", "max-context-length", "force-mapping",
    "is-compat", "thinking",
}
MODEL_ENTRY_FIELDS_BY_SECTION = {
    SECTION_CLAUDE: MODEL_ENTRY_COMMON_FIELDS,
    SECTION_GEMINI: MODEL_ENTRY_COMMON_FIELDS,
    SECTION_CODEX: MODEL_ENTRY_COMMON_FIELDS | {"support-configuration-update"},
    SECTION_OPENAI: MODEL_ENTRY_COMMON_FIELDS | {
        "image", "input-modalities", "output-modalities",
        "use-max-completion-tokens",
    },
    SECTION_XAI: MODEL_ENTRY_COMMON_FIELDS | {"support-configuration-update"},
}
# 注意：CPAMP 的序列化器还会发 auth-index，但那是 OAuth 文件型凭证的标识，
# Go 的 ClaudeKey/CodexKey/GeminiKey struct 里并没有这个 yaml 字段，
# 对 api-key 条目不适用，故本工具不写。
SECTION_FIELDS = {
    SECTION_CODEX: CODEX_FIELDS,
    SECTION_CLAUDE: CLAUDE_FIELDS,
    SECTION_GEMINI: GEMINI_FIELDS,
    SECTION_OPENAI: OPENAI_FIELDS,
    # XAIKey = CodexKey（含 websockets/alpha-search 等字段）
    SECTION_XAI: CODEX_FIELDS,
}
# Parsed from CPA Go structs; manager serializer aliases stay separate.
SECTION_FIELD_TYPES: dict[str, dict[str, str]] = {}
MODEL_ENTRY_FIELD_TYPES_BY_SECTION: dict[str, dict[str, str]] = {}
CONFIG_STRUCTS: dict[str, dict[str, str]] = {}
MANAGER_SECTION_FIELDS: dict[str, set[str]] = {}
# Generation policy is enabled only inside a main invocation whose runtime
# contract and current-platform artifact have both passed verification.
_NATIVE_RESPONSES_DEFAULT = False
_NATIVE_MESSAGES_DEFAULT = False
_NATIVE_GEMINI_DEFAULT = False
_NATIVE_OPENAI_CHAT_DEFAULT = False
_NATIVE_WEBSOCKETS_DEFAULT = False
_NATIVE_FLAGS = {SECTION_CODEX: "native-responses", SECTION_CLAUDE: "native-messages",
                 SECTION_GEMINI: "native-gemini", SECTION_OPENAI: "native-openai-chat",
                 SECTION_XAI: "native-responses"}
GENERATOR_PROPS = {"preserve-client-identity": "bool", "identity-mode": "string"}
# 客户端身份策略（生成器专用，不写进 CPA 配置）：
#   force       （默认）写死官方客户端身份头，作用范围按凭据来源区分：
#                 新增凭据 → 整份 headers 用本段官方基线（SECTION_HEADERS）；
#                 既有凭据（无论该站是否声明）→ 替换值为 $ 透传模板的头，并把
#                   基线里有、条目里缺的头名补全（complete=True）；
#                   显式声明 headers 的站点/密钥仍整份保留，不补不改。
#               上游按 UA 白名单准入时，这一项决定调用能否通过（agentrouter 实测）。
#   passthrough 沿用 preserve-client-identity 的老行为：身份头改成 $<同名> 透传。
#   inherit     完全保留既有条目的原值，不新增、不改写。
SUPPORTED_IDENTITY_MODES = ("force", "passthrough", "inherit")
DEFAULT_IDENTITY_MODE = "force"
_SOURCE_CLIENT_HEADER_DEFAULTS: dict[str, dict[str, str]] = {}
SUPPORTED_FINGERPRINT_PROFILES = {"", "claude-code-cli", "oauth-cli"}
SUPPORTED_CLOAK_MODES = {"auto", "always", "never", "uncloak"}

# thinking.levels 的合法档位 —— 以**上游实测**为准，不以 CPA 客户端枚举为准。
# 实测 agentrouter.org /v1/responses（2026-11-04）：
#   effort=ultra -> 400 "Invalid value: 'ultra'. Supported values are:
#                        'none','minimal','low','medium','high','xhigh','max'"
#   effort=light -> 400（同上）；minimal/low/medium/high/xhigh/max -> 200。
# CPA 自身 codexClientAllowedReasoningLevels 仍含 ultra，那是发给客户端的
# 可选档位，不等于上游接受；写进配置只会让调用 400。故此处按上游收紧。
# 默认值以**上游实测**为准，并标注实测日期；可用声明文件 global.thinking-levels 覆盖。
# 上游若调整合法档位，改数据即可、不必改代码。CPA 的 schema 里没有「上游接受的档位」
# 这一字段（它的 codexClientAllowedReasoningLevels 还含 ultra，那是发给客户端的），
# 所以这一项无法从线上契约自动取得，只能「实测默认 + 声明可覆盖」。
THINKING_LEVELS_ALLOWED_DEFAULT = frozenset(
    {"none", "minimal", "low", "medium", "high", "xhigh", "max"})   # agentrouter 实测 2026-11-04
THINKING_LEVELS_ALLOWED: frozenset[str] = THINKING_LEVELS_ALLOWED_DEFAULT
SUPPORTED_RSE_ACTIONS = {"stop", "stop-and-cooldown", "continue", "continue-and-cooldown"}
SUPPORTED_PROXY_SCHEMES = {"http", "https", "socks5", "socks5h"}
MAX_CREDENTIAL_WEIGHT = 1_000_000

# request-scoped-errors 冷却策略。
# 原因（来自目标配置既有注释中记录的实测结论，此处沿用同一套规则）：
#   403 额度耗尽 / Cloudflare 挑战页，若不匹配任何规则则不会冷却该凭证，
#   会把 request-retry x max-retry-credentials 的尝试预算吃光，最终向客户端返回 500。
#   400 不在 isCredentialRetryRoundStatus 白名单内，命中即终止本轮重试、
#   直接把 400 返回客户端，不会轮换下一站 —— 故也要显式放行轮换。
# action 取值仅四种: stop / stop-and-cooldown / continue / continue-and-cooldown
# match 是子串匹配且区分大小写（strings.Contains），正则要用另一个字段 match-regexr
COOLDOWN_ACTION = "continue-and-cooldown"
COOLDOWN_RULES = (
    (403, (
        "insufficient_user_quota",
        "预扣费额度失败",
        "quota_exceeded",
        "insufficient_quota",
        "has been banned",
        # Cloudflare 人机验证页的三个特征。
        # 注意：CPA 自己的 isCloudflareChallengeErrorMessage 会先 ToLower 再比对，
        # 而 request-scoped-errors.match 是**区分大小写**的子串匹配
        # （conductor_request_scoped_errors.go:208 的 strings.Contains）。
        # 所以这里必须写 CF 页面里的实际大小写，不能照抄 CPA 的小写常量。
        # "Just a moment" 是 CF 拦截页的标题，原样是首字母大写。
        "challenge-platform",
        "cf-mitigated",
        "Just a moment",
    ), COOLDOWN_ACTION),
    (400, (
        "Failed to resolve routing group",
        "无可用渠道",
        "当前分组",
        "1m 上下文",
        "Context window is full",
    ), COOLDOWN_ACTION),
    # 502/503 是“这个模型/这条上游暂时不可用”，不能冷却整个 auth。
    # action=continue 只换下一个凭证，不做 credential cooldown，避免一个模型
    # 拖死同站另一个正常模型。
    (502, (
        "Bad gateway",
        "502 Bad Gateway",
        "Upstream request failed",
    ), "continue"),
    (503, (
        "Service Unavailable",
        "Service temporarily unavailable",
        "Our servers are currently overloaded",
        "No available channel",
        "No available accounts",
    ), "continue"),
)
# 与 CPA 权威列表做交叉校验用的子集：这些必须仍在
# isCloudflareChallengeErrorMessage 的识别范围内，否则说明上游改了特征。
CF_CROSSCHECK = ("challenge-platform", "cf-mitigated")

# 瞬态错误（408/500/502/503/504/520-526）的凭证冷却秒数：CPA 侧的全局键
# transient-error-cooldown-seconds，0 = 沿用约 60s 的旧默认，负数 = 关闭冷却，正数 = 指定秒数。
# 本工具写它的地方只有一处 —— apply_runtime_policy（下限默认 300，只抬不降）；从零生成的
# 骨架也经它取值（见 build_fresh_config）。这里曾另有一个常量 30 专供骨架使用，与策略的
# 取值不一致：骨架刚写出来就被策略改掉。
# 参考 router-for-me/CLIProxyAPI internal/config/config.go:97-99
# 与 sdk/cliproxy/auth 的 transientErrorCooldownSeconds。

# 运行时策略（2.9.2）。服务器经 Cloudflare 暴露，Proxy Read Timeout 120 秒按首字节计时。
# 官方 CLIProxyAPI 自 v8.0.27 起提供首字前 SSE 心跳 streaming.send-keepalive-before-ft
# （2026-11-06 逐 tag 核对 internal/config/sdk_config.go：v8.0.26 无、v8.0.27 有），
# 只在 streaming.keepalive-seconds > 0 时生效（sdk/api/handlers/handlers.go:181-183）。
STREAMING_KEEPALIVE_SECONDS = 15
CLOUDFLARE_READ_TIMEOUT_SECONDS = 120
# 官方 routing.session-affinity-ttl 默认 1h，且命中与成功都会续期（滑动 TTL）。
# 2026-11-10 起本工具默认写 24h：AgentRouter 长线程隔夜空闲超过 1h 后会被重新绑定到
# 另一个 key，不同 key 属于不同 OpenAI resource 时旧 item 无法续用（合并版第 44 章）。
SESSION_AFFINITY_TTL_DEFAULT = "24h"
# 本工具 2.9.2 及以前写入的默认值。源配置里仍是它时视为“旧默认”升级为 24h；
# 其他合法自定义值（如 12h、30m）原样保留。
SESSION_AFFINITY_TTL_LEGACY = "1h"
# Go time.ParseDuration 的常用写法（如 30m、1h、1h30m）。官方解析失败时会静默回到 1h，
# 所以在生成端先校验，写错直接报错而不是悄悄失效。
_AFFINITY_TTL_RE = re.compile(r"^(?:\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h))+$")


def affinity_ttl_arg(text: str) -> str:
    """argparse 类型：校验 --session-affinity-ttl。"""
    value = str(text).strip()
    if not _AFFINITY_TTL_RE.match(value) or not re.search(r"[1-9]", value):
        raise argparse.ArgumentTypeError(
            f"会话粘性有效期写法不对：{text!r}（示例：30m、1h、2h、1h30m）")
    return value

# 生成目标。native：配套本机 fork 运行文件（runtime/capabilities.json 描述的 CPA-native.exe）；
# official：服务器上的官方 CLIProxyAPI 镜像（eceasy/cli-proxy-api），不写任何 fork 专有字段。
TARGET_NATIVE = "native"
TARGET_OFFICIAL = "official"
# 只存在于配套 fork 的条目字段。官方 v8.0.57 的配置结构里没有它们：启动时静默忽略、
# 不产生任何效果；经 /v8/management 保存配置时被严格校验拒绝（400）。
FORK_ONLY_ENTRY_FIELDS = (
    "native-messages", "native-responses", "native-gemini", "native-openai-chat",
    "native-websockets", "native-header-defaults", "native-http-route", "native-websocket-route",
)
# 官方已移除、在官方镜像上不再生效的全局键：(路径, 说明)。只告警，不改写源配置。
OFFICIAL_REMOVED_KEYS = (
    (("codex", "identity-confuse"),
     "官方 v8.0.4 起已移除（v8.0.57 配置结构中没有该字段）：启动时被忽略，迁移到 v8 布局时会被注释掉"),
)
# 线上 CLIProxyAPI 源码里出现过的全部全局配置键（yaml 标签）。由 apply_contracts 每次运行
# 按线上契约填入；None = 本次没有可用的线上清单（--no-contracts、离线且缓存里没有这部分），
# 此时不做核对、按原行为写。用途有两个：
#   · 生成器写 streaming.* / routing.* / save-cooldown-status / debug 等全局键之前，先确认
#     线上还有这个键 —— 上游改名或移除后不再写一个没人认的键，而是明确告警；
#   · 上面 OFFICIAL_REMOVED_KEYS 里的键若在线上重新出现，就不再把它注释掉。
GLOBAL_YAML_TAGS: frozenset[str] | None = None

# 各段的请求头。与目标站现有条目逐字一致，保持同站同构。
CODEX_HEADERS = (
    ("user-agent",
     "codex-tui/0.154.0 (Mac OS 26.5.2; arm64) iTerm.app/3.6.11 (codex-tui; 0.154.0)"),
    ("originator", "codex-tui"),
    # 该段部分站点还写了这三项，源自真实 codex-tui 的握手。
    # version 必须与 user-agent 里的版本号一致。
    ("version", "0.154.0"),
    ("accept", "text/event-stream"),
)
CLAUDE_HEADERS = (
    ("user-agent", "claude-cli/2.1.280 (external, cli)"),
    ("anthropic-beta",
     "claude-code-20250219,context-1m-2025-08-07,interleaved-thinking-2025-05-14,"
     "redact-thinking-2026-02-12,thinking-token-count-2026-05-13,"
     "context-management-2025-06-27,prompt-caching-scope-2026-01-05,"
     "mid-conversation-system-2026-04-07,effort-2025-11-24"),
    ("x-app", "cli"),
    ("anthropic-version", "2023-06-01"),
    ("anthropic-dangerous-direct-browser-access", "true"),
    # 以下六项是 Claude Code 的「软件画像」头。前两项在 CPA 的 claude 执行器里
    # 有 identityHeader 内置默认值，后四项**没有**（claude_executor_request.go
    # 只对 Lang / Runtime / Retry-Count / Timeout 调 identityHeader），
    # 不写就不会发出，导致头集合与真实 Claude Code 客户端不一致。
    ("x-stainless-lang", "js"),
    ("x-stainless-runtime", "node"),
    ("x-stainless-retry-count", "0"),
    ("x-stainless-timeout", "600"),
    ("x-stainless-runtime-version", "v26.3.0"),
    ("x-stainless-package-version", "0.112.1"),
    ("x-stainless-os", "MacOS"),
    ("x-stainless-arch", "arm64"),
    # 传输协商。CPA 的 applyTransportNegotiation 只在 isAnthropicBase 或
    # helperProfile 时才补这两项；第三方中转的非流式请求不会自动补，必须手写。
    ("accept", "application/json"),
    ("accept-encoding", "gzip, deflate, br, zstd"),
)
# 刻意不写 x-claude-code-session-id。
# 该头的正当来源是调用方：CPA 优先转发调用方的真实会话 ID，取不到才回落
# 按密钥缓存的会话 ID（claude_executor_request.go:1369-1377 的 sessionIDs
# 循环与 CachedSessionIDRequired）。自定义头在其后应用且无条件覆盖
# （applyCustomHeaders，header_helpers.go:197），所以配置里写任何固定值
# （`{uuid1}` 占位符或写死的 UUID）都会把所有对话的身份压成一个值。
# {} 占位符还额外无效：CPA 与 CPAMP 都不支持该语法，项目只认 $ 前缀的
# $CPA-SESSION-ID 和 $<客户端头名>（internal/util/header_helpers.go:155-185）。
# 含 $ 的动态写法（如 $X-Claude-Code-Session-Id 转发客户端原值）保留。
GEMINI_HEADERS = (
    ("user-agent", "GeminiCLI/0.4.0 (linux; x64)"),
    ("x-goog-api-client", "gl-node/22.14.0 gccl/0.4.0"),
    ("accept", "application/json"),
)
OPENAI_HEADERS = (
    ("user-agent", "OpenAI/Python 1.59.0"),
    ("x-stainless-lang", "python"),
)
# CPA xAI executor 的原生客户端画像（CPAMP 默认值）。
XAI_HEADERS = (
    ("user-agent", "xai-grok-workspace/0.2.101"),
)
SECTION_HEADERS = {
    SECTION_CODEX: CODEX_HEADERS,
    SECTION_CLAUDE: CLAUDE_HEADERS,
    SECTION_GEMINI: GEMINI_HEADERS,
    SECTION_OPENAI: OPENAI_HEADERS,
    SECTION_XAI: XAI_HEADERS,
}
# 带客户端版本号、但在公开源码里没有出处的身份头。Codex 与 Claude 的身份头每次运行按线上
# CLIProxyAPI 源码刷新（见 apply_contracts）；下面这几项线上源码里没有，只能用上面的内置值。
# 运行时照实写进日志，不让人以为它们也跟着线上走。
STATIC_IDENTITY_HEADERS = (
    (SECTION_GEMINI, ("user-agent", "x-goog-api-client")),
    (SECTION_OPENAI, ("user-agent",)),
    (SECTION_XAI, ("user-agent",)),
)


def static_identity_note() -> str:
    """哪些身份头用的是程序内置值：「段 的 头名、头名；段 的 头名」。基线里已经没有的项不列。"""
    parts = []
    for section, names in STATIC_IDENTITY_HEADERS:
        present = [name for name in names if name in dict(SECTION_HEADERS.get(section, ()))]
        if present:
            parts.append(f"{section} 的 " + "、".join(present))
    return "；".join(parts)
# Exact public baselines shipped with this module, before online refreshes.
# A syntactically plausible client version or dated beta is not provenance.
_BUILTIN_IDENTITY_HEADERS = {section: dict(SECTION_HEADERS[section])
                             for section in _NATIVE_FLAGS}


# 客户端构建版本相关的身份头。
#
# 为什么需要：force 补全会把「本段基线里有、条目里缺」的身份头补进条目。
# 若一律用**当前**基线值，当条目 UA 仍是**旧版官方客户端**时就会造出真实
# 客户端不可能发出的组合。实测 out/config.new.yaml 曾因此生成：
#   UA codex-tui/0.146.0 (...)        + version: 0.154.0                  （16 条）
#   UA claude-cli/2.1.220 (external, cli) + x-stainless-package-version: 0.112.1（8 条）
# 真实客户端不会这样发：codex 的 UA 与 Version 头同源于一个构建版本
#   （codex-rs/login/src/auth/default_client.rs:get_codex_user_agent 用同一个
#   env!("CARGO_PKG_VERSION")），CPA 也只把客户端自己的 Version 头转发下去
#   （CLIProxyAPI internal/runtime/executor/codex_executor_request.go:440）。
# 因此条目 UA 的构建版本与当前基线不同时，这些头必须按**该构建**取值；
# 取值未知的宁可不写，也不写自相矛盾的值 —— 写了会让白名单站把「旧 UA +
# 新版本号」当成伪造客户端。
_CLIENT_BUILD_TIED_HEADERS = {
    SECTION_CODEX: ("version",),
    SECTION_CLAUDE: ("x-stainless-package-version", "anthropic-beta"),
    SECTION_GEMINI: ("x-goog-api-client",),
    SECTION_OPENAI: (),
}
# 已知的旧构建取值。来源：本机既有配置里与旧 UA 自洽的完整头集合
# （config.yaml 与 out/config.new.yaml，2026-11-05 逐条核对）。
_LEGACY_IDENTITY_VALUES = {
    (SECTION_CODEX, "0.146.0"): {"version": "0.146.0"},
    (SECTION_CLAUDE, "2.1.220"): {
        "x-stainless-package-version": "0.94.0",
        "anthropic-beta": ("claude-code-20250219,interleaved-thinking-2025-05-14,"
                           "redact-thinking-2026-02-12,thinking-token-count-2026-05-13,"
                           "context-management-2025-06-27,prompt-caching-scope-2026-01-05,"
                           "mid-conversation-system-2026-04-07,effort-2025-11-24,"
                           "context-1m-2025-08-07"),
    },
}
# 从 UA 取客户端构建版本；识别不了返回 None（按当前基线处理）。
_CLIENT_BUILD_RE = {
    SECTION_CODEX: re.compile(r"codex-tui/([0-9][0-9A-Za-z.\-]*)"),
    SECTION_CLAUDE: re.compile(r"claude-cli/([0-9][0-9A-Za-z.\-]*)"),
    SECTION_GEMINI: re.compile(r"GeminiCLI/([0-9][0-9A-Za-z.\-]*)"),
    SECTION_OPENAI: re.compile(r"OpenAI/Python\s+([0-9][0-9A-Za-z.\-]*)"),
}


def client_build_of(section: str, headers: Any) -> str | None:
    """条目 UA 里的客户端构建版本；识别不了（含无 UA）返回 None。"""
    if not isinstance(headers, dict):
        return None
    user_agent = next((value for name, value in headers.items()
                       if isinstance(name, str) and name.lower() == "user-agent"), None)
    if not isinstance(user_agent, str):
        return None
    pattern = _CLIENT_BUILD_RE.get(section)
    match = pattern.search(user_agent) if pattern else None
    return match.group(1) if match else None

# claude 段的指纹与伪装档位。
# fingerprint-profile 合法值仅: claude-code-cli / oauth-cli(legacy 别名) / 空串
#   空串是合法值，含义是"调用方自有指纹"。注意绝不能写成 ""（在 management API
#   的合并层里空串是"清除该字段"的哨兵值）—— 所以要么写 claude-code-cli，要么整行省略。
# cloak.mode 合法值: auto / always / never（大小写不敏感，无校验器，无法识别的值静默落 auto）
#   注意：仅提供 cloak 块本身就会为该 Key 启用伪装。
CLAUDE_FINGERPRINT_PROFILE = "claude-code-cli"
CLAUDE_CLOAK_MODE = "always"

# 别名后缀派生规则。
# 这些后缀不在线上权威目录中，属中转站侧的自定义约定；用户明确要求保留。
# 仅对下列基础模型派生，且仅当该基础模型入选时才派生。
#
# 依据（统计目标 config.yaml 中各基础模型实际出现过的后缀）：
#   claude-opus-5     -> 裸名 / max / xhigh / thinking   （该站 12 条全部带齐这 4 个）
#   claude-sonnet-5   -> 裸名 / thinking
#   claude-opus-5-5   -> 仅裸名，全库从未出现任何后缀 —— 故不派生
#   claude-fable-5-1  -> 裸名 / reversed，但 reversed 仅在别处单点出现，
#                        该站的 agentrouter 条目未用过 —— 故不派生
# 即：只沿用该站已验证在用的后缀，不凭空扩展到未见过的基础模型上。
ALIAS_SUFFIXES: dict[str, tuple[str, ...]] = {}

# 按「上游主机 + 段」追加的站点专属模型。
# 这些名字不在线上权威目录里，是该中转站自己提供的特供型号，
# 只在命中该主机时才加，不会污染别的站点。
#
# 依据（统计自目标 config.yaml）：
#   claude 段的 anyrouter.top 条目，4 把 Key 全部带这两个名字：
#     gpt-6-astra-cc-format      —— 用 Claude 协议包装的 GPT-6 Astra
#     claude-fable-5-1-reversed  —— Fable 5.1 的 reversed 变体
#   该站在 codex / gemini / openai 段的条目均未出现这两个名字，故只对 claude 段生效。
HOST_EXTRA_MODELS: dict[tuple[str, str], tuple[str, ...]] = {}

# 按「上游主机 + 段」限定可用模型。命中时，分档结果会先与这里的白名单求交集，
# 不在白名单里的模型一律不写。
#
# 为什么需要这个：写上该站不提供的模型名，请求会返回 503 Service Unavailable，
# 看起来像站点故障，实际是模型名不存在。实测 anyrouter.top 的 /v1/models 只提供
# 17 个模型，而按分档规则算出的 13 个标准 claude 模型里 12 个该站都没有。
# 站方自己的报错原话：「由于 claude 模型供应难以保证，上线 gpt-6-astra-cc-format
# 模型，支持 messages 格式」—— 即该站把 claude 系列换成了代理模型。
#
# 归属约定：`-cc-format` 后缀属 claude 类型（用它走 /v1/messages 端点）。
# 实测 gpt-6-astra 走 messages 端点会返回 404「当前 API 不支持所选模型」，
# 必须用 gpt-6-astra-cc-format 这个名字。
#
# 这里只对已实测确认过清单的站点生效；没列的站点不做限制，沿用分档全集。
# 清单来源与日期要写清楚，便于日后复核是否过时。
HOST_MODEL_ALLOWLIST: dict[tuple[str, str], tuple[str, ...]] = {}

# 按「上游主机 + 段」覆盖 base-url 的路径前缀。
#
# 为什么需要：有些中转站不把某个协议挂在域名根上，而是挂在子路径下。
# 执行器用 fmt.Sprintf("%s/%s/models/...", baseURL, ...) 直接拼接，
# 所以 base-url 里带上路径前缀就能指向正确端点。
#
# anyrouter.top 的 /gemini 目前返回 HTML/防爬页，不再把 /gemini 加到探测地址。
# 保留 AnyRouter Gemini 条目和 probe 能力：base-url 用站点根地址，上游恢复后
# 直接探测根地址下的 /v1beta/...；探测成功再决定模型与权重。
HOST_BASE_PATH: dict[tuple[str, str], str] = {}

# ---------------------------------------------------------------------------
# 站点自定义模型声明（外部文件，用户可手工维护）
# ---------------------------------------------------------------------------
# 迁移前，站点专属知识写死在上面的四张表里；现在改为可被外部声明文件覆盖：
#   优先级 = --sites / CPA_SITES 指定的文件 > 程序目录下 custom_models.yaml > 内置默认值
# 文件缺失或解析失败时优雅降级回内置值，并明确提示，绝不静默改变行为。
# 详细设计见同目录 DESIGN-custom-models.md。

SITES_FILE_NAME = "custom_models.yaml"
# 目录里各组表示上下文窗口的字段名不统一（已实测）：
#   claude / codex-* / kimi / xai / meta / antigravity -> context_length
#   gemini / vertex / gemini-cli / aistudio             -> inputTokenLimit
CATALOG_CONTEXT_FIELDS = ("context_length", "inputTokenLimit")
CATALOG_COMPLETION_FIELDS = ("max_completion_tokens", "outputTokenLimit")
MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
MODEL_NAME_MAXLEN = 200
# 声明超过这个天数就提醒复核（上游增删模型频繁）
SITES_MAX_AGE_DAYS = 90
# 可剥离的站方后缀：推导 max-context-length 时逐层剥掉，找官方参照模型。
# 顺序无关紧要（实现按长度降序匹配）。
DEFAULT_STRIPPABLE_SUFFIXES = (
    "request-antigravity", "customtools", "cc-format", "reversed",
    "request", "thinking", "xhigh", "high", "low", "max", "mini", "fast",
)


@dataclass(frozen=True)
class ModelSpec:
    """
    一个自定义模型条目。字段与 CPA 的 *Model struct 一一对应
    （config_types.go 的 ClaudeModel / CodexModel / GeminiModel /
    OpenAICompatibilityModel）。渲染时只写非默认值的字段。
    """
    name: str
    alias: str = ""
    display_name: str | None = None
    max_context_length: int | None = None
    is_compat: bool | None = None
    force_mapping: bool = False
    thinking: dict[str, Any] | None = None
    support_configuration_update: bool = False
    image: bool = False
    input_modalities: tuple[str, ...] = ()
    output_modalities: tuple[str, ...] = ()
    use_max_completion_tokens: bool = False
    # 本项目专用：参照的官方模型名（推导 max-context-length 用）
    ref: str | None = None
    # Generator-only minimum retention; never emitted into CPA model YAML.
    required: bool = False
    # Generator-only: explicit trust for a custom model absent from /v1/models.
    # It never bypasses a successful probe's other models; it only permits this
    # one name to be written after manual verification.
    verified: bool = False
    # 推导痕迹，仅供干运行展示，不参与渲染
    derived_ctx_from: str | None = None
    auto_is_compat: bool = False
    specified_fields: frozenset[str] = field(default_factory=frozenset, repr=False, compare=False)
    specified_values: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)
    # Fields added by the fetched provider schema retain their native YAML type.
    extras: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SectionSpec:
    """某站某段的声明。mode=replace：该段只有这些模型；append：在分档结果上追加。"""
    mode: str                       # "replace" | "append"
    models: tuple[ModelSpec, ...] = ()
    base_path: str | None = None
    verified_on: str | None = None
    source: str | None = None
    note: str | None = None
    declared: bool = False          # True = 来自外部文件；False = 内置默认
    # 站点属性覆盖：{字段名: 值}。用于就地修改既有条目的属性（优先级、权重、
    # 前缀、代理等），也可给新条目指定。空 = 不覆盖，沿用现有值/默认值。
    props: dict[str, Any] = field(default_factory=dict)
    # 按键属性覆盖：{api-key 全值: {字段: 值}}。
    # 与段级 props 并存：先应用段级到全段，再按键叠加（按键优先）。
    # 为什么需要它：CPA 侧 priority/weight/prefix/proxy-url 都是逐条目字段，
    # 按 key 各自不同完全合法。「同站同段 priority 一致」是本工具的运维策略，
    # 不是 CPA 的强制要求（源码开头第 4 条自己写明了）。
    key_props: dict[str, dict[str, Any]] = field(default_factory=dict)


# 允许通过声明文件覆盖的「站点属性」。
# 只收编工具能确定正确语义的字段；headers / cloak / fingerprint-profile 这类
# 由工具按权威值生成的受管字段不开放，避免用户改出与源码不符的配置。
EDITABLE_PROPS: dict[str, str] = {
    "priority": "int",           # 与同站同档不变式一起校验
    "weight": "int",
    "prefix": "str",
    "proxy-url": "str",
    "excluded-models": "list",
    "disable-cooling": "bool",
    "request-retry": "int",
    "websockets": "bool",
    "alpha-search": "bool",
    "disable-codex-cloaking": "bool",
    "rebuild-mid-system-message": "bool",
    "native-tool-search": "bool",
    "experimental-cch-signing": "bool",
    "connection-pool": "ConnectionPoolConfig",
}


# 当前生效的站点声明。main 里 load_sites() 一次性填充，之后只读 ——
# 禁止在 models_for / verify 内部各自重新加载，否则一次运行内可能拿到不同结果，
# 出现「计划说要改 → 改完自检说还不一致」的死循环。
SITE_SECTIONS: dict[tuple[str, str], SectionSpec] = {}
# 用户在站点声明里开了「线上检测」的主机集合。默认空 = 全关。
# 这只是用户的意愿；真正要不要发请求由 probe.probe_allowed() 决定 ——
# 禁探名单（jianzhile.vip / api.facai.cloudns.org / motomoto.lol）
# 在那里被代码层强制拒绝，写进这个集合也没用。
PROBE_ENABLED_HOSTS: set[str] = set()
# 站点声明里写了 update: true 的主机：每次运行都把该站纳入「模型更新」范围
# （按本声明或线上目录两段式重算），不发任何检测请求，等同命令行 --update-site。
# 为什么放在声明文件里而不是命令行：服务器上的 config.yaml 会被 CPA / 管理面板在线改写
# （密钥轮换、界面开关、server-id），重新生成时要以刚下载的线上配置为源；那份配置里的
# 模型清单往往是旧的，一键入口必须不带任何站点参数就能把它们更新到声明的范围。
UPDATE_ENABLED_HOSTS: set[str] = set()
# 用户自定义追加的禁探黑名单（声明文件 global.probe-deny）。
# 与内置的两个（api.facai.cloudns.org / motomoto.lol）同等强制，
# 区别只是这三个不可移除、这些可加可减。界面里也能改。
PROBE_DENY_EXTRA: set[str] = set()
# 本次运行没能读出自定义禁探名单的原因；空串 = 名单可信（包括「没有自定义名单」）。
# 非空时一律不发检测请求、不做客户端配对验证：名单是安全边界，读不出来不等于名单为空。
PROBE_DENY_PROBLEM: str = ""
# 全量检测开关（声明文件 global.probe-all）。True = 检测 config.yaml 里全部上游
# 加 accounts.txt 新增的上游，黑名单除外。用户 2026-10-14 要求：
# 「如果开启检测项，是要能够对配置文件里边所有上游网址除了 3 个黑名单不能检测的
# 外以及新增加的网址上游进行检测」。界面上的总开关就写这个字段。
PROBE_ALL: bool = False
# 全局别名后缀规则（可被声明文件的 global.alias-suffixes 覆盖）
ACTIVE_ALIAS_SUFFIXES: dict[str, tuple[str, ...]] = dict(ALIAS_SUFFIXES)
# 可剥离后缀（推导用）
ACTIVE_STRIPPABLE_SUFFIXES: tuple[str, ...] = DEFAULT_STRIPPABLE_SUFFIXES
# 是否启用字段自动推导（max-context-length / is-compat）。默认关，
# 保证「不声明就不改变产出」；开启后产出会多出推导字段，干运行里会标注来源。
DERIVE_FIELDS = False
# 声明来源说明（供展示）
SITES_SOURCE = "内置基线"


def _builtin_site_sections() -> dict[tuple[str, str], SectionSpec]:
    """把上面四张内置表折算成 SectionSpec，作为文件缺失时的降级路径。"""
    out: dict[tuple[str, str], SectionSpec] = {}
    for (h, sec), names in HOST_MODEL_ALLOWLIST.items():
        out[(h, sec)] = SectionSpec(
            mode="replace", models=tuple(ModelSpec(n) for n in names),
            source="内置基线",
        )
    for (h, sec), names in HOST_EXTRA_MODELS.items():
        cur = out.get((h, sec))
        if cur is None:
            out[(h, sec)] = SectionSpec(
                mode="append", models=tuple(ModelSpec(n) for n in names),
                source="内置基线",
            )
        else:
            have = {m.name for m in cur.models}
            merged = tuple(cur.models) + tuple(
                ModelSpec(n) for n in names if n not in have
            )
            out[(h, sec)] = SectionSpec(
                mode=cur.mode, models=merged, base_path=cur.base_path,
                verified_on=cur.verified_on, source=cur.source, note=cur.note,
            )
    for (h, sec), p in HOST_BASE_PATH.items():
        cur = out.get((h, sec))
        if cur is None:
            out[(h, sec)] = SectionSpec(
                mode="append", models=(), base_path=p, source="内置基线",
            )
        else:
            out[(h, sec)] = SectionSpec(
                mode=cur.mode, models=cur.models, base_path=p,
                verified_on=cur.verified_on, source=cur.source, note=cur.note,
            )
    return out


# 模块加载时先填内置基线，保证未调用 load_sites() 的路径（库式调用、单元测试）
# 也有正确的默认行为，不会因为 SITE_SECTIONS 为空而丢掉 anyrouter 的知识。
SITE_SECTIONS = _builtin_site_sections()


def site_section(host: str | None, section: str) -> SectionSpec | None:
    if not host:
        return None
    return SITE_SECTIONS.get((host, section))


# Non-callable sentinel used only for a deliberately disabled section whose
# upstream has no models.  It keeps the CPA model list non-empty (so CPA does
# not register the default catalogue) while excluded-models: ["*"] filters it.
DISABLED_MODEL_NAME = "cpa-disabled-placeholder"


def is_disabled_placeholder(model: Any) -> bool:
    name = model.name if isinstance(model, ModelSpec) else str(model)
    return name.strip().lower() == DISABLED_MODEL_NAME


def declares_no_models(host: str | None, section: str) -> bool:
    """站点声明「只提供这些模型」（replace）且清单为空 = 该站不提供这一类型。

    不能把它写成空的 models：官方 CPA 对空 models 的 API key 条目会注册该类型的
    全部默认模型（sdk/cliproxy/service_models.go 中 len(entry.Models) == 0 时取
    registry 默认清单），与「不提供」正好相反。所以生成时直接跳过该类型的账号。
    """
    spec = site_section(host, section)
    return bool(spec and spec.mode == "replace" and not spec.models and
                (host, section) not in RECOVERY_EVIDENCE)


def declares_disabled_empty_section(host: str | None, section: str) -> bool:
    """Backward-compatible name for a section declared as an empty replace set."""
    return declares_no_models(host, section)


def models_policy(host: str | None, section: str) -> str | None:
    """该站该段的模型策略："replace" / "append" / None（未声明）。"""
    s = site_section(host, section)
    return s.mode if s else None


def base_path_for(host: str | None, section: str) -> str | None:
    """该站该段的 base-url 子路径（如 /gemini）。无则 None。

    此前这个查询散在三处（normalize_base_url / fix_wrong_base_urls /
    build_plan 预探测），判据各写一遍容易漂移，现统一到这里。
    """
    s = site_section(host, section)
    return s.base_path if s else None


def declared_model_specs(host: str | None, section: str) -> dict[str, ModelSpec]:
    """该站该段声明的模型，按名字索引，供渲染时取附加字段。"""
    s = site_section(host, section)
    if not s:
        return {}
    return {m.name: m for m in s.models}


def section_props(host: str | None, section: str) -> dict[str, Any]:
    """该站该段声明要覆盖的站点属性（priority/weight/prefix/proxy-url 等）。"""
    s = site_section(host, section)
    return dict(s.props) if s and s.props else {}


def credential_props(host: str | None, section: str, api_key: str) -> dict[str, Any]:
    """Resolve declaration precedence consistently for existing and new keys."""
    spec = site_section(host, section)
    props = section_props(host, section)
    if spec:
        props.update(spec.key_props.get(api_key) or spec.key_props.get("*") or {})
    return props


class _NativeHeaderDefaults(dict):
    """A normal CPA map with renderer-only ownership, never extra YAML keys."""
    def __init__(self, values=(), *, automatic=None):
        super().__init__(values)
        self.automatic = dict(automatic or {})


_NATIVE_DEFAULT_MARKER_RE = re.compile(
    r"^      # cpa-injector-native-default v1 ([!#$%&'*+.^_`|~0-9A-Za-z-]+) sha256=([0-9a-f]{64})[ \t]*$")


def _native_value_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _native_marker_pairs(blocks) -> set[tuple[str, str]]:
    pairs = set()
    for name, lines in blocks:
        if name == "native-header-defaults":
            for index in _native_metadata_indexes(lines):
                match = _NATIVE_DEFAULT_MARKER_RE.fullmatch(lines[index])
                pairs.add((match.group(1).lower(), match.group(2)))
    return pairs


def _native_default_owners(blocks, current: dict[str, Any]) -> dict[str, str]:
    values = _header_values(current.get("native-header-defaults") or {})
    candidates: dict[str, set[str]] = {}
    for name, digest in _native_marker_pairs(blocks):
        candidates.setdefault(name, set()).add(digest)
    return {name: next(iter(hashes)) for name, hashes in candidates.items()
            if len(hashes) == 1 and name in values and isinstance(values[name], str)
            and _native_value_hash(values[name]) in hashes}


def _yaml_comment_starts(lines: list[str]) -> dict[int, int]:
    """Locate real comments, excluding quoted/plain/block scalar contents."""
    import yaml
    text = "\n".join(lines) + "\n"
    try:
        tokens = list(yaml.scan(text))
    except yaml.YAMLError:
        return {}
    protected = []
    for token in tokens:
        if not isinstance(token, yaml.tokens.ScalarToken):
            continue
        start = token.start_mark.index
        if token.style in ("|", ">"):
            # A block scalar header can have a real inline comment; only its
            # subsequent content lines belong to the string value.
            start = text.find("\n", start) + 1
        protected.append((start, token.end_mark.index))
    protected.sort()
    comments, offset, span = {}, 0, 0
    for row, line in enumerate(lines):
        for column, char in enumerate(line):
            if char == "#" and (column == 0 or line[column - 1].isspace()):
                position = offset + column
                while span < len(protected) and protected[span][1] <= position:
                    span += 1
                if span == len(protected) or not protected[span][0] <= position < protected[span][1]:
                    comments[row] = column
                    break
        offset += len(line) + 1
    return comments


def _whole_comment_indexes(lines: list[str]) -> set[int]:
    return {row for row in _yaml_comment_starts(lines) if lines[row].lstrip().startswith("#")}


def _yaml_reference_tokens(lines: list[str]) -> list[tuple[int, str, str]]:
    """文本里的 YAML 锚点与引用：[(行号, "&" 或 "*", 名字)]。只扫描记号，不解析引用。"""
    if not any("&" in line or "*" in line for line in lines):
        return []
    import yaml
    try:
        tokens = list(yaml.scan("\n".join(lines) + "\n"))
    except yaml.YAMLError:
        return []
    found = []
    for token in tokens:
        if isinstance(token, yaml.tokens.AnchorToken):
            found.append((token.start_mark.line, "&", token.value))
        elif isinstance(token, yaml.tokens.AliasToken):
            found.append((token.start_mark.line, "*", token.value))
    return found


def _yaml_reference_names(lines: list[str]) -> list[str]:
    """这段文本里的 YAML 锚点（&名字）与引用（*名字）。没有则为空表。"""
    return sorted({sigil + name for _row, sigil, name in _yaml_reference_tokens(lines)})


def _cross_entry_references(tokens: list[tuple[int, str, str]], start: int, end: int) -> list[str]:
    """第 start..end 行这个条目与条目之外的内容之间的 YAML 引用关系。

    两种情形本工具不能按条目改写文本：条目引用了条目外定义的锚点（单独解析这一段会
    失败）；条目定义的锚点被条目外引用（重建会把锚点渲染掉，引用方随之悬空）。
    锚点和引用都在同一个条目里的写法不在此列，照常处理。
    """
    inside = [(sigil, name) for row, sigil, name in tokens if start <= row <= end]
    anchors = {name for sigil, name in inside if sigil == "&"}
    aliases = {name for sigil, name in inside if sigil == "*"}
    outside_aliases = {name for row, sigil, name in tokens if sigil == "*" and not start <= row <= end}
    return sorted({"*" + name for name in aliases - anchors} | {"&" + name for name in anchors & outside_aliases})


def _native_metadata_indexes(lines: list[str]) -> set[int]:
    """Only same-level comments in actual native map nodes carry ownership."""
    import yaml
    comments = _yaml_comment_starts(lines)
    try:
        document = yaml.compose("\n".join(lines) + "\n")
    except yaml.YAMLError:
        return set()
    ranges, seen = [], set()

    def visit(node):
        if node is None or id(node) in seen:
            return
        seen.add(id(node))
        if isinstance(node, yaml.nodes.MappingNode):
            for key, value in node.value:
                if (isinstance(key, yaml.nodes.ScalarNode) and key.value == "native-header-defaults"
                        and isinstance(value, yaml.nodes.MappingNode)):
                    ranges.append((key.start_mark.line, value.end_mark.line))
                visit(value)
        elif isinstance(node, yaml.nodes.SequenceNode):
            for value in node.value:
                visit(value)

    visit(document)
    return {row for row, column in comments.items() if column == len(IND_SUB)
            and _NATIVE_DEFAULT_MARKER_RE.fullmatch(lines[row])
            and any(start < row < end for start, end in ranges)}


def _ensure_native_for_legacy_entries(lines: list[str]) -> list[str]:
    """After legacy header migration, old Codex entries must also carry the
    native flag; otherwise the strict self-check sees a half-migrated entry.
    Models, notes, auth headers and unrelated fields stay byte-for-byte.
    """
    if not _NATIVE_RESPONSES_DEFAULT:
        return list(lines)
    out = list(lines)
    try:
        entries = parse_entries(out, SECTION_CODEX)
    except InjectorError:
        return out
    for entry in reversed(entries):
        if not entry.api_key or not entry.base_url:
            continue
        ce = _entry_content_end(out, entry.start, entry.end)
        _lead, blocks = _parse_entry_blocks(out, entry.start, ce + 1)
        if any(name == "native-responses" for name, _block in blocks):
            continue
        out.insert(ce + 1, "    native-responses: true")
    return out


def _entry_content_end(lines: list[str], start: int, end: int) -> int:
    """Native-map data/ownership stay with their entry, unlike note trailers."""
    block = lines[start:end]
    has_native = any((match := FIELD_RE.match(line)) and match.group(1) == "native-header-defaults" for line in block)
    if has_native:
        comments = _whole_comment_indexes(block)
        metadata = _native_metadata_indexes(block)
        return start + max((row for row, line in enumerate(block)
                            if line.strip() and (row not in comments or row in metadata)), default=0)
    return start + max((row for row, line in enumerate(block)
                        if line.strip() and not line.lstrip().startswith("#")), default=0)


def _normalize_flat_entry_order(lines: list[str]) -> list[str]:
    """Adapt valid provider mappings to the merger's api-key-first contract.

    This changes only a working copy. Semantic data and every YAML note must
    match before the text merger may run; unsupported anchor forms fail closed.
    """
    import yaml
    from collections import Counter
    integrity = _integrity_module()
    text = "\n".join(lines)
    data = integrity.load_document(lines, policy=sys.modules[__name__], validate_values=False)
    tree = yaml.compose(text)
    roots = integrity._fields(tree)
    edits = []
    comments = None
    tokens = None
    for section in FLAT_KEY_SECTIONS:
        sequence = roots.get(section)
        if not isinstance(sequence, yaml.nodes.SequenceNode):
            continue
        for node, value in zip(sequence.value, data.get(section) or []):
            fields = {key.value: (key, child) for key, child in node.value}
            if "api-key" not in fields:
                continue
            first = node.value[0][0]
            first_match = ENTRY_RE.match(lines[first.start_mark.line])
            canonical = (not node.flow_style and first.value == "api-key" and first.start_mark.column == 4
                         and first_match and unquote(first_match.group(1)) == value["api-key"]
                         and all(key.style is None for key, _ in node.value))
            if canonical:
                continue
            if comments is None:
                comments = _yaml_comment_starts(lines)
                tokens = list(yaml.scan(text))
            start, end = node.start_mark.line, integrity._end(node, lines)
            if node.start_mark.line != first.start_mark.line:
                raise InjectorError("flat provider 的映射 anchor 不能无损归一化，未写出文件")
            if any(key.start_mark.line != key.end_mark.line or key.start_mark.line < start
                   for key, _ in node.value):
                raise InjectorError("flat provider 的多行或 alias 字段名不能无损归一化，未写出文件")
            if node.flow_style:
                if any(isinstance(token, yaml.tokens.AnchorToken) and start <= token.start_mark.line < end for token in tokens):
                    raise InjectorError("flat provider flow mapping 的 anchor 不能无损归一化，未写出文件")
                order = ["api-key", *(key for key in value if key != "api-key")]
                rendered = [line for key in order for line in _render_prop_lines(key, value[key])]
                rendered[0] = "  - " + rendered[0][len(IND):]
                edits.append((start, end, _preserve_header_notes(lines[start:end], rendered)))
                continue
            key, child = fields["api-key"]
            key_line = key.start_mark.line
            aliases = [token for token in tokens if isinstance(token, yaml.tokens.AliasToken)
                       and token.start_mark.line == key_line and token.start_mark.column >= key.end_mark.column]
            key_end = key_line + 1 if aliases else max(key_line + 1, integrity._end(child, lines))
            anchors = [token.value for token in tokens if isinstance(token, yaml.tokens.AnchorToken)
                       and key_line <= token.start_mark.line < key_end and token.start_mark.column >= key.end_mark.column]
            if len(anchors) > 1:
                raise InjectorError("flat provider 的 api-key anchor 不能无损归一化，未写出文件")
            anchor = "&" + anchors[0] + " " if anchors else ""
            rendered = ["  - api-key: " + anchor + yaml_dq(value["api-key"])]
            for row in range(key_line, key_end):
                if row in comments:
                    note = lines[row][comments[row]:]
                    if len(rendered) == 1 and not lines[row].lstrip().startswith("#"):
                        rendered[0] += " " + note
                    else:
                        rendered.append(lines[row] if lines[row].lstrip().startswith("#") else IND + note)
            root_keys = {field.start_mark.line: field for field, _ in node.value}
            delta = len(IND) - first.start_mark.column
            for row in range(start, end):
                if key_line <= row < key_end:
                    continue
                line = lines[row]
                if row in root_keys:
                    field = root_keys[row]
                    rendered.append(IND + field.value + line[field.end_mark.column:])
                elif line.strip() and not (row in comments and line.lstrip().startswith("#")):
                    whitespace = len(line) - len(line.lstrip())
                    if whitespace + delta < 0:
                        raise InjectorError("flat provider 的缩进不能无损归一化，未写出文件")
                    rendered.append(" " * (whitespace + delta) + line.lstrip())
                else:
                    rendered.append(line)
            edits.append((start, end, rendered))
    if not edits:
        return lines
    output = list(lines)
    for start, end, rendered in sorted(edits, reverse=True):
        output[start:end] = rendered
    try:
        normalized = integrity.load_document(output, policy=sys.modules[__name__], validate_values=False)
    except integrity.ConfigError:
        raise InjectorError("flat provider 字段顺序含无法保留的 alias/anchor，未写出文件") from None
    notes = lambda rows: Counter(rows[index][column:] for index, column in _yaml_comment_starts(rows).items())
    if normalized != data or notes(output) != notes(lines):
        raise InjectorError("flat provider 字段顺序归一化未保持数据或备注，未写出文件")
    return output


def _native_owner_index(lines: list[str]) -> dict[tuple[str, str, str], dict[str, str]]:
    import yaml
    if not any(_NATIVE_DEFAULT_MARKER_RE.fullmatch(line) for line in lines):
        return {}
    text = "\n".join(lines)
    document, tree = yaml.safe_load(text) or {}, yaml.compose(text)
    roots = _integrity_module()._fields(tree)
    index = {}
    duplicates = set()
    for section in _NATIVE_FLAGS:
        sequence = roots.get(section)
        if not isinstance(sequence, yaml.nodes.SequenceNode):
            continue
        for current, node in zip(document.get(section) or [], sequence.value):
            key = current.get("name") if section == SECTION_OPENAI else current.get("api-key")
            identity = (section, key or "", current.get("base-url") or "")
            if identity in index:
                duplicates.add(identity)
            index.setdefault(identity, {})
            fields = _integrity_module()._fields(node)
            value = fields.get("native-header-defaults")
            if value is None:
                continue
            start = next(key.start_mark.line for key, _ in node.value if key.value == "native-header-defaults")
            end = max(start + 1, _integrity_module()._end(value, lines))
            blocks = [("native-header-defaults", lines[start:end])]
            index[identity] = _native_default_owners(blocks, current)
    for identity in duplicates:
        index[identity] = {}
    return index


def _generation_props(
    section: str, props: dict[str, Any] | None = None,
    current: dict[str, Any] | None = None,
    *, default_owners: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Resolve declarations, preserved explicit values, then this run's defaults."""
    resolved = dict(props or {})
    preserve_identity = resolved.pop("preserve-client-identity", False)
    identity_mode = resolved.pop("identity-mode", None)
    identity_mode_declared = identity_mode is not None
    if identity_mode is not None and identity_mode not in SUPPORTED_IDENTITY_MODES:
        raise InjectorError(
            "identity-mode 只能是 " + " / ".join(SUPPORTED_IDENTITY_MODES))
    if type(preserve_identity) is not bool:
        raise InjectorError("preserve-client-identity 必须是布尔值 true 或 false")
    defaults = {SECTION_CODEX: ("native-responses", _NATIVE_RESPONSES_DEFAULT),
                SECTION_XAI: ("native-responses", _NATIVE_RESPONSES_DEFAULT),
                SECTION_CLAUDE: ("native-messages", _NATIVE_MESSAGES_DEFAULT),
                SECTION_GEMINI: ("native-gemini", _NATIVE_GEMINI_DEFAULT),
                SECTION_OPENAI: ("native-openai-chat", _NATIVE_OPENAI_CHAT_DEFAULT)}
    name, enabled = defaults.get(section, ("", False))
    if name and name in SECTION_FIELDS.get(section, set()) and name not in resolved:
        if current is not None and name in current:
            resolved[name] = current[name]
        elif enabled:
            resolved[name] = True
    if preserve_identity and (not name or name not in SECTION_FIELDS.get(section, set())
                              or resolved.get(name) is not True):
        raise InjectorError(f"{section}: preserve-client-identity: true 要求 {name or 'native forwarding'}: true，未写出文件")
    if (section in defaults and resolved.get(name) is True
            and "request-scoped-errors" in SECTION_FIELDS.get(section, set())
            and "request-scoped-errors" not in resolved):
        # Native forwarding follows caller request/error behavior. A
        # generated cooling rule can disable an account-bound HTTP/WS route
        # after an otherwise recoverable upstream error. Existing rules have
        # no ownership marker and remain operator policy, even when equal to
        # an old generated baseline; declarations always take precedence.
        #
        # 新凭证例外：它没有既有规则可继承，若也落成空表，
        # render_entry 刚写好的冷却策略就被抹掉，等于该项从未填写。
        # 这里落本工具生成的有界冷却规则。
        if current is not None:
            resolved["request-scoped-errors"] = current.get("request-scoped-errors", [])
        else:
            resolved["request-scoped-errors"] = cooldown_rules_value()
    if section in defaults and resolved.get(name) is True:
        if "headers" in SECTION_FIELDS.get(section, set()) and "headers" not in resolved:
            # Unmarked static headers are operator policy, even when equal to
            # a published client baseline. Native defaults preserve absence.
            #
            # 新凭证是例外：它没有任何「既有值」可继承，若也落空，上游收到的
            # 就是一个不带客户端身份头的请求。只认特定客户端的站（实测
            # agentrouter.org）会直接 401 unauthorized client detected。
            # 因此新凭证回落到本段官方基线，与 render_entry 非 native 分支
            # 写出的头同源；既有凭证仍沿用其自身值，不被基线覆盖。
            if current is None:
                resolved["headers"] = dict(SECTION_HEADERS.get(section, ()))
            else:
                resolved["headers"] = dict(current.get("headers") or {})
        if "native-header-defaults" in SECTION_FIELDS.get(section, set()):
            if "native-header-defaults" in resolved:
                inherited = _NativeHeaderDefaults(resolved["native-header-defaults"])
            else:
                inherited = _NativeHeaderDefaults((current or {}).get("native-header-defaults") or {})
                actual_names = {key.lower(): key for key in inherited}
                # Only genuine map-local provenance and an unchanged value
                # authorize withdrawing a previously generated identity hint.
                # Source updates alone never invent caller identity headers.
                for header, digest in (default_owners or {}).items():
                    key = actual_names.get(header)
                    if key is not None and _native_value_hash(inherited[key]) == digest:
                        del inherited[key]
            resolved["native-header-defaults"] = inherited
    if preserve_identity:
        _preserve_client_identity(section, resolved, props or {}, current or {}, default_owners or {})
    mode = identity_mode if identity_mode is not None else (
        "passthrough" if preserve_identity else DEFAULT_IDENTITY_MODE)
    if mode not in SUPPORTED_IDENTITY_MODES:
        raise InjectorError(
            "identity-mode 只能是 " + " / ".join(SUPPORTED_IDENTITY_MODES))
    # 只在本次已经解析出 headers 键时才改写 —— 若本就没有该键，
    # 凭空插入空表会让 render_entry 的 _apply_props_to_blocks 用空表
    # 覆盖掉手写渲染的官方头块（实测会整段丢头，legacy 迁移全部报错）。
    if mode == "force" and "headers" in resolved:
        # complete=True：把基线里有、条目里缺的身份头一并补全。
        # 此前只在站点显式声明 identity-mode 时才补，导致既有条目里
        # 「只有 originator、缺 user-agent」或 headers 为空表的凭证保持残缺，
        # 白名单站会 401（实测 agentrouter.org）。用户 2026-11-05 确认
        # 「参数一律填写到位、不得降级」，故对全部 force 条目补全。
        # 上限不变：显式声明 headers 的站点/密钥仍整份保留（见函数开头）。
        resolved["headers"] = _force_official_identity(
            section, resolved["headers"] or {}, props or {},
            complete=True)
    return resolved


def _openai_generation_props(current, previous, *, update_existing, default_owners=None):
    """Provider policy is shared by its keys, never copied into key entries."""
    declared = section_props(host_of(current.get("base-url") or ""), SECTION_OPENAI)
    flag = _NATIVE_FLAGS[SECTION_OPENAI]
    if (previous is None or update_existing or flag in declared
            or declared.get("preserve-client-identity") is True):
        return _generation_props(SECTION_OPENAI, declared, previous, default_owners=default_owners)
    # Appending a key with --no-update-existing must not opt the entire old
    # provider into native mode. Explicit declarations still own their fields.
    return {key: value for key, value in declared.items() if key not in GENERATOR_PROPS}


def _caller_identity_names(section: str) -> set[str]:
    """Source facts qualify names; opt-in owns old static values of those names."""
    names = {name.lower() for name, _ in SECTION_HEADERS.get(section, ())}
    names.update(name.lower() for name in _BUILTIN_IDENTITY_HEADERS.get(section, {}))
    names.update(name.lower() for name in _SOURCE_CLIENT_HEADER_DEFAULTS.get(section, {}))
    excluded = {
        "authorization", "proxy-authorization", "www-authenticate", "proxy-authenticate",
        "api-key", "x-api-key", "cookie", "set-cookie", "host", "connection",
        "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding",
        "upgrade", "content-length", "content-type", "content-encoding", "expect",
        "session-id", "conversation-id", "x-session-id", "x-conversation-id",
        "x-claude-code-session-id", "x-cpa-session-id", "x-request-id", "request-id",
        "x-client-request-id", "thread-id", "x-codex-turn-state", "x-codex-turn-metadata",
        "traceparent", "tracestate", "baggage", "x-trace-id", "x-correlation-id",
        "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
    }
    return {name for name in names if name.replace("_", "-") not in excluded
            and not name.startswith("sec-websocket-")
            and not any(part in name.replace("_", "-") for part in (
                "authorization", "authentication", "api-key", "cookie", "session", "conversation",
                "access-token", "auth-token", "refresh-token", "id-token", "thread-id", "request-id",
                "correlation-id", "turn-state", "turn-metadata"))}


def _force_official_identity(section: str, headers: dict[str, Any],
                             declared: dict[str, Any],
                             *, complete: bool = False) -> dict[str, Any]:
    """
    把身份头写实为官方客户端基线。

    complete=False（保留给显式关掉补全的调用方）：
      只把「值以 $ 开头」的透传模板换成基线固定值。不新增头名、不动具名值。

    complete=True（force 模式的默认，2026-11-05 起）：
      在上一档基础上，把基线里有、条目里缺的身份头补全 ——
      让「经 CPA 调用」与「官方客户端直连」的头集合一致。
      用户 2026-11-05 确认「参数一律填写到位、不得降级」：
      既有条目里「只有 originator、缺 user-agent」或空表的情况此前不会补，
      白名单站会 401（实测 agentrouter.org），故改为默认补全。

    两档共同的上限，绝不越过：
      · 显式声明过 headers 的站点/密钥：声明即完整权威（含显式空表），完全不碰
      · 具名固定值、自定义头、认证信息（Authorization / Cookie 等）原样保留
      · 基线里没有同名项的头不动（无从推导固定值）
    """
    if "headers" in declared:
        return headers
    baseline = tuple(SECTION_HEADERS.get(section, ()))
    if not baseline:
        return headers
    out = dict(headers)
    lower = {name.lower(): name for name in out}
    for name, value in list(out.items()):
        if isinstance(value, str) and value.startswith("$"):
            replacement = next((v for k, v in baseline if k.lower() == name.lower()), None)
            if replacement is not None:
                out[name] = replacement
    if complete:
        # 条目 UA 已是**别的**官方构建时，构建相关头按该构建取值；无已知取值就
        # 保持缺省，绝不写入与 UA 版本号矛盾的值（见 _CLIENT_BUILD_TIED_HEADERS）。
        entry_build = client_build_of(section, out)
        baseline_build = client_build_of(section, dict(baseline))
        # 只在「该构建的取值已知」时改用旧构建的值。取值未知的构建仍按本段基线补全
        # ——这是既有且已被用例固定的口径（见 test_native_default_provenance 的
        # test_unknown_well_formed_legacy_identity_headers_remain_static）。
        # 残留：条目被钉在表中没有记录的构建上时，补出的版本号会与 UA 不一致；
        # 遇到就把它加进 _LEGACY_IDENTITY_VALUES（取值取自该构建自洽的既有头集合）。
        legacy = (_LEGACY_IDENTITY_VALUES.get((section, entry_build))
                  if entry_build and baseline_build and entry_build != baseline_build else None)
        tied = {name.lower() for name in _CLIENT_BUILD_TIED_HEADERS.get(section, ())} if legacy else set()
        for name, value in baseline:
            low = name.lower()
            if low in lower:
                continue
            if low in tied and low in legacy:
                out[name] = legacy[low]
            else:
                out[name] = value
            lower[low] = name
    return out


def _merge_identity_policy_map(current: dict[str, str], declared: dict[str, str] | None) -> dict[str, str]:
    if declared == {}:
        return {}
    merged = dict(current)
    for name, value in (declared or {}).items():
        for old in list(merged):
            if old.lower() == name.lower():
                del merged[old]
        merged[name] = value
    return merged


def _preserve_client_identity(section: str, resolved: dict[str, Any],
                              declared: dict[str, Any], current: dict[str, Any],
                              default_owners: dict[str, str]) -> None:
    names = _caller_identity_names(section)
    protected = {name.lower() for field in ("headers", "native-header-defaults")
                 for name in declared.get(field, {})}
    headers = _merge_identity_policy_map(current.get("headers") or {}, declared.get("headers"))
    if not headers and "headers" not in declared:
        # 新凭证（或既有条目本就是空表）没有任何身份头可继承。此处若原样返回空表，
        # 上面的 _generation_props 刚算好的官方基线就被整体覆盖掉 ——
        # 上游按 UA 白名单准入时会直接 401 / 返回 WAF HTML（agentrouter 实测）。
        # 保留已算出的基线，不覆盖。
        headers = dict(resolved.get("headers") or {})
    defaults = _merge_identity_policy_map(current.get("native-header-defaults") or {},
                                          declared.get("native-header-defaults"))
    for name, value in list(defaults.items()):
        if (name.lower() not in protected and name.lower() in default_owners
                and _native_value_hash(value) == default_owners[name.lower()]):
            del defaults[name]
    for name, value in list(headers.items()):
        if name.lower() in names - protected and not value.startswith("$"):
            headers[name] = "$" + name
    header_names = {name.lower() for name in headers}
    cleared_headers = declared.get("headers") == {}
    for name, value in list(defaults.items()):
        low = name.lower()
        if low not in names - protected or value.startswith("$"):
            continue
        del defaults[name]
        if low not in header_names and not cleared_headers:
            headers[name] = "$" + name
            header_names.add(low)
    if "headers" in SECTION_FIELDS.get(section, set()):
        resolved["headers"] = headers
    if "native-header-defaults" in SECTION_FIELDS.get(section, set()):
        resolved["native-header-defaults"] = _NativeHeaderDefaults(defaults)


def _managed_identity_header(name: str, value: str, baseline: dict[str, str], *, section: str | None = None) -> bool:
    name = name.lower()
    expected = _header_values(baseline)
    if name not in expected:
        return False
    return value == expected[name] or _header_values(_BUILTIN_IDENTITY_HEADERS.get(section, {})).get(name) == value


def _header_values(headers: dict[str, str]) -> dict[str, str]:
    """HTTP header names compare without case; values retain their exact bytes."""
    return {name.lower(): value for name, value in headers.items()}


def _property_types(section: str, key_entry: bool = False) -> dict[str, str]:
    fallback = {name: {"int": "int", "bool": "bool", "list": "[]string", "str": "string"}.get(kind, kind)
                for name, kind in EDITABLE_PROPS.items()}
    fallback.update({"headers": "map[string]string", "fingerprint-profile": "string",
                     "cloak": "*CloakConfig", "request-scoped-errors": "[]RequestScopedErrorRule",
                     "disabled": "bool", "support-prompt-cache-key": "bool",
                     "weight": "*int", "disable-cooling": "*bool", "request-retry": "*int",
                     "disable-codex-cloaking": "*bool"})
    if key_entry:
        legal = OPENAI_KEY_ENTRY_FIELDS - {"api-key"}
        types = CONFIG_STRUCTS.get("OpenAICompatibilityAPIKey", {})
    else:
        legal = SECTION_FIELDS.get(section, set()) - {"api-key", "name", "base-url", "models", "api-key-entries"}
        types = SECTION_FIELD_TYPES.get(section, {})
    return {name: types.get(name, fallback.get(name, "")) for name in legal}


def _validate_declared_value(value: Any, kind: str, where: str) -> None:
    try:
        _integrity_module().validate_value(sys.modules[__name__], value, kind, where)
    except _integrity_module().ConfigError as exc:
        raise InjectorError(str(exc)) from None


def _parse_props(raw: Any, section: str, where: str, key_entry: bool = False) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise InjectorError(f"{where} 必须是映射")
    types = _property_types(section, key_entry)
    if not key_entry:
        types.update(GENERATOR_PROPS)
    props = {}
    for name, value in raw.items():
        if name not in types:
            raise InjectorError(f"{where}.{name}: CPA 当前段 schema 不支持该属性")
        _validate_declared_value(value, types[name], f"{where}.{name}")
        if name == "prefix":
            # 用户要求（2026-11-06）：生成的配置里模型名一律不带命名空间前缀。
            # CPA 的 prefix 会把该凭证的模型暴露成「前缀/模型名」，故声明值不生效。
            if value not in (None, ""):
                warn(f"{where}.prefix: 生成配置不再写模型名前缀，已忽略声明值 {value!r}")
            continue
        if name == "identity-mode" and value not in SUPPORTED_IDENTITY_MODES:
            # 枚举在解析期就判掉，别等生成阶段才报错 ——
            # 否则用户要跑完整个流程才知道拼错了。
            raise InjectorError(
                f"{where}.{name}: 只能是 " + " / ".join(SUPPORTED_IDENTITY_MODES))
        props[name] = value
    return props


def declared_priority(host: str | None, section: str) -> int | None:
    """声明里显式指定的档位（若有）。优先于「沿用该站现有档位」。"""
    s = site_section(host, section)
    if not s:
        return None
    values = [s.props.get("priority")] if s.props else []
    values.extend(props.get("priority") for props in (s.key_props or {}).values())
    priorities = {value for value in values if isinstance(value, int) and not isinstance(value, bool)}
    if len(priorities) > 1:
        raise InjectorError(f"{host}/{section}: 同类型同上游不能按密钥声明不同优先级，请统一 priority")
    return next(iter(priorities)) if priorities else None


def catalog_index(catalog: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """把目录里所有分组的条目按 id 建成索引。"""
    idx: dict[str, dict[str, Any]] = {}
    for arr in catalog.values():
        if not isinstance(arr, list):
            continue
        for it in arr:
            if isinstance(it, dict) and isinstance(it.get("id"), str):
                idx.setdefault(it["id"], it)
    return idx


def catalog_context_length(entry: dict[str, Any]) -> int | None:
    """按组取上下文窗口字段（各组字段名不同，见 CATALOG_CONTEXT_FIELDS）。"""
    for f in CATALOG_CONTEXT_FIELDS:
        v = entry.get(f)
        if type(v) is int and v > 0:
            return v
    return None


def derive_ref_model(
    name: str, idx: dict[str, dict[str, Any]]
) -> tuple[str | None, tuple[str, ...]]:
    """
    推导参照的官方模型：逐层剥掉可剥离后缀，找目录里存在的名字。
    返回 (参照名, 剥掉的后缀元组)；找不到返回 (None, ())。

    实测：claude-fable-5-1-reversed -> claude-fable-5-1；
          gpt-6-astra-cc-format    -> gpt-6-astra；
          claude-opus-5-max        -> claude-opus-5。
    """
    # 查目录按判等键：claude-fable-5.1 要能找到目录里的 claude-fable-5-1，
    # 否则推导上下文长度时找不到参照，白白退化成「没有参照」。
    idx_keys = {model_key(k): k for k in idx}

    def _find(n):
        if n in idx:
            return n
        return idx_keys.get(model_key(n))

    hit0 = _find(name)
    if hit0:
        return hit0, ()
    cur = name
    stripped: list[str] = []
    for _ in range(4):
        hit = None
        for suf in sorted(ACTIVE_STRIPPABLE_SUFFIXES, key=len, reverse=True):
            if cur.endswith("-" + suf):
                hit = suf
                break
        if hit is None:
            break
        cur = cur[: -(len(hit) + 1)]
        stripped.append(hit)
        found = _find(cur)
        if found:
            return found, tuple(stripped)
    return None, ()


def derive_is_compat(section: str, name: str) -> bool | None:
    """
    自动判定 is-compat：claude 段 + 模型名不含 claude -> True。

    依据：CPA 按模型名字符串推断签名厂商（provider_compatibility.go:60-86），
    含 gpt 判成 GPT 系，于是 claude 段的签名清洗门控
    `shouldSanitize || preserveEmpty`（claude_executor.go:73-80）只剩 is-compat 一条路；
    signed-thinking replay 也以它为总开关（claude_thinking_replay.go:29-31）。
    不开的后果是多轮对话里 thinking block 被丢弃，表现为「模型变笨」而非报错。
    只对 claude 段自动；codex 段的 is-compat 语义完全不同，不自动。
    """
    if section != SECTION_CLAUDE:
        return None
    if "claude" in name.lower():
        return None
    return True


def _norm_str_tuple(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        return (raw,)
    if isinstance(raw, (list, tuple)):
        return tuple(str(x).strip() for x in raw if str(x).strip())
    return ()


def _validate_model_name(name: Any, where: str) -> str:
    n = str(name).strip()
    if not n:
        raise InjectorError(f"{where}: 模型名为空")
    if len(n) > MODEL_NAME_MAXLEN:
        raise InjectorError(f"{where}: 模型名过长（>{MODEL_NAME_MAXLEN} 字符）: {n[:40]}…")
    if not MODEL_NAME_RE.match(n):
        raise InjectorError(
            f"{where}: 模型名含非法字符 {n!r}（只允许字母数字与 . _ / -）"
        )
    return n


def _parse_model_entry(raw: Any, where: str, section: str,
                       idx: dict[str, dict[str, Any]]) -> ModelSpec:
    """把一个声明条目（字符串简写 或 映射详写）解析成 ModelSpec。"""
    if isinstance(raw, str):
        return ModelSpec(name=_validate_model_name(raw, where))
    if not isinstance(raw, dict):
        raise InjectorError(f"{where}: 模型条目必须是字符串或映射，得到 {type(raw).__name__}")

    known = {
        "name", "alias", "display-name", "max-context-length", "is-compat",
        "force-mapping", "thinking", "support-configuration-update",
        "image", "input-modalities", "output-modalities",
        "use-max-completion-tokens", "ref", "required", "verified",
    }
    legal = MODEL_ENTRY_FIELDS_BY_SECTION.get(section, MODEL_ENTRY_FIELDS)
    allowed = legal | {"ref", "required", "verified"}
    # Keep the documented warning for recognized fields placed in another
    # provider, while refusing unknown fields instead of silently losing them.
    unknown = set(raw) - (allowed | known)
    if unknown:
        raise InjectorError(f"{where}: CPA 模型 schema 不支持字段 {sorted(unknown)}")
    model_types = {"name": "string", "alias": "string", "display-name": "string",
                   "max-context-length": "int", "force-mapping": "bool", "is-compat": "bool",
                   "thinking": "*registry.ThinkingSupport", "support-configuration-update": "bool",
                   "image": "bool", "input-modalities": "[]string", "output-modalities": "[]string",
                   "use-max-completion-tokens": "bool"}
    model_types.update(MODEL_ENTRY_FIELD_TYPES_BY_SECTION.get(section, {}))
    raw = dict(raw)
    if "required" in raw and type(raw["required"]) is not bool:
        raise InjectorError(f"{where}.required: 必须是 true 或 false 布尔值")
    if "verified" in raw and type(raw["verified"]) is not bool:
        raise InjectorError(f"{where}.verified: 必须是 true 或 false 布尔值")
    if isinstance(raw.get("thinking"), dict):
        raw["thinking"] = {name.replace("_", "-"): value for name, value in raw["thinking"].items()}
    for name, value in raw.items():
        if name in legal:
            _validate_declared_value(value, model_types.get(name, ""), f"{where}.{name}")
    name = _validate_model_name(raw.get("name", ""), where)

    # 段专属字段按段拒绝（写错段会被 CPA 静默忽略）
    if section != SECTION_OPENAI:
        for f in ("image", "input-modalities", "output-modalities",
                  "use-max-completion-tokens"):
            if f in raw:
                warn(f"{where}: {f} 仅 openai-compatibility 段合法，已忽略")
    if section != SECTION_CODEX and "support-configuration-update" in raw:
        warn(f"{where}: support-configuration-update 仅 codex 段合法，已忽略")

    alias = str(raw.get("alias", "") or "").strip()
    if alias and alias.lower() == name.lower():
        raise InjectorError(
            f"{where}: alias 与 name 相同（{name}）会被 CPA 整条丢弃"
            "（config_normalization.go:83-85）；留空即等价于 name，请删除 alias"
        )

    mcl = raw.get("max-context-length")
    if mcl is not None:
        try:
            mcl = int(mcl)
        except (TypeError, ValueError):
            raise InjectorError(f"{where}: max-context-length 必须是整数: {mcl!r}") from None
        if mcl <= 0:
            raise InjectorError(f"{where}: max-context-length 必须为正数: {mcl}")

    thinking = raw.get("thinking")
    if thinking is not None and not isinstance(thinking, dict):
        raise InjectorError(f"{where}: thinking 必须是映射")
    if thinking:
        levels = thinking.get("levels")
        if levels is not None:
            if not isinstance(levels, list) or any(not isinstance(x, str) for x in levels):
                raise InjectorError(f"{where}: thinking.levels 必须是字符串列表")
            bad = [x for x in levels if x.lower() not in THINKING_LEVELS_ALLOWED]
            if bad:
                raise InjectorError(
                    f"{where}: thinking.levels 含上游不接受的档位 {bad}；"
                    "允许 " + "/".join(sorted(THINKING_LEVELS_ALLOWED))
                    + ("" if THINKING_LEVELS_ALLOWED != THINKING_LEVELS_ALLOWED_DEFAULT
                       else "（实测 ultra / light 会被上游 400 拒绝；"
                            "上游若调整可用 global.thinking-levels 覆盖）"))

    ref = raw.get("ref")
    ref = str(ref).strip() if ref else None

    spec = ModelSpec(
        name=name,
        alias=alias,
        display_name=(str(raw["display-name"]).strip() if "display-name" in raw else None),
        max_context_length=mcl,
        is_compat=(bool(raw["is-compat"]) if "is-compat" in raw else None),
        force_mapping=bool(raw.get("force-mapping", False)),
        thinking=dict(thinking) if thinking else None,
        support_configuration_update=(
            bool(raw.get("support-configuration-update", False))
            if section == SECTION_CODEX else False
        ),
        image=bool(raw.get("image", False)) if section == SECTION_OPENAI else False,
        input_modalities=(_norm_str_tuple(raw.get("input-modalities"))
                          if section == SECTION_OPENAI else ()),
        output_modalities=(_norm_str_tuple(raw.get("output-modalities"))
                           if section == SECTION_OPENAI else ()),
        use_max_completion_tokens=(
            bool(raw.get("use-max-completion-tokens", False))
            if section == SECTION_OPENAI else False
        ),
        ref=ref,
        required=raw.get("required", False),
        verified=raw.get("verified", False),
        specified_fields=frozenset(raw) & frozenset(allowed),
        specified_values={name: value for name, value in raw.items() if name in legal},
        extras={name: value for name, value in raw.items() if name in legal and name not in known},
    )
    return _apply_derivations(spec, section, idx, where)


def _apply_derivations(spec: ModelSpec, section: str,
                       idx: dict[str, dict[str, Any]], where: str) -> ModelSpec:
    """
    按需推导 max-context-length 与 is-compat。
    仅当 DERIVE_FIELDS 为真时生效 —— 默认关，保证「不声明就不改变产出」。
    """
    if not DERIVE_FIELDS:
        return spec
    changes: dict[str, Any] = {}
    ref = spec.ref
    if ref is None:
        ref, _ = derive_ref_model(spec.name, idx)
        if ref:
            changes["ref"] = ref
    if spec.max_context_length is None and ref and ref in idx:
        ctx = catalog_context_length(idx[ref])
        if ctx:
            changes.update(max_context_length=ctx, derived_ctx_from=ref)
    if spec.is_compat is None:
        d = derive_is_compat(section, spec.name)
        if d is not None:
            changes.update(is_compat=d, auto_is_compat=True)
    return replace(spec, **changes) if changes else spec


# 站点声明文件里本工具认得的键。只用来发现「连字符写成了下划线」的笔误（见下），
# 不用来拒绝别的键：界面和使用者可以在文件里留自己的备注键。
_DECLARATION_GLOBAL_KEYS = frozenset({
    "alias-suffixes", "strippable-suffixes", "derive-fields", "probe-deny", "probe-all", "thinking-levels"})
_DECLARATION_SITE_KEYS = frozenset({"host", "note", "probe", "update", "sections"})
_DECLARATION_SECTION_KEYS = frozenset({
    "mode", "models", "base-path", "props", "key-props", "verified-on", "source", "note"})


def _warn_underscore_keys(mapping: dict, known: frozenset, where: str) -> None:
    """声明文件里的键把连字符写成了下划线（如 key_props）时告警。

    YAML 不报错，这类键只是被静默忽略：写的人以为按键属性、禁探名单已经生效，其实
    没有。只提醒这一种明确的笔误并给出正确写法；其它不认识的键不管。
    """
    for key in mapping:
        fixed = str(key).replace("_", "-")
        if str(key) not in known and fixed in known:
            warn(f"站点声明文件 {where} 里的 {key} 没有生效：键名要用连字符，请改成 {fixed}。")


def _looks_like_probe_deny(key: Any) -> bool:
    """像是禁探名单、却不是 probe-deny 这个写法的键：probe_deny、PROBE_DENY、Probe-Deny、probeDeny。"""
    return str(key) != "probe-deny" and re.sub(r"[-_\s]", "", str(key)).lower() == "probedeny"


def _probe_deny_key_problem(global_map: dict, document: Any = None) -> str:
    """禁探名单的键写错（probe_deny、大小写不对、驼峰），或写在了文件顶层而不是 global 下面时，
    返回原因；否则返回空串。document 是整份声明文件，给了才检查顶层。

    这种键 YAML 不报错，只是不生效。别的键写错，后果是少一项设置；这个键写错，后果是使用者
    明确禁掉的站照常收到检测请求。所以它不按「没有名单」处理，而按「名单读不出来」处理：
    调用方据此整次拒绝检测、配对验证和证据复用（宁可多拦）。写对的键同时存在也一样 ——
    写错的那一份里的站仍然不在名单里。原因里只写键名，不带名单内容。
    load_sites 与 read_probe_deny 都用这一个判断，带不带 --no-sites 结论相同。
    """
    for key in global_map:
        if _looks_like_probe_deny(key):
            return (f"站点声明文件 global 里禁探名单的键名写成了 {key}，应为 probe-deny（小写、连字符）；"
                    "写错的键不生效，这份名单没有被采用")
    if isinstance(document, dict):
        for key in document:
            if str(key) == "probe-deny" or _looks_like_probe_deny(key):
                return (f"站点声明文件把禁探名单（{key}）写在了顶层；它要写在 global 下面，键名为 probe-deny。"
                        "写在顶层不生效，这份名单没有被采用")
    return ""


def load_sites(path: str | None, catalog: dict[str, Any] | None = None) -> str:
    """
    加载站点声明文件，填充 SITE_SECTIONS。返回来源说明字符串。

    路径解析：显式 path -> 程序目录下 custom_models.yaml -> 内置默认值。
    文件缺失 / 解析失败一律降级为内置值并返回说明，不抛异常 —— 站点声明是
    本地运维知识，缺了不该中断整个注入流程。
    """
    global SITE_SECTIONS, ACTIVE_ALIAS_SUFFIXES, ACTIVE_STRIPPABLE_SUFFIXES
    global DERIVE_FIELDS, SITES_SOURCE, PROBE_ENABLED_HOSTS, PROBE_DENY_EXTRA
    global PROBE_ALL, UPDATE_ENABLED_HOSTS, PROBE_DENY_PROBLEM
    global THINKING_LEVELS_ALLOWED

    builtin = _builtin_site_sections()
    SITE_SECTIONS = builtin
    ACTIVE_ALIAS_SUFFIXES = dict(ALIAS_SUFFIXES)
    ACTIVE_STRIPPABLE_SUFFIXES = DEFAULT_STRIPPABLE_SUFFIXES
    DERIVE_FIELDS = False
    # 每次加载都归零：没有声明文件 = 没有任何站开启检测（默认全关）
    PROBE_ENABLED_HOSTS = set()
    UPDATE_ENABLED_HOSTS = set()
    PROBE_DENY_EXTRA = set()
    PROBE_DENY_PROBLEM = ""
    PROBE_ALL = False
    THINKING_LEVELS_ALLOWED = THINKING_LEVELS_ALLOWED_DEFAULT

    fpath = path or os.path.join(program_dir(), SITES_FILE_NAME)
    if not os.path.isfile(fpath):
        if path:
            # 显式指定却找不到 = 用户以为在用，实际没用 —— 必须显式提示
            warn(f"站点声明文件不存在: {fpath}，改用内置站点知识。")
        SITES_SOURCE = "内置基线（未找到 custom_models.yaml）"
        return SITES_SOURCE

    try:
        with open(fpath, "rb") as fh:
            raw = fh.read()
        if raw.startswith(BOM_UTF8):
            raw = raw[3:]
        text = decode_text(raw, fpath)
    except InjectorError:
        raise
    except OSError as exc:
        warn(f"读取站点声明文件失败: {fpath}（{exc}），改用内置站点知识。")
        SITES_SOURCE = "内置基线（读取失败）"
        return SITES_SOURCE

    try:
        import yaml  # noqa: PLC0415
    except ImportError:
        warn("PyYAML 未安装，无法解析站点声明文件，改用内置站点知识。")
        SITES_SOURCE = "内置基线（缺少 PyYAML）"
        return SITES_SOURCE

    try:
        doc = yaml.safe_load(text)
    except Exception as exc:  # noqa: BLE001
        # 只报位置，不带解析器的原话：它会把出错那一行抄出来，而 key-props 的键就是上游密钥。
        mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
        where = f"（第 {mark.line + 1} 行第 {mark.column + 1} 列附近）" if mark is not None else ""
        raise InjectorError(f"站点声明文件不是合法 YAML: {fpath}{where}") from None

    if doc is None:
        warn(f"站点声明文件为空: {fpath}，改用内置站点知识。")
        SITES_SOURCE = "内置基线（文件为空）"
        return SITES_SOURCE
    if not isinstance(doc, dict):
        raise InjectorError(f"站点声明文件顶层必须是映射: {fpath}")

    idx = catalog_index(catalog or {})

    # --- global ---
    g = doc.get("global") or {}
    if not isinstance(g, dict):
        raise InjectorError("站点声明文件的 global 必须是映射")
    _warn_underscore_keys(g, _DECLARATION_GLOBAL_KEYS, "global")
    if g.get("alias-suffixes"):
        asuf = g["alias-suffixes"]
        if not isinstance(asuf, dict):
            raise InjectorError("global.alias-suffixes 必须是映射")
        ACTIVE_ALIAS_SUFFIXES = {
            str(k): _norm_str_tuple(v) for k, v in asuf.items()
        }
    if g.get("strippable-suffixes"):
        ACTIVE_STRIPPABLE_SUFFIXES = _norm_str_tuple(g["strippable-suffixes"])
    if "derive-fields" in g:
        DERIVE_FIELDS = bool(g["derive-fields"])
    # 用户自定义禁探黑名单。内置三个不可移除，这里只能追加。
    PROBE_DENY_EXTRA = _probe_deny_hosts(g.get("probe-deny"))
    # 键名写成 probe_deny 的名单没有生效（上面已告警）。记成「名单读不出来」，
    # 之后的检测、配对验证、证据复用据此拒绝；配置本身照常生成。
    PROBE_DENY_PROBLEM = _probe_deny_key_problem(g, doc)
    if PROBE_DENY_PROBLEM and not any(str(key).replace("_", "-") == "probe-deny" and str(key) != "probe-deny" for key in g):
        # 下划线写法已由上面的键名告警点过名；其余写错的方式（大小写、驼峰、写在顶层）在这里说一次。
        warn(PROBE_DENY_PROBLEM + "。在改对之前，线上检测、配对验证和配对证据复用都不会执行。")
    # 全量检测开关：检测全部上游（配置里已有的 + 账号表新增的），黑名单除外
    if "probe-all" in g:
        if not isinstance(g["probe-all"], bool):
            raise InjectorError("global.probe-all 必须为 true 或 false，不能加引号")
        PROBE_ALL = g["probe-all"]
    # 思考档位合法集合（可选覆盖）。上游若调整档位，改这里即可，不必改代码。
    if "thinking-levels" in g:
        tl = g["thinking-levels"]
        if not isinstance(tl, list) or not tl or any(
                not isinstance(x, str) or not x.strip() for x in tl):
            raise InjectorError("global.thinking-levels 必须是非空字符串列表")
        THINKING_LEVELS_ALLOWED = frozenset(x.strip().lower() for x in tl)

    # --- sites ---
    sites = doc.get("sites")
    if sites is None:
        sites = []
    if not isinstance(sites, list):
        raise InjectorError("站点声明文件的 sites 必须是列表")

    loaded: dict[tuple[str, str], SectionSpec] = {}
    probe_on: set[str] = set()
    update_on: set[str] = set()
    for si, site in enumerate(sites):
        if not isinstance(site, dict):
            raise InjectorError(f"sites[{si}] 必须是映射")
        host_raw = site.get("host")
        if not host_raw:
            raise InjectorError(f"sites[{si}] 缺少 host")
        host = host_of(str(host_raw))
        _warn_underscore_keys(site, _DECLARATION_SITE_KEYS, host)
        site_note = str(site.get("note")).strip() if site.get("note") else None
        # 线上检测开关（站级，默认关）。禁探名单在 probe.py 的代码层强制，
        # 这里只记录用户的意愿 —— 名单内的站即使写 true 也不会被探测。
        if "probe" in site and not isinstance(site["probe"], bool):
            raise InjectorError(f"sites[{si}].probe 必须为 true 或 false，不能加引号")
        if site.get("probe") is True:
            probe_on.add(host)
        # 模型更新开关（站级，默认关）。true = 每次运行都按本声明重算该站模型，
        # 不发检测请求；禁探名单内的站也可以写，因为它不产生任何上游请求。
        if "update" in site and not isinstance(site["update"], bool):
            raise InjectorError(f"sites[{si}].update 必须为 true 或 false，不能加引号")
        if site.get("update") is True:
            update_on.add(host)
        sections = site.get("sections") or {}
        if not isinstance(sections, dict):
            raise InjectorError(f"sites[{si}].sections 必须是映射")
        for sec, body in sections.items():
            where = f"{host}/{sec}"
            if sec not in SECTION_FIELDS:
                raise InjectorError(
                    f"{where}: 未知段名（应为 " + " / ".join(sorted(SECTION_FIELDS)) + "）"
                )
            if (host, sec) in loaded:
                raise InjectorError(f"{where}: 同一主机同一段重复声明")
            if not isinstance(body, dict):
                raise InjectorError(f"{where}: 段声明必须是映射")
            _warn_underscore_keys(body, _DECLARATION_SECTION_KEYS, where)
            mode = str(body.get("mode", "")).strip()
            if mode not in ("replace", "append", "defaults"):
                raise InjectorError(
                    f"{where}: mode 必须是 replace / append / defaults，得到 {mode!r}"
                )
            raw_models = body.get("models")
            if raw_models is None:
                raw_models = []
            if not isinstance(raw_models, list):
                raise InjectorError(f"{where}: models 必须是列表")
            specs: list[ModelSpec] = []
            seen_names: set[str] = set()
            for mi, m in enumerate(raw_models):
                spec = _parse_model_entry(m, f"{where}.models[{mi}]", sec, idx)
                if spec.name in seen_names:
                    raise InjectorError(f"{where}: 模型重复声明 {spec.name}")
                seen_names.add(spec.name)
                specs.append(spec)
            if mode == "replace" and not specs:
                # 「只提供这些模型」却一个都没填 = 该站不提供这一类型（用户在界面里
                # 把某类型的模型全删掉就是这个状态）。不再中断：生成时跳过该类型的账号；
                # 现有配置里若还留着该类型条目，build_plan 会给出明确提示。
                log(f"[声明] {where}: 模型清单为空，按「该站不提供这一类型」处理，生成时跳过该类型账号")
            bp = body.get("base-path")
            if bp is not None:
                bp = str(bp).strip()
                if bp and not bp.startswith("/"):
                    bp = "/" + bp
                bp = bp.rstrip("/") or None
            props = _parse_props(body.get("props", {}), sec, f"{where}.props")
            # 按键属性。键是 api-key 全值（与 accounts.txt 同性质，
            # 都是本地文件里的凭据，不额外扩大暴露面）。
            raw_kp = body.get("key-props") or {}
            if not isinstance(raw_kp, dict):
                raise InjectorError(f"{where}: key-props 必须是映射")
            key_props: dict[str, dict[str, Any]] = {}
            for k, kbody in raw_kp.items():
                kname = str(k).strip()
                if not kname or not isinstance(kbody, dict):
                    raise InjectorError(
                        f"{where}: key-props 的键必须是非空 api-key、值必须是映射")
                kp = _parse_props(kbody, sec, f"{where}.key-props", key_entry=sec == SECTION_OPENAI)
                if kp:
                    key_props[kname] = kp
            loaded[(host, sec)] = SectionSpec(
                mode=mode, models=tuple(specs), base_path=bp,
                verified_on=(str(body["verified-on"]).strip()
                             if body.get("verified-on") else None),
                source=(str(body["source"]).strip() if body.get("source") else None),
                note=(str(body["note"]).strip() if body.get("note") else site_note),
                declared=True, props=props, key_props=key_props,
            )

    # 按键（主机, 段）合并：声明文件里有的键覆盖内置值，没有的键**保留内置值**。
    #
    # 不能整体替换。实测教训：只声明 anyrouter 的 claude 段时，整体替换会让它的
    # gemini base-path 与 codex 白名单一起消失 —— 干运行里出现
    # 「https://anyrouter.top/gemini -> https://anyrouter.top」这种反向改坏。
    # 语义：文件是「按段打补丁」，不是「整份替换」；缺某段 = 该段沿用内置。
    SITE_SECTIONS = {**builtin, **loaded}
    PROBE_ENABLED_HOSTS = set(probe_on)
    UPDATE_ENABLED_HOSTS = set(update_on)
    n_sites = len({h for h, _ in loaded})
    SITES_SOURCE = (
        f"{fpath}（{n_sites} 个站点，{len(loaded)} 段声明"
        + ("，已启用字段推导" if DERIVE_FIELDS else "") + "）"
    )
    return SITES_SOURCE


def check_sites_against_accounts(
    accounts: list["Account"], sections: dict[tuple[str, str], SectionSpec] | None = None,
    config_lines: list[str] | None = None,
) -> list[str]:
    """
    站点声明与账号表的双向交叉校验。返回告警列表（不中止）。

    这是防 facai 类事故（主机名写错导致静默 miss）的主要手段：声明了一个账号表
    里没有的站，或账号表有站却没声明，都提示出来。

    config_lines 给出时，源配置里已有条目的站也算“存在”：声明同样作用于这些
    既有条目（模型、alias、参数都按声明重算），只因本次 accounts.txt 没带该站的
    账号就报“声明不会生效”是误报（2026-11-10 实测 anyrouter/agentrouter 被误报）。
    这类站单列一行说明，主机名真写错的站仍按原文告警。
    """
    out: list[str] = []
    secs = SITE_SECTIONS if sections is None else sections
    acc_hosts = {a.host for a in accounts if a.host}
    cfg_hosts: set[str] = set()
    if config_lines is not None:
        for sec in FLAT_KEY_SECTIONS:
            try:
                cfg_hosts.update(e.host for e in parse_entries(config_lines, sec) if e.host)
            except InjectorError:
                pass
        try:
            cfg_hosts.update(h for site in parse_openai_sites(config_lines)
                             if site.base_url and (h := host_of(site.base_url)))
        except InjectorError:
            pass
    decl_hosts = {h for h, _ in secs}
    missing_decl = sorted(decl_hosts - acc_hosts - cfg_hosts)
    if missing_decl:
        out.append(
            "站点声明里的这些主机在 accounts.txt 中不存在，声明不会生效: "
            + ", ".join(missing_decl)
        )
    config_only = sorted((decl_hosts - acc_hosts) & cfg_hosts)
    if config_only:
        out.append(
            "站点声明里的这些主机本次 accounts.txt 未带账号，声明作用于源配置里的既有条目: "
            + ", ".join(config_only)
        )
    # 「账号表有站但没声明」只汇总成一行。逐站刷屏会训练用户忽略警告，
    # 反而让交叉校验失效 —— 它唯一的作用就是被发现。
    undeclared = sorted(acc_hosts - decl_hosts)
    if undeclared:
        out.append(
            f"accounts.txt 里有 {len(undeclared)} 个主机没有站点声明"
            "（按采集、检测及历史证据选型，无证据使用停用占位）: "
            + ", ".join(undeclared)
        )
    return out


BOM_UTF8 = b"\xef\xbb\xbf"

IND = "    "        # 条目内字段缩进（4 空格）
IND_SUB = "      "  # 嵌套一层（6 空格）

# 注释勘误：原配置里有处注释把调度顺序归因于「数组顺序」，与当前源码不符。
# 做法是在该注释块之后 *追加* 一条勘误说明，不删改用户原话 —— 原话记录了
# 2026-08-26 那次真实的 CF 速率限制排查，有保留价值；错的只是机制归因。
STALE_ORDER_MARKER = "数组顺序轮转"
# 幂等哨兵：勘误正文第 2 行引用了原话，自身也含 STALE_ORDER_MARKER。若只按
# 「块内是否出现『勘误』」判断，扫到勘误那一行时会从它往下重算块范围，
# 上一行的标题行落在块外 → 判为未补 → 每跑一次多追加一处（累积性缺陷）。
# 因此另设专属哨兵：命中行的所在块或其上文出现该串，即视为已补。
ERRATUM_SENTINEL = "本次批量导入时核对源码后补记"
ORDER_ERRATUM = (
    "# ── 勘误（本次批量导入时核对源码后补记）────────────────────────────",
    "# 上面「平滑加权轮询在权重相同时严格按数组顺序轮转」与当前源码不符：",
    "#   候选列表在 sdk/cliproxy/auth/selector.go:577 按 auth ID 字典序排序",
    "#   （sort.Slice，比较 candidates[i].ID < candidates[j].ID）；",
    "#   而 auth ID 由 internal/watcher/synthesizer/helpers.go:29 生成 =",
    "#   SHA256(kind, api-key, base-url, proxy-url, prefix, headers) 取前 12 位十六进制。",
    "#   哈希输入里没有文件位置也没有数组下标，config_index 属性只用于回查配置",
    "#   条目（conductor_models.go:801 等），不参与排序。",
    "# 因此：条目在本文件里的摆放位置不影响调度顺序。",
    "# 压住「单站连续凭据数」真正生效的是 priority 分档（把一部分 Key 降到 990），",
    "# 不是摆放位置 —— 该措施本身有效，只是机制归因写错了。",
    "# 2026-08-26 那次 8 次落在 75ms 窗口触发 CF 速率限制的实测记录依然有效。",
    "# ────────────────────────────────────────────────────────────────",
)


def _force_utf8_console() -> None:
    """
    Windows 控制台默认用 ANSI 代码页（简中为 936/GBK），直接 print 中文会乱码。
    把 stdout/stderr 重设为 UTF-8，并在可能时把控制台代码页切到 65001。
    对非 Windows 平台是无害的 no-op。
    """
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass
    if os.name == "nt":
        try:
            import ctypes  # noqa: PLC0415

            # 65001 = UTF-8。失败无所谓，上面的 reconfigure 已是主要手段。
            ctypes.windll.kernel32.SetConsoleOutputCP(65001)
            ctypes.windll.kernel32.SetConsoleCP(65001)
        except (AttributeError, OSError):
            pass


# ---------------------------------------------------------------------------
# 数据结构
# ---------------------------------------------------------------------------

@dataclass
class Account:
    """accounts.txt 的一行。"""
    lineno: int
    raw_base_url: str
    api_key: str
    types: tuple[str, ...]

    @property
    def host(self) -> str:
        return host_of(self.raw_base_url)


@dataclass
class Entry:
    """config.yaml 中一个 `- api-key:` 条目的文本区间。"""
    section: str
    start: int           # 0-based，指向 '  - api-key:' 那一行
    end: int             # 0-based 独占上界
    api_key: str | None
    base_url: str | None
    priority: int | None
    weight: int | None
    weight_lineno: int | None   # 0-based，weight 行所在行号（用于恢复压制条目）

    @property
    def host(self) -> str | None:
        return host_of(self.base_url) if self.base_url else None


@dataclass
class Plan:
    """一次注入的完整计划，供 --dry-run 预览与执行复用。"""
    added: list[tuple[str, Account]] = field(default_factory=list)
    skipped: list[tuple[str, Account, str]] = field(default_factory=list)
    unsuppressed: list[Entry] = field(default_factory=list)
    models: dict[str, list[str]] = field(default_factory=dict)
    priorities: dict[tuple[str, str], int] = field(default_factory=dict)
    # 需要合并相邻的站点：(段, 主机, 原有块数)
    regrouped: list[tuple[str, str, int]] = field(default_factory=list)
    # 补了几处注释勘误
    errata: int = 0
    # openai 段：追加到现有站点的 Key。(站点名, 主机, [Key...])
    openai_appended: list[tuple[str, str, list[str]]] = field(default_factory=list)
    # openai 段：需要新建的站点。(主机, [Key...])
    openai_new_sites: list[tuple[str, list[str]]] = field(default_factory=list)
    # 修正的既有 base-url：(段, 主机, 旧值, 新值)
    base_url_fixes: list[tuple[str, str, str, str]] = field(default_factory=list)
    # 模型名收敛：(段, 主机, 说明)。合并等效写法 + 统一成目录官方写法。
    model_name_fixes: list[tuple[str, str, str]] = field(default_factory=list)
    # 收敛道次删掉的行（整行原文），计入自检第 3 项的「计划内移除」
    model_name_removed: list[str] = field(default_factory=list)
    # 需就地更新的既有条目（EntryUpdate 列表；类型用字符串注解避免前向引用问题）
    updates: list = field(default_factory=list)
    # 站点属性覆盖会重写的条目区间：(段, 主机, 原始起行, 原始末行)。
    # 用于自检第 3 项的「计划内移除」记账 —— 属性覆盖会重写整段条目正文。
    prop_targets: list = field(default_factory=list)
    # 实际发生的属性变更：(段, 主机, [(字段, 旧值, 新值), ...])
    prop_changes: list = field(default_factory=list)
    priority_overrides: dict = field(default_factory=dict)
    reactivate: bool = True
    update_existing: bool = True
    update_hosts: set[str] | None = None
    reactivate_entries: set[tuple[str, str, str]] = field(default_factory=set)
    integrity_removals: list = field(default_factory=list)
    # 全局标量的计划内替换（如 transient-error-cooldown-seconds 收敛）。
    # 必须与 integrity_removals 分开：后者由 reconcile() 赋值覆盖。
    scalar_replacements: list = field(default_factory=list)
    integrity_changes: list = field(default_factory=list)
    openai_key_removals: list[str] = field(default_factory=list)
    legacy_header_migrations: int = 0
    # 同一段里密钥和地址都相同的条目：(段, 主机, api-key, 条数)。只登记，供自检没通过时
    # 向使用者点名原因（见 _duplicate_entry_hint）；不改变生成结果。
    duplicate_entries: list = field(default_factory=list)


class InjectorError(RuntimeError):
    """预期内的失败，顶层只打印消息不打印堆栈。"""

    def __str__(self):
        return redact_sensitive(super().__str__())


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------

def _probe_deny_hosts(value: Any) -> set[str]:
    """把声明里 global.probe-deny 的值变成主机集合；形状不对就报错，不当成空名单。"""
    if value is None:
        return set()
    if not isinstance(value, list):
        raise InjectorError("global.probe-deny 必须是列表")
    import ipaddress  # noqa: PLC0415

    def entry(text: str) -> str:
        # 不带方括号的 IPv6（2001:db8::2）先单独认：按 URL 解析时第一个冒号之后会被当成端口，
        # 于是报「上游端口不是有效数字」，整次生成中止。界面的「管理黑名单」存盘用的正是这种
        # 不带方括号的写法，不认的话使用者在界面里怎么改都过不去。
        # 记成带方括号的形式，与 host_of 对 [2001:db8::2] 的结果一致。
        bare = text.strip().strip('"').strip("'")
        if bare.count(":") >= 2 and "[" not in bare and "%" not in bare and "/" not in bare:
            try:
                return "[" + ipaddress.IPv6Address(bare).compressed + "]"
            except ValueError:
                pass
        return host_of(text)

    hosts: set[str] = set()
    for number, item in enumerate(value, 1):
        if item is None:
            continue
        if isinstance(item, bool) or not isinstance(item, (str, int)):
            # 没加引号的 10.10 会被 YAML 读成浮点数 10.1，再转回文字时末尾的 0 已经没了：
            # 禁掉的是另一个地址，而写的人和上游地址里用的是同一串字符。映射、列表、
            # true / false 同理不是主机。整数留着：十进制整数是 IP 的一种合法写法。
            raise InjectorError(
                f"global.probe-deny 的第 {number} 项没有加引号，被 YAML 读成了数字或别的类型"
                "（例如 10.10 会被读成 10.1，禁掉的就不是原来那个地址）；请给这一项加上引号，如 \"10.10\"")
        if not str(item).strip():
            continue
        try:
            # 一项里夹着换行或制表符（多行写法把两个主机写进了同一项）：按地址解析时这些字符会被
            # 悄悄去掉，两个主机名连成一个谁也不是的名字。中间带空格的不在此列：它原样留在
            # 名单里，检测模块认不出它，于是整次不检测 —— 那条路径本来就是安全的。
            if any(character in str(item).strip() for character in (chr(9), chr(10), chr(13))):
                raise ValueError("line break or tab inside a deny entry")
            host = entry(str(item))
            # 解析不出主机名的项（//host、https:///host、/host 这类多写或少写斜杠的）此前
            # 得到空串后被丢掉，等于这一行没写：名单里要禁的站照常被检测，日志里一个字都没有。
            if not host:
                raise ValueError("deny entry names no host")
            hosts.add(host)
        except (InjectorError, ValueError):
            # 认不出来的名单项要说清是名单的第几项。原先这里漏出来的是解析地址时的原话
            # （「上游端口不是有效数字」、英文的 Invalid IPv6 URL），看不出问题在禁探名单里；
            # 后一种还不是本工具的预期内错误，命令行和界面都只能把它当成意外。
            # 只报第几项，不带内容：声明文件里的东西不往日志和报错里抄。
            raise InjectorError(
                f"global.probe-deny 的第 {number} 项不是能识别的主机"
                "（每项写一个主机名或 IP，可以带端口，如 example.com、2001:db8::2、[2001:db8::2]:8443）") from None
    hosts.discard("")
    return hosts


def read_probe_deny(path: str | None) -> tuple[set[str], str]:
    """
    只读声明文件里的 global.probe-deny。返回 (名单, 读不出来的原因)。

    为什么不复用 load_sites 的结果：禁探名单是安全边界，不是站点模型声明的一部分。
    --no-sites 的意思是「这次不用站点的模型声明」，声明文件读失败时 load_sites 也只是
    让模型声明回落到内置值 —— 这两种情况下名单都不该跟着清空，否则用户明确禁掉的站
    会照常收到检测请求，而日志里什么都看不出来。

    默认位置没有声明文件 = 用户没有自定义名单，返回空名单、原因为空串。
    其余读不出来的情况（--sites 指的文件不存在、无权限或被占用、不是 UTF-8、不是合法
    YAML、结构不对、名单项认不出来、名单的键名写成了 probe_deny）都返回原因，由调用方拒绝检测。
    原因里只写路径和固定说明，不带文件内容：声明文件里有按密钥写的属性。
    """
    fpath = path or os.path.join(program_dir(), SITES_FILE_NAME)
    if not os.path.isfile(fpath):
        if path:
            # 显式指定却找不到：用户以为名单在用，其实没有。不能按「没有名单」放行。
            return set(), f"站点声明文件不存在: {fpath}"
        return set(), ""
    try:
        with open(fpath, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        return set(), f"读取站点声明文件失败: {fpath}（{type(exc).__name__}）"
    if raw.startswith(BOM_UTF8):
        raw = raw[3:]
    try:
        content = raw.decode("utf-8")
    except UnicodeDecodeError:
        return set(), f"站点声明文件不是 UTF-8 编码: {fpath}"
    try:
        import yaml  # noqa: PLC0415
    except ImportError:
        return set(), "PyYAML 未安装，无法解析站点声明文件"
    try:
        doc = yaml.safe_load(content)
    except Exception:  # noqa: BLE001
        return set(), f"站点声明文件不是合法 YAML: {fpath}"
    if doc is None:
        return set(), ""
    if not isinstance(doc, dict):
        return set(), f"站点声明文件顶层必须是映射: {fpath}"
    g = doc.get("global") or {}
    if not isinstance(g, dict):
        return set(), "站点声明文件的 global 必须是映射"
    misspelled = _probe_deny_key_problem(g, doc)
    if misspelled:
        # 与 load_sites 同一个判断。--no-sites 不走 load_sites，那边的告警这里看不到；
        # 不在这里拦，写错键名的名单就会被当成空名单放行，而且一句提示都没有。
        return set(), misspelled
    try:
        return _probe_deny_hosts(g.get("probe-deny")), ""
    except (InjectorError, ValueError) as exc:
        return set(), (str(exc) if isinstance(exc, InjectorError)
                       else "global.probe-deny 里有无法识别的主机")


def _refresh_probe_deny(args) -> None:
    """
    带了会向上游发请求的参数、或要复用已签名的配对证据时，把自定义禁探名单单独读一遍
    并入 PROBE_DENY_EXTRA。

    放在站点声明加载之后调用：无论那一步是正常读完、被 --no-sites 跳过，还是读失败后
    回落到内置值，名单都以这里读到的为准；读不出来就记下原因，之后 _run_probes、
    客户端配对验证和证据复用据此拒绝，而不是带着空名单继续。
    证据复用（--client-evidence）本身不发请求，但它会把一份旧证据里的参数写进配置：
    那份证据若来自一个已被禁掉的站，就不该再用。所以这条路径同样要读名单，而且与
    离线、预演无关 —— 复用本来就是离线做的。
    不带这些参数时不读文件：--no-sites 的普通生成照旧完全不碰声明文件。
    """
    global PROBE_DENY_EXTRA, PROBE_DENY_PROBLEM
    PROBE_DENY_PROBLEM = ""
    verify = bool(getattr(args, "verify_client", None))
    reuse = bool(getattr(args, "client_evidence", None))
    if not (verify or reuse or getattr(args, "probe", False) or getattr(args, "probe_all", False)
            or getattr(args, "probe_site", None) or getattr(args, "refresh_site_inventory", False)
            or getattr(args, "browser_inventory", False) or getattr(args, "read_site_models", None)
            or getattr(args, "add_new_upstreams", False)):
        return
    hosts, problem = read_probe_deny(getattr(args, "sites", None))
    PROBE_DENY_EXTRA = set(PROBE_DENY_EXTRA) | hosts
    if not problem and (verify or reuse):
        # 名单里有检测模块认不出来的条目（例如 *.example.com 这种通配符写法）：它匹配不到任何
        # 主机，无法确认要禁的是哪个站。线上检测那条路径自己会点名这些条目并整次不检测；
        # 配对验证和证据复用没有那一步，放过去的话每个站都会被判成「永久禁止」，真正的原因
        # （名单里有一行要改写）无处可见。这里按「名单不可用」记下，两条路径据此说明原因。
        try:
            normalize = _load_probe_module().normalize_host
            unknown = sum(1 for host in PROBE_DENY_EXTRA if not normalize(host))
        except Exception:  # noqa: BLE001 - 检测模块加载不了时由后面的路径各自处理
            unknown = 0
        if unknown:
            problem = (f"名单里有 {unknown} 个认不出来的条目，无法确认它要禁的是哪个站；"
                       "请把它改成主机名（如 example.com，子域名自动包含）")
    PROBE_DENY_PROBLEM = problem
    if (problem and verify
            and not getattr(args, "offline", False) and not getattr(args, "dry_run", False)):
        warn(f"自定义禁探名单读不出来（{problem}）。名单不确定时不向上游发任何请求："
             "本次指定的客户端配对验证未执行。请先修好站点声明文件再验证。")
    if problem and reuse:
        warn(f"自定义禁探名单读不出来（{problem}）。名单不确定时无法确认证据是不是来自被禁的站："
             "本次 --client-evidence 指定的配对证据没有复用。请先修好站点声明文件"
             "（--sites 路径写错的改对或去掉）再生成。")


def host_of(url: str) -> str:
    """Site declarations use a canonical authority; credentials use full URLs."""
    s = url.strip().strip('"').strip("'")
    parsed = urlsplit(s if "://" in s else "https://" + s)
    host = (parsed.hostname or "").rstrip(".").lower()
    if ":" in host:
        host = "[" + host + "]"
    try:
        port = parsed.port
    except ValueError:
        raise InjectorError("上游端口不是有效数字") from None
    if port and (parsed.scheme.lower(), port) not in (("https", 443), ("http", 80)):
        host += ":" + str(port)
    return host


def host_selected(host: str, selected: set[str] | list[str] | tuple[str, ...] | None) -> bool:
    """Return whether a selected host covers an entry host.

    A selection without a port covers every port of that hostname.  A
    selection with an explicit port remains exact.  Keeping this rule in one
    helper avoids subtle differences between plan creation, rendering, and
    post-write reconciliation.
    """
    if not host or not selected:
        return False
    host = str(host).strip().lower()
    bare_host = re.sub(r":\d+$", "", host)
    for value in selected:
        wanted = str(value or "").strip().lower()
        if not wanted:
            continue
        if re.search(r":\d+$", wanted):
            if host == wanted:
                return True
        elif wanted == host or wanted == bare_host:
            return True
    return False


def yaml_dq(s: str) -> str:
    """JSON quoted strings are YAML scalars, including control characters."""
    return json.dumps(s, ensure_ascii=False)


def _integrity_module():
    try:
        import config_integrity
        return config_integrity
    except ImportError:
        import importlib.util
        path = os.path.join(program_dir(), "config_integrity.py")
        spec = importlib.util.spec_from_file_location("config_integrity", path)
        if spec is None or spec.loader is None:
            raise InjectorError("缺少 config_integrity.py，请恢复完整程序或使用独立 EXE")
        module = importlib.util.module_from_spec(spec)
        sys.modules["config_integrity"] = module
        spec.loader.exec_module(module)
        return module


def _client_contracts_module(contract_module):
    """Load the internal public-source adapter in isolated and frozen modes."""
    sys.modules.setdefault("contracts", contract_module)
    try:
        import client_contracts
        return client_contracts
    except ImportError:
        import importlib.util
        path = os.path.join(program_dir(), "client_contracts.py")
        spec = importlib.util.spec_from_file_location("client_contracts", path)
        if spec is None or spec.loader is None:
            raise InjectorError("缺少 client_contracts.py，请恢复完整程序或使用独立 EXE")
        module = importlib.util.module_from_spec(spec)
        sys.modules["client_contracts"] = module
        spec.loader.exec_module(module)
        return module


def _native_http_routes_module():
    """Load account HTTP route planning in source and frozen distributions."""
    try:
        import native_http_routes
        return native_http_routes
    except ImportError:
        import importlib.util
        path = os.path.join(program_dir(), "native_http_routes.py")
        spec = importlib.util.spec_from_file_location("native_http_routes", path)
        if spec is None or spec.loader is None:
            raise InjectorError("缺少 native_http_routes.py，请恢复完整程序或使用独立 EXE")
        module = importlib.util.module_from_spec(spec)
        sys.modules["native_http_routes"] = module
        spec.loader.exec_module(module)
        return module


def _runtime_contracts_module():
    """Load the local runtime verifier in source, isolated, and frozen modes."""
    try:
        import runtime_contracts
        return runtime_contracts
    except ImportError:
        import importlib.util
        path = os.path.join(program_dir(), "runtime_contracts.py")
        spec = importlib.util.spec_from_file_location("runtime_contracts", path)
        if spec is None or spec.loader is None:
            raise InjectorError("缺少 runtime_contracts.py，请恢复完整程序或使用独立 EXE")
        module = importlib.util.module_from_spec(spec)
        sys.modules["runtime_contracts"] = module
        try:
            spec.loader.exec_module(module)
        except OSError:
            raise InjectorError("缺少 runtime_contracts.py，请恢复完整程序或使用独立 EXE") from None
        return module


def _client_compatibility_module():
    """Load the finite verifier in isolated Python and frozen EXE modes."""
    _integrity_module()
    _runtime_contracts_module()
    try:
        import client_compatibility
        return client_compatibility
    except ImportError:
        import importlib.util
        path = os.path.join(program_dir(), "client_compatibility.py")
        spec = importlib.util.spec_from_file_location("client_compatibility", path)
        if spec is None or spec.loader is None:
            raise InjectorError("缺少 client_compatibility.py，请恢复完整程序或使用独立 EXE")
        module = importlib.util.module_from_spec(spec)
        sys.modules["client_compatibility"] = module
        try:
            spec.loader.exec_module(module)
        except OSError:
            raise InjectorError("缺少 client_compatibility.py，请恢复完整程序或使用独立 EXE") from None
        return module


_KNOWN_SECRETS: set[str] = set()


def register_secrets(value, field_name=""):
    if isinstance(value, dict):
        if field_name == "key-props":
            _KNOWN_SECRETS.update(str(key) for key in value if key)
        for key, child in value.items():
            register_secrets(child, str(key).lower())
    elif isinstance(value, (list, tuple)):
        for child in value:
            register_secrets(child, field_name)
    elif isinstance(value, str) and value:
        if any(word in field_name for word in ("api-key", "secret", "token", "password", "authorization")):
            _KNOWN_SECRETS.add(value)
        if field_name == "proxy-url":
            parsed = urlsplit(value)
            if parsed.username:
                _KNOWN_SECRETS.add(parsed.username)
            if parsed.password:
                _KNOWN_SECRETS.add(parsed.password)


def redact_sensitive(msg):
    text = str(msg)
    for secret in sorted(_KNOWN_SECRETS, key=len, reverse=True):
        if len(secret) >= 12:
            text = text.replace("..." + secret[-6:], "[REDACTED_SECRET]")
        text = text.replace(secret, "[REDACTED_SECRET]")
    return text


def credential_id(key):
    return "credential#" + hashlib.sha256(str(key).encode("utf-8")).hexdigest()[:8]


def log(msg: str = "") -> None:
    print(redact_sensitive(msg), flush=True)


# 进度钩子。图形界面在调 main() 前用 set_progress_hook() 装上，
# 命令行不装（默认 None，零开销、零行为变化）。
# 为什么用模块级钩子而不是给 main() 加参数：main() 的入参是命令行 argv，
# 回调函数没法走命令行传；图形界面与 core 同进程，钩子最直接。
_PROGRESS_HOOK = None


def set_progress_hook(fn) -> None:
    """装进度回调。fn(done: int, total: int, host: str, ok: bool)。传 None 卸载。"""
    global _PROGRESS_HOOK
    _PROGRESS_HOOK = fn


def decode_text(raw: bytes, path: str) -> str:
    """
    把文件字节解成文本。只接受 UTF-8，但失败时给出可操作的说明而不是堆栈。

    为什么不自动猜编码：这两个文件都会被原样写回，猜错编码会静默损坏内容
    （例如把 GBK 的「预扣费额度失败」解成乱码再写回去）。宁可明确报错让用户转码。
    """
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        # 给出出错位置附近的字节，方便定位是哪一行
        at = exc.start
        head = raw[:at]
        lineno = head.count(b"\n") + 1
        guess = ""
        for enc in ("gbk", "big5", "shift_jis", "cp1252"):
            try:
                raw.decode(enc)
            except (UnicodeDecodeError, LookupError):
                continue
            guess = f"看起来像 {enc.upper()} 编码。"
            break
        raise InjectorError(
            f"{path} 不是 UTF-8 编码（第 {lineno} 行附近，字节偏移 {at}）。{guess}\n"
            "        本工具只读写 UTF-8。请用编辑器另存为 UTF-8（无 BOM 亦可）后重试。\n"
            "        记事本：另存为 -> 编码选「UTF-8」；VS Code：右下角编码 -> "
            "Save with Encoding -> UTF-8。"
        ) from None


def warn(msg: str) -> None:
    """
    输出一条警告。

    走 stdout 而非 stderr：本模块既被命令行调用，也被图形界面调用。
    图形界面打包成 windowed exe 后没有控制台，sys.stderr 为 None，
    直接 print(file=sys.stderr) 会抛 AttributeError 把整个界面带崩。
    stdout 在 GUI 里被重定向到日志框，正好显示给用户。
    """
    stream = sys.stderr if sys.stderr is not None else sys.stdout
    if stream is None:
        return
    print("[警告] " + redact_sensitive(msg), file=stream, flush=True)


# ---------------------------------------------------------------------------
# base-url 归一：两段形态不同，且这是源码要求的
# ---------------------------------------------------------------------------

def normalize_base_url(raw: str, section: str) -> str:
    """
    把 accounts.txt 里的上游地址，归一成目标段要求的形态。
    各段要求不同，且都源自 CLIProxyAPI 执行器的拼接方式，不是风格偏好。

    codex  : 需要以 /v1 结尾
             执行器拼 "/responses"（codex_executor_execute.go:88）
    openai : 需要以 /v1 结尾
             执行器拼 "/chat/completions"（openai_compat_executor.go:150,375）
    claude : 需要裸 origin、无路径、无尾斜杠
             执行器拼 "/v1/messages?beta=true"（claude_executor_execute.go:34），
             且该处不去尾斜杠，带尾斜杠会生成双斜杠
    gemini : 需要裸 origin、无版本路径
             执行器拼 "/{v1beta}/models/{model}:{action}"（gemini_executor.go:179）
    """
    s = raw.strip().strip('"').strip("'")
    if not s:
        raise InjectorError("base-url 为空")

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", s):
        s = "https://" + s

    try:
        parsed = urlsplit(s)
        if (parsed.scheme.lower() not in ("http", "https") or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.query or parsed.fragment or any(c.isspace() for c in s)):
            raise ValueError
        authority = host_of(s)
        origin = urlunsplit((parsed.scheme.lower(), authority, "", "", ""))
        path = parsed.path.rstrip("/")
    except (ValueError, TypeError):
        raise InjectorError("上游地址须为 HTTP(S) URL，不能包含账号、查询参数或片段") from None

    # 站点专属路径前缀。有些中转站把某个协议挂在子路径下而非域名根，
    # 不带前缀就会 404。来源：站点声明（custom_models.yaml）或内置基线。
    h = host_of(origin)
    override = base_path_for(h, section) if not path else None
    if override:
        return origin + override

    if section in (SECTION_CLAUDE, SECTION_GEMINI):
        # Remove protocol suffixes only; tenant prefixes are significant.
        if section == SECTION_CLAUDE:
            path = re.sub(r"/v1(?:/messages)?$", "", path)
        else:
            path = re.sub(r"/v1(?:beta\d*)?(?:/models(?:/.*)?)?$", "", path)
        return origin + path

    if section in (SECTION_CODEX, SECTION_OPENAI, SECTION_XAI):
        # 去掉已有的版本/端点后缀，再统一补一个 /v1
        path = re.sub(
            r"/v1(beta)?(/responses(/compact)?|/chat/completions|/messages)?$",
            "",
            path,
        )
        if re.search(r"/v\d+(?:beta\d*)?$", path):
            return origin + path
        return origin + path + "/v1"

    raise InjectorError(f"未知段: {section}")


# ---------------------------------------------------------------------------
# 模型目录：从线上权威源算出「最新 + 次最新」
# ---------------------------------------------------------------------------

class _CatalogSourceRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        from urllib.parse import urlsplit
        try:
            parsed = urlsplit(newurl)
            allowed = (parsed.scheme == "https" and parsed.hostname in
                       {"raw.githubusercontent.com", "cdn.jsdelivr.net", "api.github.com"}
                       and parsed.username is None and parsed.password is None
                       and parsed.port in (None, 443) and not parsed.fragment)
        except (TypeError, ValueError):
            allowed = False
        if not allowed:
            raise urllib.error.URLError("catalog redirect outside public source hosts")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_catalog(cache_path: str | None, offline: bool, timeout: int = 30, *,
                  required_families: set[str] | None = None) -> dict[str, Any]:
    """
    拉取线上权威模型目录。失败时回落到本地缓存。
    纯 GitHub 静态文件，不触碰任何上游 API。
    """
    import hashlib
    import tempfile
    import base64

    known_groups = set(CODEX_GROUPS + CLAUDE_GROUPS + GEMINI_GROUPS)

    def valid_group(arr: Any) -> bool:
        return isinstance(arr, list) and all(isinstance(item, dict)
            and isinstance(item.get("id"), str) and item["id"].strip() for item in arr)

    def groups(data: Any, known: set[str]) -> dict[str, list[dict]]:
        if not isinstance(data, dict):
            return {}
        # A nonempty ID list can introduce a new provider. An unknown empty
        # metadata list is not evidence of a model group or a deletion.
        return {group: arr for group, arr in data.items()
                if isinstance(group, str) and not group.startswith("__")
                and valid_group(arr) and (arr or group in known)}

    def snapshot_dates(data: dict, names: Iterable[str]) -> str:
        provenance = data.get("__catalog_provenance__") or {}
        dates: dict[str, list[str]] = {}
        for group in sorted(names):
            record = provenance.get(group)
            stamp = record.get("fetched_at") if isinstance(record, dict) else None
            dates.setdefault(str(stamp or "日期未知"), []).append(group)
        return "；".join(f"{stamp} ({', '.join(names)})" for stamp, names in dates.items())

    snapshots: list[tuple[dict[str, Any], str]] = []
    candidates = [cache_path]
    bundle_dir = getattr(sys, "_MEIPASS", None)
    if bundle_dir:
        candidates.append(os.path.join(bundle_dir, "models-cache.json"))
    for path in dict.fromkeys(p for p in candidates if p):
        try:
            with open(path, "r", encoding="utf-8-sig") as fh:
                data = json.load(fh)
            old_provenance = data.get("__catalog_provenance__") if isinstance(data, dict) else None
            previous_groups = set(old_provenance) if isinstance(old_provenance, dict) else set()
            valid_groups = groups(data, known_groups | previous_groups)
            if valid_groups:
                # Keep non-model metadata, but never pass a corrupt provider
                # group from an old cache on to model selection/supplementing.
                clean = {key: value for key, value in data.items()
                         if isinstance(key, str) and key.startswith("__")
                         and key != "__catalog_provenance__"}
                clean.update(valid_groups)
                if isinstance(old_provenance, dict):
                    clean["__catalog_provenance__"] = {key: value for key, value in old_provenance.items()
                                                     if key in valid_groups}
                snapshots.append((clean, path))
        except (OSError, ValueError, TypeError):
            continue
    if offline:
        if snapshots:
            data, path = snapshots[0]
            dates = snapshot_dates(data, (key for key in data if not key.startswith("__")))
            log(f"[目录] 离线快照: {path}（不保证为当前最新）；分组来源日期：{dates}")
            return data
        raise InjectorError("离线模式没有有效目录缓存或随程序打包的目录快照")

    errors: list[str] = []
    opener = urllib.request.build_opener(_CatalogSourceRedirectHandler())
    for url in CATALOG_URLS:
        try:
            log(f"[目录] 拉取 {url}")
            req = urllib.request.Request(
                url, headers={"User-Agent": "cpa-account-injector", "Accept": "application/json"}
            )
            with opener.open(req, timeout=timeout) as resp:
                if resp.status != 200:
                    errors.append(f"{url} -> HTTP {resp.status}")
                    continue
                payload = resp.read()
                data = json.loads(payload.decode("utf-8"))
            git_sha = None
            if url.startswith("https://api.github.com/repos/router-for-me/models/"):
                if not isinstance(data, dict) or data.get("type", "file") != "file":
                    raise ValueError("GitHub 目录响应不是预期的对象")
                git_sha = data.get("sha")
                if not isinstance(git_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", git_sha):
                    raise ValueError("GitHub 目录响应缺少有效的 Git blob SHA")
                if data.get("encoding") == "none" and not data.get("content"):
                    blob_url = data.get("git_url", "")
                    if blob_url != "https://api.github.com/repos/router-for-me/models/git/blobs/" + git_sha:
                        raise ValueError("GitHub 目录响应缺少可信的 blob 路径")
                    request = urllib.request.Request(blob_url, headers={"User-Agent": "cpa-account-injector"})
                    with opener.open(request, timeout=timeout) as blob_response:
                        if blob_response.status != 200:
                            raise ValueError(f"GitHub blob 返回 HTTP {blob_response.status}")
                        data = json.loads(blob_response.read().decode("utf-8"))
                if (not isinstance(data, dict) or data.get("sha") != git_sha or data.get("encoding") != "base64"
                        or not isinstance(data.get("content"), str)):
                    raise ValueError("GitHub 目录响应未提供可解析内容")
                payload = base64.b64decode("".join(data["content"].split()), validate=True)
                if hashlib.sha1(b"blob " + str(len(payload)).encode("ascii") + b"\0" + payload).hexdigest() != git_sha:
                    raise ValueError("GitHub 模型目录正文与 Git blob SHA 不符")
                data = json.loads(payload.decode("utf-8"))
            previous = snapshots[0][0] if snapshots else {}
            refreshed_groups = groups(data, known_groups | set(previous))
            if not refreshed_groups:
                errors.append(f"{url} -> 返回内容不是预期的对象")
                continue
            if required_families is not None:
                families = {"codex": CODEX_GROUPS, "claude": CLAUDE_GROUPS,
                            "gemini": GEMINI_GROUPS, "xai": ("xai",)}
                missing = set()
                for kind in required_families:
                    family_groups = set(families.get(kind, ()))
                    if not family_groups.intersection(refreshed_groups):
                        if family_groups:
                            missing.add(kind)
                    missing.update(family_groups.intersection(previous.keys() | data.keys())
                                   - refreshed_groups.keys())
                if missing:
                    errors.append(f"{url} -> 缺少本次所需的目录分组：{', '.join(sorted(missing))}")
                    continue
            # Preserve last-known-good provider groups when a partial source
            # refresh omits a group. Keep provenance separately for every group.
            merged = dict(previous)
            merged.update(refreshed_groups)
            old_provenance = previous.get("__catalog_provenance__")
            provenance = dict(old_provenance) if isinstance(old_provenance, dict) else {}
            now = _dt.datetime.now(_dt.timezone.utc).isoformat()
            for group, arr in refreshed_groups.items():
                provenance[group] = {"source": url, "fetched_at": now,
                    "ref": "main", "git_sha": git_sha,
                    "sha256": hashlib.sha256(json.dumps(arr, sort_keys=True,
                        ensure_ascii=False).encode("utf-8")).hexdigest()}
            for group in set(data) & (known_groups | set(previous)) - set(refreshed_groups):
                if not group.startswith("__"):
                    warn(f"[目录] {group} 结构无效，保留该分组原快照及来源时间")
            retained = {key for key in previous if not key.startswith("__") and key not in refreshed_groups}
            if retained:
                warn(f"[目录] 部分分组本次未刷新，保留快照的来源日期：{snapshot_dates(previous, retained)}")
            merged["__catalog_provenance__"] = provenance
            if cache_path:
                temp_path = None
                try:
                    os.makedirs(os.path.dirname(os.path.abspath(cache_path)), exist_ok=True)
                    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False,
                            dir=os.path.dirname(os.path.abspath(cache_path)), suffix=".tmp") as fh:
                        temp_path = fh.name
                        json.dump(merged, fh, ensure_ascii=False)
                    os.replace(temp_path, cache_path)
                    log(f"[目录] 已写入缓存: {cache_path}")
                except OSError as exc:
                    warn(f"缓存写入失败（不影响本次运行）: {exc}")
                finally:
                    if temp_path and os.path.isfile(temp_path):
                        try:
                            os.unlink(temp_path)
                        except OSError:
                            pass
            return merged
        except (urllib.error.URLError, OSError, json.JSONDecodeError, ValueError) as exc:
            errors.append(f"{url} -> {exc}")

    if required_families is not None:
        raise InjectorError("正式生成未取得所需的在线模型目录，配置未写出。"
                            "可重试，或使用 --dry-run 预演、--offline 显式使用快照。\n  "
                            + "\n  ".join(errors))
    if snapshots:
        data, path = snapshots[0]
        dates = snapshot_dates(data, (key for key in data if not key.startswith("__")))
        warn(f"线上目录全部不可达，回落到已验证目录快照 {path}。模型清单可能不是最新。分组来源日期：{dates}")
        for e in errors:
            warn("  " + e)
        return data

    raise InjectorError("无法获取模型目录，且无本地缓存可用：\n  " + "\n  ".join(errors))


def catalog_ids(catalog: dict[str, Any], groups: Iterable[str]) -> list[str]:
    """从指定供应商分组里取出所有模型 id。"""
    out: list[str] = []
    seen: set[str] = set()
    for g in groups:
        arr = catalog.get(g)
        if not isinstance(arr, list):
            continue
        for item in arr:
            if isinstance(item, dict):
                mid = item.get("id")
                if isinstance(mid, str) and mid and mid not in seen:
                    seen.add(mid)
                    out.append(mid)
    return out


# 模型名判等。用户口径（2026-10-15）：「模型名称 5-1 和 5.1 等效，
# 如 claude-fable-5-1 和 claude-fable-5.1 等效」。
#
# 只在**两侧都是数字**时把 `-` 与 `.` 视为同一个分隔符 —— 那个位置是版本号的
# 小数点，写法随厂商而异（claude 目录用 5-1，codex/gemini 用 6.1）。
# 两侧不都是数字的分隔符不动：`gpt-6-astra` 里的 `-` 分隔的是代号，
# 把它和 `gpt-6.astra` 判等属于过度等效。
#
# 实测安全性：94 个目录 id 与 74 个配置名各自归一化后**零撞车**，
# 即这条规则不会把两个真不同的型号合成一个。
_MODEL_KEY_RE = re.compile(r"(?<=\d)[-.](?=\d)")


def model_key(model_id: str) -> str:
    """模型名的判等键。大小写无关，数字间的 - 与 . 归一为 `.`。"""
    return _MODEL_KEY_RE.sub(".", str(model_id).strip().lower())


def models_equal(a: str, b: str) -> bool:
    """两个模型名是否指同一个型号。"""
    return model_key(a) == model_key(b)


def canonical_model_name(model_id: str, catalog: dict[str, Any] | None = None) -> str:
    """
    取这个型号的**规范写法** —— 目录里那个名字。

    用户确认（2026-10-15）：判等后一律写目录里的官方写法。
    目录里没有（站方自造型号，如 gpt-6-astra-cc-format）就原样返回，
    绝不猜一个"更规范"的名字出来。

    catalog 省略时用 ACTIVE_CATALOG（main 里已设）。
    """
    cat = catalog if catalog is not None else ACTIVE_CATALOG
    if not cat:
        return model_id
    idx = _canonical_index(cat)
    canonical = idx.get(model_key(model_id), model_id)
    # A hyphenated Claude ID (claude-haiku-4-5) must not be rewritten to a
    # dotted third-party alias (claude-haiku-4.5) merely because both share the
    # same comparison key.  Prefer the source spelling in that cross-provider
    # alias case; the dated Anthropic ID is not an equivalent model name.
    if canonical != model_id and "-" in model_id and "." in canonical:
        return model_id
    return canonical


_CANON_CACHE: dict[int, dict[str, str]] = {}


def _canonical_index(catalog: dict[str, Any]) -> dict[str, str]:
    """{判等键: 目录里的规范名}。按目录对象缓存，目录不大且只建一次。"""
    cid = id(catalog)
    hit = _CANON_CACHE.get(cid)
    if hit is not None:
        return hit
    out: dict[str, str] = {}
    for arr in catalog.values():
        if not isinstance(arr, list):
            continue
        for it in arr:
            if isinstance(it, dict) and isinstance(it.get("id"), str):
                out.setdefault(model_key(it["id"]), it["id"])
    _CANON_CACHE.clear()          # 只留最近一份，避免长跑累积
    _CANON_CACHE[cid] = out
    return out


def cap_flash_models(names: Iterable[str]) -> list[str]:
    """Keep only the highest-version flash for one site/type candidate set.

    The matrix keeps flash (unlike mini/fast/nano/lite/low), but a single
    site/type must not publish several flash generations.  Apply this at every
    final-list boundary, including history/source fallbacks and last-mile
    pruning, not only in dedupe_models().
    """
    out = list(dict.fromkeys(str(name) for name in names if name))
    flash = [name for name in out if FLASH_RE.search(name)]
    if len(flash) > 1:
        keep = max(flash, key=lambda name: parse_version(name) or (0, 0))
        out = [name for name in out if name not in flash or name == keep]
    return out


def dedupe_models(names: Iterable[str],
                  catalog: dict[str, Any] | None = None) -> list[str]:
    """
    按判等键去重并统一成规范写法，保序。

    配置里实测有 3 处两种写法并存（claude-fable-5-1 与 claude-fable-5.1
    同时出现在 newapi 的 claude 段），等于一个模型占两个槽 ——
    CPA 侧会把它们当两个模型各自计费与路由。
    """
    out: list[str] = []
    seen: set[str] = set()
    for n in names:
        if not n:
            continue
        k = model_key(n)
        if k in seen:
            continue
        seen.add(k)
        out.append(canonical_model_name(n, catalog))
    # flash is a low-tier family, but each site/type keeps only its highest
    # flash generation.  Never drop flash as a whole class.
    return cap_flash_models(out)


def parse_version(model_id: str) -> tuple[int, int] | None:
    """Parse numeric major/minor components; date snapshots are variants, not families."""
    # Numeric components are integers: 8.10 follows 8.9. A date snapshot
    # (20261001) is a variant of its base family, never a minor version.
    name = str(model_id).strip().lower()
    patterns = (
        r"^claude-[a-z][a-z0-9]*-(\d+)(?:[-.](\d{1,3})(?!\d))?(?:[-.]|$)",
        r"^claude-(\d+)(?:[-.](\d{1,3})(?!\d))?(?:[-.]|$)",
        r"^kimi-k(\d+)(?:[-.](\d{1,3})(?!\d))?(?:[-.]|$)",
        r"^[a-z][a-z0-9]*[-_]v?(\d+)(?:[-.](\d{1,3})(?!\d))?(?:[-.]|$)",
    )
    for pattern in patterns:
        match = re.match(pattern, name)
        if match:
            return int(match.group(1)), int(match.group(2) or 0)
    return None


def model_version(catalog: dict[str, Any], model_id: str) -> tuple[int, int] | None:
    """Use the numeric id first; bare aliases require explicit source metadata."""
    version = parse_version(model_id)
    if version is not None:
        return version
    entry = catalog_index(catalog).get(model_id) or {}
    for field_name in ("ref", "canonical_id", "canonical-model", "version"):
        value = entry.get(field_name)
        if not isinstance(value, str):
            continue
        version = parse_version(value)
        if version is not None:
            return version
        match = re.fullmatch(r"(\d+)(?:\.(\d+))?", value)
        if match:
            return int(match.group(1)), int(match.group(2) or 0)
    return None


# 官方厂商源解析结果。由 apply_vendor_sources() 在 main 里填入，
# 抓不到就保持空 —— 此时全部回落到纯 router-for-me/models 的旧行为。
VENDOR_FACTS: dict[str, Any] = {}
_MODEL_WARNED: set[str] = set()


def reset_model_state() -> None:
    """Discard results from an earlier GUI run before starting another run."""
    global VENDOR_FACTS, ACTIVE_CATALOG, PROBE_REACHABLE_BY_HOST, PROBE_SUCCESS_BY_HOST, PROBE_EMPTY_SECTIONS, PROBE_RESULTS, PROBE_HINTS_BY_HOST
    VENDOR_FACTS = {}
    ACTIVE_CATALOG = {}
    PROBE_REACHABLE_BY_HOST = {}
    PROBE_SUCCESS_BY_HOST = {}
    PROBE_EMPTY_SECTIONS = set()
    PROBE_RESULTS = []
    PROBE_HINTS_BY_HOST = {}
    globals()["SITE_MODEL_INVENTORY"] = {}
    globals()["SITE_MODEL_SOURCE_RECIPES"] = {}
    SITE_INVENTORY_USED.clear()
    RECOVERY_EVIDENCE.clear()
    RECOVERY_DISABLED_SECTIONS.clear()
    RECOVERY_PROBE_MODELS.clear()
    PROBE_REACTIVATION_SCOPES.clear()
    globals()["_VENDOR_CANDIDATE_CATALOG"] = {}
    _CANON_CACHE.clear()
    _MODEL_WARNED.clear()


def warn_model_once(message: str) -> None:
    if message not in _MODEL_WARNED:
        _MODEL_WARNED.add(message)
        warn(message)


# The project matrix allows the OpenAI/Codex, Claude, and Gemini families in
# openai-compatibility. Native provider sections keep their own family rules.
OPENAI_ALLOWED_PREFIXES = ("gpt-", "claude-", "gemini-")


def is_allowed_openai_model(model_id: str) -> bool:
    """Only the three matrix families are allowed in openai-compatibility."""
    base = str(model_id or "").strip().lower().rsplit("/", 1)[-1]
    return any(base.startswith(prefix) for prefix in OPENAI_ALLOWED_PREFIXES)


def model_family(model_id: str, catalog: dict[str, Any] | None = None) -> str | None:
    """Canonical provider, independent of the endpoint used by a custom alias."""
    name = str(model_id).lower().strip()
    # Gemini's native /v1beta/models returns resource names as
    # "models/<model>". The render path strips that prefix in
    # model_specs_for(); classification must use the same base name or a
    # valid Gemini probe is misread as an unknown family.
    if (name.startswith("models/gemini-") and name.count("/") == 1
            and len(name) > len("models/gemini-")):
        name = name[len("models/"):]
    for prefix, family in (("gpt-", "codex"), ("claude-", "claude"),
                           ("gemini-", "gemini"), ("kimi-", "kimi"), ("grok-", "grok"),
                           ("deepseek-", "deepseek")):
        if name.startswith(prefix):
            return family
    for group, values in (catalog or {}).items():
        if isinstance(values, list) and any(isinstance(item, dict)
                and model_key(item.get("id", "")) == model_key(name) for item in values):
            return group
    return None


def declared_model_is_current(model: ModelSpec, section: str,
                              plan_models: dict[str, list[str]]) -> bool:
    """Rank declared names through canonical refs; preserve unversioned custom names."""
    # 站方明确 required 的模型（例如 grok-4.7-build-fast）属于实际提供的变体，
    # 不能被 mini/flash/fast 低档规则再次过滤。
    if LOW_TIER_RE.search(model.name) or is_non_text_model(model.name):
        return False
    idx = catalog_index(ACTIVE_CATALOG)
    ref = model.ref or derive_ref_model(model.name, idx)[0] or model.name
    if LOW_TIER_RE.search(ref) or is_non_text_model(ref):
        return False
    family = model_family(ref, ACTIVE_CATALOG)
    if family and vendor_excluded(family, ref):
        return False
    # Explicit nonstandard names may use another protocol (e.g. messages).
    is_custom = bool(model.ref) or model_key(model.name) not in {model_key(x) for x in idx}
    kind = SECTION_KIND[section]
    if kind != "openai" and family is not None and family != kind and not is_custom:
        return False
    if family == "gemini" and not gemini_is_text_model(ref):
        return False
    if family == "claude" and _claude_model_below_global_floor(ref, ACTIVE_CATALOG):
        return False
    if model.required:
        return True
    ver = model_version(ACTIVE_CATALOG, ref)
    choices = plan_models.get(family or kind, ())
    selected_versions = {model_version(ACTIVE_CATALOG, name) for name in choices}
    selected_versions.discard(None)
    return ver is None or not selected_versions or ver in selected_versions


def apply_vendor_sources(vendor: dict[str, Any]) -> list[str]:
    """Apply official source facts to discovery and explicit visibility exclusions."""
    global VENDOR_FACTS
    VENDOR_FACTS = dict(vendor or {})
    changes: list[str] = []

    hidden = VENDOR_FACTS.get("codex_hidden") or []
    if hidden:
        changes.append(f"codex 排除官方 visibility=hide 的 {len(hidden)} 个: "
                       + ", ".join(hidden))
    listed = VENDOR_FACTS.get("codex_listed") or []
    if listed:
        changes.append(f"codex 官方公开清单 {len(listed)} 个")

    gt = VENDOR_FACTS.get("gemini_text_models") or []
    if gt:
        changes.append(f"gemini 按官方 group=Gemini 归类，文本模型 {len(gt)} 个")

    return changes


def vendor_excluded(kind: str, model_id: str) -> bool:
    """官方源是否明确把这个型号标为「不该用」。只认明确证据，取不到就不排除。"""
    if kind == "codex":
        info = (VENDOR_FACTS.get("codex_models") or {}).get(model_id)
        if isinstance(info, dict):
            if info.get("visibility") == "hide":
                return True
            if info.get("supported_in_api") is False:
                return True
    return False


# 历史模态标记正则保留供兼容与诊断。2026-12-10 起不按文本/非文本模态排除模型，
# 选择器不得用此正则删除官方目录或站点清单中的型号。
GEMINI_NON_TEXT_RE = re.compile(r"(^|[-.])(image|tts|audio|video|embedding)([-.]|$)",
                                re.IGNORECASE)

# 通用模态标记正则保留供兼容与诊断。现行自动选型规则允许非文本模态型号，
# 不得用此正则作为删除条件。
NON_TEXT_MODEL_RE = re.compile(
    r"(^|[-._/:])"
    r"(images?|tts|audio|video|embed(?:dings?)?|content[-_]safety|"
    r"transcrib(?:e|er)|transcription|whisper|dall-e|dalle|sora|veo|imagen|rerank|moderation)"
    r"([-._/:]|$)",
    re.IGNORECASE,
)


def gemini_catalog_group(model_id: str) -> str | None:
    """Read the vendor group for an exact model or its known suffix variant."""
    if not model_id.startswith("gemini-"):
        return None
    cat = VENDOR_FACTS.get("gemini_catalog") or {}
    if cat:
        info = cat.get(model_id)
        if isinstance(info, dict):
            return info.get("group")
        # 官方清单里没有这个名字：可能是中转站的自造型号或带后缀的变体。
        # 剥掉已知后缀再查一次，查不到就按旧规则判。
        base = model_id
        for suf in ("-preview", "-customtools", "-latest"):
            if base.endswith(suf):
                base = base[: -len(suf)]
        info = cat.get(base)
        if isinstance(info, dict):
            return info.get("group")
    return None


def is_non_text_model(model_id: str) -> bool:
    """Compatibility shim: the user does not exclude non-text modalities."""
    return False


def gemini_is_text_model(model_id: str) -> bool:
    """Compatibility shim: every gemini-* id is admissible by modality.

    The matrix does not exclude image/audio/video/embedding ids, and a custom
    flash/image name need not exist in the public catalogue or contain ``pro``.
    Family, generation, low-tier and flash rules still decide its final place.
    """
    return str(model_id or "").lower().startswith("gemini-")


def catalog_kind_ids(catalog: dict[str, Any], kind: str) -> list[str]:
    """Union catalogue ids with official source discoveries for one provider."""
    if kind == "codex":
        ids = catalog_ids(catalog, CODEX_GROUPS)
        ids.extend(VENDOR_FACTS.get("codex_listed") or ())
        ids.extend(n for n, info in (VENDOR_FACTS.get("codex_models") or {}).items()
                   if isinstance(info, dict) and info.get("visibility") == "list")
        return [i for i in ids
                if i.startswith("gpt-") and not vendor_excluded("codex", i)]
    if kind == "claude":
        ids = catalog_ids(catalog, CLAUDE_GROUPS)
        ids.extend(VENDOR_FACTS.get("claude_changelog") or ())
        return [i for i in ids if i.startswith("claude-")]
    if kind == "gemini":
        ids = catalog_ids(catalog, GEMINI_GROUPS)
        ids.extend(VENDOR_FACTS.get("gemini_text_models") or ())
        ids.extend((VENDOR_FACTS.get("gemini_catalog") or {}).keys())
        # Do not filter by text modality: the user only excludes low-quality
        # tokens.  Flash is kept here and capped to its highest version later.
        return [i for i in ids if i.startswith("gemini-") and not vendor_excluded("gemini", i)]
    if kind == "kimi":
        return [i for i in catalog_ids(catalog, ("kimi",)) if i.startswith("kimi-")]
    if kind == "grok":
        return [i for i in catalog_ids(catalog, ("xai",)) if i.startswith("grok-")]
    if kind == "deepseek":
        return [name for name in catalog_ids(catalog, ("deepseek",))
                if name.rsplit("/", 1)[-1].lower().startswith("deepseek-")]
    # Additional OpenAI-compatible providers are discovered from source groups.
    return [name for name in catalog_ids(catalog, (kind,)) if model_family(name) in (None, kind)]


CLAUDE_SUBFAMILY_RE = re.compile(r"(?:^|-)(opus|fable|sonnet|haiku|mythos)(?:-|$)", re.IGNORECASE)


def claude_subfamily(model_id: str) -> str | None:
    m = CLAUDE_SUBFAMILY_RE.search(str(model_id or ""))
    return m.group(1).lower() if m else None


def product_line(kind: str, model_id: str) -> str:
    """Rank each visible product variant independently.

    Claude: opus / fable / sonnet / haiku / mythos (existing rule).
    Gemini: pro / flash / argon / carbon / hydrogen / neon ...
    Codex: sol / astra / terra / luna ... (plain Codex and dates are variants).
    A version's suffix (high/low/medium/thinking/max/...) is not a new line.
    """
    name = str(model_id).strip().lower()
    if kind == "claude":
        sub = claude_subfamily(name)
        if sub:
            return "claude:" + sub
    prefix = {"codex": "gpt-", "gemini": "gemini-", "openai": ""}.get(kind, "")
    if prefix and name.startswith(prefix):
        name = name[len(prefix):]
    elif kind == "gemini" and name.startswith("gemini-"):
        name = name[len("gemini-"):]
    import re as _re
    name = _re.sub(r"^\d+(?:\.\d+)?(?:-|$)", "", name)
    token = name.split("-", 1)[0] if name else ""
    # Codex product series are open-ended (astra/sol/terra/luna today, new
    # names tomorrow).  Treat any real suffix as its own series instead of
    # hardcoding four names, while keeping known generic/mini/flash variants
    # in the generic bucket.
    codex_generic = {"codex", "spark", "mini", "flash", "fast", "preview",
                     "free", "chat", "latest", "high", "low", "medium", "thinking",
                     "max", "xhigh", "none", "tiered", "agt", "any"}
    # A snapshot such as gpt-9-20261001 or gpt-9-2026-10-01 is still
    # generic. Never let its date set the floor for unrelated versions.
    if kind == "codex" and _re.match(r"^(?:[0-9]{8}|[0-9]{4}-[0-9]{2}-[0-9]{2})(?:-|$)", name):
        return GENERIC_LINE
    if kind == "codex" and token and token not in codex_generic:
        return f"codex:{token}"
    if kind == "codex":
        return GENERIC_LINE
    if token and token not in {"high", "low", "medium", "thinking", "max", "xhigh", "none", "tiered"}:
        return f"{kind}:{token}"
    return "(single)"


# 每个厂商按全局数字系列取最新与次最新两段；同系列全部变体入选。
# 来源不足两段时保留已有合格系列，绝不输出空集或占位。
#
# 被两段式挤出去的型号（如 gemini-2.5-pro）并没有彻底失去 —— 用户
# 2026-10-14 确认：「这种被抛弃的到时候可以通过本项目的自定义模型添加，
# 如果到时候实在要用的话」。路径有两条，都已存在、无需改代码：
#   1. custom_models.yaml 里给该站该段写 models: + mode: append
#   2. 图形界面「站点模型」页手动添加，或在模型库里勾选
TIERS_PER_LINE = 2

# 无代号后缀型号的伪线名。它不是真产品线，裁剪规则也不同（见 line_buckets）。
GENERIC_LINE = "(generic)"


def _codex_generic_window(versions, named_versions):
    """HTML 9.1: compare majors only, within the same Codex evidence scope."""
    newest = max(named_versions, default=None)
    ordered = sorted(versions, reverse=True)
    if newest is None:
        return ordered[:TIERS_PER_LINE]
    return [v for v in ordered if v[0] >= newest[0]][:3]


def _generic_versions_from_groups(groups):
    return _codex_generic_window(
        groups.get(("codex", GENERIC_LINE), {}),
        (v for (family, line), bucket in groups.items()
         if family == "codex" and line != GENERIC_LINE for v in bucket),
    )


def line_buckets(
    catalog: dict[str, Any], kind: str
) -> dict[str, dict[tuple[int, int], list[str]]]:
    """Group eligible source models by provider and numeric version."""
    raw: dict[str, dict[tuple[int, int], list[str]]] = {}
    for mid in catalog_kind_ids(catalog, kind):
        if LOW_TIER_RE.search(mid) or is_non_text_model(mid) or not _text_output_supported(mid, catalog):
            continue
        ver = model_version(catalog, mid)
        if ver is None:
            continue
        members = raw.setdefault(product_line(kind, mid), {}).setdefault(ver, [])
        if mid not in members:
            members.append(mid)

    return raw


def select_models(
    catalog: dict[str, Any],
    kind: str,
    tier_mode: str = "line",
) -> list[str]:
    """Select two newest numeric tiers per product line and apply Claude's global floor."""
    if tier_mode not in ("line", "minor", "major"):
        raise InjectorError(f"未知 tier_mode: {tier_mode}")

    lines = line_buckets(catalog, kind)
    if not lines:
        raise InjectorError(f"{kind}: 目录中没有可用模型，无法定档")

    out: list[str] = []
    for ln in sorted(lines):
        if kind == "codex" and ln == GENERIC_LINE:
            vers = _codex_generic_window(lines[ln], (v for key in lines if key != ln for v in lines[key]))
        else:
            vers = ranked_model_versions(catalog, kind, lines[ln])[:TIERS_PER_LINE]
        for ver in vers:
            out.extend(sorted(lines[ln][ver]))
    return _apply_claude_global_generation_floor(out, catalog) if kind == "claude" else out


VISION_MODEL_RE = re.compile(r"(?:^|[-._/:])(?:vision|vl|vlm)(?:[-._/:]|$)", re.I)


def _text_output_supported(name, catalog, explicit=()):
    """Compatibility shim: do not filter by output modality."""
    return True


def _admitted_model_family(name, kind, typed_models=(), text_models=()):
    base = name.rsplit("/", 1)[-1].lower()
    if is_non_text_model(name) or is_probe_noise(kind, base) or is_disabled_placeholder(name):
        return None
    if not _text_output_supported(name, ACTIVE_CATALOG, text_models):
        return None
    if base.endswith("-cc-format"):
        return "claude" if kind == "claude" else None
    family = model_family(base, ACTIVE_CATALOG)
    if kind == "openai":
        return family if is_allowed_openai_model(base) else None
    if family == kind:
        return family
    if name in typed_models and (not family or kind == "claude"):
        # Explicit custom names are allowed only when the endpoint/protocol
        # record lists them; aggregate unknown models are filtered at the
        # final policy pass.
        return family or kind
    return None


def _ranking_identity(family, name):
    base = name.rsplit("/", 1)[-1]
    if family == "claude" and base.lower().endswith("-cc-format"):
        base = base[:-len("-cc-format")]
        family = model_family(base, ACTIVE_CATALOG) or family
    return family, base


def _claude_global_major_floor(catalog) -> int | None:
    """Return one major generation below the current Claude catalogue ceiling.

    The matrix applies a global generation floor before the per-subfamily
    two-tier limit. If the current catalogue's highest Claude major is 5,
    this keeps numeric 4.x and 5.x models. The boundary follows catalogue
    changes and is not pinned to a model version.
    """
    majors = []
    for model_id in catalog_kind_ids(catalog or {}, "claude"):
        base = str(model_id).rsplit("/", 1)[-1]
        if model_family(base.removesuffix("-cc-format")) != "claude":
            continue
        version = parse_version(base)
        if version is not None:
            majors.append(version[0])
    if not majors:
        return None
    return max(0, max(majors) - 1)


def _claude_model_below_global_floor(model_id: str, catalog, floor: int | None = None) -> bool:
    if floor is None:
        floor = _claude_global_major_floor(catalog)
    if floor is None:
        return False
    base = str(model_id).rsplit("/", 1)[-1]
    if base.lower().endswith("-cc-format"):
        base = base[:-len("-cc-format")]
    # A Messages endpoint can also expose GPT/Gemini wire IDs. They retain
    # the underlying model's generation policy, including when wrapped.
    if model_family(base) != "claude":
        return False
    version = parse_version(base)
    return version is not None and version[0] < floor


def _apply_claude_global_generation_floor(models: Iterable[str], catalog) -> list[str]:
    floor = _claude_global_major_floor(catalog)
    if floor is None:
        return list(models)
    return [name for name in models
            if not _claude_model_below_global_floor(name, catalog, floor)]


def select_two_probe_tiers(models: Iterable[str], kind: str, *, endpoint_models=(), required_models=(), text_models=()) -> list[str]:
    """Select two newest tiers per product line above Claude's global floor.

    A Codex/probe result may contain gpt, claude, gemini, grok and OSS names.
    Each type is ranked independently: codex section keeps codex only, claude
    keeps claude only, gemini keeps gemini only; the OpenAI section keeps the
    two newest tiers of each family it actually contains.
    """
    usable = list(dict.fromkeys(str(m) for m in models if m))
    by_family: dict[tuple[str, str], dict[tuple[int, int], list[str]]] = {}
    custom = []
    claude_floor = _claude_global_major_floor(ACTIVE_CATALOG)
    for name in usable:
        family = _admitted_model_family(name, kind, endpoint_models, text_models)
        if not family or (LOW_TIER_RE.search(name) and name not in required_models):
            continue
        family, base = _ranking_identity(family, name)
        version = parse_version(base)
        if family == "claude" and _claude_model_below_global_floor(name, ACTIVE_CATALOG, claude_floor):
            continue
        if version is not None:
            line = product_line(family, base)
            by_family.setdefault((family, line), {}).setdefault(version, []).append(name)
        elif name in endpoint_models or name in required_models:
            custom.append(name)

    selected: list[str] = []
    for group in sorted(by_family):
        versions = (_generic_versions_from_groups(by_family) if group == ("codex", GENERIC_LINE)
                    else sorted(by_family[group], reverse=True)[:TIERS_PER_LINE])
        for version in versions:
            selected.extend(sorted(by_family[group][version]))
    return list(dict.fromkeys([*selected, *custom]))


def select_family_generations(models: Iterable[str], kind: str, *, endpoint_models=(), required_models=(), text_models=()) -> list[str]:
    """Final policy: Claude global floor, then two newest generations per line.

    gpt-6.2-astra and gpt-6.0-astra compete in the astra line; claude-opus-5-2
    belongs to the opus line; gemini-4-neon belongs to the neon line. Claude
    drops models below one major generation under the catalogue ceiling before
    the per-subfamily two-tier limit. Other families remain independent.
    """
    buckets: dict[tuple[str, str], dict[tuple[int, int], list[str]]] = {}
    custom: list[str] = []
    claude_floor = _claude_global_major_floor(ACTIVE_CATALOG)
    for name in dict.fromkeys(str(m) for m in models if m):
        family = _admitted_model_family(name, kind, endpoint_models, text_models)
        if not family:
            continue
        family, base = _ranking_identity(family, name)
        version = parse_version(base)
        if family == "claude" and _claude_model_below_global_floor(name, ACTIVE_CATALOG, claude_floor):
            continue
        if version is None:
            if name in endpoint_models or name in required_models:
                custom.append(name)
            continue
        line = product_line(family, base)
        buckets.setdefault((family, line), {}).setdefault(version, []).append(name)
    chosen: list[str] = []
    generic = _generic_versions_from_groups(buckets)
    for (family, line), versions in buckets.items():
        # Only the eligible versions of this product series compete for slots.
        ordered = (generic if (family, line) == ("codex", GENERIC_LINE)
                   else sorted(versions, reverse=True)[:TIERS_PER_LINE])
        for version in ordered:
            chosen.extend(sorted(versions[version]))
    chosen = list(dict.fromkeys([*chosen, *custom]))
    for name in required_models:
        if name in chosen:
            continue
        family = _admitted_model_family(name, kind, endpoint_models, text_models)
        if not family or _claude_model_below_global_floor(name, ACTIVE_CATALOG, claude_floor):
            continue
        family, base = _ranking_identity(family, name)
        if family == "codex" and product_line(family, base) == GENERIC_LINE:
            version = parse_version(base)
            if version is not None and version not in generic:
                continue
        chosen.append(name)
    return cap_flash_models(chosen)


def probe_tier_versions(
    vers: list[tuple[int, int]],
    reachable_versions: set[tuple[int, int]],
) -> tuple[tuple[int, int] | None, tuple[int, int] | None]:
    """规则④/⑤：探活开启后决定保留哪两个版本段（只返回版本号）。

    vers 是该产品线按新旧排好的全部版本段（目录口径，最新在前）。
      最新段：一律是目录最新段——探活不通也保留（规则④：检测 bug、代理不通、
              参数缺失都可能让最新型号“测不通”，不能因此误删最新模型）。
      次新段：低于最新段、且至少一个型号实测可达的最高版本段（规则④“实测最高的
              次最新模型”）；全部测不通时回退目录次新段（规则⑤）。
    同段型号由调用方整段写入（规则③）。只有一个版本段时次新段为 None，不会返回空。
    """
    if not vers:
        return None, None
    latest = vers[0]
    second = next((ver for ver in vers[1:] if ver in reachable_versions), None)
    if second is None and len(vers) > 1:
        second = vers[1]
    return latest, second


def _format_version(ver: tuple[int, int] | None) -> str:
    if ver is None:
        return "?"
    return f"{ver[0]}.{ver[1]}" if ver[1] else str(ver[0])


def probe_site_tiers(tier: list[str], kind: str, reach_keys: set[str],
                     note=None) -> list[str]:
    """按站套用规则④/⑤。tier 是来源目录两段式（含别名派生名），reach_keys 是该站探活清单。

    每个厂商家族单独定段：最新段整段保留；次新段在“计划里的次新段 + 目录里更旧的
    版本段”中取实测可达的最高段，整段写入；都测不通时保留计划里的次新段。
    没有版本号的自定义名不受探活影响，原样保留。
    """
    groups: dict[tuple[str, str], list[str]] = {}
    passthrough: list[str] = []
    for m in tier:
        if model_version(ACTIVE_CATALOG, m) is None:
            passthrough.append(m)
            continue
        fam = model_family(m, ACTIVE_CATALOG) or kind
        # Product-series isolation applies to every protocol family:
        # codex astra/sol/terra/luna, Claude opus/sonnet/haiku/fable,
        # Gemini pro/flash/argon/carbon/hydrogen/neon, and OpenAI-compatible
        # families too.  Never merge series just because one newer series exists.
        groups.setdefault((fam, product_line(fam, m)), []).append(m)
    kept: list[str] = []
    for (fam, line), members in groups.items():
        planned: dict[tuple[int, int], list[str]] = {}
        for m in members:
            planned.setdefault(model_version(ACTIVE_CATALOG, m), []).append(m)
        plan_order = ranked_model_versions(ACTIVE_CATALOG, fam, planned)
        combined = {ver: list(names) for ver, names in planned.items()}
        # 目录里更旧的版本段：只从同一产品系列寻找“实测最高的次最新”，
        # 不会借其他系列的更新版本抬高或压低本系列。
        for bucket_line, bucket in line_buckets(ACTIVE_CATALOG, fam).items():
            if bucket_line != line:
                continue
            for ver, names in bucket.items():
                if ver not in combined:
                    combined[ver] = sorted(names)
        ordered = ranked_model_versions(ACTIVE_CATALOG, fam, combined)
        ordered = ordered[ordered.index(plan_order[0]):]
        reach_vers = {ver for ver in ordered
                      if any(model_key(m) in reach_keys for m in combined[ver])}
        latest, second = probe_tier_versions(ordered, reach_vers)
        if second is not None and second not in reach_vers and len(plan_order) > 1:
            second = plan_order[1]
        kept.extend(combined[latest])
        if second is not None:
            kept.extend(combined[second])
        if note is not None:
            if latest not in reach_vers:
                note(f"{fam}/{line} 最新段 {_format_version(latest)} 实测不可达，按规则④照目录整段保留")
            if second is not None and len(plan_order) > 1 and second != plan_order[1]:
                note(f"{fam}/{line} 次新段 {_format_version(plan_order[1])} 实测不可达，"
                     f"改用实测可达的 {_format_version(second)} 段（整段写入）")
    return kept + passthrough


def probe_site_additions(kind: str, reach: Iterable[str], kept: list[str]) -> list[str]:
    """站方实测提供、来源目录里没有的型号：站方自造型号，或比本机目录更新的型号。

    沿用三道闸（低档 / 厂商源排除 / 目录已有即尊重目录 / 非对话模型），再加一道
    动态版本下限：同厂商型号的版本号低于该站本次保留的最低版本段时判为旧代
    （gpt-4、gpt-5.5 这类），不追加——不写死型号名，目录换代后下限自动跟着走。
    is_probe_noise() 作为附加闸，拦截没有版本号的旧代（gpt-4o）与 OSS 型号。
    """
    in_catalog = {model_key(x) for x in catalog_index(ACTIVE_CATALOG)}
    kept_keys = {model_key(x) for x in kept}
    floors: dict[tuple[str, str], tuple[int, int]] = {}
    for m in kept:
        ver = model_version(ACTIVE_CATALOG, m)
        if ver is None:
            continue
        fam = model_family(m, ACTIVE_CATALOG) or kind
        line = product_line(fam, m)
        key = (fam, line)
        if key not in floors or ver < floors[key]:
            floors[key] = ver
    out: list[str] = []
    for m in sorted(reach):
        k = model_key(m)
        if k in kept_keys or LOW_TIER_RE.search(m):
            continue
        # 站方常带供应商前缀（openai/gpt-oss-120b）：按去掉前缀后的名字判厂商与噪声。
        base = m.rsplit("/", 1)[-1]
        family = model_family(m, ACTIVE_CATALOG) or model_family(base, ACTIVE_CATALOG)
        if is_probe_noise(family or kind, base):
            continue
        if vendor_excluded(kind, m):
            continue
        if kind != "openai" and family != kind:
            continue
        if family == "gemini" and not gemini_is_text_model(m):
            continue
        if k in in_catalog:
            continue
        # 2026-12-10 规则确认不按文本/非文本模态排除。该兼容函数当前不筛模态。
        if is_non_text_model(m):
            continue
        ver = model_version(ACTIVE_CATALOG, m)
        if ver is None:
            ver = parse_version(base)
        # A probe-only name with no numeric generation cannot satisfy the
        # two-generation product-series rule.  Leave it out instead of using
        # another series' floor to decide whether it belongs.
        if ver is None:
            continue
        floor = floors.get((family or kind, product_line(family or kind, m)))
        # 该厂商已有版本段时：版本低于下限的是旧代；没有版本号的（gpt-oss:120b、
        # gemini-pro-latest 之类）无法判断代际，也不自动追加——需要时请手工声明。
        if floor is not None and (ver is None or ver < floor):
            continue
        out.append(m)
        kept_keys.add(k)
    return out


def select_models_with_reachability(
    catalog: dict[str, Any],
    kind: str,
    reachable: set[str] | None,
    extra: Iterable[str] = (),
    log_drop=None,
    *,
    strict: bool = False,
) -> list[str]:
    """Apply optional availability results; preserve the latest family when its probe fails.

    默认（strict=False）按规则④/⑤做两段式：最新段整段保留，次新段取实测可达的
    最高段，测不通回退目录次新段。strict=True 只按探活清单重排两段、不保留测不通的
    最新段，与规则④冲突，仅保留给显式调用，生成流程不使用。
    """
    lines = line_buckets(catalog, kind)
    if not lines:
        raise InjectorError(f"{kind}: 目录中没有可用模型，无法定档")

    probe = set(reachable or ())
    out: list[str] = []
    for ln in sorted(lines):
        if kind == "codex" and ln == GENERIC_LINE and not (probe and strict):
            generic = _codex_generic_window(lines[ln], (v for key in lines if key != ln for v in lines[key]))
            for version in generic:
                out.extend(sorted(lines[ln][version]))
            continue
        vers = ranked_model_versions(catalog, kind, lines[ln])
        tiered: list[str] = []
        for ver in vers[:TIERS_PER_LINE]:
            tiered.extend(sorted(lines[ln][ver]))
        if not probe:
            out.extend(tiered)
            continue
        # 可达性比对按判等键：站方 /v1/models 返回 claude-fable-5.1 而目录里是
        # claude-fable-5-1 时，按字面比会判成「该型号不可达」而把它剔掉。
        probe_keys = {model_key(x) for x in probe}
        if strict:
            # 探活开启时，上游 /v1/models 是唯一来源：从探活清单里按
            # 最新/次最新两段重新选，而不是拿目录型号去过滤。
            out.extend(select_two_probe_tiers(probe, kind))
            continue
        # 规则④/⑤：最新段整段保留（测不通也保留）；次新段取实测可达的最高段，
        # 整段写入（规则③）；都测不通时回退目录次新段。不会出现空清单或“待定”。
        reach_vers = {ver for ver in vers
                      if any(model_key(m) in probe_keys for m in lines[ln][ver])}
        latest_ver, second_ver = probe_tier_versions(vers, reach_vers)
        chosen = sorted(lines[ln][latest_ver])
        if second_ver is not None:
            chosen.extend(sorted(lines[ln][second_ver]))
        if log_drop:
            chosen_keys = {model_key(m) for m in chosen}
            replaced = [m for m in tiered if model_key(m) not in chosen_keys]
            if replaced:
                log_drop(kind, ln, replaced)
            elif not reach_vers:
                # 整条线实测不可达 —— 按目录最新两段原样填入，不留空
                log_drop(kind, ln, [])
            if reach_vers and latest_ver not in reach_vers:
                log(f"[检测] {kind}/{ln}: 最新段 {_format_version(latest_ver)} 实测不可达，"
                    "按规则④照目录整段保留")
        out.extend(chosen)

    out_keys = {model_key(m) for m in out}
    for m in extra:
        if m and not LOW_TIER_RE.search(m) and not is_non_text_model(m) and model_key(m) not in out_keys:
            out.append(m)
            out_keys.add(model_key(m))

    # 去重保序，按判等键
    seen: set[str] = set()
    uniq: list[str] = []
    for m in out:
        k = model_key(m)
        if k not in seen:
            seen.add(k)
            uniq.append(m)
    return _apply_claude_global_generation_floor(uniq, catalog) if kind == "claude" else uniq


def ranked_model_versions(catalog: dict[str, Any], kind: str,
                          buckets: dict[tuple[int, int], list[str]]) -> list[tuple[int, int]]:
    """Core families use numeric order; other providers may supply complete release dates."""
    numeric = sorted(buckets, reverse=True)
    if kind in ("codex", "claude", "gemini"):
        return numeric
    idx = catalog_index(catalog)
    released: dict[tuple[int, int], float] = {}
    for version, names in buckets.items():
        dates = [idx.get(name, {}).get("created") for name in names]
        dates = [float(value) for value in dates
                 if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0]
        if not dates:
            return numeric
        # The first release of a numeric family, not a later snapshot variant.
        released[version] = min(dates)
    return sorted(buckets, key=lambda version: (released[version], version), reverse=True)


OPENAI_FAMILIES = ("codex", "claude", "gemini")


def select_openai_models(
    catalog: dict[str, Any],
    reachable: dict[str, set[str]] | None = None,
    extra: dict[str, list[str]] | None = None,
    log_drop=None,
    *,
    strict: bool = False,
) -> list[str]:
    """Combine available provider families without requiring unrelated absent providers."""
    out: list[str] = []
    for fam in OPENAI_FAMILIES:
        if not line_buckets(catalog, fam):
            continue
        out.extend(select_models_with_reachability(
            catalog, fam,
            (reachable or {}).get(fam),
            (extra or {}).get(fam, ()),
            log_drop,
            strict=strict,
        ))

    # 去重保序
    seen: set[str] = set()
    uniq: list[str] = []
    for m in out:
        if is_allowed_openai_model(m) and m not in seen:
            seen.add(m)
            uniq.append(m)
    if not uniq:
        raise InjectorError("openai: 所有来源中均无符合条件的文本模型")
    return uniq


class _SkipVendor(Exception):
    """内部信号：按 --no-vendor-sources 跳过官方厂商源，不是错误。"""


def vendor_candidates(catalog: dict[str, Any] | None = None) -> dict[str, list[str]]:
    """Report newly official names missing from the primary catalogue; selection also consumes them."""
    out: dict[str, list[str]] = {}
    if catalog is None:
        return out

    def fresh_enough(kind: str, names: Iterable[str]) -> list[str]:
        """按「不低于该产品线最低入选段」过滤。线不存在则放行。"""
        lines = line_buckets(catalog, kind)
        floor: dict[str, tuple[int, int]] = {}
        for ln, vers in lines.items():
            top = (_codex_generic_window(vers, (v for key in lines if key != ln for v in lines[key]))
                   if kind == "codex" and ln == GENERIC_LINE else sorted(vers, reverse=True)[:TIERS_PER_LINE])
            if top:
                floor[ln] = min(top)
        kept: list[str] = []
        for n in names:
            if LOW_TIER_RE.search(n):
                continue
            if vendor_excluded(kind, n) or is_non_text_model(n):
                continue
            if kind == "gemini" and not gemini_is_text_model(n):
                continue
            ver = parse_version(n)
            if ver is None:
                continue
            lo = floor.get(product_line(kind, n))
            if lo is None or ver >= lo:
                kept.append(n)
        return sorted(kept)

    cc = VENDOR_FACTS.get("claude_changelog") or {}
    if cc:
        known = set(catalog_ids(catalog, CLAUDE_GROUPS))
        miss = fresh_enough("claude", (n for n in cc if n not in known))
        if miss:
            out["claude"] = miss

    gt = VENDOR_FACTS.get("gemini_text_models") or []
    if gt:
        known = set(catalog_ids(catalog, GEMINI_GROUPS))
        miss = fresh_enough(
            "gemini",
            (n for n in gt if n not in known))
        if miss:
            out["gemini"] = miss

    cl = VENDOR_FACTS.get("codex_listed") or []
    if cl:
        known = set(catalog_ids(catalog, CODEX_GROUPS))
        miss = fresh_enough("codex", (n for n in cl if n not in known))
        if miss:
            out["codex"] = miss
    return out


_VENDOR_CANDIDATE_CATALOG: dict[str, Any] | None = None


def _report_vendor_candidates() -> None:
    """把「官方有、目录没有」的型号如实报一遍。只报告，不注入。"""
    cand = vendor_candidates(_VENDOR_CANDIDATE_CATALOG)
    if not cand:
        return
    total = sum(len(v) for v in cand.values())
    log(f"[厂商源] 官方源里有、主目录未收录的型号 {total} 个"
        "（已参与自动选型，实际写入以最新两段筛选结果为准）:")
    for kind, names in sorted(cand.items()):
        log(f"         {kind}: " + ", ".join(names))


def apply_contracts(contract: dict[str, Any]) -> list[str]:
    """
    用线上抓到的契约覆盖本模块的硬编码基线。返回「改了什么」的说明列表。

    上面那些 *_HEADERS 常量只是**基线**，用于线上不可达时仍能出活。
    一旦拿到线上契约就以线上为准 —— 实测本机快照里 codex UA 已是 0.154.0、
    claude UA 已是 2.1.280、package-version 已是 0.112.1，而目标配置里
    分别还写着 0.146.0 / 2.1.220 / 0.94.0，三项全部过时。

    只覆盖能从源码确定取到值的项；取不到就保留基线并在说明里讲明。
    """
    global CODEX_HEADERS, CLAUDE_HEADERS, GEMINI_API_VERSION
    global CLAUDE_FINGERPRINT_PROFILE, CLAUDE_CLOAK_MODE, COOLDOWN_ACTION, MAX_CREDENTIAL_WEIGHT
    global GLOBAL_YAML_TAGS
    changes: list[str] = []
    # These are active source facts for this contract, not accumulated policy.
    _SOURCE_CLIENT_HEADER_DEFAULTS.clear()
    # 全局配置键清单只对本次契约有效：这次没取到就回到「不核对」，不沿用上一次的。
    tags = contract.get('global_yaml_tags')
    GLOBAL_YAML_TAGS = (frozenset(tags) if isinstance(tags, (list, tuple, set, frozenset)) and tags
                        and all(isinstance(tag, str) for tag in tags) else None)
    if contract.get('schema_compatible') is False:
        raise InjectorError('参数源码不含完整 legacy provider structs，不能用于当前配置架构。')
    for key, target in (('fingerprint_profiles', SUPPORTED_FINGERPRINT_PROFILES),
                        ('cloak_modes', SUPPORTED_CLOAK_MODES), ('rse_actions', SUPPORTED_RSE_ACTIONS),
                        ('proxy_schemes', SUPPORTED_PROXY_SCHEMES)):
        values = contract.get(key)
        if isinstance(values, (list, tuple, set)) and values and all(isinstance(v, str) for v in values):
            target.clear()
            target.update(values)
    limit = contract.get('credential_weight_max')
    if isinstance(limit, int) and not isinstance(limit, bool) and limit > 0:
        MAX_CREDENTIAL_WEIGHT = limit

    def swap(headers: tuple[tuple[str, str], ...], name: str, val: str):
        return tuple((k, val if k == name else v) for k, v in headers)

    # --- codex ---
    ua = contract.get("codex_user_agent")
    if ua:
        cur = dict(CODEX_HEADERS).get("user-agent", "")
        if cur != ua:
            CODEX_HEADERS = swap(CODEX_HEADERS, "user-agent", ua)
            changes.append(f"codex user-agent: {cur} -> {ua}")
        # Repair version even when the User-Agent itself was already current.
        m = re.search(r"codex-tui/([0-9][0-9.]*)", ua)
        if m and dict(CODEX_HEADERS).get("version") != m.group(1):
            old = dict(CODEX_HEADERS).get("version")
            CODEX_HEADERS = swap(CODEX_HEADERS, "version", m.group(1))
            changes.append(f"codex version: {old} -> {m.group(1)}")
    orig = contract.get("codex_originator")
    if orig and dict(CODEX_HEADERS).get("originator") != orig:
        old = dict(CODEX_HEADERS).get("originator")
        CODEX_HEADERS = swap(CODEX_HEADERS, "originator", orig)
        changes.append(f"codex originator: {old} -> {orig}")

    # --- claude 软件画像 ---
    prof = contract.get("claude_device_profile") or {}
    for hdr, key in (
        ("user-agent", "user_agent"),
        ("x-stainless-os", "os"),
        ("x-stainless-arch", "arch"),
        ("x-stainless-runtime-version", "runtime_version"),
        ("x-stainless-package-version", "package_version"),
    ):
        val = prof.get(key)
        if not val:
            continue
        cur = dict(CLAUDE_HEADERS).get(hdr, "")
        if cur != val:
            CLAUDE_HEADERS = swap(CLAUDE_HEADERS, hdr, val)
            changes.append(f"claude {hdr}: {cur} -> {val}")

    # --- claude 传输协商 ---
    # 不从线上覆盖：源码里 accept / accept-encoding 有流式与非流式两套值，
    # 单取一个常量无法判断该用哪套。第三方中转的非流式路径不会自动补这两项，
    # 固定写非流式那套（application/json + 完整压缩集）才是安全选择。

    # --- claude identityHeader 的内置默认值 ---
    # 跳过 accept / accept-encoding：这两项在源码里有流式与非流式两套值
    # （applyTransportNegotiation 里 stream && !isAnthropicBase 分支用
    # text/event-stream + identity，其余用 application/json + 完整压缩集），
    # identityHeader 抓取会把两套值都命中，谁后谁赢，结果来回翻转。
    # 第三方中转的非流式路径不会自动补这两项，所以固定写非流式那套。
    ident = contract.get("claude_identity_defaults") or {}
    if isinstance(ident, dict):
        _SOURCE_CLIENT_HEADER_DEFAULTS[SECTION_CLAUDE] = {
            name.lower(): value for name, value in ident.items()
            if isinstance(name, str) and isinstance(value, str)
        }
    SKIP_IDENT = {"accept", "accept-encoding"}
    for name, val in ident.items():
        low = name.lower()
        if low in SKIP_IDENT or low not in dict(CLAUDE_HEADERS):
            continue
        cur = dict(CLAUDE_HEADERS)[low]
        if cur != val:
            CLAUDE_HEADERS = swap(CLAUDE_HEADERS, low, val)
            changes.append(f"claude {low}: {cur} -> {val}")

    # --- gemini API 版本（只影响 base-url 校验，不写进条目） ---
    gv = contract.get("gemini_api_version")
    if gv:
        GEMINI_API_VERSION = gv

    # --- 枚举值合法性：拿线上的取值集合校验我们写死的那个 ---
    fps = contract.get("fingerprint_profiles") or []
    if fps and CLAUDE_FINGERPRINT_PROFILE not in fps:
        warn(
            f"fingerprint-profile 基线值 {CLAUDE_FINGERPRINT_PROFILE!r} "
            f"不在线上合法集合 {fps} 中，已改用 {fps[0]!r}"
        )
        CLAUDE_FINGERPRINT_PROFILE = fps[0]
        changes.append(f"fingerprint-profile -> {fps[0]}")
    acts = contract.get("rse_actions") or []
    if acts:
        bad_actions = sorted({a for _st, _ms, a in COOLDOWN_RULES if a not in acts})
        if bad_actions:
            raise InjectorError(
                f"冷却 action {bad_actions!r} 不在 CPA 源码支持集合 {acts} 中，停止生成。"
            )

    # --- Cloudflare 关键词交叉校验 ---
    # 我的 403 规则里的 CF 特征词必须仍落在 CPA 的识别范围内，否则说明上游
    # 换了特征、规则已失效。只校验、不自动改写：request-scoped 的匹配区分大小写，
    # 而 CPA 的关键词是小写，直接照抄会匹配不到（见 COOLDOWN_RULES 处的说明）。
    cf_kws = contract.get("cloudflare_keywords") or []
    if cf_kws:
        cf_lower = {k.lower() for k in cf_kws}
        for mine in CF_CROSSCHECK:
            if mine.lower() not in cf_lower:
                warn(
                    f"403 规则里的 Cloudflare 特征词 {mine!r} 已不在 CPA 的"
                    f"isCloudflareChallengeErrorMessage 识别范围内"
                    f"（线上现有: {cf_kws}）。上游可能改了挑战页特征，建议复核。"
                )

    # --- cloak.mode 合法值交叉校验 ---
    cloak_modes = contract.get("cloak_modes") or []
    if cloak_modes and CLAUDE_CLOAK_MODE not in cloak_modes:
        if "auto" not in cloak_modes:
            raise InjectorError(f"CPA 源码不支持 cloak.mode={CLAUDE_CLOAK_MODE!r}，停止生成。")
        old = CLAUDE_CLOAK_MODE
        CLAUDE_CLOAK_MODE = "auto"
        changes.append(f"cloak.mode: {old} -> auto（CPA 支持的默认模式）")

    # --- models 元素与 api-key-entries 子条目的合法字段：以线上 struct 为准 ---
    mdl = contract.get("model_entry_fields") or {}
    model_sections = {"claude": SECTION_CLAUDE, "codex": SECTION_CODEX,
                      "gemini": SECTION_GEMINI, "openai": SECTION_OPENAI}
    for kind, fields in mdl.items():
        section = model_sections.get(kind)
        if section is None or not isinstance(fields, (list, tuple, set)) or not fields:
            continue
        now = {item for item in fields if isinstance(item, str) and item}
        if "name" not in now:
            continue
        if now != MODEL_ENTRY_FIELDS_BY_SECTION.get(section):
            MODEL_ENTRY_FIELDS_BY_SECTION[section] = now
            changes.append(f"{section} models 合法字段按 CPA 源码更新")
    MODEL_ENTRY_FIELDS.clear()
    MODEL_ENTRY_FIELDS.update(set().union(*MODEL_ENTRY_FIELDS_BY_SECTION.values()))
    okef = contract.get("openai_key_entry_fields") or []
    if okef:
        now = {item for item in okef if isinstance(item, str) and item}
        if "api-key" in now and now != OPENAI_KEY_ENTRY_FIELDS:
            changes.append("api-key-entries 合法字段按 CPA 源码更新")
            OPENAI_KEY_ENTRY_FIELDS.clear()
            OPENAI_KEY_ENTRY_FIELDS.update(now)

    # --- 各段合法字段：以线上 struct 为准，防止跨段污染判断过时 ---
    secs = contract.get("section_fields") or {}
    for sec, fields in secs.items():
        if sec in SECTION_FIELDS:
            if not isinstance(fields, (list, tuple, set)):
                continue
            now = {item for item in fields if isinstance(item, str) and item}
            required = "name" if sec == SECTION_OPENAI else "api-key"
            if required not in now:
                warn(f"{sec} 的源码字段解析不完整，保留既有字段基线。")
                continue
            before = SECTION_FIELDS[sec]
            added = now - before
            removed = before - now
            SECTION_FIELDS[sec] = now
            if added:
                changes.append(f"{sec} 新增合法字段: {sorted(added)}")
            if removed:
                changes.append(f"{sec} 移除字段: {sorted(removed)}")

    for sec, types in (contract.get("section_field_types") or {}).items():
        if sec in SECTION_FIELDS and isinstance(types, dict):
            SECTION_FIELD_TYPES[sec] = dict(types)
    structs = contract.get("config_structs") or {}
    for name, fields in structs.items():
        if isinstance(name, str) and isinstance(fields, dict):
            CONFIG_STRUCTS[name] = dict(fields)
    for kind, sec in model_sections.items():
        struct = {"claude": "ClaudeModel", "codex": "CodexModel", "gemini": "GeminiModel",
                  "openai": "OpenAICompatibilityModel"}[kind]
        if struct in CONFIG_STRUCTS:
            MODEL_ENTRY_FIELD_TYPES_BY_SECTION[sec] = dict(CONFIG_STRUCTS[struct])
    for sec, fields in (contract.get("manager_section_fields") or {}).items():
        if sec in SECTION_FIELDS and isinstance(fields, (list, tuple, set)):
            MANAGER_SECTION_FIELDS[sec] = set(fields)

    # --- models.json 的分组名：权威定义在 CPA 的 staticModelsJSON struct ---
    # 分组名不该硬编码：CPA 自己按这些 json tag 反序列化 models.json，
    # 上游增删分组时硬编码的列表会静默取到空集。
    global CODEX_GROUPS, CLAUDE_GROUPS, GEMINI_GROUPS
    groups = set(contract.get("catalog_groups") or [])
    if groups:
        # Codex 分组由 CodexPlans 的字段/JSON 标签动态给出，不能按 codex-*
        # 名称前缀猜测；上游合法改名时仍按解析结果绑定。
        codex_tags = contract.get("codex_plan_groups")
        if isinstance(codex_tags, (list, tuple, set, frozenset)):
            want_codex = tuple(sorted({g for g in codex_tags
                                       if isinstance(g, str) and g in groups}))
        else:
            want_codex = ()
        want_claude = tuple(sorted(g for g in groups if g in ("claude", "antigravity")))
        want_gemini = tuple(
            sorted(g for g in groups if g in ("gemini", "vertex", "aistudio",
                                              "gemini-cli", "antigravity"))
        )
        if want_codex and want_codex != CODEX_GROUPS:
            changes.append(f"codex 分组: {CODEX_GROUPS} -> {want_codex}")
            CODEX_GROUPS = want_codex
        if want_claude and want_claude != CLAUDE_GROUPS:
            changes.append(f"claude 分组: {CLAUDE_GROUPS} -> {want_claude}")
            CLAUDE_GROUPS = want_claude
        if want_gemini and want_gemini != GEMINI_GROUPS:
            changes.append(f"gemini 分组: {GEMINI_GROUPS} -> {want_gemini}")
            GEMINI_GROUPS = want_gemini
        # 线上出现而我们完全没用到的新分组，提个醒但不擅自启用。
        # 注意 kimi / xai 虽不在两段的分组元组里，但 openai 段的混合选型
        # （select_openai_models）会用它们，所以不算未使用。
        used = (
            set(CODEX_GROUPS) | set(CLAUDE_GROUPS) | set(GEMINI_GROUPS)
            | {"kimi", "xai"}
        )
        unused = sorted(groups - used)
        if unused:
            warn(
                f"CPA 定义了但本工具未使用的模型分组: {unused}。"
                "若需纳入，请改源码的 XXX_GROUPS 或在 accounts.txt 里用对应类型。"
            )

    SECTION_HEADERS.update({SECTION_CODEX: CODEX_HEADERS, SECTION_CLAUDE: CLAUDE_HEADERS,
                            SECTION_GEMINI: GEMINI_HEADERS, SECTION_OPENAI: OPENAI_HEADERS})
    return changes


GEMINI_API_VERSION = "v1beta"


# ---------------------------------------------------------------------------
# 既有条目的参数校正
# ---------------------------------------------------------------------------

# 工具负责管理的字段：发现与权威值不一致时就地更新替换。
MANAGED_FIELDS = (
    "base-url", "priority", "headers", "fingerprint-profile", "cloak",
    "request-scoped-errors", "models", "connection-pool",
    "native-responses", "native-messages", "native-gemini", "native-openai-chat",
)
# 工具不动的字段：这些值工具不知道更优解（站点级实测或运维意图），原样保留。
PRESERVED_FIELDS = (
    "weight", "prefix", "proxy-url", "excluded-models", "disable-cooling",
    "rebuild-mid-system-message", "native-tool-search", "experimental-cch-signing",
    "websockets", "alpha-search", "disable-codex-cloaking", "request-retry",
)
# 形如 {uuid1} 的花括号占位符：两个项目都不支持该语法（正确语法是 $ 前缀），
# 这种头会被当字面量原样发出并覆盖内置值，属于必须清除的错误配置。
BRACE_PLACEHOLDER_RE = re.compile(r"^\{[^{}]*\}$")


@dataclass
class EntryUpdate:
    """一条既有条目需要就地更新。"""
    section: str
    api_key: str
    host: str
    reasons: list[str]
    new_body: list[str]        # 重建后的条目正文（不含前导注释）
    orig_start: int = -1       # 原 api-key 行的 0-based 行号（供自检提取受管行）
    orig_end: int = -1         # 原条目内容末行（含），用于计算被替换的行集合
    base_url: str | None = None


_BLOCK_SCALAR_HEADER_RE = re.compile(r"[|>][+-]?\d?[+-]?\s*(?:#.*)?$")


def _block_scalar_rows(lines: list[str], start: int, end: int) -> set[int]:
    """lines[start:end] 里属于 YAML 块标量（`|`、`>`）正文的行号。

    块标量的正文是字符串内容：里面的空行、以 # 开头的行都不是排版，更不是注释。
    正文之后的空行不算在内（它们不影响取值，照旧由调用方按排版处理）。
    没有块标量时不做 YAML 扫描，直接返回空集。
    """
    if not any(_BLOCK_SCALAR_HEADER_RE.search(line) for line in lines[start:end]):
        return set()
    import yaml
    try:
        tokens = list(yaml.scan("\n".join(lines[start:end]) + "\n"))
    except yaml.YAMLError:
        return set()
    rows: set[int] = set()
    for token in tokens:
        if isinstance(token, yaml.tokens.ScalarToken) and token.style in ("|", ">"):
            first, last = start + token.start_mark.line + 1, start + token.end_mark.line - 1
            while last >= first and not lines[last].strip():
                last -= 1
            rows.update(range(first, last + 1))
    return rows


def _parse_entry_blocks(
    lines: list[str], start: int, end: int
) -> tuple[list[str], list[tuple[str | None, list[str]]]]:
    """
    把一个条目切成 (前导注释, 块列表)。

    块 = 一个 4 空格缩进字段行 + 它的全部续行（更深缩进，含夹在其中的注释与空行）。
    api-key 行也是块（字段名 "api-key"）。

    字段级注释（缩进不超过 4 格、后面紧跟下一个字段）是**下一个字段的前导注释**：
    它们作为无名块 (None, [...]) 排在那个字段前面，不并进前一个字段的块。并进前一个
    字段的话，那个字段一被重新渲染，这些注释就跟着消失（独立审查用合成数据复现：
    站点声明的字段行下面写一行注释，之后每次运行都自检失败；解除压制时挪到
    weight 上一行的停用原因被删掉）。调用方按块序写回或随字段搬动，一行都不丢。
    """
    lead: list[str] = []
    blocks: list[tuple[str | None, list[str]]] = []
    i = start
    # 前导注释（entry 上方已由上层的 span 逻辑处理，这里只处理 entry 内部起始处）
    cur_name: str | None = None
    cur_lines: list[str] = []
    pending_comments: list[str] = []

    def flush():
        nonlocal cur_name, cur_lines, pending_comments
        if cur_name is not None or cur_lines:
            blocks.append((cur_name, cur_lines))
        cur_name, cur_lines = None, []

    def flush_pending():
        nonlocal pending_comments
        if pending_comments:
            blocks.append((None, pending_comments))
            pending_comments = []

    def is_field_start(text: str) -> bool:
        return bool(ENTRY_RE.match(text)
                    or (FIELD_RE.match(text) and not text.startswith(IND_SUB)))

    def block_continues(after: int) -> bool:
        """空行或注释之后，下一条有效行是否仍是当前字段的嵌套内容。"""
        for j in range(after, end):
            text = lines[j]
            stripped = text.strip()
            if not stripped or stripped.startswith("#"):
                continue
            return text.startswith(IND) and not is_field_start(text)
        return False

    # 块标量正文里的空行和 # 开头的行是字段的值，不是排版或注释：把它们当注释切出去，
    # 值就变了（少一个空行、少一行内容），条目重建后与源配置对不上。
    scalar_rows = _block_scalar_rows(lines, start, end)

    while i < end:
        l = lines[i]
        s = l.strip()
        if i in scalar_rows and cur_name is not None:
            cur_lines.append(l)
            i += 1
            continue
        if not s:
            # 空行夹在某个字段的嵌套内容中间时，它属于该字段，留在块里。
            # 否则后面的续行会变成无主块，在条目重建时被整段丢掉 —— 自定义请求头、
            # 手工分组的模型条目都会这样消失（\r\r\n 换行的文件每行之间都有空行，实测）。
            if cur_name is not None and cur_name != "api-key" and block_continues(i + 1):
                cur_lines.append(l)
                i += 1
                continue
            flush()
            flush_pending()
            i += 1
            continue
        if s.startswith("#"):
            if cur_name is None:
                pending_comments.append(l)
            elif l.startswith(IND_SUB) or (cur_name != "api-key" and block_continues(i + 1)):
                # 缩进更深的注释，或夹在嵌套内容中间的注释：属于当前字段。
                cur_lines.append(l)
            else:
                # 字段级注释，后面是下一个字段（或条目结束）：归下一个字段。
                flush()
                pending_comments.append(l)
            i += 1
            continue
        # api-key 行是 '  - api-key: ...'（2 空格 + 短横线），FIELD_RE 认不出，
        # 必须单独识别 —— 否则整个条目解析不到 api-key，更新判定永远返回 None。
        if ENTRY_RE.match(l):
            flush()
            flush_pending()
            cur_name = "api-key"
            cur_lines = [l]
            i += 1
            continue
        m = FIELD_RE.match(l)
        if m and not l.startswith("      "):
            # 新的 4 空格字段行。它前面攒下的注释是它的前导注释，先作为无名块落下
            # （此前这里把注释并进一个随即被覆盖的列表，等于直接丢掉）。
            flush()
            flush_pending()
            cur_name = m.group(1)
            cur_lines = [l]
        else:
            # 续行（6+ 空格）
            if cur_name is None:
                # 裸续行，归入上一块或作为独立块保底
                flush_pending()
                blocks.append((None, [l]))
            else:
                cur_lines.append(l)
        i += 1
    flush()
    flush_pending()
    return lead, blocks


def _headers_of_block(block_lines: list[str]) -> tuple[list[tuple[str, str]], dict[str, str]]:
    """从 headers 块里取出 [(原始行, 头名小写)] 与 {头名小写: 值}。"""
    ordered: list[tuple[str, str]] = []
    values: dict[str, str] = {}
    for l in block_lines[1:]:
        m = re.match(r"^      ([A-Za-z0-9-]+):\s*(.*)$", l)
        if not m:
            continue
        name = m.group(1).lower()
        val = unquote(m.group(2))
        ordered.append((l, name))
        values[name] = val
    return ordered, values


def _rse_of_block(block_lines: list[str]) -> list[tuple[int, str, set[str]]]:
    """把 request-scoped-errors 块解析成 [(status, action, {matches})]，用于语义比对。"""
    out: list[tuple[int, str, set[str]]] = []
    cur_status: int | None = None
    cur_action = ""
    cur_match: set[str] = set()
    for l in block_lines[1:]:
        ms = re.match(r"^      - status:\s*(\d+)", l)
        if ms:
            if cur_status is not None:
                out.append((cur_status, cur_action, cur_match))
            cur_status, cur_action, cur_match = int(ms.group(1)), "", set()
            continue
        ma = re.match(r"^\s+action:\s*(.*)$", l)
        if ma:
            cur_action = unquote(ma.group(1))
            continue
        mm = re.match(r"^\s+- (.*)$", l)
        if mm and cur_status is not None:
            cur_match.add(unquote(mm.group(1)))
    if cur_status is not None:
        out.append((cur_status, cur_action, cur_match))
    return out


def _rse_of_value(value: Any) -> list[tuple[int, str, set[str]]]:
    """解析后的 request-scoped-errors 值 -> [(status, action, {matches})]，形状与 _rse_of_block 相同。

    _rse_of_block 按行读，只认块式写法；写成一行（对账阶段落字段时就是这样写的）、流式
    写法、别的缩进它都读不出来。这里按取值读，写法不同、取值相同的规则读出来一样。
    形状不对的项（不是映射、状态码不是整数）不计入：读不懂的规则不能算作已经有了。
    """
    out: list[tuple[int, str, set[str]]] = []
    for rule in value if isinstance(value, list) else ():
        if not isinstance(rule, dict) or type(rule.get("status")) is not int:
            continue
        action, matches = rule.get("action"), rule.get("match")
        out.append((rule["status"], action if isinstance(action, str) else "",
                    {item for item in matches if isinstance(item, str)} if isinstance(matches, list) else set()))
    return out


def _rule_subsumed_by_authoritative(rule: Any) -> bool:
    """这条冷却规则是否已被某条权威规则完全覆盖（可以不保留）。

    覆盖 = 只含 status / match / action 三个字段，状态码与动作都相同，且关键词是权威规则
    关键词的子集。本工具早先版本生成的规则就是这种形态。操作者自己写的规则（别的状态码、
    别的动作、多出来的关键词、带其它字段）一律不算覆盖，必须保留。
    """
    if not isinstance(rule, dict) or set(rule) - {"status", "match", "action"}:
        return False
    matches = rule.get("match")
    if not isinstance(matches, list) or not all(isinstance(item, str) for item in matches):
        return False
    for status, keywords, action in COOLDOWN_RULES:
        if rule.get("status") == status and (rule.get("action") or "") == action and set(matches) <= set(keywords):
            return True
    return False


def _rse_covers(existing: list[tuple[int, str, set[str]]],
                canonical: list[tuple[int, str, set[str]]]) -> bool:
    """既有规则是否已完整覆盖权威规则（同 status、同 action、match 集合为超集）。"""
    for st, act, ms in canonical:
        hit = [e for e in existing if e[0] == st]
        if not hit:
            return False
        if not any(e[1] == act and ms <= e[2] for e in hit):
            return False
    return True


def _canonical_managed_blocks(
    section: str, host: str, priority: int, models: Iterable[Any]
) -> dict[str, list[str]]:
    """生成权威的受管字段块（渲染成行），键为字段名。"""
    blocks: dict[str, list[str]] = {}
    headers = SECTION_HEADERS[section]
    hb = [f"{IND}headers:"]
    for k, v in headers:
        hb.append(f"{IND_SUB}{k}: {yaml_dq(v)}")
    blocks["headers"] = hb
    if section == SECTION_CLAUDE:
        blocks["fingerprint-profile"] = [f"{IND}fingerprint-profile: {CLAUDE_FINGERPRINT_PROFILE}"]
        blocks["cloak"] = [f"{IND}cloak:", f"{IND_SUB}mode: {CLAUDE_CLOAK_MODE}"]
    blocks["request-scoped-errors"] = render_cooldown_rules()
    blocks["models"] = render_models(models)
    return blocks


def protected_placeholder(entry, props):
    """Recognize an existing wildcard placeholder that must remain inert."""
    models = entry.get("models") or []
    exclusions = entry.get("excluded-models") or ()
    return ("*" in exclusions and "*" in (props.get("excluded-models", exclusions) or ())
            and bool(models) and all(isinstance(item, dict) and item.get("name") == DISABLED_MODEL_NAME
                                     for item in models))


def compute_entry_update(
    section: str,
    host: str,
    entry_blocks: list[tuple[str | None, list[str]]],
    priority: int,
    models: Iterable[Any],
    props: dict[str, Any] | None = None,
    *, reactivate: bool = True,
    reactivate_exclusions: bool = False,
    freeze_models: bool = False,
) -> tuple[list[str], list[str]] | None:
    """Update managed fields and the exact current model set; preserve unrelated properties.

    freeze_models=True（保护模式下本次未勾选的站点）：只校正参数，models 块逐字节
    保留 —— 不补、不删、不改写法，也不因模型差异触发重建。
    """
    models = [] if freeze_models else list(models)
    canonical = _canonical_managed_blocks(section, host, priority, models)
    reasons: list[str] = []

    # 索引既有块
    by_name: dict[str, list[str]] = {}
    preserved_blocks: list[tuple[str, list[str]]] = []
    api_key_line: str | None = None
    api_key_notes: list[str] = []
    # 字段的前导注释（解析器把它们作为无名块排在该字段前面）跟着字段走：字段在重建后
    # 挪到哪，注释就写在它前面。键是块对象的 id —— 同名字段出现两次时各带各的。
    lead_for: dict[int, list[str]] = {}
    pending_lead: list[str] = []
    for name, blk in entry_blocks:
        if name is None:
            # 只有注释行随字段走；解析不到归属的裸续行本来就不是合法内容，照旧不带。
            pending_lead.extend(line for line in blk if line.lstrip().startswith("#"))
            continue
        if name == "api-key" and api_key_line is None:
            api_key_line = blk[0]
            api_key_notes = pending_lead + [line for line in blk[1:] if line.lstrip().startswith("#")]
            pending_lead = []
            continue
        if pending_lead:
            lead_for[id(blk)] = pending_lead
            pending_lead = []
        if name in MANAGED_FIELDS:
            if name in by_name and id(by_name[name]) in lead_for:
                # 同名受管字段写了两次：后一个生效，前一个的前导注释并给它。
                lead_for[id(blk)] = lead_for.pop(id(by_name[name])) + lead_for.get(id(blk), [])
            by_name[name] = blk
        else:
            preserved_blocks.append((name, blk))
    if api_key_line is None:
        return None
    trailing_notes = pending_lead

    def lead_of(blk: list[str] | None) -> list[str]:
        return lead_for.pop(id(blk), []) if blk is not None else []

    import yaml as _props_yaml
    try:
        current = _props_yaml.safe_load("\n".join(line for _name, block in entry_blocks for line in block))[0]
    except _props_yaml.YAMLError as exc:
        # 条目引用了条目外定义的 YAML 锚点（headers: *shared）时，单独解析这一段会失败。
        raise InjectorError(
            f"{section} 的 {host} 条目不能单独解析（{type(exc).__name__}）。"
            "常见原因是条目里用了 YAML 锚点引用（&名字 / *名字）。本工具按条目改写，"
            "无法保证引用关系不被破坏；请先把引用展开成实际内容再生成。") from None
    if not isinstance(current, dict):
        raise InjectorError(f"{section} 的 {host} 条目不是一个映射，无法更新")
    props = _generation_props(section, props, current, default_owners=_native_default_owners(entry_blocks, current))
    # A representative's model list cannot unlock a protected placeholder.
    # Keeping this block also preserves explicit metadata and operator notes
    # that would be lost if we rendered real models and pruned them later.
    if not reactivate_exclusions and protected_placeholder(current, props):
        freeze_models = True
        models = []
        reactivate = False
    if "native-header-defaults" in props:
        wanted_markers = set(getattr(props["native-header-defaults"], "automatic", {}).items())
        if _native_marker_pairs(entry_blocks) != wanted_markers:
            reasons.append("native-header-defaults: 自动来源标记已更新")
    if props:
        for name, value in props.items():
            have = current.get(name)
            differs = (_header_values(have or {}) != _header_values(value)
                       if name == "headers" else name not in current or have != value)
            if name != "priority" and differs:
                reasons.append(f"{name}: 与站点声明不一致")
    if reactivate_exclusions and isinstance(current.get("excluded-models"), list) and "*" in current["excluded-models"]:
        reasons.append("excluded-models: 本轮检测有有效模型，移除整条停用通配符")

    # --- base-url ---
    cur_bu = None
    if "base-url" in by_name:
        m = FIELD_RE.match(by_name["base-url"][0])
        if m:
            cur_bu = unquote(m.group(2))
    want_bu = normalize_base_url(cur_bu, section) if cur_bu else None
    if cur_bu and want_bu and cur_bu != want_bu:
        reasons.append(f"base-url: {cur_bu} -> {want_bu}")

    # --- priority ---
    cur_pr = None
    if "priority" in by_name:
        m = FIELD_RE.match(by_name["priority"][0])
        if m:
            try:
                cur_pr = int(strip_inline_comment(m.group(2)))
            except ValueError:
                cur_pr = None
    if cur_pr != priority:
        reasons.append(f"priority: {cur_pr} -> {priority}")

    # --- headers ---
    drop_headers: list[str] = []
    drop_sid_headers: list[str] = []
    add_headers: list[str] = []
    fix_headers: list[str] = []
    extra_header_lines: list[str] = []
    canon_headers = _header_values((props or {}).get("headers", dict(SECTION_HEADERS[section])))
    values: dict[str, str] = {}
    if "headers" in by_name:
        # 既有请求头以 YAML 解析结果为准。按行正则只认「6 空格缩进 + 简单头名 + 单行值」，
        # 头名带下划线或点号、键加了引号、子项缩进不同、流式写法、折叠的多行值都会被它漏掉，
        # 条目一重建这些自定义头就静默丢失（独立审查用合成数据复现）。能逐行对上的头沿用
        # 原始行（保留写法与行尾备注），对不上的按解析出的值重新渲染 —— 一个都不丢。
        ordered, _line_values = _headers_of_block(by_name["headers"])
        raw_by_name: dict[str, str] = {}
        for raw, name in ordered:
            raw_by_name.setdefault(name, raw)
        parsed_headers = current.get("headers")
        for key, value in (parsed_headers.items() if isinstance(parsed_headers, dict) else ()):
            name = str(key).lower()
            val = value if isinstance(value, str) else ("" if value is None else str(value))
            values[name] = val
            if name in canon_headers:
                if val != canon_headers[name]:
                    fix_headers.append(name)
                continue
            if BRACE_PLACEHOLDER_RE.match(val.strip()):
                drop_headers.append(name)
                continue
            # 写死值的 x-claude-code-session-id 与花括号占位符同害：自定义头
            # 无条件覆盖内置值，而 CPA 本会优先转发调用方的真实会话 ID
            # （claude_executor_request.go:1369-1377）。写死等于把所有对话
            # 压成同一身份。项目认可的动态写法是 $ 前缀，含 $ 的保留。
            if name == "x-claude-code-session-id" and "$" not in val:
                drop_sid_headers.append(name)
                continue
            raw = raw_by_name.get(name)
            reusable = False
            if raw is not None:
                try:
                    reusable = _props_yaml.safe_load(raw.strip()) == {key: value}
                except _props_yaml.YAMLError:
                    reusable = False
            if reusable:
                extra_header_lines.append(raw)
            else:
                dumped = _props_yaml.safe_dump({key: value}, allow_unicode=True, sort_keys=False,
                                               default_flow_style=False, width=100000)
                extra_header_lines.extend(IND_SUB + line for line in dumped.splitlines())
    else:
        add_headers = list(canon_headers)
    for name in canon_headers:
        if "headers" in by_name and name not in values:
            add_headers.append(name)
    if add_headers or fix_headers or drop_headers or drop_sid_headers:
        bits = []
        if add_headers:
            bits.append(f"补 {len(add_headers)} 个")
        if fix_headers:
            bits.append(f"改值 {len(fix_headers)} 个({','.join(fix_headers[:3])}{'…' if len(fix_headers) > 3 else ''})")
        if drop_headers:
            bits.append(f"清除 {','.join(drop_headers)}（花括号占位符无效）")
        if drop_sid_headers:
            bits.append("清除 x-claude-code-session-id（写死值会覆盖真实会话 ID）")
        reasons.append("headers: " + "；".join(bits))

    # --- fingerprint-profile / cloak（claude）---
    if section == SECTION_CLAUDE:
        cur_fp = None
        if "fingerprint-profile" in by_name:
            m = FIELD_RE.match(by_name["fingerprint-profile"][0])
            if m:
                cur_fp = unquote(m.group(2))
        if "fingerprint-profile" not in (props or {}) and cur_fp != CLAUDE_FINGERPRINT_PROFILE:
            reasons.append(f"fingerprint-profile: {cur_fp} -> {CLAUDE_FINGERPRINT_PROFILE}")
        cur_cloak = None
        # 现值以整条解析结果为准。按行找 `mode:` 只认块式写法：行内写法
        # （cloak: {mode: ..., strict-mode: true}）找不到，会把已经正确的值报成 None 并触发重建。
        cloak_value = current.get("cloak")
        if isinstance(cloak_value, dict):
            cur_cloak = cloak_value.get("mode")
        if "cloak" not in (props or {}) and cur_cloak != CLAUDE_CLOAK_MODE:
            reasons.append(f"cloak.mode: {cur_cloak} -> {CLAUDE_CLOAK_MODE}")

    # --- request-scoped-errors（语义比对，避免引号风格差异造成误报）---
    if "request-scoped-errors" in (props or {}):
        pass  # Exact explicit rules were compared above and applied below.
    elif "request-scoped-errors" in by_name:
        cur_rse = _rse_of_block(by_name["request-scoped-errors"])
        canon_rse: list[tuple[int, str, set[str]]] = []
        for st, matches, action in COOLDOWN_RULES:
            canon_rse.append((st, action, set(matches)))
        if not _rse_covers(cur_rse, canon_rse):
            # 按行读不全不等于规则不全：一行写法、流式写法按行读是空的。再按整条解析出来的
            # 取值核对一遍，取值齐全就不算不一致。否则对账阶段写成一行的规则（条目带跨条目
            # 引用时由它落字段）下一次运行会被报成「缺 status …」，条目被整条重建 ——
            # 对自己的产物再跑一遍字节就变了，日志里的「参数不符」也不属实。
            cur_rse = _rse_of_value(current.get("request-scoped-errors"))
        if not _rse_covers(cur_rse, canon_rse):
            missing = []
            for st, act, ms in canon_rse:
                hit = [e for e in cur_rse if e[0] == st]
                if not (hit and any(e[1] == act and ms <= e[2] for e in hit)):
                    missing.append(str(st))
            reasons.append(
                "request-scoped-errors: 与最新规则不一致"
                + (f"（缺 status {','.join(missing)} 的完整匹配）" if missing else "")
            )
    else:
        reasons.append("request-scoped-errors: 缺失，补上")

    # --- models ---
    if freeze_models:
        # 冻结：既有 models 块原样带过去；没有就不新增。下面的模型比对全部按
        # 「期望 = 现状 = 空集」走空，不会产生任何 models 相关的更新原因。
        if "models" in by_name:
            canonical["models"] = list(by_name["models"])
        else:
            canonical.pop("models", None)
    if "models" in by_name and not freeze_models:
        try:
            import yaml as _model_yaml
            old_model_doc = _model_yaml.safe_load("\n".join(by_name["models"])) or {}
            models = merge_existing_model_specs(section, host, models, old_model_doc.get("models") or [])
            # The final registration list is authoritative: collapse duplicate
            # (model_key, alias) pairs left by an older source block.
            _unique = []
            _seen = set()
            for _model in models:
                _name = getattr(_model, "name", None) or (str(_model) if not hasattr(_model, "name") else "")
                _alias = str(getattr(_model, "alias", "") or "")
                _k = (model_key(str(_name)), _alias)
                if _k in _seen:
                    continue
                _seen.add(_k)
                _unique.append(_model)
            models = _unique
            canonical["models"] = render_models(models)
        except (ValueError, TypeError, AttributeError, _model_yaml.YAMLError):
            pass
    want_names = spec_names(models)
    cur_models: list[str] = []
    # 每条注册 = (模型名, 别名)。同一个模型名可以合法地注册两次：裸名一条、
    # 站点别名一条（见 apply_special_site_aliases），判重复时必须连别名一起看。
    cur_registrations: list[list[str]] = []
    if "models" in by_name and not freeze_models:
        for l in by_name["models"]:
            mm = re.match(r"^      - name:\s*(.*)$", l)
            if mm:
                cur_models.append(unquote(mm.group(1)))
                cur_registrations.append([unquote(mm.group(1)), ""])
                continue
            am = re.match(r"^        alias:\s*(.*)$", l)
            if am and cur_registrations:
                cur_registrations[-1][1] = unquote(strip_inline_comment(am.group(1)))
    policy = models_policy(host, section)
    # 比对按判等键：配置里是 claude-fable-5.1、权威值是 claude-fable-5-1 时，
    # 按字面比会判成「缺一个、多一个」，每次运行都要改一遍（破坏幂等），
    # 而且会把同一型号写成两条。
    cur_keys = {model_key(m) for m in cur_models}
    want_keys = {model_key(m) for m in want_names}
    if cur_keys != want_keys:
        missing = [m for m in want_names if model_key(m) not in cur_keys]
        extra = [m for m in cur_models if model_key(m) not in want_keys]
        bits = []
        if missing:
            bits.append(f"补 {len(missing)} 个")
        if extra:
            bits.append(f"移除 {len(extra)} 个过时或不符合策略的型号")
        reasons.append("models: " + "；".join(bits))

    # 不论哪种 policy，既有清单里的**等效重复**与**非规范写法**都要收敛。
    # 「只补缺失」管不到它们：claude-fable-5.1 既不缺（判等后 5-1 已在）、
    # 也不该被当作"站方不提供"而移除，于是原样留着 —— 同一型号占两个槽，
    # CPA 侧会把它们当两个模型各自计费与路由。
    # 用户口径（2026-10-15）：「5-1 和 5.1 等效」，且判等后一律写目录里的官方名。
    dup_pairs: list[tuple[str, str]] = []
    # 判重复按（判等键, 别名）：裸名 + 站点别名是两条不同的注册，不是重复。
    # 只按模型名判时，三个特殊站的每个条目每次运行都被报成「合并 N 组等效重复」
    # 并整条重建，重建又会改变字段顺序 —— 对自己的产物再跑一遍字节不一致（实测）。
    seen_key: dict[tuple[str, str], str] = {}
    for m, alias in cur_registrations:
        k = (model_key(m), alias)
        if k in seen_key:
            dup_pairs.append((seen_key[k], m))
        else:
            seen_key[k] = m
    # 已经和期望清单逐字相同的名字不算「非规范写法」：站点声明里写的是站方真实的
    # 模型 ID（如 claude-haiku-4-5），重建时照样写这个名字。把它报成「统一为目录写法」
    # 只会让每次运行都多出一条什么也不改的更新。
    wanted_literal = set(want_names)
    off_canon = [m for m in cur_models
                 if canonical_model_name(m) != m and m not in wanted_literal]
    if dup_pairs:
        reasons.append(
            "models: 合并 %d 组等效重复（%s）"
            % (len(dup_pairs),
               "；".join(f"{a} / {b}" for a, b in dup_pairs[:3])
               + ("…" if len(dup_pairs) > 3 else ""))
        )
    if off_canon:
        # 排掉已经被上面的重复项覆盖到的，避免同一处报两遍
        dup_names = {b for _a, b in dup_pairs}
        rest = [m for m in off_canon if m not in dup_names]
        if rest:
            reasons.append(
                "models: 统一为目录写法 %d 个（%s）"
                % (len(rest),
                   "，".join(f"{m}->{canonical_model_name(m)}" for m in rest[:3])
                   + ("…" if len(rest) > 3 else ""))
            )
    # 声明的模型带附加字段时，还要比对字段本身（名字对但字段旧 = 仍要更新）。
    # 按解析后的内容比，不按原文比：块里夹一行注释、引号写法不同都不算“字段不一致”，
    # 否则这样的条目每次运行都被报一次更新。
    if "models" in by_name and any(
        isinstance(m, ModelSpec) and _spec_has_extra_fields(m) for m in models
    ):
        cur_block = "\n".join(by_name["models"])
        want_block = "\n".join(render_models(models))
        try:
            same_models = _props_yaml.safe_load(cur_block) == _props_yaml.safe_load(want_block)
        except _props_yaml.YAMLError:
            same_models = cur_block == want_block
        if not same_models and not any(
            r.startswith("models:") for r in reasons
        ):
            reasons.append("models: 字段与站点声明不一致")

    if not reasons:
        return None

    # 重建模型块时要带上**既有的额外型号**（站方自造的那些），
    # 否则 append / 未声明段会把它们丢掉 —— 那不是本工具该做的事。
    # 顺序：权威清单在前（保留分档顺序），既有额外项按原序接在后面。
    # 全程按判等键去重、统一成规范写法。
    canon_names = dedupe_models(list(want_names))
    if canon_names != list(want_names):
        models = model_specs_for(host, section, canon_names)
        canonical["models"] = render_models(models)

    # 冷却规则：权威规则在前，既有条目里操作者自己加的规则原样接在后面。只写权威规则
    # 会把这些规则删掉。被权威规则完全覆盖的旧规则（本工具早先版本生成的、关键词更少的
    # 同状态码同动作规则）不保留，免得每升一次版本就多留一份。
    if "request-scoped-errors" not in (props or {}):
        existing_rules = current.get("request-scoped-errors")
        if isinstance(existing_rules, list):
            merged_rules = cooldown_rules_value()
            authoritative = len(merged_rules)
            for rule in existing_rules:
                if rule not in merged_rules and not _rule_subsumed_by_authoritative(rule):
                    merged_rules.append(rule)
            if len(merged_rules) > authoritative:
                canonical["request-scoped-errors"] = render_cooldown_rules() + _render_yaml_field(
                    "request-scoped-errors", merged_rules[authoritative:], IND)[1:]

    # ---- 重建正文：api-key，然后受管字段按权威顺序，然后保留字段原序 ----
    # 每个字段前面先写它的前导注释；重新渲染的字段把旧块里的行尾备注带过去。
    new_body: list[str] = [api_key_line, *api_key_notes]
    order = ["base-url", "priority", "headers", "fingerprint-profile", "cloak",
             "request-scoped-errors", "models"]
    for name in order:
        if name not in canonical and name not in ("base-url", "priority"):
            continue
        old_block = by_name.get(name)
        if name == "base-url":
            if want_bu:
                new_body.extend(lead_of(old_block))
                new_body.extend(_carry_inline_notes(old_block or [], [f"{IND}base-url: {yaml_dq(want_bu)}"]))
            elif old_block is not None:
                new_body.extend(lead_of(old_block))
                new_body.extend(old_block)
            continue
        new_body.extend(lead_of(old_block))
        if name == "priority":
            tail = ""
            if "priority" in by_name:
                raw = by_name["priority"][0]
                q = raw.find("#")
                if q >= 0:
                    tail = " " + raw[q:].strip()
            new_body.append(f"{IND}priority: {priority}{tail}")
            continue
        if name == "headers":
            hb = [f"{IND}headers:"]
            for k, v in canon_headers.items():
                hb.append(f"{IND_SUB}{k}: {yaml_dq(v)}")
            hb.extend(extra_header_lines)
            new_body.extend(_preserve_header_notes(by_name.get("headers", []), hb))
            continue
        if name == "cloak" and "cloak" in by_name:
            # The source default owns mode; other supported user settings
            # (strict-mode, sensitive-words, cache-user-id) are independent.
            old_cloak = by_name[name]
            children = [line for line in old_cloak[1:] if line.strip() and not line.lstrip().startswith("#")]
            block_style = (_split_header_comment(old_cloak[0])[0].strip() == "cloak:" and (
                not children
                or min(len(line) - len(line.lstrip(" ")) for line in children) == len(IND_SUB)))
            if not block_style:
                # 行内写法、子项缩进不是 6 空格：按行拼接会丢掉 mode 以外的设置（行内写法
                # 根本没有“其余行”），或者把两种缩进混在一起写出非法 YAML。改为以解析结果
                # 为准：只把 mode 换成权威值，其余键原样带上，整块按本工具的缩进重新渲染。
                existing_cloak = current.get("cloak")
                if isinstance(existing_cloak, dict) and existing_cloak.get("mode") == CLAUDE_CLOAK_MODE:
                    new_body.extend(old_cloak)       # 已经正确：写法不动
                elif isinstance(existing_cloak, dict):
                    merged_cloak = {"mode": CLAUDE_CLOAK_MODE,
                                    **{key: value for key, value in existing_cloak.items() if key != "mode"}}
                    new_body.extend(_carry_block_notes(old_cloak, _render_yaml_field("cloak", merged_cloak, IND)))
                else:
                    new_body.extend(_carry_block_notes(old_cloak, canonical[name]))
                continue
            mode_lines = [line for line in by_name[name][1:] if re.match(r"^\s+mode:\s*", line)]
            new_body.extend(_carry_inline_notes([by_name[name][0], *mode_lines], canonical[name]))
            new_body.extend(line for line in by_name[name][1:]
                            if not re.match(r"^\s+mode:\s*", line))
            continue
        if old_block is not None and canonical[name] is not old_block and canonical[name] != old_block:
            new_body.extend(_carry_inline_notes(old_block, canonical[name]))
        else:
            new_body.extend(canonical[name])

    # connection-pool 属于受管字段表（自检不把它当「被搬动的字段」），但它没有权威值：
    # 站点声明没有指定时，既有的块原样带过去。此前它既不在上面的重建顺序里、也不在
    # 保留字段里，条目一重建就丢。
    # 站点声明指定了它时也先把旧块连同上方的注释带过去，再由末尾的 _apply_props_to_blocks
    # 处理：现值等于声明值就原样保留，值变了改值并保留备注 —— 与其它声明字段同一条路径。
    # 不带旧块的话，声明值会被当成全新的块追加到条目末尾，行尾备注全丢、上方的注释与字段分离。
    if "connection-pool" in by_name:
        new_body.extend(lead_of(by_name["connection-pool"]))
        new_body.extend(by_name["connection-pool"])

    for name, blk in preserved_blocks:
        new_body.extend(lead_of(blk))
        # 声明里显式指定的属性：用它替换既有值，不再原样保留。
        # 这让「改属性」这件事与「改模型」走同一条路径，不新增特殊分支。
        # 放在解除压制之前判断：站点声明明确写了 weight（包括 0）时，以声明为准。
        if props and name in props:
            rendered = _render_prop_lines(name, props[name])
            new_body.extend(_preserve_header_notes(blk, rendered) if name == "native-header-defaults"
                            else _carry_inline_notes(blk, rendered))
            continue
        if name == "excluded-models" and reactivate_exclusions:
            exclusions = current.get(name)
            if isinstance(exclusions, list) and "*" in exclusions:
                remaining = [value for value in exclusions if value != "*"]
                new_body.extend(_carry_block_notes(blk, _render_prop_lines(name, remaining)))
                continue
        if name == "weight" and reactivate:
            # 解除压制：weight<=0 就地改成 1（把「权重」显式写出来，与缺失时补 1 的口径一致）。
            # 行尾备注挪到上一行保留。此前这里直接丢掉整行，自检随后报「保留字段 weight 被改动」。
            m = FIELD_RE.match(blk[0])
            if m:
                try:
                    suppressed = int(strip_inline_comment(m.group(2))) <= 0
                except ValueError:
                    suppressed = False
                if suppressed:
                    # blk[0] 是字段行；其后是跟在它后面的备注行，原样带过去。
                    note = _inline_note(blk[0])[1:].strip()
                    if note:
                        new_body.append(f"{IND}# {note}")
                    new_body.append(f"{IND}weight: 1")
                    new_body.extend(blk[1:])
                    continue
        new_body.extend(blk)

    # 受管字段表里有、但这一段不会重建出来的字段（例如写错段的字段）：它们的前导注释
    # 仍然留下，不随字段一起消失。
    for leftover in lead_for.values():
        new_body.extend(leftover)
    lead_for.clear()
    new_body.extend(trailing_notes)

    # 既有条目补齐 weight: 1。与省略等价（省略即默认 1），只是把「权重」显式
    # 写出来 —— 任务书要求参数填写到位，用户 2026-11-05 确认照此执行。
    # 只在该条目当前没有 weight 值、且站点声明也没指定 weight 时补；
    # 显式 weight: 0（有意压制）等既有值一律不动：weight 属 PRESERVED_FIELDS，
    # 工具不猜更优解。放在这里而不是 props 解析处，是为了不触发上面那条
    # 「与站点声明不一致」的原因输出（那会让每次运行都多报一条）。
    if ("weight" in SECTION_FIELDS.get(section, set())
            and "weight" not in current
            and "weight" not in (props or {})):
        props = dict(props or {})
        props["weight"] = 1
        reasons.append("weight: 缺失，补 1（与省略等价）")

    # 声明里指定、但既有条目里没有的属性：补上。
    if props:
        existing = {n for n, _ in preserved_blocks}
        for pname, pval in props.items():
            if pname == "priority" or pname in existing or pname in MANAGED_FIELDS:
                continue
            if pname not in SECTION_FIELDS.get(section, set()):
                continue
            new_body.extend(_render_prop_lines(pname, pval))

    if props:
        blocks = _parse_entry_blocks(new_body, 0, len(new_body))[1]
        new_body = [line for _name, block in _apply_props_to_blocks(blocks, section, props) for line in block]
    return new_body, reasons


# 实测可达清单，按站保存：{主机: {类型: 可达模型集}}。
# 只有真探过且拿到清单的站才在里面。没探的站不在 = 不受任何约束，
# 这很关键：没探过不等于不可达，不能拿来砍模型。
PROBE_REACHABLE_BY_HOST: dict[str, dict[str, set[str]]] = {}
# 探活是否成功（拿到非空清单）。
# 成功 = 以清单为唯一模型来源；失败/空 = 才允许规则④目录兜底。
PROBE_SUCCESS_BY_HOST: dict[str, dict[str, bool]] = {}
# 探测成功返回了模型清单，但清单里完全没有该 section 类型模型：
# 形成 {(host, section)}。生成前直接删除该段，禁止回落目录模型。
PROBE_EMPTY_SECTIONS: set[tuple[str, str]] = set()
# 本次探活的原始结果（用于发现配置里完全没有的新类型）。
PROBE_RESULTS: list[Any] = []
# 探测得到的「该站特性」判定，供界面给「按检测结果推荐」用：
#   {主机: {"needs_tls": bool, "tls_note": str,
#           "needs_identity": bool, "identity_note": str}}
# 只放**真探过并得到明确判定**的站。没探过的站不在里面 = 没有检测依据，
# 界面就不会拿检测结果去推荐。
PROBE_HINTS_BY_HOST: dict[str, dict[str, Any]] = {}
# 本次运行使用的模型目录。models_for 需要它来判断某个型号是不是
# 「目录里已判出局」（尊重目录）还是「站方自造」（才允许追加）。
ACTIVE_CATALOG: dict[str, Any] = {}
# 网站核对过的模型清单（site_model_inventory.json，见 site_inventory.py）。只在 main 里载入
# 一次；models_for 只读这个模块级变量，不在计算途中重新读文件（与站点声明同一条纪律）。
SITE_INVENTORY_FILE_NAME = "site_model_inventory.json"
SITE_MODEL_INVENTORY: dict[str, Any] = {}
SITE_MODEL_SOURCE_RECIPES: dict[str, dict[str, Any]] = {}
SITE_PLATFORM_CLASSIFICATIONS: dict[str, dict[str, Any]] = {}
SOURCE_MODEL_SETS: dict[tuple[str, str], set[str]] = {}
SOURCE_KEY_MODELS: dict[tuple[str, str, str], dict[str, None]] = {}
# 本次运行里模型清单取自网站核对清单的 (主机, 段) -> 核对日期，供日志、摘要和站点文档汇总。
SITE_INVENTORY_USED: dict[tuple[str, str], str] = {}
# 登录网页清单本轮未完成的站点；这些站点的历史网页型号不得参与本次生成。
BROWSER_INVENTORY_FAILURES: dict[str, str] = {}
BROWSER_INVENTORY_OPERATOR_FALLBACK_HOSTS: set[str] = set()
# 本轮网页采集逐站状态。失败、跳过和缓存复用必须可追溯，不能只靠日志推断。
BROWSER_INVENTORY_STATUS: dict[str, dict[str, Any]] = {}
# Hosts that must have current website catalogue evidence in a requested
# representative-login refresh. Only explicit Sub2API and LinuxDo hosts are exempt.
BROWSER_INVENTORY_REQUIRED_HOSTS: set[str] = set()
# 本次网页清单与探活清单的交叉核对结果，供日志/摘要使用。
SITE_MODEL_CROSSCHECK: dict[tuple[str, str], dict[str, list[str]]] = {}
REQUIRED_THIRD_MODELS: set[tuple[str, str, str]] = set()
# 源配置里只有 cpa-disabled-placeholder 的段：探活恢复出真实模型时自动解除停用。
SOURCE_PLACEHOLDER_KEYS: set[tuple[str, str, str]] = set()
# None outside a generation. An empty source is a real input with no existing credentials.
SOURCE_CREDENTIAL_SCOPES: frozenset[tuple[str, str, str]] | None = None
SCOPE_MODEL_SELECTION: dict[tuple[str, str, str], tuple[str, ...]] = {}
LIVE_WEBSITE_SELECTION: dict[tuple[str, str, str], frozenset[str]] = {}
MODEL_GENERATION_STARTED_AT: float | None = None
SITE_SCOPE_BASES: dict[tuple[str, str], set[str]] = {}
RECOVERY_EVIDENCE: set[tuple[str, str]] = set()
RECOVERY_DISABLED_SECTIONS: set[tuple[str, str]] = set()
RECOVERY_PROBE_MODELS: dict[tuple[str, str, str], set[str]] = {}
PROBE_REACTIVATION_SCOPES: set[tuple[str, str, str]] = set()
# Add-only credentials whose own declared-type probe produced no usable
# directory.  They must be written as disabled placeholders and must not borrow
# a sibling credential's live model range merely because host+section match.
ADD_ONLY_PLACEHOLDER_SCOPES: set[tuple[str, str, str]] = set()
# Declared model lists with probe: true are checked against the upstream's
# current directory once per generation.  This prevents a stale declaration
# from silently becoming the generated model range.
LIVE_DECLARATION_CACHE: dict[tuple[str, str, str], list[str] | None] = {}
LIVE_DECLARATION_WARNED: set[tuple[str, str]] = set()


def _is_operator_model_listing(listing: dict[str, Any], listing_name: str = "") -> bool:
    source = str(listing.get("source") or "").casefold()
    exception = str(listing.get("temporary_exception") or "").casefold()
    return (
        listing_name == "operator_listing"
        or listing.get("source_kind") == "operator_screenshot"
        or "operator screenshot" in source
        or "用户截图" in source
        or "screenshot" in source
        or bool(exception)
    )


def _generation_listing_allowed(host: str, listing: dict[str, Any], listing_name: str = "") -> bool:
    """Screenshot lists are eligible only after the configured LinuxDo web pass failed."""
    policy_recipe = SITE_MODEL_SOURCE_RECIPES.get(host, {})
    if policy_recipe.get("platform_type") == "sub2api":
        return False
    if not _is_operator_model_listing(listing, listing_name):
        return True
    recipe = SITE_MODEL_SOURCE_RECIPES.get(host, {})
    allowed = (recipe.get("login_method") == "linuxdo"
               and host.strip().lower() in BROWSER_INVENTORY_OPERATOR_FALLBACK_HOSTS)
    if not allowed:
        warn_model_once(f"{host}: 截图清单仅在 LinuxDo 网页采集失败后作为 A′，本次未采用。")
    return allowed


def operator_models_for(host: str, section: str) -> list[str] | None:
    """Authoritative human/operator listing for one host+section, if present.

    These records come from the operator's screenshots in
    网站模型清单及检测模型清单.  They are intentionally allowed to override
    probe/site-list trimming: the operator's checked models are the acceptance
    target, including models that a generic two-tier rule would drop.
    """
    if not SITE_MODEL_INVENTORY:
        return None
    module = _site_inventory_module()
    if module is None:
        return None
    raw = SITE_MODEL_INVENTORY.get(module.normalize_host(host)) or {}
    body = raw.get(module.SITE_KEY) if isinstance(raw, dict) else {}
    body = body if isinstance(body, dict) else {}
    record = body.get("operator_listing")
    legacy_screenshot = False
    if not isinstance(record, dict):
        candidate = body.get("public_listing")
        recipe = SITE_MODEL_SOURCE_RECIPES.get(module.normalize_host(host), {})
        legacy_screenshot = (
            (recipe.get("model_source") == "operator_listing"
             or recipe.get("allow_operator_listing") is True)
            and recipe.get("login_method") == "linuxdo"
            and isinstance(candidate, dict)
            and bool(candidate.get("temporary_exception"))
            and _generation_listing_allowed(host, candidate, "public_listing")
        )
        record = candidate if legacy_screenshot else None
    if (not isinstance(record, dict) or record.get("complete") is not True
            or (not legacy_screenshot and record.get("authoritative") is not True)
            or not _generation_listing_allowed(host, record, "operator_listing")):
        return None
    sections = record.get("sections")
    if isinstance(sections, dict):
        if section not in sections:
            return None
        exact = sections.get(section) or []
        return [str(n).strip() for n in exact if str(n).strip()]
    names = [str(n).strip() for n in record.get("models") or [] if str(n).strip()]
    if not names:
        return None
    kind = SECTION_KIND.get(section)
    if not kind:
        return None
    chosen = []
    for name in names:
        if is_disabled_placeholder(name):
            chosen.append(name); continue
        if section == SECTION_CLAUDE and name.lower().endswith("-cc-format"):
            chosen.append(name); continue
        family = model_family(name.rsplit("/", 1)[-1], ACTIVE_CATALOG)
        if section == SECTION_OPENAI:
            if family in OPENAI_FAMILIES:
                chosen.append(name)
        elif family == kind:
            chosen.append(name)
    return chosen or None


def _inventory_models(host: str, section: str, track: bool = True, *, scope_matches=None) -> list[str] | None:
    """协议完整清单优先；没有时，只取站点公开清单中能识别协议家族的型号。

    track=False 给界面预览用：只看，不记进「本次用了清单的站点」。
    """
    if not SITE_MODEL_INVENTORY:
        return None
    module = _site_inventory_module()
    item = module.section(SITE_MODEL_INVENTORY, host, section) if module is not None else None
    if item is not None and not _generation_listing_allowed(host, item, section):
        item = None
    if item is not None and scope_matches is not None and not scope_matches(item):
        item = None
    if item is None:
        listing = module.site_info(SITE_MODEL_INVENTORY, host).get("public_listing") if module else None
        if (not listing or not _generation_listing_allowed(host, listing, "public_listing")
                or (scope_matches is not None and not scope_matches(listing))):
            return None
        if "endpoint_rows" in listing:
            from browser_inventory import filter_models
            rows = listing["endpoint_rows"]
            # 全页未标协议只证明公开型号存在。不能把分型失败当成本凭据的空目录。
            # 保留显式不可用、已标协议和真实空目录的原有处理。
            if (listing.get("models") and rows and all(
                    not row.get("endpoint_types") and row.get("available") is None for row in rows)):
                return None
            names = filter_models(listing["models"], section, rows)
            if track:
                SITE_INVENTORY_USED[(host, section)] = module.checked_on(listing)
            return names
        kind = SECTION_KIND[section]
        names = []
        for name in listing["models"]:
            family = model_family(name, ACTIVE_CATALOG) or model_family(name.rsplit("/", 1)[-1], ACTIVE_CATALOG)
            if name.lower().endswith("-cc-format"):
                if kind == "claude":
                    names.append(name)
            elif family and (kind == "openai" or family == kind):
                names.append(name)
        if track:
            SITE_INVENTORY_USED[(host, section)] = module.checked_on(listing)
        return names
    if track:
        SITE_INVENTORY_USED[(host, section)] = module.checked_on(item)
    return [str(name).strip() for name in item["models"] if str(name).strip()]


def inventory_checked_on(host: str | None, section: str) -> str | None:
    """返回参与本次选型的协议或站点网页清单的核对日期。"""
    if not host or not SITE_MODEL_INVENTORY:
        return None
    module = _site_inventory_module()
    item = module.section(SITE_MODEL_INVENTORY, host, section) if module is not None else None
    if item is None and module is not None:
        item = module.site_info(SITE_MODEL_INVENTORY, host).get("public_listing")
        if not item or _inventory_models(host, section, track=False) is None:
            return None
    return None if item is None else module.checked_on(item)


def _load_site_model_source_recipes(path: str | None = None) -> dict[str, dict[str, Any]]:
    """Load trusted browser recipe metadata used to classify website-list sources."""
    target = path or os.path.join(program_dir(), "browser_sites.json")
    try:
        with open(target, "r", encoding="utf-8-sig") as handle:
            recipes = json.load(handle)
    except (OSError, ValueError, TypeError):
        return {}
    if not isinstance(recipes, dict):
        return {}
    return {host_of(str(host)): row for host, row in recipes.items()
            if host_of(str(host)) and isinstance(row, dict)}


def load_site_inventory_quietly(path: str | None = None) -> str:
    """界面预览用：把网站核对清单读进来（不刷新、不抛错）。读不了时返回原因，预览按没有清单算。

    生成时不走这里：生成由 _load_site_inventory 按本次参数重新读，读不了会停止并说明。
    """
    global SITE_MODEL_INVENTORY, SITE_MODEL_SOURCE_RECIPES
    SITE_MODEL_INVENTORY = {}
    SITE_MODEL_SOURCE_RECIPES = _load_site_model_source_recipes()
    target = path or os.path.join(program_dir(), SITE_INVENTORY_FILE_NAME)
    module = _site_inventory_module()
    if module is None or not os.path.isfile(target):
        return ""
    try:
        SITE_MODEL_INVENTORY, _problems = module.load(
            target, site_recipes=SITE_MODEL_SOURCE_RECIPES)
    except module.InventoryError as exc:
        return str(exc)
    return ""


def clear_site_inventory() -> None:
    """界面里取消「使用网站核对清单」时：预览不再按清单算。"""
    global SITE_MODEL_INVENTORY
    SITE_MODEL_INVENTORY = {}


def _append_declared_present(section: str, host: str, selected: list[str], source: Iterable[str]) -> list[str]:
    """Keep required/verified declared models only when the real source lists them."""
    spec = site_section(host, section)
    if spec is None:
        return selected
    source_keys = {model_key(x) for x in source}
    have = {model_key(x) for x in selected}
    out = list(selected)
    for model in spec.models:
        key = model_key(model.name)
        if key in source_keys and key not in have and (model.required or model.verified):
            out.append(model.name)
            have.add(key)
    return out


def remember_placeholder_sources(document: dict[str, Any]) -> None:
    global SOURCE_PLACEHOLDER_KEYS
    keys: set[tuple[str, str, str]] = set()
    for section in (SECTION_CLAUDE, SECTION_CODEX, SECTION_GEMINI):
        for entry in document.get(section) or []:
            if not isinstance(entry, dict):
                continue
            names = [str(m.get("name")) for m in (entry.get("models") or [])
                     if isinstance(m, dict) and m.get("name")]
            if not names or any(n != DISABLED_MODEL_NAME for n in names):
                continue
            base = entry.get("base-url") or entry.get("base_url") or ""
            key = entry.get("api-key")
            if base and key:
                keys.add((section, normalize_base_url(str(base), section), str(key)))
    SOURCE_PLACEHOLDER_KEYS = keys


def recover_placeholder_entries(lines: list[str]) -> list[str]:
    """When a placeholder-only section gets real models from a successful probe,
    remove the synthetic exclusion and re-enable weight (weight 1)."""
    import yaml

    out = list(lines)
    # Resolve aliases against the complete document before mapping parsed entries back to
    # their text spans. Loading each entry block alone loses document-scoped anchors and
    # can raise an undefined-alias error during an otherwise safe placeholder recovery.
    try:
        document = yaml.safe_load("\n".join(out))
    except yaml.YAMLError:
        return out
    if not isinstance(document, dict):
        return out
    for section in sorted({section for section, _, _ in SOURCE_PLACEHOLDER_KEYS}):
        try:
            spans = split_entry_spans(out, section)
        except Exception:
            continue
        entries = document.get(section)
        if not isinstance(entries, list) or len(spans) != len(entries):
            continue
        for span, entry in reversed(list(zip(spans, entries))):
            if not isinstance(entry, dict):
                continue
            block = out[span.start:span.end]
            key = entry.get("api-key")
            base = entry.get("base-url") or entry.get("base_url")
            if not (key and base):
                continue
            scope = (section, normalize_base_url(str(base), section), str(key))
            if scope not in SOURCE_PLACEHOLDER_KEYS:
                continue
            host = host_of(str(base))
            if scope not in PROBE_REACTIVATION_SCOPES:
                continue
            names = [model["name"] for model in (entry.get("models") or [])
                     if isinstance(model, dict) and model.get("name")]
            if not names or all(n == DISABLED_MODEL_NAME for n in names):
                continue
            declared = credential_props(host, section, str(key))
            if "*" in (declared.get("excluded-models") or ()) or declared.get("weight") == 0:
                continue
            if PROBE_RESULTS and not any(
                    r.attempted and r.models and r.section == section and r.api_key == key and r.origin
                    and normalize_base_url(r.origin, section) == normalize_base_url(base, section) for r in PROBE_RESULTS):
                continue
            props = {"weight": 1, "excluded-models": []}
            for field in props:
                if field in declared:
                    props[field] = declared[field]
            parsed = _parse_entry_blocks(block, 0, len(block))[1]
            parsed = _apply_props_to_blocks(parsed, section, props)
            out[span.start:span.end] = [line for _name, item in parsed for line in item]
    return out


def apply_catalog_version_floor(models: Iterable[str], kind: str,
                                scope_named_versions: Iterable[tuple[int, int]] | None = None) -> list[str]:
    """Apply Claude's global floor and drop very old versions within a line.

    Example: sol line has 6.2, 6.1, 6.0, 5.6 in the CPA catalogue.  5.6 is
    rank 3 (0-based) and must not appear, even if a custom/inventory source
    lists it.  The two newest versions remain allowed; unversioned custom
    names are not guessed.

    Claude's major floor is one major below the highest numeric Claude major in
    the active catalogue. A same-site evidence scope is used only for Codex
    generic-name flooring. None means catalogue fallback.
    """
    if kind != "claude":
        models = [name for name in models if not name.lower().endswith("-cc-format")]
    if not ACTIVE_CATALOG:
        return list(models)
    if kind == "openai":
        groups: dict[str | None, list[str]] = {}
        candidates = list(models)
        for name in candidates:
            family = model_family(name.rsplit("/", 1)[-1], ACTIVE_CATALOG)
            groups.setdefault(family, []).append(name)
        allowed = {name for family, names in groups.items() for name in
                   (apply_catalog_version_floor(names, family, scope_named_versions if family == "codex" else None)
                     if family in OPENAI_FAMILIES else names)}
        return [name for name in candidates if name in allowed]
    versions: dict[str, list[tuple[int, int]]] = {}
    for model_id in catalog_kind_ids(ACTIVE_CATALOG, kind):
        ver = parse_version(str(model_id).rsplit("/", 1)[-1])
        if ver is not None:
            versions.setdefault(product_line(kind, model_id), []).append(ver)
    for line in versions:
        versions[line] = sorted(set(versions[line]), reverse=True)
    newest_named = max((values[0] for line, values in versions.items()
                        if line != "(generic)"), default=None) if kind == "codex" else None
    scope_named = (max(scope_named_versions, default=None)
                   if scope_named_versions is not None else None)
    out: list[str] = []
    claude_floor = _claude_global_major_floor(ACTIVE_CATALOG) if kind == "claude" else None
    for name in models:
        family, base = _ranking_identity(kind, name)
        if family != kind:
            if apply_catalog_version_floor([base], family):
                out.append(name)
            continue
        ver = parse_version(base)
        if kind == "claude" and _claude_model_below_global_floor(name, ACTIVE_CATALOG, claude_floor):
            continue
        line = product_line(kind, base)
        if line == "(generic)" and ver is not None:
            floor = scope_named if scope_named_versions is not None else newest_named
            if floor is not None and ver[0] < floor[0]:
                continue
        line_versions = versions.get(line, [])
        if ver is not None and len(line_versions) >= 3 and ver < line_versions[2]:
            continue
        out.append(name)
    return out


def _configured_credential_scopes(document, accounts):
    scopes = {}
    for section in (*FLAT_KEY_SECTIONS, SECTION_OPENAI):
        for entry in document.get(section) or ():
            base = entry.get("base-url")
            if not base:
                continue
            for row in entry.get("api-key-entries", [entry]):
                if row.get("api-key"):
                    scopes.setdefault((section, base), set()).add(row["api-key"])
    for account in accounts:
        for kind in account.types:
            section = TYPE_TO_SECTION.get(kind)
            if section:
                base = normalize_base_url(account.raw_base_url, section)
                scopes.setdefault((section, base), set()).add(account.api_key)
    return scopes


def _disabled_openai_placeholder_group(entry):
    """Match only an explicitly disabled provider containing nothing but zero-weight placeholders."""
    models = entry.get("models") or ()
    keys = entry.get("api-key-entries") or ()
    return (entry.get("disabled") is True and bool(models) and bool(keys)
            and all(isinstance(model, dict) and model.get("name") == DISABLED_MODEL_NAME for model in models)
            and all(type(row.get("weight")) in (int, float) and row["weight"] == 0 for row in keys))


def _source_credential_scopes(document):
    """Presence is defined by the input YAML, including rows with no usable models."""
    return frozenset((section, normalize_base_url(base, section), key)
                     for (section, base), keys in _configured_credential_scopes(document, ()).items()
                     for key in keys)


def _batch_directory_bindings(paths, config_path, source_digest, *, offline, scopes):
    """Reconcile offline batch receipts against saved, credential-bound records.

    These references can qualify an existing directory for representative use.
    They never supply a model, infer success from age, or create a live probe.
    """
    if not paths:
        return frozenset(), {}
    if not offline or not source_digest or not SITE_MODEL_INVENTORY:
        raise InjectorError("同批目录回执只用于带完整库存的离线复核。")
    matches = set()
    digests = []
    inventory = _site_inventory_module()
    batches = []
    try:
        # A record copied to another path or left behind by a removed account
        # cannot be a representative, even when its sanitized fields match.
        probe_module = _load_probe_module()
        configured = {}
        for (section, base), keys in scopes.items():
            address = normalize_base_url(base, section)
            source = probe_module.catalog_request_url(address, section)
            for key in keys:
                binding = inventory.credential_model_binding(base, key, section)
                configured[host_of(base), section, binding] = (address, source)
        for path in paths:
            raw = Path(path).read_bytes()
            digests.append(hashlib.sha256(raw).hexdigest())
            data = json.loads(raw.decode("utf-8-sig"))
            if not isinstance(data, dict) or not isinstance(data.get("directory"), list):
                raise ValueError
            batches.append(data)
        if len(digests) != len(set(digests)):
            raise ValueError
        expected = source_digest
        if any(report.get("source_config_sha256") != expected for report in batches):
            # A second pass may consume a previous result of this exact batch.
            summary = json.loads(Path(config_path).with_suffix(".summary.json").read_text(encoding="utf-8-sig"))
            previous = summary.get("batch_directory_evidence", {})
            if summary.get("output_sha256") != source_digest or previous.get("sha256") != digests:
                raise ValueError
            expected = previous["source_config_sha256"]
        if not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise ValueError
        for report in batches:
            start = _iso_timestamp(report["started_at"])
            end = _iso_timestamp(report.get("captured_at") or report.get("last_event"))
            if report["source_config_sha256"] != expected or start is None or end is None or end < start:
                raise ValueError
            for item in report["directory"]:
                if not isinstance(item, dict):
                    raise ValueError
                if item.get("attempted") is not True or item.get("status") != 200:
                    continue
                state = item.get("evidence_status")
                if state not in ("complete_directory", "empty_directory"):
                    continue
                host, section, url = item["host"], item["section"], item["source"]
                stamp = _iso_timestamp(item["checked_at"])
                names = item["models"]
                if (not isinstance(names, list) or bool(names) != (state == "complete_directory")
                        or not all(isinstance(name, str) and name for name in names)
                        or section not in SECTION_KIND or not url or host_of(url) != host
                        or stamp is None or not int(start) <= stamp <= end):
                    raise ValueError
                records = SITE_MODEL_INVENTORY.get(host, {}).get("site", {}).get("credential_model_lists", {})
                bound = [key for key, record in records.items()
                         if record.get("complete") is True and record.get("section") == section
                         and record.get("source") == url and record.get("fetched_at") == item["checked_at"]
                         and record.get("models") == names and inventory.checked_on(record)]
                if len(bound) != 1 or not re.fullmatch(r"[0-9a-f]{64}", bound[0]):
                    raise ValueError
                identity = host, section, bound[0]
                if identity not in configured or identity in matches:
                    raise ValueError
                address, primary = configured[identity]
                if "origin" in item:
                    origin = item["origin"]
                    if (not isinstance(origin, str) or not origin
                            or normalize_base_url(origin, section) != address):
                        raise ValueError("directory origin mismatch")
                # probe.py may have completed a Gemini directory on the same
                # base's /v1/models. Keep its section and require explicit origin.
                if url != primary and not (
                        section == SECTION_GEMINI and "origin" in item
                        and url == probe_module._endpoint_url(address, "/v1/models")):
                    raise ValueError("directory endpoint mismatch")
                matches.add(identity)
    except (OSError, UnicodeError, ValueError, TypeError, AttributeError, KeyError, OverflowError):
        raise InjectorError("同批目录回执未通过源文件、时间、站点、类型、地址或唯一库存记录核验。未写出配置。") from None
    return frozenset(matches), {"source_config_sha256": expected, "sha256": digests,
                                "matched_directories": len(matches), "live_requests": 0}


def _complete_probe_directory(result) -> bool:
    """Distinguish a complete directory (possibly empty) from a failed or partial attempt."""
    return bool(getattr(result, "attempted", False) and getattr(result, "http_status", None) == 200
                and getattr(result, "models_source", "") and getattr(result, "complete", True) is True)


def credential_scope_conflicts(document, accounts=(), raw_differences=None, scope_selection=None,
                               *, batch_bindings=frozenset()):
    """Compare only complete, credential-bound directories, including frozen input rows."""
    inventory = _site_inventory_module()
    if inventory is None or not (SITE_MODEL_INVENTORY or PROBE_RESULTS):
        return []
    scopes = _configured_credential_scopes(document, accounts)
    original_scopes = _source_credential_scopes(document)
    dormant = {(SECTION_OPENAI, normalize_base_url(row["base-url"], SECTION_OPENAI), child["api-key"])
               for row in document.get(SECTION_OPENAI) or ()
               if row.get("base-url") and _disabled_openai_placeholder_group(row)
               for child in row["api-key-entries"] if child.get("api-key")}
    live = {(r.section, normalize_base_url(r.origin, r.section), r.api_key): r
            for r in PROBE_RESULTS if r.attempted and r.origin and r.api_key and r.section in SECTION_KIND}
    conflicts = []
    groups = {}
    membership = {}
    directories = []
    live_complete = set()
    permission_denied = set()
    for (section, base), keys in scopes.items():
        host = host_of(base)
        address = normalize_base_url(base, section)
        meta = SITE_MODEL_INVENTORY.get(host, {}).get("site", {})
        history = meta.get("credential_model_lists", {})
        for key in sorted(keys, key=credential_id):
            binding = inventory.credential_model_binding(base, key, section)
            failure = meta.get("credential_failures", {}).get(binding, {})
            if not (failure.get("section") == section and failure.get("http_status") == 403
                    and failure.get("operator_confirmed") is True and inventory.checked_on(failure)):
                failure = {}
            verified = history.get(binding)
            if verified is None:
                legacy = history.get(inventory.credential_model_binding(base, key), {})
                verified = legacy if legacy.get("section") == section else {}
            if verified.get("section", section) != section or verified.get("complete") is not True:
                verified = {}
            def observed_time(record):
                try:
                    return _dt.datetime.fromisoformat(record["fetched_at"]).timestamp()
                except (KeyError, TypeError, ValueError, OverflowError, OSError):
                    return float("-inf")
            last_observed = failure.get("last_observed", {})
            if (failure.get("reason") == "permission" and isinstance(last_observed, dict)
                    and last_observed.get("reason") == "quota" and observed_time(last_observed) > observed_time(failure)):
                failure = {}
            if failure and observed_time(failure) != float("-inf") and observed_time(failure) >= observed_time(verified):
                verified = failure
            else:
                failure = {}
            group = verified.get("permission_group")
            if verified.get("permission_group_verified") is not True or not isinstance(group, str) or not group:
                group = None
            owner = (section, address, key)
            membership[owner] = group
            result = live.get(owner)
            if result is not None and _complete_probe_directory(result):
                directory = result.models
                live_complete.add(owner)
            elif failure.get("reason") == "permission":
                # An inconclusive request cannot clear a confirmed denial.
                permission_denied.add(owner)
                continue
            else:
                # A failed request is never representative evidence. Only the
                # owner's complete, dated directory can serve as history.
                directory = inventory.credential_models(SITE_MODEL_INVENTORY, host, base, [key], section_name=section)
            if directory is None:
                continue
            directories.append((section, host, base, address, key, group, directory))
    named_groups = {}
    for (section, address, _), group in membership.items():
        if group:
            named_groups.setdefault((section, address), set()).add(group)
    # Raw base strings are part of stored credential identities. Use the
    # normalized address for grouping only, never to reconstruct a receipt.
    selected_batch = set()
    for section, host, base, address, key, group, directory in directories:
        owner = (section, address, key)
        if batch_bindings:
            exact = (host, section, inventory.credential_model_binding(base, key, section))
            if exact in batch_bindings:
                selected_batch.add(owner)
            elif owner in selected_batch:
                continue
        separate_groups = len(named_groups.get((section, address), ())) > 1
        selection = models_for({}, section, host, track_inventory=False, credential_inventory=directory,
                               source_url=base, source_keys=(key,),
                               separate_permission_groups=separate_groups, permission_group=group)
        groups.setdefault((section, address), {})[key] = (tuple(selection), group, frozenset(directory))
    from itertools import combinations
    def safe_names(values, secrets):
        return sorted(name if re.fullmatch(r"[\w\[\].:/@+\-]{1,256}", name)
                      and not any(key in name for key in secrets)
                      and not re.search(r"(://|(?:^|/)(?:sk-|ghp_|adm_))", name, re.I)
                      else "[redacted-" + hashlib.sha256(name.encode()).hexdigest()[:12] + "]" for name in values)
    for (section, address), records in groups.items():
        for (first, (a, group_a, raw_a)), (second, (b, group_b, raw_b)) in combinations(records.items(), 2):
            a, b = set(a), set(b)
            identity = {"host": urlsplit(address).hostname, "section": section,
                        "key_a": credential_id(first), "key_b": credential_id(second)}
            if raw_a != raw_b and raw_differences is not None:
                if group_a and group_b and group_a != group_b:
                    identity.update(permission_group_a=hashlib.sha256(str(group_a).encode()).hexdigest()[:12],
                                    permission_group_b=hashlib.sha256(str(group_b).encode()).hexdigest()[:12])
                raw_differences.append({**identity, "only_a": safe_names(raw_a-raw_b, records),
                                        "only_b": safe_names(raw_b-raw_a, records), "common": safe_names(raw_a&raw_b, records)})
            if a == b or (group_a and group_b and group_a != group_b):
                continue
            conflicts.append({**identity, "only_a": safe_names(a-b, records),
                              "only_b": safe_names(b-a, records), "common": safe_names(a&b, records)})
    for section, address, key in sorted(permission_denied, key=lambda row: credential_id(row[2])):
        group = membership[(section, address, key)]
        peers = groups.get((section, address), {})
        other = next((peer for peer, (_, verified_group, _) in peers.items()
                      if not (group and verified_group and group != verified_group)), None)
        if other is not None:
            conflicts.append({"section": section, "host": urlsplit(address).hostname,
                              "permission_denied_key": credential_id(key), "successful_key": credential_id(other)})
    if scope_selection is not None:
        common_by_group: dict[tuple[str, str, str | None], set[str]] = {}
        for (section, address), peers in groups.items():
            for key, (names, group, _raw) in peers.items():
                owner = (section, address, key)
                # Historical records still describe raw differences and group membership.
                # They cannot grant a new declaration access, even for its own key.
                if owner in original_scopes or owner in live_complete or owner in selected_batch:
                    scope_selection[owner] = names
                # A retained receipt is evidence for its owner only. A live
                # representative or a separately reconciled batch receipt
                # contributes to the group's common model range.
                if owner not in live_complete and owner not in selected_batch:
                    continue
                usable = {name for name in names if name != DISABLED_MODEL_NAME} if _raw else set()
                common_by_group.setdefault((section, address, group), set(usable)).intersection_update(usable)
        for scope_key, group in membership.items():
            if scope_key in permission_denied:
                # A peer's catalogue and the source configuration are not proof
                # that this credential has regained access.
                scope_selection[scope_key] = (DISABLED_MODEL_NAME,)
                continue
            endpoint = scope_key[:2]
            if scope_key in live_complete or scope_key in selected_batch:
                # A complete own response (including an empty one) is final.
                continue
            common = common_by_group.get((*endpoint, group))
            if common:
                scope_selection[scope_key] = tuple(sorted(common))
                continue
            if scope_key in dormant:
                # Re-reading a prior output must not split a disabled group by stale key history.
                scope_selection[scope_key] = (DISABLED_MODEL_NAME,)
                continue
            if scope_key in scope_selection:
                # No usable current intersection. Retain the owner's history.
                continue
            if common is None and endpoint not in named_groups:
                # No scoped peers. Keep the ordinary website/source path.
                continue
            # An empty intersection or an unrelated named group cannot prove
            # access. Bind this fallback explicitly so a later site-wide lookup
            # cannot silently supply models from an incompatible group.
            section, address, key = scope_key
            previous = []
            if MODEL_GENERATION_STARTED_AT is not None:
                previous = _source_model_fallback(section, host_of(address), address, (key,))
                props = credential_props(host_of(address), section, key)
                if props.get("weight") == 0 or "*" in (props.get("excluded-models") or ()):
                    previous = []
                elif section == SECTION_OPENAI:
                    previous = [] if props.get("disabled") else [
                        name for name in previous if is_allowed_openai_model(name)]
            scope_selection[scope_key] = tuple(sorted(previous)) or (DISABLED_MODEL_NAME,)
    return conflicts


def _same_inventory_endpoint(base: str, source: str) -> bool:
    """Compare the API base path, not merely the host.

    A credential directory for /v1/models must not apply to /group-two/v1.
    """
    def endpoint_path(value: str) -> str:
        path = urlsplit(value).path.rstrip("/")
        for suffix in ("/models", "/pricing"):
            if path.endswith(suffix):
                path = path[:-len(suffix)]
        return path.rstrip("/")
    return endpoint_path(base) == endpoint_path(source)


def scope_models(section, base, keys):
    if not keys or not base or not SCOPE_MODEL_SELECTION:
        return None
    address = normalize_base_url(base, section)
    choices = [SCOPE_MODEL_SELECTION.get((section, address, key)) for key in keys]
    known = [choice for choice in choices if choice is not None]
    if not known:
        return None
    if len(known) != len(choices):
        # Partial per-key evidence: apply the complete peers' common range to
        # the missing keys instead of letting one key's range leak through.
        common = set(known[0])
        for choice in known[1:]:
            common &= set(choice)
        if not common:
            raise InjectorError(f"{host_of(base)}/{section}: 同一条目的已核验凭据没有公共模型范围")
        return sorted(common)
    if any(set(choice) != set(choices[0]) for choice in choices[1:]):
        raise InjectorError(f"{host_of(base)}/{section}: 同一条目的多个凭据属于不同模型权限组，请先分为独立条目")
    result = list(choices[0])
    if section == SECTION_CODEX:
        # Keep the highest generation first regardless of the order in which
        # a website/probe happened to emit the names.
        result.sort(key=lambda name: parse_version(name) or (0, 0), reverse=True)
    return result


def _openai_scope_groups(address, keys):
    grouped = {}
    for key in keys:
        names = SCOPE_MODEL_SELECTION.get((SECTION_OPENAI, address, key))
        grouped.setdefault(frozenset(names) if names is not None else None, []).append(key)
    return grouped


def _separate_openai_scopes(lines, document, update_hosts):
    entries = document.get(SECTION_OPENAI) or []
    for index in reversed(range(len(entries))):
        entry = entries[index]
        keys = entry.get("api-key-entries") or []
        if len(keys) < 2 or not entry.get("base-url"):
            continue
        address = normalize_base_url(entry["base-url"], SECTION_OPENAI)
        if update_hosts is not None and host_of(address) not in update_hosts:
            continue
        groups = _openai_scope_groups(address, (row['api-key'] for row in keys))
        if len(groups) > 1:
            providers = [dict(entry, **{'api-key-entries': [row for row in keys if row['api-key'] in members]})
                         for members in groups.values()]
            node = _live_audit_entry_nodes(lines)[SECTION_OPENAI][index]
            lines = _replace_audited_provider(lines, node, providers)
    return lines


def _site_upstream_spellings(host: str, section: str) -> dict[str, str]:
    # A checked site list may use a different upstream ID than the public catalogue.
    body = SITE_MODEL_INVENTORY.get(host, {})
    record = body.get(section, {}) if isinstance(body, dict) else {}
    if (not isinstance(record, dict) or not _generation_listing_allowed(host, record, section)
            or record.get("complete") is not True or record.get("exact_upstream_names") is not True):
        return {}
    return {model_key(name): name for name in record.get("models") or () if isinstance(name, str)}


def _scope_named_versions(names: Iterable[str], kind: str) -> tuple[tuple[int, int], ...]:
    """Named product-line versions actually present in one evidence scope."""
    if kind not in ("codex", "openai"):
        return ()
    versions = []
    for name in names:
        base = str(name).rsplit("/", 1)[-1]
        if kind == "openai" and model_family(base, ACTIVE_CATALOG) != "codex":
            continue
        if product_line("codex", base) == GENERIC_LINE:
            continue
        ver = parse_version(base)
        if ver is not None:
            versions.append(ver)
    return tuple(versions)


def _public_listing_is_site_scope(record) -> bool:
    """A complete public pricing/model page is site-wide even without a scope tag."""
    return (isinstance(record, dict) and record.get("complete") is True
            and isinstance(record.get("models"), list) and bool(record.get("models"))
            and bool(record.get("source")))


def _iso_timestamp(value):
    try:
        return _dt.datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return None


def _inventory_evidence_timestamp(host, section, source_url, source_keys):
    """Latest timestamp among the inventory records that could cover this scope."""
    meta = SITE_MODEL_INVENTORY.get(host, {}).get("site", {}) if SITE_MODEL_INVENTORY else {}
    stamps = []
    for record_name in ("public_listing", "authenticated_listing", "operator_listing"):
        record = meta.get(record_name)
        if (isinstance(record, dict) and record.get("complete") is True
                and _generation_listing_allowed(host, record, record_name)):
            stamps.append(_iso_timestamp(record.get("fetched_at")))
    module = _site_inventory_module()
    if module is not None and source_keys:
        records = meta.get("credential_model_lists") or {}
        for key in source_keys:
            binding = module.credential_model_binding(source_url, key, section)
            record = records.get(binding)
            if isinstance(record, dict) and record.get("complete") is True:
                stamps.append(_iso_timestamp(record.get("fetched_at")))
    return max((stamp for stamp in stamps if stamp is not None), default=None)


def _latest_probe_timestamp(host, section, source_keys, source_url=""):
    stamps = []
    for result in PROBE_RESULTS:
        if getattr(result, "host", "") != host or getattr(result, "section", "") != section:
            continue
        if source_keys and getattr(result, "api_key", "") not in source_keys:
            continue
        if not _complete_probe_directory(result):
            continue
        if source_url and (not result.origin or normalize_base_url(result.origin, section) !=
                           normalize_base_url(source_url, section)):
            continue
        stamp = _iso_timestamp(getattr(result, "probed_at", ""))
        if stamp is not None:
            stamps.append(stamp)
    return max(stamps, default=None)


def live_declared_models(section: str, host: str, base_url: str,
                          keys: tuple[str, ...]) -> list[str] | None:
    """Read this generation's directory evidence for a probe-enabled declaration.

    Returns None when the endpoint cannot be read; an empty list is a real
    complete empty response.  A result is only trusted when every configured
    key returns a readable JSON directory, because a single key's range cannot
    prove the other keys' range.
    """
    if not keys or not base_url or host not in PROBE_ENABLED_HOSTS:
        return None
    address = normalize_base_url(base_url, section)
    observations = {result.api_key: list(result.models) for result in PROBE_RESULTS
                    if result.section == section and result.origin and result.api_key in keys
                    and _complete_probe_directory(result)
                    and normalize_base_url(result.origin, section) == address}
    if len(observations) != len(set(keys)):
        return None
    first = observations[keys[0]]
    if any(set(names) != set(first) for names in observations.values()):
        return None
    return first


def _remember_source_models(document: dict, *, canonicalize_existing: bool = False) -> None:
    """Remember explicit source-config models for no-evidence fallback.

    When a site has neither probe nor fresh web/inventory evidence, expanding
    its existing entries with the public catalogue invents models the operator
    did not configure.  Keeping the source range is the safe baseline; live
    evidence still overrides it when present.
    """
    sets: dict[tuple[str, str], set[str]] = {}
    # Ordered by the first registration in the input, including repeated rows.
    key_sets: dict[tuple[str, str, str], dict[str, None]] = {}
    for section, rows in document.items():
        if section not in SECTION_KIND or not isinstance(rows, list):
            continue
        for entry in rows:
            if not isinstance(entry, dict) or not isinstance(entry.get("models"), list):
                continue
            base = str(entry.get("base-url") or "")
            if not base:
                continue
            # Reconciliation reads this fallback again after the text edits.
            # Match canonicalize_model_names within this entry only, or an
            # alternate spelling just removed would be inserted again. Keep
            # separate aliases and the first upstream spelling for each pair.
            names: dict[str, None] = {}
            seen_pairs: set[tuple[str, str]] = set()
            for model in entry["models"]:
                if not isinstance(model, dict) or not model.get("name"):
                    continue
                name = str(model["name"])
                if name == DISABLED_MODEL_NAME:
                    continue
                if canonicalize_existing:
                    pair = model_key(name), str(model.get("alias") or "")
                    if pair in seen_pairs:
                        continue
                    seen_pairs.add(pair)
                names[name] = None
            if not names:
                continue
            if "*" in (entry.get("excluded-models") or []):
                continue
            weight = entry.get("weight", 1)
            if isinstance(weight, (int, float)) and not isinstance(weight, bool) and weight <= 0:
                continue
            key = (section, host_of(base))
            if section == SECTION_OPENAI and entry.get("disabled"):
                continue
            sets.setdefault(key, set()).update(names)
            base_norm = normalize_base_url(base, section)
            if section == SECTION_OPENAI:
                for key_entry in entry.get("api-key-entries") or []:
                    if not isinstance(key_entry, dict):
                        continue
                    api_key = str(key_entry.get("api-key") or "")
                    if key_entry.get("disabled") or "*" in (key_entry.get("excluded-models") or ()):
                        continue
                    key_weight = key_entry.get("weight", 1)
                    if (isinstance(key_weight, (int, float))
                            and not isinstance(key_weight, bool) and key_weight <= 0):
                        continue
                    if api_key:
                        key_sets.setdefault((section, base_norm, api_key), {}).update(names)
            else:
                api_key = str(entry.get("api-key") or "")
                if api_key:
                    key_sets.setdefault((section, base_norm, api_key), {}).update(names)
    SOURCE_MODEL_SETS.clear()
    SOURCE_MODEL_SETS.update(sets)
    SOURCE_KEY_MODELS.clear()
    SOURCE_KEY_MODELS.update(key_sets)


def _source_model_fallback(section: str, host: str, source_url: str,
                           source_keys: tuple[str, ...]) -> list[str]:
    """Keep active existing models when no fresh probe/web evidence exists.

    New credentials have no entry in SOURCE_KEY_MODELS and therefore still get
    the explicit disabled placeholder.  A section declared as replace-with-no-
    models is an operator decision and is never overridden.
    """
    if not source_url or not source_keys:
        return []
    try:
        base = normalize_base_url(source_url, section)
    except (InjectorError, ValueError, TypeError):
        return []
    # Site/key overrides are applied during rendering. A credential that is
    # being closed in this run must not lend its former active range on pass 1.
    # Only the source fallback is affected. Verified catalogues are independent.
    if section in FLAT_KEY_SECTIONS:
        for key in source_keys:
            weight = credential_props(host, section, str(key)).get("weight")
            if type(weight) in (int, float) and weight == 0:
                return []
    # 单独预览可能还没有 SCOPE_MODEL_SELECTION。与分组生成保持相同的拒绝保护。
    failures = SITE_MODEL_INVENTORY.get(host, {}).get("site", {}).get("credential_failures", {}) if SITE_MODEL_INVENTORY else {}
    if isinstance(failures, dict) and failures and (module := _site_inventory_module()) is not None:
        for key in source_keys:
            failure = failures.get(module.credential_model_binding(source_url, str(key), section))
            if (isinstance(failure, dict) and failure.get("reason") == "permission"
                    and _has_unrecovered_confirmed_catalog_403(module, host, section, source_url, str(key))):
                return []
    per_key = [SOURCE_KEY_MODELS.get((section, base, str(key))) for key in source_keys]
    if not per_key or any(not names for names in per_key):
        return []
    spec = site_section(host, section)
    if spec is not None and spec.mode == "replace" and not spec.models:
        return []
    return cap_flash_models(name for names in per_key for name in names)


# Explicit reviewed evidence for a site whose live endpoint is unavailable.
# This is not custom_models.yaml: it is a temporary, per-site evidence record.
def _has_web_model_evidence(host: str, section: str) -> bool:
    """True when a website/login listing already exists for this section."""
    body = SITE_MODEL_INVENTORY.get(host, {}) if SITE_MODEL_INVENTORY else {}
    if not isinstance(body, dict):
        return False
    site = body.get("site") or {}
    for name in ("public_listing", "authenticated_listing"):
        record = site.get(name)
        if isinstance(record, dict) and record.get("complete") is True and record.get("models"):
            return True
    records = site.get("credential_model_lists") or {}
    for record in records.values() if isinstance(records, dict) else ():
        if (isinstance(record, dict) and record.get("complete") is True
                and record.get("models") and record.get("section") in (None, section)):
            return True
    direct = body.get(section)
    return bool(isinstance(direct, dict) and direct.get("complete") is True and direct.get("models"))


def site_probe_models(host: str, section: str, source_url: str = "", *,
                      allow_cached_peers: bool = True) -> list[str]:
    """Models observed for one host/section by any successful key probe.

    Live representative results are scoped to an endpoint. Keyed generation
    checks its own historical directory separately, without cached peers.
    """
    names: list[str] = []
    wanted = normalize_base_url(source_url, section) if source_url else ""
    current_attempt = any(
        getattr(result, "host", "") == host
        and getattr(result, "section", "") == section
        and getattr(result, "attempted", False)
        and (not wanted or not getattr(result, "origin", "")
             or normalize_base_url(result.origin, section) == wanted)
        for result in PROBE_RESULTS
    )
    for result in PROBE_RESULTS:
        if getattr(result, "host", "") != host or getattr(result, "section", "") != section:
            continue
        if not _complete_probe_directory(result):
            continue
        if wanted and getattr(result, "origin", ""):
            try:
                if normalize_base_url(result.origin, section) != wanted:
                    continue
            except (InjectorError, ValueError):
                continue
        names.extend(str(name) for name in (getattr(result, "models", ()) or ()) if name)
    if allow_cached_peers and not names and SITE_MODEL_INVENTORY and not current_attempt:
        # Keep dated, complete directory responses for the same protocol and endpoint.
        probe_module = _load_probe_module() if wanted else None
        expected_source = probe_module.catalog_request_url(wanted, section) if probe_module else None
        records = (SITE_MODEL_INVENTORY.get(host, {}) or {}).get("site", {}).get(
            "credential_model_lists") or {}
        for record in records.values():
            if not isinstance(record, dict) or record.get("complete") is not True:
                continue
            if record.get("section") != section:
                continue
            source = record.get("source")
            if not isinstance(source, str) or _iso_timestamp(record.get("fetched_at")) is None:
                continue
            if wanted:
                if source != expected_source:
                    continue
            elif not source.endswith("/models") or host_of(source) != host:
                continue
            names.extend(str(name) for name in record.get("models") or () if name)
    if host.strip().lower() in BROWSER_INVENTORY_OPERATOR_FALLBACK_HOSTS:
        # A′ supplements B only after a failed LinuxDo website collection.
        fallback_models = (BROWSER_INVENTORY_STATUS.get(host.strip().lower(), {})
                           .get("operator_fallback_models") or {}).get(section)
        if isinstance(fallback_models, list):
            names.extend(fallback_models)
        else:
            names.extend(_operator_fallback_models_for_section(host, section))
    return list(dict.fromkeys(names))


def _operator_fallback_models_for_section(host: str, section: str) -> list[str]:
    """Return accepted A′ evidence for a failed LinuxDo website collection."""
    normalized = host.strip().lower()
    recipe = SITE_MODEL_SOURCE_RECIPES.get(normalized, {}) or {}
    if (normalized not in BROWSER_INVENTORY_OPERATOR_FALLBACK_HOSTS
            or recipe.get("platform_type") != "linuxdo"
            or recipe.get("login_method") != "linuxdo"
            or not (recipe.get("model_source") == "operator_listing"
                    or recipe.get("allow_operator_listing") is True)):
        return []
    if _site_inventory_module().linuxdo_screenshot_only(recipe):
        return list(BROWSER_INVENTORY_STATUS.get(normalized, {}).get("operator_fallback_models", {}).get(section, ()))
    recorded = operator_models_for(normalized, section)
    if recorded is not None:
        return recorded
    try:
        from operator_listing import load_operator_listing, OperatorListingError
    except ImportError:
        return []
    try:
        return load_operator_listing(normalized, section)
    except OperatorListingError as exc:
        warn_model_once(f"{normalized}/{section}: LinuxDo 截图 A′ 未采用：{exc}")
    except OSError:
        pass
    return []


def _operator_fallback_evidence_for_section(host: str, section: str, models: list[str]) -> dict[str, Any]:
    """Describe whether A′ came from a retained record or local image/OCR."""
    module = _site_inventory_module()
    if module is not None and SITE_MODEL_INVENTORY:
        info = module.site_info(SITE_MODEL_INVENTORY, host)
        record = info.get("operator_listing") if isinstance(info, dict) else None
        if isinstance(record, dict) and record.get("complete") is True:
            source_document = str(record.get("source_document") or "").strip()
            document_path = Path(source_document) if source_document else None
            return {
                "source_kind": str(record.get("source_kind") or "operator_listing"),
                "source": str(record.get("source") or ""),
                "fetched_at": str(record.get("fetched_at") or ""),
                "source_document_name": document_path.name if document_path else "",
                "source_document_available": bool(document_path and document_path.is_file()),
                "source_pages": str(record.get("source_pages") or ""),
                "model_count": len(models),
                "status": "retained_operator_evidence",
            }
    try:
        from operator_listing import load_operator_listing_evidence
        detail = load_operator_listing_evidence(host, section)
    except (ImportError, OSError, ValueError):
        detail = {"models": models, "files": []}
    return {
        "source_kind": "operator_screenshot",
        "fetched_at": "",
        "model_count": len(models),
        "status": "local_screenshot_ocr_or_sidecar",
        "files": detail.get("files", []) if isinstance(detail, dict) else [],
    }

_MODEL_EVIDENCE_CACHE: dict[tuple[str, str], list[str]] | None = None


def model_evidence_path() -> Path:
    raw = os.environ.get("MODEL_EVIDENCE_FILE", "").strip()
    return Path(raw) if raw else Path(__file__).with_name("model_evidence.json")


def load_model_evidence() -> dict[tuple[str, str], list[str]]:
    """Manual evidence fallback for sites whose website/probe is unavailable."""
    global _MODEL_EVIDENCE_CACHE
    if _MODEL_EVIDENCE_CACHE is not None:
        return _MODEL_EVIDENCE_CACHE
    result: dict[tuple[str, str], list[str]] = {}
    try:
        data = json.loads(model_evidence_path().read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        _MODEL_EVIDENCE_CACHE = result
        return result
    rows = data.get("evidence") if isinstance(data, dict) else data
    if isinstance(rows, list):
        for row in rows:
            if not isinstance(row, dict):
                continue
            host = str(row.get("host") or "").strip()
            section = str(row.get("section") or "").strip()
            models = row.get("models")
            if host and section and isinstance(models, list):
                key = (host, section)
                result[key] = list(dict.fromkeys(
                    [*result.get(key, ()), *(str(m) for m in models if m)]))
    _MODEL_EVIDENCE_CACHE = result
    return result


MODEL_404_TTL_FILE = Path(os.environ.get("MODEL_404_TTL_FILE", "")) if os.environ.get("MODEL_404_TTL_FILE") else Path(__file__).with_name("model_404_ttl.json")


def _key_fingerprint(value: str) -> str:
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def filter_model_404(host: str, section: str, source_keys: tuple[str, ...], models: list[str]) -> list[str]:
    """Drop only key+model pairs whose 24h 404 TTL is still active."""
    import time
    try:
        data = json.loads(MODEL_404_TTL_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return models
    records = data.get("records") if isinstance(data, dict) else data
    if not isinstance(records, list):
        return models
    now = time.time()
    keys = {str(k) for k in source_keys}
    fingerprints = {_key_fingerprint(k) for k in keys}
    blocked = set()
    for row in records:
        if not isinstance(row, dict) or str(row.get("host", "")).lower() != host.lower():
            continue
        if str(row.get("section", "")) != section:
            continue
        if float(row.get("until", 0) or 0) <= now:
            continue
        if not ({str(row.get("api_key", "")), str(row.get("key_sha256", ""))} & (keys | fingerprints)):
            continue
        blocked.add(model_key(str(row.get("model", ""))))
    if not blocked:
        return models
    return [name for name in models if model_key(name) not in blocked]


def record_model_404(host: str, section: str, api_key: str, model: str, ttl_seconds: int = 86400) -> None:
    """Persist a key+model 404 negative evidence entry for the TTL filter."""
    import time
    try:
        data = json.loads(MODEL_404_TTL_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        data = {"records": []}
    records = data.setdefault("records", []) if isinstance(data, dict) else []
    now = time.time()
    kept = []
    for row in records:
        if not isinstance(row, dict):
            continue
        try:
            until = float(row.get("until", 0) or 0)
        except (TypeError, ValueError):
            continue
        if until > now:
            kept.append(row)
    # Persist only the fingerprint.  The filter still accepts legacy plaintext
    # records, but new evidence must never write the credential itself.
    kept.append({"host": host, "section": section,
                 "key_sha256": _key_fingerprint(api_key), "model": model,
                 "until": now + max(60, int(ttl_seconds))})
    temp = MODEL_404_TTL_FILE.with_name(
        "%s.%s.%s.tmp" % (MODEL_404_TTL_FILE.name, os.getpid(), time.time_ns()))
    try:
        temp.write_text(json.dumps({"records": kept}, ensure_ascii=False, indent=2),
                        encoding="utf-8")
        os.replace(temp, MODEL_404_TTL_FILE)
    finally:
        if temp.exists():
            try:
                temp.unlink()
            except OSError:
                pass


def models_for(
    plan_models: dict[str, list[str]], section: str, host: str,
    *, strict_probe: bool = False, track_inventory: bool = True, credential_inventory: list[str] | None = None,
    source_url: str = "", source_keys: tuple[str, ...] = (),
    separate_permission_groups: bool = False, permission_group: str | None = None,
    require_evidence: bool = False,
) -> list[str]:
    """Select one site section using source tiers, optional availability and current declarations.

    strict_probe 默认关闭：按规则④/⑤逐站定段（见 probe_site_tiers），并按动态版本
    下限追加站方自造型号（见 probe_site_additions）。strict_probe=True 只按探活清单
    重排两段、丢掉测不通的最新段，与规则④冲突，仅保留给显式调用。
    """
    kind = SECTION_KIND[section]
    new_scope = False
    if SOURCE_CREDENTIAL_SCOPES is not None and source_url and source_keys:
        address = normalize_base_url(source_url, section)
        new_scope = any((section, address, key) not in SOURCE_CREDENTIAL_SCOPES for key in source_keys)
    current_probe_scope = bool(source_url and source_keys and any(
        getattr(result, "attempted", False)
        and getattr(result, "host", "") == host
        and getattr(result, "section", "") == section
        and getattr(result, "api_key", "") in source_keys
        and getattr(result, "origin", "")
        and normalize_base_url(result.origin, section) == normalize_base_url(source_url, section)
        for result in PROBE_RESULTS
    ))
    # credential_scope_conflicts builds the selection from this run's own
    # live results before rendering. Reuse its permission boundaries even
    # when a missing key made a live attempt that returned no directory.
    confirmed = scope_models(section, source_url, source_keys) if credential_inventory is None else None
    if confirmed is not None:
        return confirmed
    # Credential lookups use exact bindings below. A retained site-wide
    # aggregate is for unkeyed catalogue views, never for a keyed lookup.
    site_evidence = [] if separate_permission_groups else site_probe_models(
        host, section, source_url, allow_cached_peers=not source_keys)
    tier = list(plan_models.get(kind, []))
    scope_named_versions = None
    browser_models = None
    endpoint_models: set[str] = set()
    recipe = SITE_MODEL_SOURCE_RECIPES.get(host, {}) or {}
    operator_fallback_allowed = ((recipe.get("model_source") == "operator_listing"
                                  or recipe.get("allow_operator_listing") is True)
                                 and recipe.get("login_method") == "linuxdo"
                                 and host.strip().lower() in BROWSER_INVENTORY_OPERATOR_FALLBACK_HOSTS)
    probe_stamp = _latest_probe_timestamp(host, section, source_keys, source_url)

    scoped_success = False
    scoped = []
    successful = []
    addressed = [r for r in PROBE_RESULTS if source_keys and r.origin and r.api_key and host_of(r.origin) == host]
    if addressed:
        scoped = [r for r in addressed if r.section == section and r.api_key in source_keys
                  and normalize_base_url(r.origin, section) == normalize_base_url(source_url, section)]
        scoped_attempts = [r for r in scoped if r.attempted]
        successful = [r for r in scoped if _complete_probe_directory(r)]
        scoped_success = bool(successful)
    else:
        scoped_attempts = []

    def fresh_website(record):
        stamp = _iso_timestamp(record.get("fetched_at"))
        if not (current_probe_scope or new_scope):
            return True
        current_since = MODEL_GENERATION_STARTED_AT
        cutoff = int(current_since) if current_since is not None else probe_stamp
        if stamp is None or cutoff is None or stamp < cutoff:
            return False
        if scoped_success and "endpoint_rows" in record:
            module = _site_inventory_module()
            return module is not None and module.observed_endpoint_rows(record) is not None
        return True

    if source_keys and SITE_MODEL_INVENTORY:
        module = _site_inventory_module()
        if module is not None:
            record_filter = fresh_website if current_probe_scope or new_scope else None
            # Live probes and reconciled offline receipts already have explicit paths.
            # A cache timestamp alone never establishes a current API result.
            if credential_inventory is None and not new_scope:
                credential_inventory = module.credential_models(
                    SITE_MODEL_INVENTORY, host, source_url, source_keys, section_name=section,
                    record_filter=record_filter)
            browser_models = module.credential_models(
                SITE_MODEL_INVENTORY, host, source_url, source_keys,
                record_name="browser_model_lists", section_name=section,
                record_filter=record_filter)
            if browser_models:
                endpoint_models.update(module.credential_models(
                    SITE_MODEL_INVENTORY, host, source_url, source_keys, record_name="browser_model_lists",
                    section_name=section, require_endpoint_rows=True, record_filter=record_filter) or ())
    if site_evidence and source_keys and not current_probe_scope and credential_inventory is None:
        credential_inventory = list(site_evidence)
    scoped_observation = credential_inventory is not None or browser_models is not None or scoped_success
    if credential_inventory is None and source_url and source_keys:
        address = normalize_base_url(source_url, section)
        recovered = [RECOVERY_PROBE_MODELS.get((section, address, key)) for key in source_keys]
        if all(names is not None for names in recovered):
            credential_inventory = sorted(set().union(*(set(names) for names in recovered)))
            scoped_observation = True
    configured_bases = SITE_SCOPE_BASES.get((host, section), ())
    distinct_bases = bool(source_keys) and len(configured_bases) > 1

    def matches_site_scope(listing, require_common=scoped_observation):
        # Website capture precedes the directory request in one run, so use
        # the run's start time to distinguish it from a previous capture.
        # A′ remains the retained operator screenshot after a non-human-
        # verification LinuxDo failure. Its age does not make it a current
        # login receipt, but the matrix still allows it as fallback input.
        if (not fresh_website(listing)
                and not (not new_scope and operator_fallback_allowed and _is_operator_model_listing(listing))):
            return False
        if scoped_success and not listing.get("source"):
            # A section-level store without a source URL is not necessarily
            # bound to the current key.  A successful key probe owns this scope;
            # only host-wide public listings may still supplement it.
            return False
        verified_group = (permission_group and listing.get("permission_group_verified") is True
                          and listing.get("permission_group") == permission_group)
        if separate_permission_groups and not verified_group:
            return False
        verified_website = (
            listing.get("source_kind") == "website_session"
            and listing.get("login_verified") is True
            and re.fullmatch(r"[0-9a-f]{12}", str(listing.get("account_fingerprint") or ""))
            and re.fullmatch(r"[0-9a-f]{12}", str(listing.get("site_user_fingerprint") or ""))
            and type(listing.get("page_count")) is int and listing["page_count"] > 0
        )
        verified_operator = (
            bool(listing.get("temporary_exception"))
            and _generation_listing_allowed(host, listing, "operator_listing")
        )
        if (source_keys and require_common and listing.get("generation_scope") != "site"
                and not verified_group and not verified_website and not verified_operator):
            return False
        listed_base = listing.get("base-url") or listing.get("base_url")
        if listed_base and source_url:
            try:
                return normalize_base_url(listed_base, section) == normalize_base_url(source_url, section)
            except (AttributeError, InjectorError, TypeError, ValueError):
                return False
        return not distinct_bases

    # Site-wide observations supplement scoped sources only when their
    # local generation scope authorizes this base.
    inventory = _inventory_models(host, section, track_inventory, scope_matches=matches_site_scope)
    typed_listing = _site_inventory_module().section(SITE_MODEL_INVENTORY, host, section) if SITE_MODEL_INVENTORY else None
    if typed_listing and not matches_site_scope(typed_listing, require_common=scoped_observation):
        typed_listing = None
    public = _site_inventory_module().site_info(SITE_MODEL_INVENTORY, host).get("public_listing", {}) if SITE_MODEL_INVENTORY else {}
    public_endpoint_evidence = (
        public.get("complete") is True and bool(public.get("endpoint_rows"))
        and bool(_site_inventory_module().checked_on(public))
        and host_of(str(public.get("source") or "")) == host
    )
    # Union every applicable website catalogue into the inventory.  This is
    # deliberately additive: a failed/short probe must not delete a model that
    # the website still lists.
    union_models: list[str] = []
    for listing_name, listing in ((section, typed_listing), ("public_listing", public)):
        if not listing or not _generation_listing_allowed(host, listing, listing_name):
            continue
        # A successful live probe owns the scoped section; do not let an
        # unbound section-level store widen it.  Public host-wide listings
        # still supplement it below.
        if listing is typed_listing and scoped_success:
            continue
        if listing is public and host_of(str(public.get("source") or "")) != host:
            continue
        # A section-level (unbound) listing needs the normal scope binding;
        # only the host-wide public listing may supplement a keyed probe.
        require_common = listing is not public
        if not matches_site_scope(listing, require_common=require_common and scoped_observation):
            continue
        listed = listing.get("models") or []
        if "endpoint_rows" in listing:
            from browser_inventory import filter_models
            listed = filter_models(listed, section, listing["endpoint_rows"])
        union_models.extend(str(name) for name in listed if name)
    if inventory is None:
        inventory = union_models or None
    elif union_models:
        inventory = list(dict.fromkeys([*inventory, *union_models]))
    if inventory and typed_listing is None:
        if "endpoint_rows" in public and matches_site_scope(public):
            from browser_inventory import filter_models
            endpoint_models.update(filter_models(inventory, section, public["endpoint_rows"]))
    if browser_models is not None:
        inventory = list(dict.fromkeys([*(inventory or ()), *browser_models]))
    if SITE_MODEL_INVENTORY and browser_models is None and (module := _site_inventory_module()) is not None:
        # A′ remains additive when the live endpoint returned B.  The fallback
        # host set is populated only after a non-human-verification LinuxDo
        # website collection failure, so the two approved evidence sources
        # can be unioned without treating a screenshot as a login receipt.
        allow_operator = operator_fallback_allowed
        directory = module.generation_website_listing(
            SITE_MODEL_INVENTORY, host, allow_operator=allow_operator,
            model_page_hosts=recipe.get("model_page_hosts", ()),
            accepts=lambda listing: (_generation_listing_allowed(host, listing)
                and matches_site_scope(listing, require_common=scoped_observation or not listing.get("endpoint_rows"))))
        if directory and not module.probe_only(source_url or host):
            from browser_inventory import filter_models
            if "endpoint_rows" in directory:
                directory_models = filter_models(directory["models"], section, directory["endpoint_rows"])
            else:
                directory_models = [name for name in directory["models"] if kind == "openai" or
                                    model_family(name.rsplit("/", 1)[-1], ACTIVE_CATALOG) == kind]
            inventory = list(dict.fromkeys([*(inventory or ()), *directory_models]))
            endpoint_models.update(directory_models)
            if track_inventory:
                SITE_INVENTORY_USED[(host, section)] = module.checked_on(directory)
    if inventory is not None and source_url and source_keys and (host, section) in RECOVERY_EVIDENCE:
        address = normalize_base_url(source_url, section)
        proven = set().union(*(_website_models_for_new_type(host, section, address, key) for key in source_keys))
        inventory = [name for name in inventory if name in proven] or None
    if separate_permission_groups:
        # Confirmed permission groups are isolated credentials; a host-wide
        # catalogue must never be merged across them.
        inventory = None

    # Probe result / availability. "清单" below means site_model_inventory.json
    # (the saved webpage check), never the public CPA catalogue.
    per = PROBE_REACHABLE_BY_HOST.get(host) or {}
    reach = per.get(kind)
    # Host summaries may be sets. Establish a deterministic order only where
    # the source supplied none. Preserve the order of each actual directory.
    if isinstance(reach, (set, frozenset)):
        reach = sorted(reach)
    statuses = PROBE_SUCCESS_BY_HOST.get(host) or {}
    probe_success = statuses.get(kind)
    if strict_probe and probe_success is None and reach is not None:
        probe_success = True
    if kind == "openai":
        available = (values for family, values in per.items() if statuses.get(family) is not False)
        reach = sorted(set().union(*available)) if per else None
        probe_success = any(statuses.values()) if statuses else None
    # Host summaries group model families, not authenticated directory routes.
    # A keyed lookup can only borrow a successful directory for its exact
    # protocol and normalized base (site_evidence above), never that summary.
    if source_url and source_keys and (PROBE_RESULTS or new_scope):
        # A host summary cannot authorize a credential absent from the source.
        # Raw probe attempts are per-key evidence. A host-level summary is
        # unsafe to borrow when such attempts exist because it may describe a
        # sibling credential. With no raw attempts, retain the persisted
        # summary so the before-rules webpage/probe union remains reproducible.
        reach, probe_success = None, None
    if source_keys and scoped:
        # Every successful configured key contributes models it can serve.
        # A failed or unprobed sibling does not erase successful peer evidence.
        if scoped:
            if scoped_success:
                reach = list(dict.fromkeys(name for r in successful for name in r.models))
                probe_success = True
            elif scoped_attempts:
                reach, probe_success = None, False
    elif not (source_url and source_keys) and (host, section) in PROBE_EMPTY_SECTIONS and not inventory and probe_success is not False:
        return [DISABLED_MODEL_NAME]
    if probe_success is False:
        reach = None
    if credential_inventory is not None and not scoped_success:
        # The stored key response is the last scoped API observation. Host-wide
        # probes can describe a sibling key and must not widen this one.
        # A legacy host-level probe summary with no raw attempts is the only
        # exception. In that replay case the saved browser directory and the
        # summary are the two evidence tiers for the same selected scope, so
        # retain their union for the before-rules inventory.
        if reach and browser_models is not None and not PROBE_RESULTS:
            reach = list(dict.fromkeys([*reach, *credential_inventory]))
        else:
            reach = list(dict.fromkeys(credential_inventory))
        probe_success = True
    if (current_probe_scope and source_keys and inventory is None and not probe_success
            and credential_inventory is None and not site_evidence):
        # A failed current probe is not a complete empty directory.  Do not
        # reuse a host-wide model set that could belong to a sibling key.
        # Discovery carries no result. Generation keeps the credential disabled
        # with a placeholder so an unchecked entry cannot expose any model.
        if MODEL_GENERATION_STARTED_AT is not None and not require_evidence:
            return _source_model_fallback(section, host, source_url, source_keys) or [DISABLED_MODEL_NAME]
        return []
    if require_evidence and inventory is None and not probe_success:
        return []
    if (MODEL_GENERATION_STARTED_AT is not None and source_url and source_keys
            and inventory is None and not probe_success and not reach):
        return _source_model_fallback(section, host, source_url, source_keys) or [DISABLED_MODEL_NAME]
    spec = site_section(host, section)
    required = {m.name for m in spec.models if m.required} if spec else set()
    required_keys = {model_key(name) for name in required}
    required.update(name for source in (reach, inventory) for name in (source or ())
                    if model_key(name) in required_keys)
    typed = set(endpoint_models)
    text_models = set(endpoint_models)
    if spec:
        text_models.update(m.name for m in spec.models if "text" in {v.lower() for v in m.output_modalities})
    # Unknown aliases require an explicit protocol record, not merely an
    # occurrence in an aggregate /models directory.
    for name in (typed_listing or {}).get("models", []):
        if model_family(name.rsplit("/", 1)[-1], ACTIVE_CATALOG) is None:
            typed.add(name)
    for name in required:
        if model_family(name.rsplit("/", 1)[-1], ACTIVE_CATALOG) is None:
            typed.add(name)
    def admitted(names):
        return [name for name in names if _admitted_model_family(name, kind, typed, text_models)
                and (name in required or not LOW_TIER_RE.search(name))]

    raw_probe_names = [name for result in scoped
                       if _complete_probe_directory(result)
                       for name in result.models]
    if not scoped and not source_keys:
        raw_probe_names = [name for result in PROBE_RESULTS
                           if result.host == host and result.section == section
                           and _complete_probe_directory(result)
                           for name in result.models]
    probe_names_for_type = [name for name in (raw_probe_names or list(reach or ()))
                             if _admitted_model_family(name, kind, typed, text_models)]
    website_names_for_type = [name for name in (inventory or ())
                              if _admitted_model_family(name, kind, typed, text_models)]
    raw_probe_keys = {model_key(name) for name in probe_names_for_type}
    raw_website_keys = {model_key(name) for name in website_names_for_type}
    SITE_MODEL_CROSSCHECK[(host, section)] = {
        "probe_only": sorted(raw_probe_keys - raw_website_keys),
        "web_only": sorted(raw_website_keys - raw_probe_keys),
        "both": sorted(raw_probe_keys & raw_website_keys),
    }

    trusted_names = set(browser_models or ())
    trusted_inventory = (
        not source_keys
        or credential_inventory is not None
    )
    if inventory and trusted_inventory:
        trusted_names.update(inventory)
    if scoped_success or credential_inventory is not None:
        trusted_names.update(reach or ())
    trusted_required = required_keys & {model_key(name) for name in trusted_names}
    required_exceptions = set()

    def evidence_tiers(names):
        chosen = select_two_probe_tiers(names, kind, endpoint_models=typed, required_models=required,
                                        text_models=text_models)
        ordinary = {model_key(name) for name in chosen}
        for name in names:
            key = model_key(name)
            if key not in trusted_required or key in ordinary:
                continue
            family = _admitted_model_family(name, kind, typed, text_models)
            if not family or _claude_model_below_global_floor(name, ACTIVE_CATALOG):
                continue
            family, base = _ranking_identity(family, name)
            version = parse_version(base)
            line = product_line(family, base)
            versions = {parse_version(n.rsplit("/", 1)[-1]) for n in catalog_kind_ids(ACTIVE_CATALOG, family)
                        if product_line(family, n) == line}
            if version is not None and sum(v > version for v in versions if v is not None) == 2:
                chosen.append(name)
                required_exceptions.add(key)
        return chosen

    reach_keys: set[str] = set()
    if probe_success:
        # Rule 1/2: union of the probe's real models and the webpage list,
        # then same-type latest + next-latest. No public catalogue.
        probe_names = admitted(reach or ())
        web_names = admitted(inventory or ())
        if scoped_success and source_url:
            address = normalize_base_url(source_url, section)
            for key in source_keys:
                LIVE_WEBSITE_SELECTION[section, address, key] = frozenset(web_names)
        real = list(dict.fromkeys([*probe_names, *web_names]))
        scope_named_versions = _scope_named_versions(real, kind)
        if not real:
            return [DISABLED_MODEL_NAME]
        reach_keys = {model_key(x) for x in real}
        tier = evidence_tiers(real)
        if not tier:
            # The upstream returned models, but none belong to this section
            # (e.g. a codex section that only exposed deepseek-*).  Treat the
            # effective count as zero and keep the key disabled.
            warn_model_once(
                f"{host}/{section}: 检测到 {len(real)} 个模型，但本类型有效模型为 0；"
                "按无模型处理，写 cpa-disabled-placeholder 并停用该条目")
            return [DISABLED_MODEL_NAME]
        # Real sources are authoritative; declarations must not narrow or
        # extend this model list.
        spec = None
    else:
        # Rule 3/4: union the webpage list and any surviving probe evidence.
        if inventory is not None:
            web_names = admitted(inventory)
            probe_names = admitted(reach or ())
            combined = list(dict.fromkeys([*web_names, *probe_names]))
            if combined:
                scope_named_versions = _scope_named_versions(combined, kind)
                reach_keys = {model_key(x) for x in combined}
                tier = evidence_tiers(combined)
            else:
                # A complete but empty website catalogue is authoritative for
                # this section; do not fall back to the global catalogue.
                tier = []
        elif reach:
            reach_keys = {model_key(x) for x in reach}
            kept = probe_site_tiers(
                tier, kind, reach_keys,
                note=lambda text: warn_model_once(f"{host}/{section}: {text}"))
            kept.extend(probe_site_additions(kind, reach, kept))
            kept_keys = {model_key(m) for m in kept}
            tier = ([m for m in tier if model_key(m) in kept_keys]
                    + [m for m in kept if model_key(m) not in {model_key(x) for x in tier}])
        spec = site_section(host, section)
        # A probe-enabled declaration is checked against the live directory.
        # This prevents a stale declaration (for example an old gpt-6.2 list)
        # from becoming the generated range when no CLI probe happened to run.
        if inventory is None and spec is not None and source_keys and source_url and host in PROBE_ENABLED_HOSTS:
            live = live_declared_models(section, host, source_url, tuple(source_keys))
            if live is not None:
                inventory = live
                live_names = admitted(live)
                scope_named_versions = _scope_named_versions(live_names, kind)
                tier = evidence_tiers(live_names)
                if track_inventory and live:
                    SITE_INVENTORY_USED[(host, section)] = time.strftime("%Y-%m-%d")
        # A webpage list is the only real source for rule 3; do not append
        # declarations outside it. Declarations are used only when no webpage
        # list and no probe success exist.
    # 已在前面合并合格网页和检测结果。此处的 listed 仅供无成功检测时处理站点声明。
    # 清单是该站这一段公布的范围，在范围内按两段式收敛；声明里标了 required / verified 的
    # 自定义型号照旧补上，声明里其余的普通型号以清单为准。之后的别名派生、规范写法、
    # 去重与过滤，和别的来源走的是下面同一段代码。
    listed = None if probe_success else inventory
    listed_keys: set[str] = set()
    if listed is not None:
        # 网站核对清单是人工打开站点页面核对过的真实模型范围。与探活成功
        # 同一口径：只在清单内部按同类型最新 + 次最新两段裁剪，不从目录补充。
        out = list(tier)
        listed_keys = {model_key(m) for m in listed}
        outside = [m.name for m in (spec.models if spec is not None else ())
                   if model_key(m.name) not in listed_keys]
        if outside:
            warn_model_once(
                f"{host}/{section}: 站点声明里的 {'、'.join(outside)} 不在网站核对清单的范围内，没有写入"
                "（清单优先于声明）。请核对该站公布的模型清单")
    elif spec is None:
        # No declaration: follow the documented precedence.  A source config
        # model list is NOT evidence of current upstream availability; if
        # normal generation already handled missing evidence above before selecting tiers.
        out = tier
    else:
        if probe_success:
            # Detected models are authoritative. required only protects a model
            # from tier trimming; it must not force a model onto a site that did
            # not return it. A manually verified custom model may opt in.
            names = [m.name for m in spec.models
                     if model_key(m.name) in reach_keys
                     and declared_model_is_current(m, section, plan_models)]
            if spec.mode == "replace" and not names:
                # A section explicitly excluded with excluded-models: ["*"] is
                # intentionally inert (for example AgentRouter has no Claude
                # models but its Claude keys remain disabled). Probe
                # reachability must not reject declarations that are meant to
                # stay excluded; otherwise the whole config generation fails.
                excluded_all = any(str(value).strip() == "*"
                                   for value in (spec.props.get("excluded-models") or ()))
                if excluded_all:
                    if reach_keys:
                        # The upstream now publishes models; use the actual
                        # probe list (still disabled by excluded-models until an
                        # operator removes the exclusion).
                        names = list(tier)
                    else:
                        names = [m.name for m in spec.models
                                 if is_disabled_placeholder(m)
                                 or declared_model_is_current(m, section, plan_models)]
                        if not names:
                            names = [DISABLED_MODEL_NAME]
                else:
                    raise InjectorError(
                        f"{host}/{section}: 探活成功但声明的模型均不在上游清单，"
                        "拒绝写入不可用模型；请删除该声明或标记 verified: true")
        elif spec.mode == "replace" and not reach:
            names = [m.name for m in spec.models if not LOW_TIER_RE.search(m.name) and not is_non_text_model(m.name)]
        else:
            names = [m.name for m in spec.models if declared_model_is_current(m, section, plan_models)]
        # 交集与补齐都按判等键：声明里写 claude-fable-5.1、分档算出
        # claude-fable-5-1 时，必须认成同一个（否则交集为空 / 重复追加）。
        if spec.mode == "defaults" and not probe_success and listed is None:
            # 只有没有网站证据时才用声明两段式；网站清单存在时以清单为准。
            # 例如 windhub 的声明只写 grok-4.7，但网站清单还有 kimi-k3.1-pro。
            # 旧逻辑会在这里用声明覆盖清单，导致真实型号丢失。
            # 默认声明也要按两段式收敛：例如 ccll 的实际清单里有
            # gpt-5.5 / 5.6 / 6，只保留 6 与 5.6 两段，5.5 属于第三段。
            declared = [m.name for m in spec.models]
            two_tier = select_two_probe_tiers(declared, kind)
            out = two_tier or declared
            # required 的站点自定义协议模型（例如 gpt-6-astra-cc-format）
            # 不是标准 claude-* 名字，但仍属于该站 Claude 段，必须保留。
            for m in spec.models:
                if m.required and model_key(m.name) not in {model_key(x) for x in out}:
                    out.append(m.name)
        elif spec.mode == "replace":
            # 该站该段只有声明的这些模型：先取分档结果与声明的交集（保留分档顺序），
            # 再把声明里有、分档没选中的按声明顺序补上 —— 否则会出现「该站只提供 A，
            # 分档算出 B，交集为空」导致一个模型都不写。
            allowed = {model_key(n) for n in names}
            kept = [m for m in tier if model_key(m) in allowed]
            kept_keys = {model_key(m) for m in kept}
            for m in names:
                if model_key(m) not in kept_keys:
                    kept.append(m)
                    kept_keys.add(model_key(m))
            if kept:
                out = kept
            else:
                warn_model_once(f"{host}/{section}: 站点声明无符合当前模型策略的条目，回落到来源目录最新两段")
                out = tier
        else:
            out = list(tier)
            out_keys = {model_key(m) for m in out}
            for m in names:
                if model_key(m) not in out_keys:
                    out.append(m)
                    out_keys.add(model_key(m))
    # 别名派生（全局规则，实测 12 个主机在用）。对已派生的清单幂等。
    # 放在这里而非只在 build_plan 做，是为了让站点声明的模型也能派生出后缀。
    #
    # 最后统一成规范写法并按判等键去重（用户口径 2026-10-15：
    # 判等后一律写目录里的官方名）。目录里没有的站方自造型号原样保留。
    alias_bases = out if kind == "claude" else [m for m in out if not m.lower().endswith("-cc-format")]
    if probe_success or listed is not None:
        chosen = dedupe_models(alias_bases)
    else:
        chosen = dedupe_models(apply_alias_suffixes(alias_bases))
    if section == SECTION_OPENAI:
        chosen = [m for m in chosen if is_allowed_openai_model(m)]
    # 内部路由别名在所有段都可能出现（例如 openai-compatibility 里转发 gemini）。
    chosen = [m for m in chosen if not GEMINI_INTERNAL_ALIAS_RE.search(m)]
    chosen = [m for m in chosen if not LEGACY_OPENAI_RE.search(m)]
    chosen = [m for m in chosen if _text_output_supported(m, ACTIVE_CATALOG, text_models)]
    chosen = apply_catalog_version_floor(chosen, kind, scope_named_versions=scope_named_versions)
    # required 的站方变体可能带 fast/mini 之类的名字；显式 required 不再被低档过滤。
    if spec is not None and not probe_success and listed is None:
        have = {model_key(x) for x in chosen}
        for m in spec.models:
            if not m.required or model_key(m.name) in have or not _admitted_model_family(m.name, kind, typed, text_models):
                continue
            chosen.append(m.name)
            have.add(model_key(m.name))
    if spec is not None and listed is None and spec.models:
        chosen = [name for name in chosen if is_disabled_placeholder(name)
                  or _admitted_model_family(name, kind, typed | {m.name for m in spec.models
                     if model_family(m.name.rsplit("/", 1)[-1], ACTIVE_CATALOG) is None}, text_models)]
    chosen = apply_catalog_version_floor(chosen, kind, scope_named_versions=scope_named_versions)
    if not chosen and (listed is not None or probe_success or
                       (spec is not None and out and not apply_catalog_version_floor(
                           out, kind, scope_named_versions=scope_named_versions))):
        warn_model_once(
            f"{host}/{section}: 已取得站点模型清单，但按本类型和目录版本下限筛选后没有有效模型；"
            "按无有效模型处理，写 cpa-disabled-placeholder 并停用该条目")
        return [DISABLED_MODEL_NAME]
    if not chosen:
        # A declared section with no models, or one explicitly disabled by
        # excluded-models: ["*"], is allowed to stay empty. The credentials
        # remain in the config; CPA will expose no models for that section.
        if spec is not None and (not spec.models or any(
                str(value).strip() == "*" for value in (spec.props.get("excluded-models") or ()))):
            return []
        raise InjectorError(f"{kind}: 没有符合条件的模型来源，拒绝生成空模型清单")
    if listed and typed_listing is not None and credential_inventory is None and not browser_models:
        spellings = _site_upstream_spellings(host, section)
        chosen = [spellings.get(model_key(name), name) for name in chosen]
    # Any real evidence (probe or complete website inventory) is authoritative.
    # Do not keep a model that is absent from it, whether the stale value came
    # from custom_models.yaml, the source config, or the catalogue fallback.
    evidence_names: list[str] = []
    evidence: set[str] = set()
    if probe_success:
        evidence_names.extend(reach or ())
    if inventory is not None:
        evidence_names.extend(inventory)
    evidence = {model_key(name) for name in evidence_names}
    if evidence:
        def _evidence_allowed(name: str) -> bool:
            key = model_key(name)
            if key in evidence or is_disabled_placeholder(name):
                return True
            for base in evidence_names:
                for suffix in ACTIVE_ALIAS_SUFFIXES.get(base, ()):
                    if key == model_key(f"{base}-{suffix}"):
                        return True
            return False

        dropped = [name for name in chosen if not _evidence_allowed(name)]
        if dropped:
            warn_model_once(f"{host}/{section}: 实时证据不含 "
                            + "、".join(dropped) + "，已从输出删除")
            chosen = [name for name in chosen if _evidence_allowed(name)]
        if not chosen:
            fallback = apply_catalog_version_floor(evidence_tiers(admitted(evidence_names)), kind,
                                                   scope_named_versions=scope_named_versions)
            if fallback:
                chosen = fallback
                warn_model_once(f"{host}/{section}: 按实时证据回退到 "
                                + "、".join(fallback))
            else:
                chosen = [DISABLED_MODEL_NAME]
    REQUIRED_THIRD_MODELS.update((host, section, name) for name in chosen
                                 if model_key(name) in required_exceptions)
    return filter_model_404(host, section, source_keys, chosen)


def build_plan_models(
    catalog: dict[str, Any],
    reachable: dict[str, set[str]] | None = None,
    manual_extra: dict[str, list[str]] | None = None,
    log_drop=None,
) -> dict[str, list[str]]:
    """
    算出四种类型各自的模型清单。**build_plan 与图形界面共用这一个函数** ——
    界面若另写一份，两边迟早给出不同答案（2026-10-14 实测：界面预览漏了
    apply_alias_suffixes，claude 段一律少算 4 个）。

    reachable 为空 = 未开启线上检测，纯按目录算（零探活的默认路径）。
    """
    _rc = reachable or {}
    _me = manual_extra or {}
    _lg = log_drop if _rc else None
    out: dict[str, list[str]] = {}
    for kind in ("codex", "claude", "gemini"):
        out[kind] = apply_alias_suffixes(
            select_models_with_reachability(
                catalog, kind, _rc.get(kind), _me.get(kind, ()), _lg)
        )
    out["openai"] = apply_alias_suffixes(
        select_openai_models(catalog, _rc, _me, _lg)
    )
    # xAI 原生段使用目录里的 grok 组；目录没有时不强行填。
    out["grok"] = apply_alias_suffixes(
        select_models_with_reachability(catalog, "grok", _rc.get("grok"),
                                        _me.get("grok", ()), _lg)
    ) if line_buckets(catalog, "grok") else []
    return out


@dataclass(frozen=True)
class WritePreview:
    """某站某段「生成时模型清单会变成什么」的预览结果。"""
    models: list[str]     # 最终清单
    applies: bool         # False = 生成时这段的模型清单根本不会被改动
    note: str             # 一句话说明来源，直接给界面显示


def preview_write(
    section: str,
    host: str | None,
    plan_models: dict[str, list[str]],
    existing_models: list[str] | None = None,
    mode: str | None = None,
    declared_names: list[str] | None = None,
    openai_site_exists: bool = False,
) -> WritePreview:
    """Preview the exact writer selection for an existing or new site section."""
    have = list(existing_models or [])
    # 这一段若按网站核对清单定模型，说明里要写出来：否则看不出声明的普通型号为什么没写进去。
    day = inventory_checked_on(host, section)
    listed_note = (None if day is None else
                   "按网站核对清单" + (f"（{day} 核对）" if day else "") + "的范围取最新两段")

    if mode is None:
        want = models_for(plan_models, section, host, track_inventory=False)
        return WritePreview(
            models=list(want), applies=True,
            note=("%s：现有 %d 个，写出 %d 个" % (listed_note or "按来源目录最新两段更新", len(have), len(want))))

    key = (host, section)
    old = SITE_SECTIONS.get(key)
    old_models = {model_key(model.name): model for model in old.models} if old else {}
    SITE_SECTIONS[key] = SectionSpec(
        mode=mode,
        models=tuple(old_models.get(model_key(n), ModelSpec(n)) for n in (declared_names or ())),
        declared=True,
    )
    try:
        written = models_for(plan_models, section, host, track_inventory=False)
    finally:
        if old is None:
            SITE_SECTIONS.pop(key, None)
        else:
            SITE_SECTIONS[key] = old
    if listed_note is not None:
        return WritePreview(
            models=list(written), applies=True,
            note=("%s，声明里标了 required / verified 的型号照旧补上：写出 %d 个" % (listed_note, len(written))))
    label = "只写你列的那些" if mode == "replace" else "标准清单 + 你补的"
    return WritePreview(
        models=list(written), applies=True,
        note=("已声明为「%s」：写出 %d 个" % (label, len(written))))


def apply_special_site_aliases(
    host: str | None, section: str, specs: list[ModelSpec]
) -> list[ModelSpec]:
    """Codex 专用：只给 SPECIAL_SITE_SLUGS 中的站点加站点 alias。

    新模型、重新探测出的模型都会经过本函数，因此不需要在声明文件里逐个
    枚举。其余站点原样返回，保留 CPA 的跨站 priority/weight failover。
    """
    if section != SECTION_CODEX or not host:
        return specs
    slug = SPECIAL_SITE_SLUGS.get(host)
    if not slug:
        return specs
    # 裸名与站点 alias 都注册。force-mapping 只把 alias 注册成公开模型 ID，
    # 单写 alias 会让调用方用真实模型名（gpt-6.1-sol）时到不了这把凭证。
    # 过去靠入口处的 apply_generation_source_policy 给源配置补裸名，但条目一旦
    # 被重新渲染（--update-all、新增账号）裸名就又丢了；在这里成对生成才稳。
    out: list[ModelSpec] = []
    for spec in specs:
        if is_disabled_placeholder(spec):
            out.append(replace(spec, alias="", force_mapping=False))
            continue
        alias = f"{spec.name}-{slug}"
        out.append(replace(spec, alias="", force_mapping=False))
        out.append(replace(spec, alias=alias, force_mapping=True))
    return out


def _catalog_spec_fields(spec: ModelSpec, section: str) -> ModelSpec:
    """Fill known optional CPA model fields from the live catalogue and policy.

    Only fields explicitly present in the catalogue are added; absent values
    keep CPA's omitempty/default semantics. Declared explicit fields win.
    """
    legal = MODEL_ENTRY_FIELDS_BY_SECTION.get(section, set())
    if is_disabled_placeholder(spec):
        return spec
    changes: dict[str, Any] = {}
    # is-compat is a policy decision (Claude section, non-Claude model name),
    # independent of whether the catalogue has an entry for the custom name.
    if DERIVE_FIELDS and "is-compat" in legal and spec.is_compat is None and "is-compat" not in spec.specified_fields:
        compat = derive_is_compat(section, spec.name)
        if compat is not None:
            changes["is_compat"] = compat
            changes["auto_is_compat"] = True
    entry = None
    if ACTIVE_CATALOG and not is_disabled_placeholder(spec):
        idx = catalog_index(ACTIVE_CATALOG)
        candidate = spec.name
        entry = idx.get(candidate) or idx.get(canonical_model_name(candidate))
        if entry is None:
            key = model_key(candidate)
            entry = next((value for model_id, value in idx.items()
                          if model_key(model_id) == key), None)
        if entry is None and (DERIVE_FIELDS or spec.ref or candidate.lower().endswith("-cc-format")):
            ref = spec.ref
            if not ref:
                ref, _ = derive_ref_model(candidate, idx)
            if ref:
                entry = idx.get(ref) or idx.get(canonical_model_name(ref))
                if (entry and "max-context-length" in legal and spec.max_context_length is None
                        and "max-context-length" not in spec.specified_fields and catalog_context_length(entry)):
                    changes["derived_ctx_from"] = ref
    if entry:
        if "display-name" in legal and not spec.display_name and "display-name" not in spec.specified_fields:
            display = entry.get("display_name") or entry.get("displayName")
            if isinstance(display, str) and display.strip():
                changes["display_name"] = display.strip()
        if "max-context-length" in legal and spec.max_context_length is None and "max-context-length" not in spec.specified_fields:
            ctx = catalog_context_length(entry)
            if ctx:
                changes["max_context_length"] = ctx
        if "thinking" in legal and spec.thinking is None and "thinking" not in spec.specified_fields:
            thinking = entry.get("thinking")
            if isinstance(thinking, dict) and thinking:
                allowed = {"min", "max", "zero-allowed", "dynamic-allowed", "disable-type", "levels"}
                normalized = {}
                for key, value in thinking.items():
                    key = str(key).replace("_", "-")
                    if key in allowed:
                        normalized[key] = value
                if normalized:
                    changes["thinking"] = normalized
        if "support-configuration-update" in legal and "support-configuration-update" not in spec.specified_fields:
            value = entry.get("support_configuration_update")
            if isinstance(value, bool):
                changes["support_configuration_update"] = value
        if "image" in legal and "image" not in spec.specified_fields:
            value = entry.get("image")
            if isinstance(value, bool):
                changes["image"] = value
        if "input-modalities" in legal and not spec.input_modalities and "input-modalities" not in spec.specified_fields:
            value = entry.get("supportedInputModalities") or entry.get("input_modalities")
            if isinstance(value, list) and value:
                changes["input_modalities"] = tuple(str(x) for x in value)
        if "output-modalities" in legal and not spec.output_modalities and "output-modalities" not in spec.specified_fields:
            value = entry.get("supportedOutputModalities") or entry.get("output_modalities")
            if isinstance(value, list) and value:
                changes["output_modalities"] = tuple(str(x) for x in value)
        if "use-max-completion-tokens" in legal and "use-max-completion-tokens" not in spec.specified_fields:
            value = entry.get("use_max_completion_tokens")
            if isinstance(value, bool):
                changes["use_max_completion_tokens"] = value
    return replace(spec, **changes) if changes else spec


def model_specs_for(
    host: str | None, section: str, names: list[str]
) -> list[ModelSpec]:
    """
    把模型名清单映射成 ModelSpec，供渲染时取附加字段。
    未声明的名字合成为裸 spec（只写 name + 空 alias），与旧行为逐字节一致。
    特殊站点（AnyRouter/AgentRouter）在这里统一派生站点 alias，因此新检测
    到的模型也会自动获得 alias + force-mapping。
    """
    if section == SECTION_GEMINI:
        # The native executor supplies /models/ itself. Keep the original
        # resource names in pre-rule evidence and normalize only for rendering.
        names = list(dict.fromkeys(n.removeprefix("models/") if n.startswith("models/")
                                   and n.count("/") == 1 and len(n) > 7 else n for n in names))
    decl = declared_model_specs(host, section)
    # 按判等键查：声明里写 claude-fable-5.1 并带了 display-name 等附加字段，
    # 而清单里是规范写法 claude-fable-5-1 时，按字面查不到那些字段就会丢掉。
    by_key = {model_key(k): v for k, v in decl.items()}
    specs = [decl.get(n) or by_key.get(model_key(n)) or ModelSpec(n) for n in names]
    specs = [_catalog_spec_fields(spec, section) for spec in specs]
    return _pair_forced_aliases(apply_special_site_aliases(host, section, specs))


def _pair_forced_aliases(specs: list[ModelSpec]) -> list[ModelSpec]:
    """凡是「别名 + force-mapping」的模型，前面都配一条同名、别名为空的注册。

    force-mapping 只把别名注册成对外的模型 ID，单写别名时调用方用真实模型名到不了这把
    凭证。特殊站点的站点别名本来就成对生成；站点声明里自己写的别名此前不成对，于是
    第一次生成只有别名一条，下一次运行又被入口处的修复补上真实模型名 —— 对自己的产物
    再跑一遍不一致，声明了 update: true 的站点还会每次都报一条什么也不改的更新。
    在渲染这一处统一成对，入口修复只用来补旧配置。
    """
    bare = {spec.name for spec in specs if not spec.alias}
    out: list[ModelSpec] = []
    for spec in specs:
        if spec.alias and spec.alias != spec.name and spec.force_mapping and spec.name not in bare:
            # 这条注册没有别名、也不强制映射；这两个字段即使在声明里显式写过，也不带到它身上。
            out.append(replace(spec, alias="", force_mapping=False,
                               specified_fields=spec.specified_fields - {"alias", "force-mapping"}))
            bare.add(spec.name)
        out.append(spec)
    return out


def apply_alias_suffixes(models: list[str]) -> list[str]:
    """
    按中转站的后缀约定派生别名型号。
    这些名字不在线上权威目录里，是网关侧自定义约定，用户明确要求保留。
    仅当基础模型已入选时才派生，派生项紧跟其基础模型之后。
    """
    # 别名规则表的查找也要判等：规则键写 claude-opus-5，清单里若是
    # claude-opus.5（等效写法）同样该派生出 -max / -xhigh / -thinking。
    by_key = {model_key(k): v for k, v in ACTIVE_ALIAS_SUFFIXES.items()}
    have = {model_key(m) for m in models}
    out: list[str] = []
    for m in models:
        if LOW_TIER_RE.search(m) or is_non_text_model(m):
            continue
        out.append(m)
        for suf in by_key.get(model_key(m), ()):
            derived = f"{m}-{suf}"
            if LOW_TIER_RE.search(derived) or is_non_text_model(derived):
                continue
            if model_key(derived) not in have:
                out.append(derived)
                have.add(model_key(derived))
    # 去重保序（按判等键）
    seen: set[str] = set()
    uniq: list[str] = []
    for m in out:
        k = model_key(m)
        if k not in seen:
            seen.add(k)
            uniq.append(m)
    return uniq


# ---------------------------------------------------------------------------
# config.yaml 解析（只读，纯文本行级）
# ---------------------------------------------------------------------------

SECTION_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_-]*):")
ENTRY_RE = re.compile(r"^  - api-key:\s*(.*)$")
OPENAI_ENTRY_RE = re.compile(r"^  - name:\s*(.*)$")
FIELD_RE = re.compile(r"^    ([a-z][a-z0-9-]*):\s*(.*)$")


def _entry_starts(lines: list[str], section: str, start: int, end: int) -> list[int]:
    """Return entry line numbers, including the openai-compatibility shape."""
    pattern = OPENAI_ENTRY_RE if section == SECTION_OPENAI else ENTRY_RE
    return [i for i in range(start, end) if pattern.match(lines[i])]


def strip_inline_comment(val: str) -> str:
    """
    去掉行尾注释。只处理不在引号内的 '#'。
    用于读取 priority / weight 这类带说明注释的标量。
    """
    out = []
    quote: str | None = None
    i = 0
    while i < len(val):
        ch = val[i]
        if quote:
            if ch == "\\" and i + 1 < len(val):
                out.append(ch)
                out.append(val[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            out.append(ch)
        else:
            if ch in ('"', "'"):
                quote = ch
                out.append(ch)
            elif ch == "#":
                break
            else:
                out.append(ch)
        i += 1
    return "".join(out).strip()


def unquote(val: str) -> str:
    v = strip_inline_comment(val)
    if v.startswith("&"):
        # Scalar anchors are valid on API keys. Keep the source anchor for
        # later aliases while matching the credential's semantic string.
        import yaml
        try:
            parsed = yaml.safe_load(v)
        except yaml.YAMLError:
            raise InjectorError("YAML 字符串 anchor 无效") from None
        return parsed if isinstance(parsed, str) else v
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
        if v[0] == "'":
            return v[1:-1].replace("''", "'")
        try:
            import yaml
            parsed = yaml.safe_load(v)
            return parsed if isinstance(parsed, str) else v[1:-1]
        except Exception:
            raise InjectorError("YAML 字符串转义无效") from None
    return v


def find_sections(lines: list[str]) -> list[tuple[str, int]]:
    """返回 [(段名, 0-based 起始行), ...]，按出现顺序。"""
    out = []
    for i, line in enumerate(lines):
        m = SECTION_RE.match(line)
        if m:
            out.append((m.group(1), i))
    return out


def merge_existing_model_specs(section: str, host: str | None, models: Iterable[Any],
                               existing_raw: Iterable[dict[str, Any]]) -> list[ModelSpec]:
    """Retain legitimate metadata of selected models unless a new value overrides it."""
    from dataclasses import fields, replace

    # 同一个上游模型名可以注册多条（裸名 + 站点 alias，见 apply_special_site_aliases）。
    # 只按名字建索引会让后一条覆盖前一条，裸名那条随后「继承」到 alias 与
    # force-mapping，结果两条都变成 alias、裸名丢失。所以先按 (名字, alias) 精确配对；
    # 只有期望清单里该名字仅一条时，才退回按名字继承既有元数据（保留手工 alias）。
    existing_exact: dict[tuple[str, str], dict[str, Any]] = {}
    existing_by_name: dict[str, list[dict[str, Any]]] = {}
    for item in existing_raw:
        if isinstance(item, dict) and item.get("name"):
            key = model_key(item.get("name", ""))
            existing_exact.setdefault((key, str(item.get("alias") or "")), item)
            existing_by_name.setdefault(key, []).append(item)
    models = list(models)
    desired_count: dict[str, int] = {}
    for value in models:
        name = value.name if isinstance(value, ModelSpec) else str(value)
        desired_count[model_key(name)] = desired_count.get(model_key(name), 0) + 1
    out: list[ModelSpec] = []
    for value in models:
        desired = value if isinstance(value, ModelSpec) else ModelSpec(str(value))
        key = model_key(desired.name)
        previous = existing_exact.get((key, desired.alias or ""))
        if previous is None and desired_count.get(key, 0) == 1:
            candidates = existing_by_name.get(key) or []
            previous = candidates[-1] if candidates else None
        if not previous:
            out.append(desired)
            continue
        try:
            old = _parse_model_entry(previous, "既有模型参数", section, {})
        except InjectorError:
            out.append(desired)
            continue
        retained: dict[str, Any] = {}
        for field_info in fields(ModelSpec):
            name = field_info.name
            if name in ("name", "ref", "derived_ctx_from", "auto_is_compat", "specified_fields", "specified_values", "extras"):
                continue
            new_value = getattr(desired, name)
            old_value = getattr(old, name)
            if name.replace("_", "-") in desired.specified_fields:
                continue
            if new_value is False and field_info.default is None:
                continue
            if (new_value is None or new_value is False or new_value == "" or new_value == ()):
                if old_value is not None:
                    retained[name] = old_value
        retained["extras"] = {**old.extras, **desired.extras}
        retained["specified_fields"] = old.specified_fields | desired.specified_fields
        retained["specified_values"] = {**old.specified_values, **desired.specified_values}
        out.append(replace(desired, **retained))
    return out


def section_bounds(lines: list[str], section: str) -> tuple[int, int]:
    """返回某段的 [起始行, 结束行) ，0-based，结束行为下一段起始行或文件末。"""
    secs = find_sections(lines)
    for idx, (name, start) in enumerate(secs):
        if name == section:
            end = secs[idx + 1][1] if idx + 1 < len(secs) else len(lines)
            return start, end
    raise InjectorError(f"config.yaml 中找不到段 `{section}:`")


def parse_entries(lines: list[str], section: str) -> list[Entry]:
    """解析某段内的全部条目。纯文本扫描，不做 YAML 反序列化。"""
    start, end = section_bounds(lines, section)
    starts = [i for i in range(start, end) if ENTRY_RE.match(lines[i])]
    out: list[Entry] = []
    for n, st in enumerate(starts):
        en = starts[n + 1] if n + 1 < len(starts) else end
        api_key = unquote(ENTRY_RE.match(lines[st]).group(1)) or None
        base_url = priority = weight = None
        weight_lineno = None
        for i in range(st, en):
            if lines[i].lstrip().startswith("#"):
                continue
            fm = FIELD_RE.match(lines[i])
            if not fm:
                continue
            key, val = fm.group(1), fm.group(2)
            if key == "base-url":
                base_url = unquote(val)
            elif key == "priority":
                try:
                    priority = int(strip_inline_comment(val))
                except ValueError:
                    pass
            elif key == "weight":
                try:
                    weight = int(strip_inline_comment(val))
                    weight_lineno = i
                except ValueError:
                    pass
        out.append(Entry(section, st, en, api_key, base_url, priority, weight, weight_lineno))
    return out


def last_content_line(lines: list[str], section: str) -> int:
    """
    找到某段最后一个「有内容」的行（0-based）。仅在该段内没有同站条目时作为兜底插入点。

    为什么不直接插在段末：段与段之间往往有成块的注释，而这些注释实际是
    *下一段* 的文档头（例如 codex 段尾部那 89 行讲的是 claude 段的用法）。
    插到它们后面会把新条目挤进下一段的文档区，既难读、也容易让人误以为
    这些注释在描述新条目。
    """
    start, end = section_bounds(lines, section)
    starts = [i for i in range(start, end) if ENTRY_RE.match(lines[i])]
    if not starts:
        # 空段：插在段头之后，但要跳过紧随段头的注释块
        i = start + 1
        last = start
        while i < end:
            s = lines[i].strip()
            if s and not s.startswith("#"):
                last = i
            i += 1
        return last
    return _entry_content_end(lines, starts[-1], end)


def insertion_line_for_host(lines: list[str], section: str, host: str) -> int:
    """
    算出新条目该插在哪一行之后（0-based，返回"插在该行之后"）。

    规则：同站的条目要聚在一起 —— 新条目插在该段内 *同一上游主机* 最后一个条目之后，
    而不是插到整段末尾（那会落到别的站点后面，把同站条目拆散）。

    这不只是美观问题。该段内站点是按运维次序成块排列的，同站条目散落在两处会让
    「这个站当前有几把 Key、都是什么档位」没法一眼看出来，后续再排查就容易看漏。

    找不到同站条目（全新站点）时，回落到段内最后一个有内容的行。
    """
    start, end = section_bounds(lines, section)
    starts = [i for i in range(start, end) if ENTRY_RE.match(lines[i])]
    if not starts:
        return last_content_line(lines, section)

    # 找出属于该主机的条目区间，取最后一个
    last_same: tuple[int, int] | None = None
    for n, st in enumerate(starts):
        en = starts[n + 1] if n + 1 < len(starts) else end
        base_url = None
        for i in range(st, en):
            if lines[i].lstrip().startswith("#"):
                continue
            fm = FIELD_RE.match(lines[i])
            if fm and fm.group(1) == "base-url":
                base_url = unquote(fm.group(2))
                break
        if base_url and host_of(base_url) == host:
            last_same = (st, en)

    if last_same is None:
        return last_content_line(lines, section)

    # 该条目区间内最后一个有内容的行。
    # 不能直接用 en-1：条目之间可能隔着注释块，而那些注释通常是
    # 在讲 *下一个* 条目或下一个站点，不该被新条目隔开。
    st, en = last_same
    return _entry_content_end(lines, st, en)


# ---------------------------------------------------------------------------
# 同站条目合并相邻
# ---------------------------------------------------------------------------

@dataclass
class EntrySpan:
    """一个条目在文本里的完整占位，含它自己的前导注释。"""
    host: str
    lead: int        # 0-based，前导注释块起始行（无注释时等于 start）
    start: int       # 0-based，'  - api-key:' 行
    content_end: int # 0-based，本条目最后一个有内容的行
    end: int         # 0-based 独占上界（下一个条目的 lead，或段末）

    @property
    def body(self) -> tuple[int, int]:
        """搬运时实际取的行区间 [lead, content_end]，不含尾随的他人注释。"""
        return self.lead, self.content_end


def split_entry_spans(lines: list[str], section: str) -> list[EntrySpan]:
    """
    把一段切成一串条目占位。

    前导注释的归属判定：紧贴在某条目上方、且与上一个条目的内容之间没有其它内容行的
    连续注释/空行块，算作该条目自己的注释，搬运时一起带走。

    唯一例外是本段 *第一个* 条目：它上方的注释块是段头文档（例如 claude 段开头讲
    「使用官方 Key 时不要填 base-url」那一大段），讲的是整段用法，不是某把 Key，
    必须留在原地不动。
    """
    start, end = section_bounds(lines, section)
    starts = [i for i in range(start, end) if ENTRY_RE.match(lines[i])]
    spans: list[EntrySpan] = []
    section_lines = lines[start:end]
    has_native = any((match := FIELD_RE.match(line)) and match.group(1) == "native-header-defaults" for line in section_lines)
    native_metadata = {start + row for row in _native_metadata_indexes(section_lines)} if has_native else set()
    actual_comments = {start + row for row in _whole_comment_indexes(section_lines)} if has_native else set()
    for n, st in enumerate(starts):
        nxt = starts[n + 1] if n + 1 < len(starts) else end

        # 前导注释：从本条目往上走，遇到内容行或上一个条目的结尾就停
        lead = st
        floor = starts[n - 1] if n > 0 else start + 1
        j = st - 1
        while j >= floor:
            t = lines[j].strip()
            if j in native_metadata or (has_native and t.startswith("#") and j not in actual_comments):
                break
            if t.startswith("#") or t == "":
                lead = j
                j -= 1
            else:
                break
        if n == 0:
            # 段头文档不随条目搬运
            lead = st

        # 本条目最后一个有内容的行
        content_end = _entry_content_end(lines, st, nxt)

        base_url = None
        for i in range(st, nxt):
            if lines[i].lstrip().startswith("#"):
                continue
            fm = FIELD_RE.match(lines[i])
            if fm and fm.group(1) == "base-url":
                base_url = unquote(fm.group(2))
                break

        spans.append(
            EntrySpan(
                host=host_of(base_url) if base_url else "",
                lead=lead,
                start=st,
                content_end=content_end,
                end=nxt,
            )
        )
    return spans


def host_block_count(lines: list[str], section: str) -> dict[str, int]:
    """统计每个主机在该段内被拆成了几个连续块。>1 即为分散。"""
    spans = split_entry_spans(lines, section)
    blocks: list[str] = []
    for sp in spans:
        if not blocks or blocks[-1] != sp.host:
            blocks.append(sp.host)
    counts: dict[str, int] = {}
    for h in blocks:
        counts[h] = counts.get(h, 0) + 1
    return counts


def regroup_section(lines: list[str], section: str) -> tuple[list[str], list[tuple[str, int]]]:
    """
    把该段内分散的同站条目合并相邻：后续各块搬到该站 *第一个块* 的末尾。

    返回 (新行列表, [(主机, 原有块数), ...])。

    为什么这样做是安全的（已核实 CLIProxyAPI 源码，不是推断）：
      调度顺序与条目在文件里的位置 *无关*。候选列表在
      sdk/cliproxy/auth/selector.go:577 按 auth ID 字典序排序，而 auth ID 来自
      internal/watcher/synthesizer/helpers.go:29 的
      SHA256(kind, api-key, base-url, proxy-url, prefix, headers) 前 12 位十六进制 ——
      哈希输入里没有文件位置也没有数组下标。config_index 属性只用于回查配置条目
      （conductor_models.go:801 等），不参与排序。
      因此本函数只改可读性，不改任何运行行为。

    注意：本文件若有注释声称「平滑加权轮询在权重相同时严格按数组顺序轮转」，
    那与上述源码不符。压住「单站连续凭据数」真正靠的是 priority 分档，不是摆放位置。
    """
    try:
        start, end = section_bounds(lines, section)
    except InjectorError:
        return list(lines), []
    spans = split_entry_spans(lines, section)
    if len(spans) < 2:
        return list(lines), []

    counts = host_block_count(lines, section)
    frag_hosts = [h for h, c in counts.items() if c > 1 and h]
    if not frag_hosts:
        return list(lines), []

    # 分块
    blocks: list[list[EntrySpan]] = []
    for sp in spans:
        if blocks and blocks[-1][0].host == sp.host:
            blocks[-1].append(sp)
        else:
            blocks.append([sp])

    # 为每个分散主机：把第 2 个及以后的块并入第 1 个块
    merged_order: list[list[EntrySpan]] = []
    absorbed: set[int] = set()
    for bi, blk in enumerate(blocks):
        if bi in absorbed:
            continue
        h = blk[0].host
        if h in frag_hosts:
            combined = list(blk)
            for bj in range(bi + 1, len(blocks)):
                if blocks[bj][0].host == h:
                    combined.extend(blocks[bj])
                    absorbed.add(bj)
            merged_order.append(combined)
        else:
            merged_order.append(blk)

    # 重建该段的条目区域。
    # 段头（段名行到第一个条目的 lead 之前）与段尾（最后一个条目 content_end 之后）
    # 原样保留 —— 段尾往往是下一段的文档头。
    first_lead = spans[0].lead
    last_content = max(sp.content_end for sp in spans)
    head = lines[start:first_lead]
    tail = lines[last_content + 1 : end]

    middle: list[str] = []
    for blk in merged_order:
        for sp in blk:
            lead, cend = sp.body
            middle.extend(lines[lead : cend + 1])

    out = lines[:start] + head + middle + tail + lines[end:]
    return out, [(h, counts[h]) for h in sorted(frag_hosts)]


# 一个模型条目在 models 块里的起始行（6 空格缩进，flat 段与 openai 段一致）
_MODEL_ENTRY_RE = re.compile(r"^(\s{6})- name:\s*(.*)$")


def canonicalize_model_names(
    lines: list[str],
) -> tuple[list[str], list[tuple[str, str, str]], list[str]]:
    """
    收敛既有条目里的模型名。返回 (新行列表, [(段, 主机, 说明)], [被删的行])。

    做两件事，都只在「同一个东西的两种拼法」这一层，不碰型号集合本身：
      1. 合并等效重复 —— claude-fable-5-1 与 claude-fable-5.1 是同一型号
         （用户口径 2026-10-15：「模型名称 5-1 和 5.1 等效」）。配置里两种
         并存等于一个模型占两个槽，CPA 侧会当两个模型各自计费与路由。
      2. 统一成目录里的官方写法 —— 用户确认判等后一律写目录名。
         目录里没有的（站方自造型号）原样保留，绝不猜名字。

    为什么必须是**独立的全局道次**，不能只在 compute_entry_update 里做：
    那个函数只对 accounts.txt 里有账号的站生效。实测配置里 3 处等效重复
    全在没有账号的站上（newapi.chiangma.com / fate.xxxxa.art），
    走条目更新那条路径根本碰不到它们。

    为什么**不按 `models:` 块边界扫**：实测 openai 段里有顶格注释块（缩进 0）
    夹在模型列表中间，按块边界扫会在注释处终止，注释之后的模型行全部漏掉
    （行 9253/9255 那对重复就是这么漏的）。改为直接以 `- name:` 行为锚。

    纯文本行级：只删行、只改单行，不动行序。
    """
    out = list(lines)
    fixes: list[tuple[str, str, str]] = []
    removed: list[str] = []

    for section in list(FLAT_KEY_SECTIONS) + [SECTION_OPENAI]:
        try:
            s_start, s_end = section_bounds(out, section)
        except InjectorError:
            continue

        # 先切出「条目」区间：判重只在同一条目内进行。
        # 条目起点 = 2 空格缩进的 `- api-key:`（flat 段）或 `- name:`（openai 站点级）。
        starts: list[int] = []
        for j in range(s_start, s_end):
            if re.match(r"^\s{2}- (?:api-key|name):", out[j]):
                starts.append(j)
        if not starts:
            continue
        spans = [(starts[n], starts[n + 1] if n + 1 < len(starts) else s_end)
                 for n in range(len(starts))]

        for sp_start, sp_end in reversed(spans):
            # 该条目的主机名
            host = ""
            for j in range(sp_start, sp_end):
                m = re.match(r"^\s{4,8}base-url:\s*(.*)$", out[j])
                if m:
                    host = host_of(unquote(m.group(1)))
                    break

            # 收集这个条目里的全部模型条目（6 空格缩进的 `- name:`）
            items: list[tuple[int, int, str, str]] = []
            j = sp_start
            while j < sp_end:
                m = _MODEL_ENTRY_RE.match(out[j])
                if not m:
                    j += 1
                    continue
                name = unquote(m.group(2))
                e = j + 1
                # 吃续行：8 空格或更深，且不是下一个 `- name:`
                while e < sp_end:
                    nxt = out[e]
                    if not nxt.strip():
                        break
                    if _MODEL_ENTRY_RE.match(nxt):
                        break
                    if not nxt.startswith(" " * 8):
                        break
                    e += 1
                # A single upstream model may intentionally be registered more
                # than once, for example once under its real name and once
                # under a forced site alias. Those registrations are distinct
                # to CLIProxyAPI and must survive global name canonicalization.
                alias = ""
                for continuation in out[j + 1:e]:
                    alias_match = re.match(r"^\s{8}alias:\s*(.*)$", continuation)
                    if alias_match:
                        alias = unquote(strip_inline_comment(alias_match.group(1)))
                        break
                items.append((j, e, name, alias))
                j = e

            if not items:
                continue

            seen: dict[tuple[str, str], str] = {}
            site_spellings = set(_site_upstream_spellings(host, section).values())
            drop: list[tuple[int, int, str, str, tuple[str, str]]] = []
            rename: list[tuple[int, str, str]] = []
            for st, en, name, alias in items:
                k = (model_key(name), alias)
                if k in seen:
                    drop.append((st, en, name, seen[k], k))
                    continue
                seen[k] = name
                canon = name if name in site_spellings else canonical_model_name(name)
                if canon != name:
                    rename.append((st, name, canon))

            # 先改名（只替换单行，不动行号）
            renamed_at: dict[int, str] = {}
            for ln, old_n, new_n in rename:
                m2 = _MODEL_ENTRY_RE.match(out[ln])
                if not m2:
                    continue
                out[ln] = f"{m2.group(1)}- name: {yaml_dq(new_n)}"
                renamed_at[ln] = new_n
                fixes.append((section, host, f"{old_n} -> {new_n}"))

            # 再删重复（从后往前，不影响前面的区间）。
            # 报告里的「保留 X」要报**改名后**的那个名字 —— 保留项可能刚被
            # 上一步规范化过，报改名前的旧名会让日志自相矛盾
            # （实测日志曾出现「保留 claude-sonnet-4.6」，而产出里其实是 4-6）。
            keep_line: dict[str, int] = {}
            for st, en, name, alias in items:
                k = (model_key(name), alias)
                if k not in keep_line:
                    keep_line[k] = st
            for st, en, name, keep, k in sorted(drop, reverse=True):
                removed.extend(out[st:en])
                del out[st:en]
                kl = keep_line.get(k)
                keep_now = renamed_at.get(kl, keep) if kl is not None else keep
                fixes.append((section, host,
                              f"合并等效重复 {name}（保留 {keep_now}）"))

    return out, fixes, removed


def fix_wrong_base_urls(lines: list[str]) -> tuple[list[str], list[tuple[str, str, str, str]]]:
    """
    修正**既有条目**里写错的 base-url。返回 (新行列表, [(段, 主机, 旧值, 新值), ...])。

    这是本工具唯一会改写既有条目内容的地方，刻意为之：
    地址写错会让该条目的每个请求都 404，而 404 的内置冷却是 12 小时
    （conductor_cooldown.go:2337）且不在 isCredentialRetryRoundStatus 白名单
    （conductor_selection.go:1479-1491 只含 403/408/429/500/502/503/504），
    命中就终止本轮重试、直接把 404 返回客户端，不会轮换下一站。代价远大于其他错误。

    给 404 配 continue-and-cooldown 规则治不了根 —— 那只是把 12 小时降成
    transient 的 600 秒，让一个地址写错的站点每 10 分钟被重试一次。
    地址对了就没有 404。

    声明里实测确认过 base-path 的站点按声明改；claude / gemini 段多带的协议版本
    后缀通用去除（见循环内注释）；其余一律不动。
    """
    out = list(lines)
    fixed: list[tuple[str, str, str, str]] = []

    for section in FLAT_KEY_SECTIONS:
        try:
            start, end = section_bounds(out, section)
        except InjectorError:
            continue
        for i in range(start, end):
            if out[i].lstrip().startswith("#"):
                continue
            fm = FIELD_RE.match(out[i])
            if not fm or fm.group(1) != "base-url":
                continue
            cur = unquote(fm.group(2))
            if not cur:
                continue
            h = host_of(cur)
            want = normalize_base_url(cur, section)
            if want == cur:
                continue
            # 两类地址可以放心改：
            #   1. 声明里实测确认过 base-path 的站点（原有行为）；
            #   2. claude / gemini 段多带了协议版本后缀（/v1、/v1beta…）。这两个执行器
            #      自己拼版本路径，带后缀必然变成 /v1/v1/messages 而 404，自检也会因此
            #      拒绝写出 —— 只报错不修等于让用户手改，这里直接去掉后缀。
            # 其余写法（尤其 codex/openai 缺 /v1）不敢猜，仍只报告不改。
            strips_protocol_suffix = (
                section in (SECTION_CLAUDE, SECTION_GEMINI)
                and cur.rstrip("/").startswith(want) and len(want) < len(cur.rstrip("/")))
            if not base_path_for(h, section) and not strips_protocol_suffix:
                continue
            # 保留行尾注释
            tail = ""
            raw = out[i]
            q = raw.find("#")
            if q >= 0:
                # 只在 # 不在引号内时算作注释
                before = raw[:q]
                if before.count('"') % 2 == 0 and before.count("'") % 2 == 0:
                    tail = " " + raw[q:].strip()
            out[i] = f"{IND}base-url: {yaml_dq(want)}{tail}"
            fixed.append((section, h, cur, want))
    return out, fixed


def _split_header_comment(line: str) -> tuple[str, str | None]:
    column = _yaml_comment_starts([line]).get(0)
    return (line[:column].rstrip(), line[column:]) if column is not None else (line, None)


def _inline_note(line: str) -> str:
    """一行的行尾备注（含 #）。整行注释、没有备注都返回空串。"""
    if line.lstrip().startswith("#"):
        return ""
    column = _yaml_comment_starts([line]).get(0)
    return line[column:].rstrip() if column is not None else ""


def _note_items(lines: list[str]) -> list[tuple[int, int, tuple[Any, ...]]]:
    """列表型字段块（request-scoped-errors、models）里的各个列表项：[(首行, 末行之后, 身份)]。

    身份用来在新旧两个块之间认出“同一项”：冷却规则按 status + action + 关键词，模型按
    模型名的判等键 + 别名，别的写法按整项解析出来的内容。字段不是块式列表时返回空表。

    冷却规则的关键词必须算进身份：操作者自己加的规则常常和权威规则同状态码、同动作，只是
    关键词不同。只看 status + action 的话两条规则身份相同，旧块里那条自定义规则的备注会按
    出现顺序配给排在前面的权威规则。关键词排序后比较，换了顺序、换了引号都还是同一条。
    """
    import yaml

    def is_dash(text: str) -> bool:
        stripped = text.lstrip(" ")
        return stripped == "-" or stripped.startswith("- ")

    first = next((row for row in range(1, len(lines))
                  if lines[row].strip() and not lines[row].lstrip().startswith("#")), None)
    if first is None or not is_dash(lines[first]):
        return []
    depth = len(lines[first]) - len(lines[first].lstrip(" "))
    starts = [row for row in range(first, len(lines))
              if is_dash(lines[row]) and len(lines[row]) - len(lines[row].lstrip(" ")) == depth]
    items: list[tuple[int, int, tuple[Any, ...]]] = []
    for number, begin in enumerate(starts):
        finish = starts[number + 1] if number + 1 < len(starts) else len(lines)
        try:
            parsed = yaml.safe_load("\n".join(lines[begin:finish]))
        except yaml.YAMLError:
            parsed = None
        value = parsed[0] if isinstance(parsed, list) and len(parsed) == 1 else None
        identity: tuple[Any, ...]
        if isinstance(value, dict) and "status" in value:
            matches = value.get("match")
            words = (tuple(sorted(str(item) for item in matches)) if isinstance(matches, list)
                     else () if matches is None else (str(matches),))
            identity = ("rule", repr(value.get("status")), repr(value.get("action") or ""), words)
        elif isinstance(value, dict) and "name" in value:
            identity = ("model", model_key(str(value.get("name"))), repr(value.get("alias") or ""))
        elif value is not None:
            identity = ("item", repr(value), "")
        else:
            identity = ("text", _split_header_comment(lines[begin])[0].strip(), "")
        items.append((begin, finish, identity))
    return items


def _carry_inline_notes(old: list[str], new: list[str]) -> list[str]:
    """重新渲染一个字段块时，把旧块里的行尾备注带到新块上，一条不丢。

    字段行对字段行；其余备注先找内容相同的行，再找解析后内容相同的行（引号写法不同），
    最后找同名的键；都对不上的写成块内的整行注释。整行注释不归这里管（调用方原位保留，
    或由 apply_plan 找回）。

    列表型的块（冷却规则、模型）按“项”配对：备注只落在它原来那一项里。`match:`、
    `alias: ""` 这类行在每一项里都有，按整块找“第一处相同的行”会把 418 规则的备注挂到
    403 规则上、把某个模型的备注挂到另一个模型上 —— 备注没丢，说明的对象却换了。
    原来那一项还在、只是那一行没了的，写成紧贴该项上方的整行注释；那一项已经不在新块里的，
    写成块首的整行注释，不挂到别的项上。

    冷却规则先找身份完全相同的（状态码、动作、关键词都相同）；找不到时再找状态码与动作
    相同、关键词有交集的 —— 权威规则换版本时关键词会增减，它仍是原来那条规则。关键词
    一个都不同的不算同一条，哪怕状态码和动作相同。
    """
    if not old or not new:
        return list(new)
    old_columns = _yaml_comment_starts(old)
    wanted = [(index, old[index][column:].rstrip()) for index, column in sorted(old_columns.items())
              if not old[index].lstrip().startswith("#")]
    if not wanted:
        return list(new)
    import yaml
    from collections import Counter
    out = list(new)
    new_columns = _yaml_comment_starts(out)
    available = Counter(out[index][column:].rstrip() for index, column in new_columns.items()
                        if not out[index].lstrip().startswith("#"))
    free = [index for index in range(len(out)) if index not in new_columns]
    old_items = _note_items(old)
    new_items = _note_items(out) if old_items else []
    # 旧块的第几项对应新块的第几项：身份相同的按出现顺序一一配对，配不上的记 None。
    pool: dict[tuple[Any, ...], list[int]] = {}
    for position, (_begin, _finish, identity) in enumerate(new_items):
        pool.setdefault(identity, []).append(position)
    mates: list[int | None] = []
    for _begin, _finish, identity in old_items:
        candidates = pool.get(identity)
        mates.append(candidates.pop(0) if candidates else None)
    # 身份完全相同的全部配完之后，剩下的冷却规则再按「状态码与动作相同、关键词有交集」找：
    # 放在后面做，是为了不抢走后面某条旧规则在新块里逐项相同的那一条。交集最大的优先，
    # 一样大时取靠前的。
    taken = {mate for mate in mates if mate is not None}
    for number, (_begin, _finish, identity) in enumerate(old_items):
        if mates[number] is not None or identity[0] != "rule":
            continue
        best_shared, best_position = 0, None
        for position, (_new_begin, _new_finish, other) in enumerate(new_items):
            if position in taken or other[:3] != identity[:3]:
                continue
            shared = len(set(identity[3]) & set(other[3]))
            if shared > best_shared:
                best_shared, best_position = shared, position
        if best_position is not None:
            mates[number] = best_position
            taken.add(best_position)
    in_new_item = {row for begin, finish, _identity in new_items for row in range(begin, finish)}
    parsed_rows: dict[int, Any] = {}
    missing = object()

    def parsed_row(row: int) -> Any:
        if row not in parsed_rows:
            try:
                parsed_rows[row] = yaml.safe_load(_split_header_comment(out[row])[0].strip())
            except yaml.YAMLError:
                parsed_rows[row] = missing
        return parsed_rows[row]

    def find(rows: list[int], content: str) -> int | None:
        target = next((row for row in rows if out[row].strip() == content), None)
        if target is None:
            try:
                value = yaml.safe_load(content)
            except yaml.YAMLError:
                value = None
            if value is not None:
                target = next((row for row in rows if parsed_row(row) is not missing and parsed_row(row) == value
                               and type(parsed_row(row)) is type(value)), None)
        if target is None:
            key = _header_note_key(content)
            if key is not None:
                target = next((row for row in rows if _header_note_key(out[row]) == key), None)
        return target

    leftovers: list[str] = []
    above: dict[int, list[str]] = {}
    for index, note in wanted:
        if available[note]:
            available[note] -= 1
            continue
        content = old[index][:old_columns[index]].strip()
        position = next((number for number, (begin, finish, _identity) in enumerate(old_items)
                         if begin <= index < finish), None)
        if position is None:
            target = 0 if index == 0 and 0 in free else None
            if target is None:
                target = find([row for row in free if row and row not in in_new_item], content)
        elif mates[position] is None:
            target = None
        else:
            begin, finish, _identity = new_items[mates[position]]
            target = find([row for row in free if begin <= row < finish], content)
            if target is None:
                pad = out[begin][:len(out[begin]) - len(out[begin].lstrip(" "))]
                above.setdefault(begin, []).append(pad + note)
                continue
        if target is None:
            leftovers.append(IND_SUB + note)
        else:
            out[target] = out[target].rstrip() + " " + note
            free.remove(target)
    result: list[str] = []
    for row, line in enumerate(out):
        result.extend(above.get(row, ()))
        result.append(line)
        if row == 0:
            result.extend(leftovers)
    return result


def _block_value_equals(block: list[str], name: str, value: Any) -> bool:
    """这个字段块解析出来的值，是否已经等于要写入的值（类型也相同）。"""
    import yaml
    try:
        parsed = yaml.safe_load("\n".join(block))
    except yaml.YAMLError:
        return False
    if not isinstance(parsed, dict) or list(parsed) != [name]:
        return False
    have = parsed[name]
    if not isinstance(value, (dict, list)) and type(have) is not type(value):
        return False
    return have == value


def _carry_block_notes(old: list[str], new: list[str]) -> list[str]:
    """字段块被新内容替换时，旧块里的行尾备注与块内整行注释都带到新块上。"""
    from collections import Counter
    carried = _carry_inline_notes(old, new)
    present = Counter(line for index, line in enumerate(carried) if index in _whole_comment_indexes(carried))
    for index in sorted(_whole_comment_indexes(old)):
        line = old[index]
        if present[line]:
            present[line] -= 1
        else:
            carried.append(line)
    return carried


def _header_note_key(line: str) -> str | None:
    import yaml
    try:
        value = yaml.safe_load(line.strip())
    except yaml.YAMLError:
        return None
    return str(next(iter(value))).lower() if isinstance(value, dict) and len(value) == 1 else None


def _preserve_header_notes(old: list[str], new: list[str]) -> list[str]:
    """Keep header-map notes, including inline notes on migrated entries."""
    from collections import Counter
    old_is_defaults = bool(_native_metadata_indexes(old)) or any(
        (match := FIELD_RE.match(line)) and match.group(1) == "native-header-defaults" for line in old)

    def notes(lines, omit_markers=False):
        result = []
        comments = _yaml_comment_starts(lines)
        metadata = _native_metadata_indexes(lines) if omit_markers else set()
        for index, line in enumerate(lines):
            if index in metadata:
                continue
            if index in comments:
                note = line[comments[index]:]
                full = line.lstrip().startswith("#")
                result.append((note, None if full else _header_note_key(line), line if full else None))
        return result

    output = list(new)
    available = Counter(note for note, _, _ in notes(output, old_is_defaults))
    for note, key, full_line in notes(old, old_is_defaults):
        if available[note]:
            available[note] -= 1
            continue
        target = next((index for index, line in enumerate(output)
                       if key is not None and _header_note_key(line) == key
                       and _split_header_comment(line)[1] is None), None)
        if target is not None:
            output[target] += " " + note
        else:
            output.append(full_line if full_line is not None else IND_SUB + note)
    return output


def disable_recovery_sections(
    lines: list[str],
    *,
    preserve_scopes: set[tuple[str, str, str]] | None = None,
    preserve_hosts: set[str] | None = None,
    preserve_all: bool = False,
) -> list[str]:
    """Keep evidence-only recovery sections visible but disabled."""
    if not RECOVERY_DISABLED_SECTIONS:
        return lines
    preserved_scopes = set(preserve_scopes or ())
    preserved_hosts = set(preserve_hosts or ())

    def is_preserved(host: str, section: str) -> bool:
        if preserve_all or host in preserved_hosts:
            return True
        return any(
            scope_section == section and host_of(scope_base) == host
            for scope_section, scope_base, _api_key in preserved_scopes
        )

    out = list(lines)
    for host, section in sorted(RECOVERY_DISABLED_SECTIONS, reverse=True):
        if is_preserved(host, section):
            continue
        if section == SECTION_OPENAI:
            try:
                start = next(i for i, line in enumerate(out) if line.strip() == SECTION_OPENAI + ":")
            except StopIteration:
                continue
            end = start + 1
            while end < len(out) and (not out[end] or out[end].startswith((" ", "\t"))):
                end += 1
            starts = [i for i in range(start + 1, end) if re.match(r"^  - name:\s*", out[i])]
            for idx, st in enumerate(reversed(starts)):
                fwd = len(starts) - 1 - idx
                nx = starts[fwd + 1] if fwd + 1 < len(starts) else end
                block = out[st:nx]
                base = next((m.group(1) for line in block if (m := re.match(r"^    base-url:\s*[\"']?([^\"'\s]+)", line))), "")
                if host_of(base) != host:
                    continue
                for i in range(nx - 1, st - 1, -1):
                    if re.match(r"^      - api-key:\s*", out[i]):
                        if i + 1 < len(out) and re.match(r"^        weight:\s*", out[i + 1]):
                            out[i + 1] = "        weight: 0"
                        else:
                            out.insert(i + 1, "        weight: 0")
            continue
        try:
            spans = split_entry_spans(out, section)
        except Exception:
            continue
        for span in reversed(spans):
            block = out[span.start:span.end]
            base = next((m.group(1) for line in block if (m := re.match(r"^    base-url:\s*[\"']?([^\"'\s]+)", line))), "")
            if host_of(base) != host:
                continue
            for i in range(span.start, span.end):
                if re.match(r"^    weight:\s*", out[i]):
                    out[i] = "    weight: 0"
                    break
            else:
                insert_at = span.start + 1
                for i in range(span.start, span.end):
                    if re.match(r"^    (priority|base-url):", out[i]):
                        insert_at = i + 1
                out.insert(insert_at, "    weight: 0")
    return out


def _complete_placeholder_aliases(lines: list[str], *, update_hosts=None) -> list[str]:
    """Complete only generated placeholder registrations, preserving YAML notes/layout."""
    import yaml
    if not any(DISABLED_MODEL_NAME in line for line in lines):
        return lines
    # Resolve anchors in the entire document. Never regex-edit an unrelated
    # mapping, a literal block, a provider name or a real model with no alias.
    root = yaml.compose("\n".join(lines))
    if not isinstance(root, yaml.MappingNode):
        return lines
    edits = set()
    for section, entries in root.value:
        if section.value not in (*FLAT_KEY_SECTIONS, SECTION_OPENAI) or not isinstance(entries, yaml.SequenceNode):
            continue
        for entry in entries.value:
            if not isinstance(entry, yaml.MappingNode):
                continue
            fields = {key.value: value for key, value in entry.value}
            base = fields.get("base-url")
            if update_hosts is not None and (not isinstance(base, yaml.ScalarNode)
                    or not host_selected(host_of(base.value), update_hosts)):
                continue
            models = fields.get("models")
            if not isinstance(models, yaml.SequenceNode) or not models.value:
                continue
            if not all(isinstance(m, yaml.MappingNode) and any(k.value == "name" and v.value == DISABLED_MODEL_NAME
                       for k, v in m.value) for m in models.value):
                continue
            for model in models.value:
                if any(k.value in ("alias", "<<") for k, _ in model.value):
                    continue
                if model.flow_style:
                    last = model.end_mark
                    close = last.column - 1
                    prefix = lines[last.line][:close].rstrip()
                    edits.add((last.line, close, (' ' if prefix.endswith(',') else ', ') + 'alias: ""'))
                else:
                    # Insert immediately after the name, leaving inline notes intact.
                    key, value = next((k, v) for k, v in model.value if k.value == "name")
                    if key.start_mark.line <= value.end_mark.line and value.end_mark.line < model.end_mark.line + 1:
                        edits.add((_live_audit_yaml_end(value), -1, ' ' * key.start_mark.column + 'alias: ""'))
    out = list(lines)
    for row, col, text in sorted(edits, reverse=True):
        if col < 0:
            out.insert(row, text)
        else:
            out[row] = out[row][:col] + text + out[row][col:]
    return out


def disable_placeholder_entries(
    lines: list[str],
    *,
    preserve_scopes: set[tuple[str, str, str]] | None = None,
    preserve_hosts: set[str] | None = None,
    preserve_all: bool = False,
    update_hosts: set[str] | None = None,
    protected_exclusions: set[tuple[str, str, str]] | None = None,
) -> list[str]:
    """A placeholder-only entry is a disabled credential: set weight 0.

    excluded-models: ["*"] prevents routing but CPAMP's enabled switch is
    driven by weight.  Keeping weight 1 makes the key look active in the UI.
    """
    out = list(lines)
    preserved_scopes = set(preserve_scopes or ())
    preserved_hosts = set(preserve_hosts or ())

    def is_preserved(section: str, base_url: str, api_key: str = "") -> bool:
        if preserve_all:
            return True
        host = host_of(base_url) if base_url else ""
        if host and host in preserved_hosts:
            return True
        if api_key and (section, normalize_base_url(base_url, section), api_key) in preserved_scopes:
            return True
        return False

    for section in (SECTION_CLAUDE, SECTION_CODEX, SECTION_GEMINI):
        try:
            spans = split_entry_spans(out, section)
        except Exception:
            continue
        for span in reversed(spans):
            block = out[span.start:span.end]
            names = [
                unquote(match.group(1)).strip()
                for line in block
                if (match := re.match(r"^\s+- name:\s*(.+?)\s*$", line))
            ]
            try:
                import yaml as _placeholder_yaml
                entry_data = (_placeholder_yaml.safe_load("\n".join(block)) or [{}])[0]
            except Exception:
                entry_data = {}
            base_url = str(entry_data.get("base-url") or "") if isinstance(entry_data, dict) else ""
            api_key = str(entry_data.get("api-key") or "") if isinstance(entry_data, dict) else ""
            protected = bool(protected_exclusions and base_url and api_key and
                             (section, normalize_base_url(base_url, section), api_key) in protected_exclusions)
            excluded_all = "*" in (entry_data.get("excluded-models") or [])
            if not protected and (not names or (any(name != DISABLED_MODEL_NAME for name in names) and not excluded_all)):
                continue
            if not protected and is_preserved(section, base_url, api_key) and any(name != DISABLED_MODEL_NAME for name in names):
                parsed = _parse_entry_blocks(block, 0, len(block))[1]
                for block_index, (field_name, field_lines) in enumerate(parsed):
                    if field_name != "weight" or not field_lines:
                        continue
                    match = FIELD_RE.match(field_lines[0])
                    if not match:
                        continue
                    try:
                        suppressed = int(strip_inline_comment(match.group(2))) <= 0
                    except ValueError:
                        suppressed = False
                    if not suppressed:
                        break
                    note = _inline_note(field_lines[0])[1:].strip()
                    reopened = ([f"{IND}# {note}"] if note else []) + [f"{IND}weight: 1", *field_lines[1:]]
                    parsed[block_index] = (field_name, reopened)
                    out[span.start:span.end] = [line for _name, item in parsed for line in item]
                    break
                continue
            parsed = _parse_entry_blocks(block, 0, len(block))[1]
            props = {"weight": 0}
            if (protected and not excluded_all) or (names and all(name == DISABLED_MODEL_NAME for name in names)):
                current_exclusions = entry_data.get("excluded-models") or []
                props["excluded-models"] = list(dict.fromkeys([*current_exclusions, "*"]))
            parsed = _apply_props_to_blocks(parsed, section, props)
            rebuilt = [line for _name, item in parsed for line in item]
            out[span.start:span.end] = rebuilt

    # openai-compatibility has no top-level weight; its enabled switch is the
    # per-key weight.  A placeholder-only openai entry must not leave its keys
    # looking active (v8 rejects excluded-models here).
    # openai-compatibility entries start with "- name:", not "- api-key:";
    # ENTRY_RE/split_entry_spans only covers the three api-key sections.
    try:
        start = next(i for i, line in enumerate(out) if line.strip() == SECTION_OPENAI + ":")
    except StopIteration:
        start = -1
    if start >= 0:
        end = start + 1
        while end < len(out) and (not out[end] or out[end].startswith((" ", "\t"))):
            end += 1
        starts_fwd = [i for i in range(start + 1, end) if re.match(r"^  - name:\s*", out[i])]
        for idx, st in enumerate(reversed(starts_fwd)):
            fwd = len(starts_fwd) - 1 - idx
            nx = starts_fwd[fwd + 1] if fwd + 1 < len(starts_fwd) else end
            block = out[st:nx]
            model_start = next((j for j, line in enumerate(block) if line.strip() == "models:"), 0)
            names = [unquote(m.group(1)).strip() for line in block[model_start:]
                     if (m := re.match(r"^\s+- name:\s*(.+?)\s*$", line))]
            if not names or any(name != DISABLED_MODEL_NAME for name in names):
                continue
            base_url = next((unquote(m.group(1)) for line in block
                             if (m := re.match(r"^\s*base-url:\s*[\"']?([^\"'\s]+)", line))), "")
            for i in range(nx - 1, st - 1, -1):
                if re.match(r"^      - api-key:\s*", out[i]):
                    key_match = re.match(r"^      - api-key:\s*(.+?)\s*$", out[i])
                    api_key = unquote(key_match.group(1)).strip() if key_match else ""
                    if is_preserved(SECTION_OPENAI, base_url, api_key):
                        continue
                    if i + 1 < len(out) and re.match(r"^        weight:\s*", out[i + 1]):
                        out[i + 1] = re.sub(r"\b1\s*$", "0", out[i + 1])
                    else:
                        out.insert(i + 1, "        weight: 0")
                elif re.match(r"^\s+weight:\s*1\s*$", out[i]):
                    if is_preserved(SECTION_OPENAI, base_url):
                        continue
                    out[i] = re.sub(r"1\s*$", "0", out[i])
    return _complete_placeholder_aliases(out, update_hosts=update_hosts)


def _apply_props_to_blocks(
    blocks: list[tuple[str | None, list[str]]],
    section: str,
    props: dict[str, Any],
    key_props: dict[str, dict[str, Any]] | None = None,
    api_key: str = "",
) -> list[tuple[str | None, list[str]]]:
    """
    把属性覆盖应用到一组条目块上：已有的原位替换，没有的追加到末尾。

    priority 单独处理：它的行尾有说明注释（「2026-09-19 批量导入 · …」），
    直接换成新行会丢掉那条注释。做法是只改数值、保留注释尾巴。
    这个分支必须把 priority 记入 applied，否则下面的追加循环会再加一行
    —— 那会让每次运行都多出一行，破坏幂等（实测过）。
    """
    legal = SECTION_FIELDS.get(section, set())
    # 按键属性叠加在段级之上：同一字段按键值优先。
    merged = dict(props)
    if key_props and api_key:
        merged.update(key_props.get(api_key) or key_props.get("*") or {})
    if "preserve-client-identity" in merged:
        preserve_identity = merged["preserve-client-identity"]
        if type(preserve_identity) is not bool:
            raise InjectorError("preserve-client-identity 必须是布尔值 true 或 false")
        if preserve_identity:
            import yaml as _props_yaml
            try:
                current = _props_yaml.safe_load("\n".join(line for _name, block in blocks for line in block))[0]
            except _props_yaml.YAMLError as exc:
                raise InjectorError(
                    f"{section} 的条目不能单独解析（{type(exc).__name__}），无法应用 preserve-client-identity。"
                    "常见原因是条目里用了 YAML 锚点引用（&名字 / *名字）；请先把引用展开成实际内容。") from None
            merged = _generation_props(section, merged, current,
                                       default_owners=_native_default_owners(blocks, current))
        else:
            merged.pop("preserve-client-identity")
    props = merged
    out: list[tuple[str | None, list[str]]] = []
    applied: set[str] = set()
    for name, blk in blocks:
        if (section == SECTION_OPENAI and name == "api-key-entries"
                and key_props):
            # OpenAI-compatibility stores proxy-url on each key entry, not on
            # the provider.  "*" is a site-wide default; an exact key entry
            # still wins.
            out.append((name, _apply_openai_key_props(blk, key_props)))
            applied.add(name)
            continue
        if name == "priority" and "priority" in props and "priority" in legal:
            new_val = int(props["priority"])
            line = blk[0] if blk else f"{IND}priority: {new_val}"
            q = line.find("#")
            tail = (" " + line[q:].strip()) if q >= 0 else ""
            out.append((name, [f"{IND}priority: {new_val}{tail}"]))
            applied.add("priority")
        elif name in props and name in legal:
            rendered = _render_prop_lines(name, props[name])
            if name in {"headers", "native-header-defaults"}:
                rendered = _preserve_header_notes(blk, rendered)
            elif _block_value_equals(blk, name, props[name]):
                # 现值已经等于声明值：原样保留，写法、行尾备注、块里的注释都不动。
                # 整块重渲染会把它们抹掉，还会让“内容是否变化”的预判误报，之后每次
                # 运行都改写这个条目。
                rendered = blk
            else:
                rendered = _carry_block_notes(blk, rendered)
            out.append((name, rendered))
            applied.add(name)
        else:
            out.append((name, blk))
    for pname, pval in props.items():
        if pname in applied or pname not in legal:
            continue
        out.append((pname, _render_prop_lines(pname, pval)))
    return out


def _apply_openai_key_props(
    lines: list[str],
    key_props: dict[str, dict[str, Any]],
) -> list[str]:
    """Apply per-key proxy defaults inside an api-key-entries block."""
    out = list(lines)
    i = 0
    while i < len(out):
        match = re.match(r"^(\s*)- api-key:\s*(.+?)\s*$", out[i])
        if not match:
            i += 1
            continue
        indent = match.group(1)
        try:
            key = unquote(match.group(2))
        except Exception:
            key = ""
        entry_start = i
        i += 1
        while i < len(out):
            line = out[i]
            if re.match(r"^%s- api-key:" % re.escape(indent), line):
                break
            if line.strip() and not line.startswith(indent + " "):
                break
            i += 1
        entry_end = i
        overrides = key_props.get(key) or key_props.get("*") or {}
        proxy = overrides.get("proxy-url")
        if not isinstance(proxy, str) or not proxy.strip():
            continue
        field_indent = indent + "  "
        existing = next((j for j in range(entry_start + 1, entry_end)
                         if re.match(r"^\s*proxy-url:", out[j])), None)
        rendered = f"{field_indent}proxy-url: {yaml_dq(proxy.strip())}"
        if existing is not None:
            out[existing] = rendered
        else:
            insert_at = entry_end
            for j in range(entry_start + 1, entry_end):
                if re.match(r"^\s*weight:", out[j]):
                    insert_at = j + 1
            out.insert(insert_at, rendered)
            i += 1
    return out


def apply_site_props(
    lines: list[str],
) -> tuple[list[str], list[tuple[str, str, list[tuple[str, str, str]]]]]:
    """
    把站点声明里的属性覆盖应用到该站该段的**全部**既有条目。

    为什么必须覆盖全部、而不只改账号表里的那几条：同段同站同档是一条不变式
    （自检第 4 项会拦）。只改一部分会让同站出现两个 priority，生成直接失败。
    用户说「改这个站的档位」时，意思必然是整个站。

    返回 (新行列表, [(段, 主机, [(字段, 旧值, 新值), ...]), ...])。
    """
    out = list(lines)
    changes: list[tuple[str, str, list[tuple[str, str, str]]]] = []
    # 文件里完全没有 YAML 锚点 / 引用时是空表，下面的判断不花任何代价。
    reference_tokens = _yaml_reference_tokens(out)

    for (host, section), spec in sorted(SITE_SECTIONS.items()):
        if not spec.props and not spec.key_props:
            continue
        try:
            start, end = section_bounds(out, section)
        except InjectorError:
            continue
        starts = _entry_starts(out, section, start, end)
        targets: list[tuple[int, int]] = []
        for n, st in enumerate(starts):
            en = starts[n + 1] if n + 1 < len(starts) else end
            bu = None
            for i in range(st, en):
                fm = FIELD_RE.match(out[i])
                if fm and fm.group(1) == "base-url":
                    bu = unquote(fm.group(2))
                    break
            if not bu or host_of(bu) != host:
                continue
            ce = _entry_content_end(out, st, en)
            # 与 build_plan 的预探测同一个判断：条目和别处之间有锚点 / 引用关系时不改写文本
            # （重写字段行会把锚点渲染掉，别的条目里的引用随之悬空），交给对账阶段。
            if reference_tokens and _cross_entry_references(reference_tokens, st, ce):
                continue
            targets.append((st, ce))
        length_before = len(out)

        for st, ce in reversed(targets):        # 从后往前改，行号不漂移
            blocks = _parse_entry_blocks(out, st, ce + 1)[1]
            old_by: dict[str, str] = {}
            for nm, blk in blocks:
                if nm and blk:
                    old_by[nm] = blk[0].strip()
            # 取出该条目的 api-key，好叠加按键属性。
            cur_key = ""
            for _nm, _blk in blocks:
                if _nm == "api-key" and _blk:
                    _m = ENTRY_RE.match(_blk[0])
                    if _m:
                        cur_key = unquote(_m.group(1))
                    break
            new_blocks = _apply_props_to_blocks(
                blocks, section, spec.props, spec.key_props, cur_key)
            body: list[str] = []
            for _nm, blk in new_blocks:
                body.extend(blk)
            out[st:ce + 1] = body

            delta: list[tuple[str, str, str]] = []
            new_by: dict[str, str] = {}
            for nm, blk in new_blocks:
                if nm and blk:
                    new_by[nm] = blk[0].strip()
            for pname in spec.props:
                if pname == "priority":
                    continue
                old_s = old_by.get(pname, "（无）")
                new_s = new_by.get(pname, "（无）")
                if old_s != new_s:
                    delta.append((pname, old_s, new_s))
            if delta:
                changes.append((section, host, delta))
        if reference_tokens and len(out) != length_before:
            reference_tokens = _yaml_reference_tokens(out)      # 行数变了，记号的行号要重算

    return out, changes


def _props_would_change(
    entry_lines: list[str], section: str, props: dict[str, Any],
    key_props: dict[str, dict[str, Any]] | None = None,
    api_key: str = "",
) -> bool:
    """
    判断把 props 应用到这一段条目文本后，内容是否真的会变。
    用于 build_plan 的预探测 —— 没变化就不登记，保住幂等。
    """
    if not entry_lines:
        return False
    # 用 _parse_entry_blocks 拿块（首行是 api-key，故从 0 起）
    _lead, blocks = _parse_entry_blocks(entry_lines, 0, len(entry_lines))
    if not api_key and key_props:
        for _nm, _blk in blocks:
            if _nm == "api-key" and _blk:
                _m = ENTRY_RE.match(_blk[0])
                if _m:
                    api_key = unquote(_m.group(1))
                break
    new_blocks = _apply_props_to_blocks(blocks, section, props, key_props, api_key)
    old_txt = [l for _n, b in blocks for l in b]
    new_txt = [l for _n, b in new_blocks for l in b]
    return old_txt != new_txt


def _erratum_already_present(lines: list[str], i: int, j: int) -> bool:
    """
    判断 lines[i:j] 这个注释块是否已经补过勘误。

    不能只看块内有没有「勘误」二字：勘误正文第 2 行引用了原话，自身含
    STALE_ORDER_MARKER，所以扫描会二次命中那一行；从它往下重算的块不含
    上一行的勘误标题 → 判为未补 → 每跑一次多追加一处。

    改为三面都看：块内、紧随其后 3 行、以及命中点上方连续注释区（命中行
    本身就在勘误块内部时，哨兵在它上面）。
    """
    if ERRATUM_SENTINEL in "\n".join(lines[i:j]):
        return True
    if j < len(lines) and ERRATUM_SENTINEL in "\n".join(lines[j : j + 3]):
        return True
    k = i - 1
    while k >= 0 and lines[k].lstrip().startswith("#"):
        if ERRATUM_SENTINEL in lines[k]:
            return True
        k -= 1
    return False


def annotate_stale_order_comment(lines: list[str]) -> tuple[list[str], int]:
    """
    给「调度按数组顺序」那条过时注释补一段勘误。

    只在注释块末尾追加，不改一个字的原文：原注释记录了 2026-08-26 真实的
    Cloudflare 速率限制排查过程，有保留价值；错的只是对机制的归因。

    返回 (新行列表, 追加处数)。重复运行时若已有勘误则跳过，保持幂等。
    """
    out: list[str] = []
    added = 0
    i = 0
    while i < len(lines):
        out.append(lines[i])
        if STALE_ORDER_MARKER in lines[i] and lines[i].lstrip().startswith("#"):
            # 吃掉该注释块余下的连续注释行
            j = i + 1
            while j < len(lines) and lines[j].lstrip().startswith("#"):
                out.append(lines[j])
                j += 1
            if not _erratum_already_present(lines, i, j):
                out.extend(ORDER_ERRATUM)
                added += 1
            i = j
            continue
        i += 1
    return out, added


# ---------------------------------------------------------------------------
# 条目文本生成
# ---------------------------------------------------------------------------

def render_cooldown_rules() -> list[str]:
    out = [f"{IND}request-scoped-errors:"]
    for status, matches, action in COOLDOWN_RULES:
        out.append(f"{IND_SUB}- status: {status}")
        out.append(f"{IND_SUB}  match:")
        for mt in matches:
            out.append(f"{IND_SUB}    - {yaml_dq(mt)}")
        out.append(f"{IND_SUB}  action: {yaml_dq(action)}")
    return out


def _render_model_entry(spec: ModelSpec) -> list[str]:
    """
    渲染一个模型条目的全部字段。只写非默认值 —— 裸 ModelSpec(name) 产出
    与旧行为逐字节一致的 `- name: X` + `  alias: ""` 两行。
    """
    lines = [
        f"{IND_SUB}- name: {yaml_dq(spec.name)}",
        f'{IND_SUB}  alias: {yaml_dq(spec.alias)}',
    ]
    if spec.display_name or "display-name" in spec.specified_fields:
        lines.append(f"{IND_SUB}  display-name: {yaml_dq(spec.display_name)}")
    if spec.max_context_length:
        lines.append(f"{IND_SUB}  max-context-length: {spec.max_context_length}")
    for name, value in (("force-mapping", spec.force_mapping), ("is-compat", spec.is_compat),
                        ("support-configuration-update", spec.support_configuration_update),
                        ("image", spec.image), ("use-max-completion-tokens", spec.use_max_completion_tokens)):
        if value or name in spec.specified_fields:
            lines.extend(_render_yaml_field(name, value, IND_SUB + "  "))
    if spec.thinking is not None or "thinking" in spec.specified_fields:
        lines.extend(_render_yaml_field("thinking", spec.specified_values.get("thinking", spec.thinking), IND_SUB + "  "))
    if spec.input_modalities or "input-modalities" in spec.specified_fields:
        vals = ", ".join(yaml_dq(x) for x in spec.input_modalities)
        lines.append(f"{IND_SUB}  input-modalities: [{vals}]")
    if spec.output_modalities or "output-modalities" in spec.specified_fields:
        vals = ", ".join(yaml_dq(x) for x in spec.output_modalities)
        lines.append(f"{IND_SUB}  output-modalities: [{vals}]")
    for name, value in spec.extras.items():
        lines.extend(_render_yaml_field(name, value, IND_SUB + "  "))
    return lines


def render_models(models: Iterable[Any]) -> list[str]:
    """渲染 models 块。接受 str（裸名）或 ModelSpec（带字段）。"""
    out = [f"{IND}models:"]
    for m in models:
        spec = m if isinstance(m, ModelSpec) else ModelSpec(str(m))
        out.extend(_render_model_entry(spec))
    return out


def spec_names(models: Iterable[Any]) -> list[str]:
    """从 str / ModelSpec 混合清单里取名字。"""
    return [m.name if isinstance(m, ModelSpec) else str(m) for m in models]


def cooldown_rules_value() -> list[dict[str, Any]]:
    """
    COOLDOWN_RULES 的数据形态，供生成与自检共用。

    生成端（render_entry）负责排版，自检端需要一份可比较的期望值；两处若各写
    一份字面量，迟早漂移。这里的 shape 必须与 runtime 契约一致：
    []RequestScopedErrorRule = {status: int, match: []string, action: string}。
    """
    return [
        {"status": status, "match": list(matches), "action": action}
        for status, matches, action in COOLDOWN_RULES
    ]


def _spec_has_extra_fields(spec: ModelSpec) -> bool:
    """该 spec 是否带了 name/alias 之外的字段（决定是否需要比对字段本身）。"""
    return bool(
        spec.display_name or spec.max_context_length or spec.is_compat
        or spec.force_mapping or spec.thinking or spec.support_configuration_update
        or spec.image or spec.input_modalities or spec.output_modalities
        or spec.use_max_completion_tokens or spec.extras
        or (spec.specified_fields - {"name"})
    )


def _render_prop_lines(name: str, value: Any) -> list[str]:
    """把一个站点属性渲染成条目内的 YAML 行。"""
    if name == "native-header-defaults" and isinstance(value, dict):
        import yaml
        rendered = _render_yaml_field(name, dict(value), IND)
        automatic = getattr(value, "automatic", {})
        output = []
        for line in rendered:
            output.append(line)
            if not line.startswith(IND_SUB):
                continue
            parsed = yaml.safe_load(line.strip())
            if not isinstance(parsed, dict) or len(parsed) != 1:
                continue
            key, item = next(iter(parsed.items()))
            digest = automatic.get(str(key).lower())
            if isinstance(item, str) and digest == _native_value_hash(item):
                output.append(IND_SUB + "# cpa-injector-native-default v1 " + str(key).lower() + " sha256=" + digest)
        return output
    if isinstance(value, (dict, list)) or value is None:
        return _render_yaml_field(name, value, IND)
    if isinstance(value, bool):
        return [f"{IND}{name}: {'true' if value else 'false'}"]
    if isinstance(value, int):
        return [f"{IND}{name}: {value}"]
    return [f"{IND}{name}: {yaml_dq(str(value))}"]


def _render_yaml_field(name: str, value: Any, indent: str) -> list[str]:
    import yaml

    class IndentedDumper(yaml.SafeDumper):
        def increase_indent(self, flow=False, indentless=False):
            return super().increase_indent(flow, False)

    text = yaml.dump({name: value}, Dumper=IndentedDumper, sort_keys=False, allow_unicode=True,
                     default_flow_style=False, width=100000)
    return [indent + line for line in text.splitlines()]


def sibling_entry_values(lines: list[str], section: str, host: str) -> dict[str, Any] | None:
    """
    取同段同主机第一条既有条目的字段值，作为新凭证的参数继承源。

    为什么必须按主机、而不是按 api-key 查既有值：同类型同网址的优先级、请求头、
    native 开关是站点级约定（同一站点的多个 Key 必须同构）。新 Key 在源配置里
    没有同名条目，按 Key 查必然落空，native 开关会退回全局默认、headers 会退成
    空表 —— 同一个站的两个 Key 于是出现两种客户端身份，实测可复现。
    """
    import yaml  # noqa: PLC0415

    try:
        entries = parse_entries(lines, section)
    except InjectorError:
        return None
    for entry in entries:
        if entry.host != host:
            continue
        ce = _entry_content_end(lines, entry.start, entry.end)
        _lead, blocks = _parse_entry_blocks(lines, entry.start, ce + 1)
        text = "\n".join(line for _name, block in blocks for line in block)
        try:
            values = yaml.safe_load(text)
        except yaml.YAMLError:
            return None
        if isinstance(values, list) and values and isinstance(values[0], dict):
            inherited = dict(values[0])
            # 缺省头映射是逐 Key 的来源记录，不属于站点级约定：新 Key 继承它会把
            # 另一个 Key 的缺省值（甚至其自动来源标记）一起搬过来。这里只保留
            # 站点级字段，缺省映射按新 Key 重新计算（通常为空）。
            inherited.pop("native-header-defaults", None)
            return inherited
        return None
    return None


def _document_entry_for_host(doc: dict[str, Any], section: str, host: str | None) -> dict[str, Any] | None:
    """源文档（已反序列化）里同段同主机的第一条条目。

    自检用它给「新凭证」还原继承基线：与 sibling_entry_values 对文本做的查找
    是同一判据的两种表示，避免自检按「无既有值」推出空头而误报。
    """
    if not host:
        return None
    for item in doc.get(section, []) or []:
        if not isinstance(item, dict):
            continue
        base = item.get("base-url")
        if base and host_of(str(base)) == host:
            inherited = dict(item)
            # 与 sibling_entry_values 保持同一判据：缺省头映射不随站点继承。
            inherited.pop("native-header-defaults", None)
            return inherited
    return None


def render_entry(
    section: str,
    api_key: str,
    base_url: str,
    priority: int,
    models: Iterable[Any],
    stamp: str,
    note: str,
    props: dict[str, Any] | None = None,
    current: dict[str, Any] | None = None,
) -> list[str]:
    """
    生成一个「一把 Key 一个条目」的条目文本（codex / claude / gemini 三段）。

    openai-compatibility 段不走这里 —— 那一段是一站一条目，新增 Key 是往
    api-key-entries 追加，见 render_openai_key_lines / append_openai_keys。

    current 是该站既有条目的字段值（见 sibling_entry_values）：新凭证据它继承
    该站的 native 开关与请求头，保证同站同构；传 None 表示该站还没有既有条目，
    此时 headers 回落到本段官方基线（SECTION_HEADERS），不会写成空表。

    刻意省略的字段（理由见模块 docstring 与方案）：
      weight   省略 = 默认 1，正常参与加权轮询。显式写 1 无额外收益。
      prefix   force-model-prefix 为 false 时，设 prefix 会凭空给模型加命名空间要求。
      proxy-url 省略 = 继承全局设置，与同站既有条目一致。
      websockets (codex) 选择器会主动偏好支持 WS 的凭证从而扭曲路由，
                 而中转站未必实现 Codex Responses 的 WS 升级。
      rebuild-mid-system-message (claude) 其保护的校验仅在 first-party Anthropic 上触发，
                 对第三方中转基本是 no-op。
    """
    if section not in SECTION_FIELDS:
        raise InjectorError(f"未知段: {section}")
    if section == SECTION_OPENAI:
        raise InjectorError(
            "openai-compatibility 段结构不同（一站一条目），"
            "应走 append_openai_keys 而非 render_entry"
        )

    props = _generation_props(section, props, current)
    lines = [f"  - api-key: {yaml_dq(api_key)}"]
    lines.append(f"{IND}base-url: {yaml_dq(base_url)}")
    lines.append(f"{IND}priority: {priority} # {stamp} {note}")
    # 新条目显式写出 weight: 1。省略与写 1 行为等价（省略即默认 1），但任务书
    # 要求「权重填写到位」，显式写出便于核对。站点声明了 weight 时由声明覆盖；
    # 既有条目（含被有意压制的 weight: 0）一律不由此函数改写。
    if "weight" not in props:
        lines.append(f"{IND}weight: 1")

    headers = SECTION_HEADERS[section]
    lines.append(f"{IND}headers:")
    for k, v in headers:
        lines.append(f"{IND_SUB}{k}: {yaml_dq(v)}")

    if section == SECTION_CLAUDE:
        # claude 专有：指纹档位 + 伪装模式
        lines.append(f"{IND}fingerprint-profile: {CLAUDE_FINGERPRINT_PROFILE}")
        lines.append(f"{IND}cloak:")
        lines.append(f"{IND_SUB}mode: {CLAUDE_CLOAK_MODE}")

    lines.extend(render_cooldown_rules())

    lines.extend(render_models(models))

    if props:
        blocks = _parse_entry_blocks(lines, 0, len(lines))[1]
        overrides = {name: value for name, value in props.items() if name != "priority"}
        lines = [line for _name, block in _apply_props_to_blocks(blocks, section, overrides) for line in block]

    # 自检：生成的顶层字段必须都属于本段
    emitted = {
        m.group(1) for m in (FIELD_RE.match(l) for l in lines) if m
    }
    illegal = emitted - SECTION_FIELDS[section]
    if illegal:
        raise InjectorError(
            f"内部错误：为 {section} 生成了不属于该段的字段 {sorted(illegal)}"
        )
    return lines


# ---------------------------------------------------------------------------
# openai-compatibility：一站一条目，新 Key 追加到 api-key-entries
# ---------------------------------------------------------------------------

OPENAI_SITE_RE = re.compile(r"^  - name:\s*(.*)$")
OPENAI_KEY_RE = re.compile(r"^      - api-key:\s*(.*)$")


@dataclass
class OpenAISite:
    """openai-compatibility 段里一个站点条目。"""
    start: int            # 0-based，'  - name:' 行
    end: int              # 0-based 独占上界
    name: str
    base_url: str | None
    priority: int | None
    keys: list[str]
    key_lines: list[int]  # 各 api-key 行的 0-based 行号
    entries_line: int | None   # 'api-key-entries:' 行号
    disabled: bool
    model_scope: frozenset[str] = frozenset()

    @property
    def host(self) -> str | None:
        return host_of(self.base_url) if self.base_url else None


def parse_openai_sites(lines: list[str]) -> list[OpenAISite]:
    """解析 openai-compatibility 段的全部站点条目。"""
    try:
        start, end = section_bounds(lines, SECTION_OPENAI)
    except InjectorError:
        return []
    import yaml
    from yaml.nodes import MappingNode, SequenceNode

    root = yaml.compose("\n".join(lines))
    if not isinstance(root, MappingNode):
        return []
    node = next((value for key, value in root.value if key.value == SECTION_OPENAI), None)
    if not isinstance(node, SequenceNode):
        return []
    starts = [item.start_mark.line for item in node.value]
    values = yaml.safe_load("\n".join(lines)).get(SECTION_OPENAI) or []
    out: list[OpenAISite] = []
    for n, st in enumerate(starts):
        en = starts[n + 1] if n + 1 < len(starts) else end
        value = values[n]
        fields = {key.value: child for key, child in node.value[n].value}
        key_node = fields.get("api-key-entries")
        keys = [key.get("api-key", "") for key in value.get("api-key-entries") or []]
        key_lines = [next(key.start_mark.line for key, _child in item.value if key.value == "api-key")
                     for item in key_node.value] if isinstance(key_node, SequenceNode) else []
        entries_line = next((key.start_mark.line for key, _child in node.value[n].value
                             if key.value == "api-key-entries"), None)
        out.append(
            OpenAISite(st, en, value.get("name", ""), value.get("base-url"), value.get("priority"), keys, key_lines,
                       entries_line, value.get("disabled", False),
                       frozenset(model_key(model['name']) for model in value.get('models') or []))
        )
    return out


def render_openai_key_lines(api_key: str, weight: int = 1) -> list[str]:
    """api-key-entries 里一个 Key 条目的**多行**表示。子条目只有 api-key /
    weight / proxy-url 三个字段。新追加的 Key 显式写 weight: 1 —— 与省略等价
    （省略即默认 1），仅便于核对；任务书要求权重填写到位，用户 2026-11-05 确认。
    proxy-url 省略即继承全局，需要单独代理时在站点声明里写。
    既有 Key 行不由此函数改写。

    返回列表而不是含换行的单个字符串：调用方按行号拼接（out[start:end] = block），
    一个元素必须恰好是一行，否则后续行号全部错位 —— 实测会产出
    「Duplicate YAML field」而拒绝写出。
    """
    return [f"{IND_SUB}- api-key: {yaml_dq(api_key)}", f"{IND_SUB}  weight: {weight}"]


def render_openai_site(
    name: str,
    base_url: str,
    priority: int,
    api_keys: list[str],
    models: Iterable[Any],
    stamp: str,
    note: str,
    *,
    disabled: bool = False,
) -> list[str]:
    """为一个全新站点生成完整的 openai-compatibility 条目。"""
    lines = [f"  - name: {yaml_dq(name)}"]
    lines.append(f"{IND}base-url: {yaml_dq(base_url)}")
    lines.append(f"{IND}priority: {priority} # {stamp} {note}")
    if disabled:
        lines.append(f"{IND}disabled: true")
    lines.append(f"{IND}api-key-entries:")
    for k in api_keys:
        lines.extend(render_openai_key_lines(k, weight=0 if disabled else 1))
    lines.append(f"{IND}headers:")
    for k, v in OPENAI_HEADERS:
        lines.append(f"{IND_SUB}{k}: {yaml_dq(v)}")
    lines.extend(render_cooldown_rules())
    lines.extend(render_models(models))
    return lines


# ---------------------------------------------------------------------------
# accounts.txt 解析
# ---------------------------------------------------------------------------

def read_accounts(path: str) -> list[Account]:
    if not os.path.isfile(path):
        raise InjectorError(f"找不到账号文件: {path}")
    with open(path, "rb") as fh:
        blob = fh.read()
    if blob[:3] == BOM_UTF8:
        blob = blob[3:]
    raw = decode_text(blob, path)

    out: list[Account] = []
    for n, line in enumerate(raw.splitlines(), start=1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            parts = [p.strip() for p in next(csv.reader([s], strict=True))]
        except csv.Error:
            raise InjectorError(f"{path}:{n} CSV 引号格式不正确") from None
        if len(parts) < 3:
            raise InjectorError(
                f"{path}:{n} 字段不足。需要至少 3 列：上游地址,API密钥,类型[,类型...]"
            )
        base_url, api_key = parts[0], parts[1]
        if api_key:
            _KNOWN_SECRETS.add(api_key)
        if not base_url:
            raise InjectorError(f"{path}:{n} 第 1 列（上游地址）为空")
        if not api_key:
            raise InjectorError(f"{path}:{n} 第 2 列（API 密钥）为空")

        types: list[str] = []
        for t in parts[2:]:
            t = t.lower()
            if not t:
                continue
            t = TYPE_ALIASES.get(t, t)
            if t not in TYPE_TO_SECTION:
                raise InjectorError(
                    f"{path}:{n} 未知类型 {t!r}。本工具支持: "
                    + ", ".join(sorted(TYPE_TO_SECTION))
                    + "（也接受别名 "
                    + ", ".join(sorted(TYPE_ALIASES))
                    + "）"
                )
            if t not in types:
                types.append(t)
        if not types:
            raise InjectorError(f"{path}:{n} 没有有效的类型列")
        out.append(Account(n, base_url, api_key, tuple(types)))

    if not out:
        raise InjectorError(f"{path} 中没有有效的账号行")

    # accounts.txt 自身的重复行去重。
    # 同一 (主机, Key) 在文件里写两遍，若不拦住就会在同一段插出两个一样的凭证。
    # 保留首次出现的那行，并把类型列做并集（后出现的行可能补了新类型）。
    deduped: list[Account] = []
    seen_rows: dict[tuple[str, str], Account] = {}
    for acct in out:
        # Paths and schemes can identify different tenants on one hostname.
        parsed = urlsplit(acct.raw_base_url if "://" in acct.raw_base_url
                          else "https://" + acct.raw_base_url)
        for kind in acct.types:
            normalize_base_url(acct.raw_base_url, TYPE_TO_SECTION[kind])
        sig = (parsed.scheme.lower() + "://" + acct.host + parsed.path.rstrip("/"),
               acct.api_key)
        prev = seen_rows.get(sig)
        if prev is None:
            seen_rows[sig] = acct
            deduped.append(acct)
            continue
        merged = list(prev.types)
        added_types = [t for t in acct.types if t not in merged]
        if added_types:
            merged.extend(added_types)
            warn(
                f"{path}:{acct.lineno} 与第 {prev.lineno} 行是同一 (上游, 密钥)，"
                f"已合并类型列 -> {'+'.join(merged)}"
            )
            prev.types = tuple(merged)
        else:
            warn(
                f"{path}:{acct.lineno} 与第 {prev.lineno} 行完全重复"
                f"（同上游 {acct.host} 同密钥 {credential_id(acct.api_key)}），已忽略"
            )
    return deduped


# ---------------------------------------------------------------------------
# 优先级决策：同类型 + 同站 → 同一档位
# ---------------------------------------------------------------------------



def _check_existing_site_priorities(document: dict) -> None:
    grouped = {}
    for section in (*FLAT_KEY_SECTIONS, SECTION_OPENAI):
        for entry in document.get(section) or ():
            if not isinstance(entry, dict) or not entry.get("base-url"):
                continue
            host = host_of(normalize_base_url(entry["base-url"], section))
            for credentials in entry.get("api-key-entries", [entry]) or [entry]:
                value = credentials.get("priority", entry.get("priority"))
                if isinstance(value, int) and not isinstance(value, bool):
                    grouped.setdefault((section, host), set()).add(value)
    for (section, host), values in grouped.items():
        if len(values) > 1:
            raise InjectorError(f"{section}/{host}: 同站 priority 不一致 {sorted(values)}，请统一后重试")


# The four provider families exposed by the GUI priority tab.  Other official
# V8 families (vertex/interactions/xai/meta) are left untouched by this pass.
V8_PRIORITY_PROVIDERS = {
    SECTION_CLAUDE: "claude",
    SECTION_CODEX: "codex",
    SECTION_GEMINI: "gemini",
    SECTION_OPENAI: "openai-compatibility",
}


def is_v8_document(document: Any) -> bool:
    """Return whether an already-loaded YAML document uses the V8 layout."""
    return isinstance(document, dict) and (
        document.get("config-version") == 8
        or isinstance(document.get("api-keys"), dict)
    )


def _priority_int(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def v8_priority_hosts(document: dict) -> dict[str, dict[str, dict]]:
    """Summarize V8 provider groups by host for display and validation.

    CPA's ExpandV8Groups copies allowed group defaults (including priority)
    into every key, then applies non-null per-key overrides.  For
    openai-compatibility the provider group itself carries the priority; its
    keys have no priority field.  A missing priority means Go's zero default,
    but the legacy priority tools have always treated it as "no explicit
    value", which is what the ordering here preserves.
    """
    summary: dict[str, dict[str, dict]] = {}
    providers = document.get("api-keys") if isinstance(document, dict) else None
    if not isinstance(providers, dict):
        return summary
    for section, provider in V8_PRIORITY_PROVIDERS.items():
        groups = providers.get(provider)
        if not isinstance(groups, list):
            continue
        hosts: dict[str, dict] = {}
        for group in groups:
            if not isinstance(group, dict):
                continue
            base = group.get("base-url")
            if not isinstance(base, str) or not base.strip():
                continue
            try:
                host = host_of(normalize_base_url(base, section))
            except Exception:
                continue
            if not host:
                continue
            keys = group.get("keys")
            keys = keys if isinstance(keys, list) else []
            group_priority = _priority_int(group.get("priority"))
            effective: set[int] = set()
            if provider == "openai-compatibility":
                if group_priority is not None:
                    effective.add(group_priority)
            else:
                for key in keys:
                    key_priority = _priority_int(key.get("priority")) if isinstance(key, dict) else None
                    value = key_priority if key_priority is not None else group_priority
                    if value is not None:
                        effective.add(value)
                if not keys and group_priority is not None:
                    effective.add(group_priority)
            rec = hosts.setdefault(host, {"priorities": set(), "keys": 0})
            rec["priorities"].update(effective)
            rec["keys"] += len(keys)
        summary[section] = {
            host: {"priority": max(rec["priorities"]) if rec["priorities"] else None,
                   "priorities": sorted(rec["priorities"]), "keys": rec["keys"]}
            for host, rec in hosts.items()
        }
    return summary


def normalize_v8_priorities_in_lines(
    lines: list[str],
    order_by_section: dict[str, list[str]] | None = None,
) -> tuple[list[str], list[dict]]:
    """Rewrite V8 group priorities in place without reformatting the file.

    A V8 priority lives on the credential group (keys may override it).  The
    legacy normalizer cannot see those groups, so this adapter uses YAML node
    marks to replace only the affected scalar lines.  Hosts are ranked with
    the same policy and ordering rules as the legacy implementation; every
    group and every explicit key override of a host receives the new number.
    """
    import priority_policy
    import yaml

    out = list(lines)
    text = "\n".join(out)
    try:
        root = yaml.compose(text)
    except yaml.YAMLError:
        raise InjectorError("V8 配置解析失败，无法规范化优先级") from None
    if not isinstance(root, yaml.MappingNode):
        raise InjectorError("V8 配置根节点必须是映射")
    api_node = next((value for key, value in root.value
                     if isinstance(key, yaml.ScalarNode) and key.value == "api-keys"), None)
    if not isinstance(api_node, yaml.MappingNode):
        return out, []

    line_edits: dict[int, list[tuple[int, int, str]]] = {}
    line_inserts: list[tuple[int, str]] = []
    report: list[dict] = []

    def read_priority(pair, section, host, where):
        if pair is None:
            return None
        key_node, value_node = pair
        if not isinstance(value_node, yaml.ScalarNode):
            raise InjectorError(
                f"{section} 的 {host} {where} priority 不是标量，无法无损规范化，已保留正式配置")
        start, end = value_node.start_mark, value_node.end_mark
        if start.line != end.line or start.line != key_node.start_mark.line:
            raise InjectorError(
                f"{section} 的 {host} {where} priority 跨行或使用别名，无法无损规范化，已保留正式配置")
        if start.line >= len(out) or end.column > len(out[start.line]):
            raise InjectorError(
                f"{section} 的 {host} {where} priority 位置无效，已保留正式配置")
        segment = out[start.line][start.column:end.column]
        if segment.lstrip().startswith(("&", "*")):
            raise InjectorError(
                f"{section} 的 {host} {where} priority 使用锚点或别名，无法无损规范化，已保留正式配置")
        if value_node.tag == "tag:yaml.org,2002:null":
            return None
        if value_node.tag == "tag:yaml.org,2002:int":
            try:
                value = yaml.safe_load(value_node.value)
            except Exception:
                value = None
            if isinstance(value, int) and not isinstance(value, bool):
                return value
        raise InjectorError(
            f"{section} 的 {host} {where} priority 不是整数，无法无损规范化，已保留正式配置")

    def schedule_write(pair, new_priority):
        _key, value_node = pair
        start, end = value_node.start_mark, value_node.end_mark
        if value_node.tag == "tag:yaml.org,2002:null" and value_node.value == "":
            # `priority:` followed by a comment/end-of-line has a zero-width
            # value mark.  A leading space keeps the colon mapping separator.
            replacement = " " + str(new_priority)
            line_edits.setdefault(start.line, []).append(
                (start.column, start.column, replacement))
        else:
            line_edits.setdefault(start.line, []).append(
                (start.column, end.column, str(new_priority)))

    def ordered_groups(groups, first_index, section):
        current = sorted(
            groups.items(),
            key=lambda item: (
                -max((value for row in item[1] for value in row["values"]), default=-10**9),
                first_index[item[0]],
            ),
        )
        wanted = (order_by_section or {}).get(section)
        if not wanted:
            return current
        by_host = {host: (host, rows) for host, rows in current}
        result = []
        for host in wanted:
            if host in by_host and by_host[host] not in result:
                result.append(by_host[host])
        result.extend(item for item in current if item not in result)
        return result

    for section, provider in V8_PRIORITY_PROVIDERS.items():
        family_node = next((value for key, value in api_node.value
                            if isinstance(key, yaml.ScalarNode) and key.value == provider), None)
        if family_node is None:
            continue
        if not isinstance(family_node, yaml.SequenceNode):
            raise InjectorError(
                f"V8 api-keys.{provider} 必须是列表，无法规范化优先级，已保留正式配置")
        groups: dict[str, list[dict]] = {}
        first_index: dict[str, int] = {}
        for sequence_index, group_node in enumerate(family_node.value):
            if not isinstance(group_node, yaml.MappingNode):
                raise InjectorError(
                    f"V8 api-keys.{provider}[{sequence_index}] 不是映射，无法规范化优先级")
            fields = {key.value: (key, value) for key, value in group_node.value
                      if isinstance(key, yaml.ScalarNode)}
            base_pair = fields.get("base-url")
            if base_pair is None:
                continue
            base_node = base_pair[1]
            if (not isinstance(base_node, yaml.ScalarNode)
                    or not isinstance(base_node.value, str) or not base_node.value.strip()):
                continue
            try:
                host = host_of(normalize_base_url(base_node.value, section))
            except InjectorError:
                continue
            if not host:
                continue
            keys_pair = fields.get("keys")
            if keys_pair is None or not isinstance(keys_pair[1], yaml.SequenceNode):
                raise InjectorError(
                    f"{section} 的 {host} 分组缺少 keys 列表，无法规范化优先级，已保留正式配置")
            key_nodes = []
            for key_index, key_node in enumerate(keys_pair[1].value):
                if not isinstance(key_node, yaml.MappingNode):
                    raise InjectorError(
                        f"{section} 的 {host} 第 {key_index + 1} 把 Key 不是映射，无法规范化优先级")
                key_nodes.append(key_node)
            priority_pair = fields.get("priority")
            group_priority = read_priority(priority_pair, section, host, "组级")
            key_priority_pairs = []
            values: list[int] = []
            if provider == "openai-compatibility":
                # The official OpenAI-compatible key struct has no priority;
                # only the provider-group value participates.
                if group_priority is not None:
                    values.append(group_priority)
            else:
                for key_index, key_node in enumerate(key_nodes):
                    key_fields = {key.value: (key, value) for key, value in key_node.value
                                  if isinstance(key, yaml.ScalarNode)}
                    key_pair = key_fields.get("priority")
                    key_priority = read_priority(
                        key_pair, section, host, f"第 {key_index + 1} 把 Key")
                    if key_pair is not None and key_priority is not None:
                        key_priority_pairs.append(key_pair)
                    chosen = key_priority if key_priority is not None else group_priority
                    if chosen is not None:
                        values.append(chosen)
                if not key_nodes and group_priority is not None:
                    values.append(group_priority)
            row = {
                "node": group_node,
                "base_pair": base_pair,
                "priority_pair": priority_pair,
                "key_pairs": key_priority_pairs,
                "values": values,
                "keys": len(key_nodes),
            }
            groups.setdefault(host, []).append(row)
            first_index.setdefault(host, sequence_index)
        ordered = ordered_groups(groups, first_index, section)
        total = len(ordered)
        for rank, (host, rows) in enumerate(ordered):
            new_priority = priority_policy.cpa_priority(rank, total)
            report.append({
                "section": section,
                "host": host,
                "rank": rank + 1,
                "old": sorted({value for row in rows for value in row["values"]}),
                "new": new_priority,
                "keys": sum(row["keys"] for row in rows),
            })
            for row in rows:
                if row["priority_pair"] is not None:
                    schedule_write(row["priority_pair"], new_priority)
                elif row["node"].flow_style:
                    end = row["node"].end_mark
                    prefix = ", " if row["node"].value else ""
                    line_edits.setdefault(end.line, []).append(
                        (end.column - 1, end.column - 1,
                         prefix + f"priority: {new_priority}"))
                else:
                    # Insert after base-url so the new field sits with the
                    # group's other scalar defaults, at the same indentation.
                    insert_at = row["base_pair"][1].end_mark.line + 1
                    indent = " " * row["base_pair"][0].start_mark.column
                    line_inserts.append((insert_at, indent + f"priority: {new_priority}"))
                for pair in row["key_pairs"]:
                    schedule_write(pair, new_priority)

    for line_index, replacements in line_edits.items():
        if line_index >= len(out):
            raise InjectorError("V8 priority 位置越界，已保留正式配置")
        for start, end, replacement in sorted(set(replacements), reverse=True):
            current = out[line_index]
            if start < 0 or end < start or end > len(current):
                raise InjectorError("V8 priority 位置无效，已保留正式配置")
            out[line_index] = current[:start] + replacement + current[end:]
    for line_index, addition in sorted(line_inserts, reverse=True):
        out.insert(line_index, addition)

    document = yaml.safe_load("\n".join(out)) or {}
    if not is_v8_document(document):
        raise InjectorError("V8 priority 规范化后布局异常，已保留正式配置")
    summary = v8_priority_hosts(document)
    for section, hosts in summary.items():
        for host, rec in hosts.items():
            if len(rec["priorities"]) > 1:
                raise InjectorError(
                    f"{section}/{host}: 同站 priority 不一致 {rec['priorities']}，已保留正式配置")
    return out, report


def normalize_priorities_in_lines(lines: list[str], order_by_section: dict[str, list[str]] | None = None) -> tuple[list[str], list[dict]]:
    """Rewrite CPA priorities to the canonical per-type upstream sequence.

    The existing relative order is preserved.  Every host in one section gets
    one rank; all of its keys are rewritten together.  CPA numbers descend
    (higher is preferred), while the companion policy module gives the inverse
    Sub2API numbers (lower is preferred).
    """
    import priority_policy
    import yaml
    try:
        document = yaml.safe_load("\n".join(lines)) or {}
    except yaml.YAMLError:
        document = {}
    if is_v8_document(document):
        return normalize_v8_priorities_in_lines(lines, order_by_section)
    out = list(lines)
    report: list[dict] = []
    sections = (SECTION_CLAUDE, SECTION_CODEX, SECTION_GEMINI)

    def ordered_groups(groups, first_index, section):
        current = sorted(
            groups.items(),
            key=lambda item: (
                -max((e.priority if e.priority is not None else -10**9) for e in item[1]),
                first_index[item[0]],
            ),
        )
        wanted = (order_by_section or {}).get(section)
        if not wanted:
            return current
        by_host = {host: (host, items) for host, items in current}
        result = []
        for host in wanted:
            if host in by_host and by_host[host] not in result:
                result.append(by_host[host])
        result.extend(item for item in current if item not in result)
        return result
    for section in sections:
        try:
            entries = parse_entries(out, section)
        except InjectorError:
            continue
        groups: dict[str, list[Entry]] = {}
        first_index: dict[str, int] = {}
        for entry in entries:
            if not entry.base_url:
                continue
            host = host_of(normalize_base_url(entry.base_url, section))
            if not host:
                continue
            groups.setdefault(host, []).append(entry)
            first_index.setdefault(host, entry.start)
        if not groups:
            continue
        ordered = ordered_groups(groups, first_index, section)
        total = len(ordered)
        edits: list[tuple[int, str]] = []
        inserts: list[tuple[int, str]] = []
        for rank, (host, group) in enumerate(ordered):
            new_priority = priority_policy.cpa_priority(rank, total)
            old_values = sorted({e.priority for e in group if e.priority is not None})
            report.append({"section": section, "host": host, "rank": rank + 1,
                           "old": old_values, "new": new_priority, "keys": len(group)})
            for entry in group:
                start, end = entry.start, entry.end
                priority_line = None
                unsupported_priority_line = False
                base_url_line = None
                indent = IND
                for index in range(start, end):
                    line = out[index]
                    match = re.match(
                        r"^(\s*priority:\s*)(?:(?P<anchor>&[^\s]+)[ \t]+)?"
                        r"(?P<value>-?\d+|\*[^ \t#]+)(?P<trailing>[ \t]*(?:#.*)?)$", line)
                    if match and priority_line is None:
                        priority_line = (index, match)
                    elif re.match(r"^\s*priority:", line):
                        unsupported_priority_line = True
                    if re.match(r"^\s*base-url:", line):
                        base_url_line = index
                        indent = re.match(r"^(\s*)", line).group(1)
                if priority_line is not None:
                    index, match = priority_line
                    anchor = match.group("anchor")
                    value = match.group("value")
                    # A scalar anchor can remain attached to the canonical value. An
                    # alias may point to a different host's priority, so detach it
                    # before assigning this host's independent rank.
                    prefix = match.group(1) + (anchor + " " if anchor else "")
                    if value.startswith("*"):
                        prefix = match.group(1)
                    edits.append((index, prefix + str(new_priority) + match.group("trailing")))
                else:
                    if unsupported_priority_line:
                        raise InjectorError(
                            f"{section} 的 {host} priority 写法无法安全规范化，已保留正式配置")
                    insert_at = (base_url_line + 1) if base_url_line is not None else start + 1
                    inserts.append((insert_at, f"{indent}priority: {new_priority}"))
        for index, replacement in sorted(edits, key=lambda item: item[0], reverse=True):
            out[index] = replacement
        for index, addition in sorted(inserts, key=lambda item: item[0], reverse=True):
            out.insert(index, addition)

    # Use YAML field locations so mixed provider layouts and comments survive.
    from types import SimpleNamespace

    document = yaml.compose("\n".join(out))
    providers = next((node for key, node in document.value if key.value == SECTION_OPENAI), None)
    if not isinstance(providers, yaml.SequenceNode):
        return out, report

    def fields(node):
        return {key.value: (key, value) for key, value in node.value}

    groups, first_indexes = {}, {}
    for node in providers.value:
        metadata = fields(node)
        base = metadata.get("base-url")
        if base is None or not base[1].value:
            continue
        hostname = host_of(normalize_base_url(base[1].value, SECTION_OPENAI))
        key_entries = metadata.get("api-key-entries", (None, None))[1]
        key_entries = key_entries.value if isinstance(key_entries, yaml.SequenceNode) else ()
        priorities = [item for key_node in key_entries if (item := fields(key_node).get("priority")) is not None]
        top_priority = metadata.get("priority")
        values = [int(item[1].value) for item in priorities if item[1].tag == "tag:yaml.org,2002:int"]
        if top_priority is not None and top_priority[1].tag == "tag:yaml.org,2002:int":
            values.append(int(top_priority[1].value))
        group = groups.setdefault(hostname, [])
        group.append(SimpleNamespace(node=node, priority=max(values) if values else None, values=values,
                                     top_priority=top_priority, key_count=len(key_entries), priorities=priorities))
        first_indexes.setdefault(hostname, node.start_mark.line)

    ordered = ordered_groups(groups, first_indexes, SECTION_OPENAI)
    edits: dict[int, list[tuple[int, int, str]]] = {}
    inserts: list[tuple[int, str]] = []
    for rank, (host, group) in enumerate(ordered):
        new_priority = priority_policy.cpa_priority(rank, len(ordered))
        report.append({"section": SECTION_OPENAI, "host": host, "rank": rank + 1,
                       "old": sorted({value for row in group for value in row.values}),
                       "new": new_priority, "keys": sum(row.key_count for row in group)})
        for row in group:
            targets = list(row.priorities)
            if row.top_priority is not None:
                targets.append(row.top_priority)
            elif row.node.flow_style:
                mark = row.node.end_mark
                edits.setdefault(mark.line, []).append((mark.column - 1, mark.column - 1, f", priority: {new_priority}"))
            else:
                first_key, first_value = row.node.value[0]
                inserts.append((_live_audit_yaml_end(first_value),
                                " " * first_key.start_mark.column + f"priority: {new_priority}"))
            for _key, value in targets:
                first, last = value.start_mark, value.end_mark
                if first.line != last.line:
                    raise InjectorError("多行 priority 不能无损规范化，已保留正式配置")
                edits.setdefault(first.line, []).append((first.column, last.column, str(new_priority)))
    for line, replacements in edits.items():
        for first, last, value in sorted(set(replacements), reverse=True):
            out[line] = out[line][:first] + value + out[line][last:]
    for line, value in sorted(inserts, reverse=True):
        out.insert(line, value)
    _check_existing_site_priorities(yaml.safe_load("\n".join(out)) or {})
    return out, report

def resolve_priority(
    section: str,
    host: str,
    entries: list[Entry],
    override: int | None,
    base_url: str | None = None,
) -> tuple[int, str]:
    """
    为「某段 + 某站」定一个 priority。返回 (值, 说明)。

    规则：
    1. 命令行显式指定 → 用它。
    2. 站点声明里指定了 priority → 用它（这是「改既有站档位」的正规入口）。
    3. 该段内该站已有条目 → 沿用其现档。若现有条目档位不一致（本不该发生），
       取出现次数最多者，并告警。
    4. 全新站点 → 取该段现有最低档 - 1，保证不插队、不改变既有站间次序。
       不设 0 下限：CPA 的 priority 是普通 int，按降序调度；一旦钳到 0，
       全新配置里每个新站都会并列在 0 档，站间次序就丢了。同一次运行内
       新增多个站点时，再由 _spread_new_site_priorities 依次下移一档。
    """
    # 站点声明里的档位放在这里判，而不是散到 4 个调用点 —— 判据只有一处，
    # 不会出现「计划按声明、自检按现有」的口径漂移。
    candidates = [e for e in entries if e.host == host]
    if base_url is not None:
        candidates = [e for e in candidates if e.base_url and
                      normalize_base_url(e.base_url, section) == base_url]
    if override is None:
        dpri = declared_priority(host, section)
        if dpri is not None:
            same0 = [e for e in candidates if e.priority is not None]
            if same0 and any(e.priority != dpri for e in same0):
                warn(
                    f"{section}: 站点声明指定 priority={dpri}，"
                    f"与该站现有档位 {sorted({e.priority for e in same0})} 不同，"
                    "已按声明覆盖。"
                )
            return dpri, f"站点声明指定档位 {dpri}"

    same = [e for e in candidates if e.priority is not None]
    if override is not None:
        if same and any(e.priority != override for e in same):
            warn(
                f"{section}: 显式指定 priority={override}，"
                f"与该站现有档位 {sorted({e.priority for e in same})} 不同。"
                "这会打破「同类型同站同档」不变式，已按你的指定执行。"
            )
        return override, f"手工指定档位 {override}"

    if same:
        counts: dict[int, int] = {}
        for e in same:
            counts[e.priority] = counts.get(e.priority, 0) + 1
        if len(counts) > 1:
            warn(
                f"{section}: 站点 {host} 现有条目档位不一致: {dict(sorted(counts.items()))}。"
                "已取出现次数最多者。建议先把该站统一到同一档。"
            )
        best = max(counts.items(), key=lambda kv: (kv[1], kv[0]))[0]
        # 注释里不写"同站 N 个 Key"这种计数 —— 插入后该站条目数就变了，写死会立刻过时且误导。
        return best, (
            f"沿用该站在本段的原档 {best}（同类型同站共用此档）—— 新增 Key 不改站间次序"
        )

    known = [e.priority for e in entries if e.priority is not None]
    newp = (min(known) - 1) if known else 0
    return newp, (
        f"新站点，取本段最低档 {min(known)} 减 1 = {newp}（不插队、不改变既有站间次序）"
        if known else f"本段首个条目，档位 {newp}"
    )


# ---------------------------------------------------------------------------
# 计划与执行
# ---------------------------------------------------------------------------

def build_plan(
    lines: list[str],
    accounts: list[Account],
    catalog: dict[str, Any],
    priority_overrides: dict[str, int],
    do_unsuppress: bool,
    allow_same_key_multi_host: bool = False,
    do_regroup: bool = True,
    do_fix_base_urls: bool = True,
    do_update_existing: bool = True,
    reachable: dict[str, set[str]] | None = None,
    manual_extra: dict[str, list[str]] | None = None,
    update_hosts: set[str] | None = None,
    *, fix_comments: bool = True,
    canonicalize_models: bool = True,
    keep_suppressed: bool = False,
    reactivate_entries: set[tuple[str, str, str]] | None = None,
    add_only: bool = False,
) -> Plan:
    """keep_suppressed：使用者明确要求保持停用（--no-unsuppress）。此时被选中的站点也不重开。

    do_unsuppress 为假还有另一个来源——配对验证模式，它只是不做「全部重开」，被选中的站点
    仍按原有行为维护（重开）。两者要分开，否则 --no-unsuppress 与选中站点同用时，
    计划里重开了条目、自检却按「保持停用」核对，以「保留字段 weight 被改动」拒绝写出。
    """
    plan = Plan()
    plan.priority_overrides = dict(priority_overrides)
    plan.reactivate = do_unsuppress
    plan.reactivate_entries = set(reactivate_entries or ())
    # 做不做「全部重开」之外，被选中的站点是否重开：自检按同一个口径核对。
    plan.reactivate_hosts = (set(update_hosts) if update_hosts is not None and not do_unsuppress
                             and not keep_suppressed else set())
    plan.update_existing = do_update_existing
    plan.update_hosts = update_hosts
    # 保护模式（update_hosts 不是 None）冻结的只有三样：未勾选站点的**模型清单**、
    # 条目的相对顺序、注释。参数（请求头/冷却规则/档位/权重/base-url/指纹/伪装/
    # 站点声明的属性）对全部既有条目照常校正 —— 帮助文本与使用说明一直是这么写的，
    # 自检也一直按这个口径要求。此前这里把未勾选站点整条跳过，于是给未勾选的站
    # 声明任何属性（如 proxy-url）都会「站点属性未按声明生效」而拒绝写文件（实测）。
    if update_hosts is not None:
        do_regroup = False

    # 模型分档：每条产品线各取最新与次最新两个版本段（用户口径 2026-11-04）。
    # reachable 为空 = 未开启线上检测，纯按目录算（零探活的默认路径）。
    # manual_extra = 用户在界面上手动勾选补充的模型，无条件并入。
    def _drop(kind: str, line: str, dropped: list[str]) -> None:
        if dropped:
            log(f"[检测] {kind}/{line}: 实测不可达，已剔除 {len(dropped)} 个: "
                + ", ".join(dropped))
        else:
            log(f"[检测] {kind}/{line}: 整条线实测均不可达，按目录最新两段原样填入")

    plan.models = build_plan_models(
        catalog, reachable, manual_extra, _drop if reachable else None
    )

    existing: dict[str, list[Entry]] = {}
    for sec in FLAT_KEY_SECTIONS:
        try:
            existing[sec] = parse_entries(lines, sec)
        except InjectorError:
            existing[sec] = []
    openai_sites = parse_openai_sites(lines)

    # 站点声明「不提供该类型」时，现有配置里不能还留着该类型条目：
    # 改成空模型清单会让官方 CPA 注册该类型全部默认模型；保留旧清单又与声明矛盾。
    # 删除凭证属于用户决定，这里只指出具体位置，不替用户删。
    conflicts: list[str] = []
    for sec in FLAT_KEY_SECTIONS:
        counts: dict[str, int] = {}
        for entry in existing.get(sec, []):
            if entry.host and declares_no_models(entry.host, sec):
                counts[entry.host] = counts.get(entry.host, 0) + 1
        conflicts.extend(f"{h} 的 {sec}（{n} 个条目）" for h, n in sorted(counts.items()))
    for site in openai_sites:
        site_host = host_of(site.base_url) if site.base_url else None
        if site_host and declares_no_models(site_host, SECTION_OPENAI):
            conflicts.append(f"{site_host} 的 {SECTION_OPENAI}（站点 {site.name}）")
    if conflicts:
        raise InjectorError(
            "站点声明这些类型不提供模型（「只提供这些模型」且清单为空），但现有配置里还有对应条目："
            + "；".join(conflicts)
            + "。空模型清单会让 CPA 提供该类型的全部默认模型，无法照写。请先从 config.yaml 删除这些条目，"
              "或把该段改回「保持自动」/「额外补这些」。未写出文件。")

    # All existing credentials participate in parameter/model maintenance,
    # including disabled entries absent from the import file.
    accounts = list(accounts)
    covered = {(TYPE_TO_SECTION[t], a.api_key,
                normalize_base_url(a.raw_base_url, TYPE_TO_SECTION[t]))
               for a in accounts for t in a.types}
    if do_update_existing:
        for sec, entries in existing.items():
            for entry in entries:
                if not entry.api_key or not entry.base_url:
                    continue
                signature = (sec, entry.api_key, normalize_base_url(entry.base_url, sec))
                if signature not in covered:
                    accounts.append(Account(0, entry.base_url, entry.api_key, (SECTION_ACCOUNT_TYPE.get(sec, SECTION_KIND[sec]),)))
                    covered.add(signature)

    # ---- 去重索引 ---------------------------------------------------------
    # 两层，缺一不可：
    #
    # present_key_host: (段, key, 主机) —— 主要判据。同一把 Key 可以合法地出现在
    #   同一段的不同站点下（不同中转站可能发同样的 Key 串），所以不能只按 Key 判。
    #
    # present_key: (段, key) —— 兜底判据。base-url 写法差异（尾斜杠、codex 段漏写
    #   /v1、带或不带路径）会让同一上游产生不同主机串之外的变体；更要紧的是，若原
    #   配置里该 Key 的 base-url 形态与我们归一后的不同，仅凭主机比对仍可能漏判。
    #   由于同段内「同一把 Key 指向两个不同上游」在实际运维中几乎不会发生，
    #   这里以「同段同 Key 即视为已存在」作为保守兜底，宁可跳过也不要插出重复凭证。
    #   如需对同段同 Key 的多站并存放行，用 --allow-same-key-multi-host。
    present_key_host: set[tuple[str, str, str]] = set()
    present_key: dict[tuple[str, str], set[str]] = {}
    entry_index: dict[tuple[str, str, str], Entry] = {}
    # 同一段里密钥和地址都相同的条目各有几条。下面的索引对每个（段, 密钥, 地址）只认第一条，
    # 所以只有第一条会被按条目校正；其余的靠对账阶段补，补不齐时自检会拦下。这里只把它们
    # 记下来，让自检没通过时能说清原因 —— 不在这里拦：对账能补齐的情形（官方目标下很常见）
    # 现在是能正常写出的，不应因此变成失败。
    repeated: dict[tuple[str, str, str], list] = {}
    for sec, ents in existing.items():
        for e in ents:
            if not e.api_key:
                continue
            h = normalize_base_url(e.base_url, sec) if e.base_url else ""
            present_key_host.add((sec, e.api_key, h))
            present_key.setdefault((sec, e.api_key), set()).add(h)
            entry_index.setdefault((sec, e.api_key, h), e)
            if h:
                repeated.setdefault((sec, e.api_key, h), [e.host or "", 0])[1] += 1
    plan.duplicate_entries = [(sec, host, key, count)
                              for (sec, key, _url), (host, count) in repeated.items() if count > 1]
    # openai 段的 Key 住在站点条目内部，一并纳入去重索引
    for site in openai_sites:
        h = normalize_base_url(site.base_url, SECTION_OPENAI) if site.base_url else ""
        for k in site.keys:
            present_key_host.add((SECTION_OPENAI, k, h))
            present_key.setdefault((SECTION_OPENAI, k), set()).add(h)

    # openai 段按主机累积，最后统一追加（同站多把 Key 要并成一次追加）
    openai_pending: dict[str, list[str]] = {}
    # 用了 YAML 锚点或引用、因而保持原样的条目：每个（段, 站）只提示一次。
    reference_warned: set[tuple[str, str]] = set()
    reference_tokens = _yaml_reference_tokens(lines)

    def _warn_references_once(section: str, host: str, references: list[str]) -> None:
        if (section, host) in reference_warned:
            return
        reference_warned.add((section, host))
        shown = "、".join(references[:3]) + ("…" if len(references) > 3 else "")
        warn(f"{section} 的 {host} 条目用了 YAML 锚点或引用（{shown}）。"
             "这类条目不做按条目的文本改写，模型清单保持原样；"
             "参数由对账阶段按解析后的内容校正，需要校正时引用会被展开成实际内容。")

    for acct in accounts:
        for t in acct.types:
            section = TYPE_TO_SECTION[t]
            base_url = normalize_base_url(acct.raw_base_url, section)
            host = host_of(base_url)

            # An add-only accounts.txt type is still represented even when the
            # site declaration contributes no models: the new entry becomes a
            # disabled placeholder instead of silently disappearing.
            if declares_no_models(host, section) and not add_only:
                plan.skipped.append(
                    (section, acct, f"{host} 声明不提供 {section} 模型（模型清单为空），跳过该类型")
                )
                continue

            # 同段内同一把 Key 已存在于其他主机时，默认视为同一凭据，
            # 避免在旧主机仍保留的情况下再追加一条不同 base-url 的重复
            # 凭证。旧主机的迁移/清理属于数据操作；确需多主机并存时
            # 显式加 --allow-same-key-multi-host。
            if (not allow_same_key_multi_host
                    and (section, acct.api_key, base_url) not in present_key_host):
                # 同站的不同租户路径仍按完整地址区分。日志只列主机，不输出路径。
                existing_hosts = {host_of(url) if url else '未指定主机'
                                  for url in present_key.get((section, acct.api_key), ())}
                if existing_hosts and host not in existing_hosts:
                    plan.skipped.append((
                        section, acct,
                        f"同段同 Key 已存在于 {', '.join(sorted(existing_hosts))}，"
                        f"跳过新增主机 {host}；如确需多主机并存请加 --allow-same-key-multi-host",
                    ))
                    continue

            if (section, acct.api_key, base_url) in present_key_host:
                # 已存在：不再一律跳过。按用户要求，参数或模型与权威值不符时
                # 也要就地更新替换；完全一致才跳过。
                # openai 段例外：Key 住在站点条目内，站点级参数不动（见模块说明）。
                if section == SECTION_OPENAI or not do_update_existing:
                    plan.skipped.append(
                        (section, acct, f"{section} 中已存在相同 api-key + 同站 {host}，跳过")
                    )
                    continue
                # 保护模式下本次未勾选的站：参数照常校正，模型清单冻结（逐字节保留）。
                frozen = update_hosts is not None and not host_selected(host, update_hosts)
                ent = entry_index.get((section, acct.api_key, base_url))
                if ent is None:
                    plan.skipped.append(
                        (section, acct, f"{section} 中已存在相同 api-key + 同站 {host}，跳过")
                    )
                    continue
                if frozen:
                    models = []
                else:
                    models = model_specs_for(
                        host, section, models_for(plan.models, section, host, source_url=base_url, source_keys=(acct.api_key,))
                    )
                    _seen_models: set[tuple[str, str]] = set()
                    _unique_models = []
                    for _model in models:
                        _name = str(getattr(_model, "name", ""))
                        _alias = str(getattr(_model, "alias", "") or "")
                        # One upstream id may have a plain registration and a
                        # second forced-mapping alias. Keep both mappings while
                        # still removing duplicate copies of the same pair.
                        _identity = (_name, _alias)
                        if _name and _identity not in _seen_models:
                            _seen_models.add(_identity)
                            _unique_models.append(_model)
                    models = _unique_models
                    if not models and not declares_disabled_empty_section(host, section):
                        plan.skipped.append((section, acct, f"{host} 没有可用模型，跳过"))
                        continue
                prio, _ = resolve_priority(section, host, existing[section],
                                            priority_overrides.get(t))
                # 条目内容末端：排除其后的注释块（那些属于下一个条目）
                ce = _entry_content_end(lines, ent.start, ent.end)
                references = _cross_entry_references(reference_tokens, ent.start, ce)
                if references:
                    shown = "、".join(references[:3]) + ("…" if len(references) > 3 else "")
                    if not frozen:
                        raise InjectorError(
                            f"{section} 的 {host} 条目用了 YAML 锚点或引用（{shown}），而本次要更新这个站的模型。"
                            "本工具按条目改写文本，无法保证引用关系不被破坏；"
                            "请先把这些引用展开成实际内容，再重新生成。")
                    _warn_references_once(section, host, references)
                    plan.skipped.append(
                        (section, acct, f"{section} 的 {host} 条目用了 YAML 锚点或引用，不做文本改写，交给对账阶段"))
                    continue
                _lead, blocks = _parse_entry_blocks(lines, ent.start, ce + 1)
                res = compute_entry_update(
                    section, host, blocks, prio, models,
                    props=credential_props(host, section, acct.api_key),
                    reactivate=(do_unsuppress or host in plan.reactivate_hosts or
                                (section, base_url, acct.api_key) in plan.reactivate_entries),
                    reactivate_exclusions=(section, base_url, acct.api_key) in plan.reactivate_entries,
                    freeze_models=frozen,
                )
                if res is None:
                    plan.skipped.append(
                        (section, acct,
                         f"{section} 中已存在相同 api-key + 同站 {host}，参数已与权威值一致"
                         + ("；本次未勾选该站，模型清单保持原样" if frozen else "") + "，跳过")
                    )
                else:
                    new_body, reasons = res
                    plan.updates.append(
                        EntryUpdate(section, acct.api_key, host, reasons, new_body,
                                    orig_start=ent.start, orig_end=ce, base_url=base_url)
                    )
                continue

            if (not add_only
                    and not model_specs_for(host, section, models_for(plan.models, section, host,
                                                                      source_url=base_url,
                                                                      source_keys=(acct.api_key,)))
                    and not declares_disabled_empty_section(host, section)):
                plan.skipped.append((section, acct, f"{host} 没有可用模型，跳过"))
                continue

            # 未实际入选的候选不能占用本批后续条目的同段凭据。
            present_key_host.add((section, acct.api_key, base_url))
            present_key.setdefault((section, acct.api_key), set()).add(base_url)

            if section == SECTION_OPENAI:
                # 该段是一站一条目，这里先按主机攒起来
                openai_pending.setdefault(base_url, []).append(acct.api_key)
                plan.added.append((section, acct))
                continue

            prio, note = resolve_priority(
                section, host, existing[section], priority_overrides.get(t)
            )
            plan.priorities[(section, host)] = prio
            plan.added.append((section, acct))

    # openai：分成「追加到现有站点」与「新建站点」两类
    for host, keys in openai_pending.items():
        hit = [s for s in openai_sites if s.base_url and
               normalize_base_url(s.base_url, SECTION_OPENAI) == host and s.entries_line is not None]
        inventory_module = _site_inventory_module() if hit else None
        scoped_keys = inventory_module is not None and SITE_MODEL_INVENTORY and any(
            inventory_module.credential_models(SITE_MODEL_INVENTORY, site.host, host, site.keys, section_name=SECTION_OPENAI) is not None
            for site in hit)
        probe_scoped = inventory_module is not None and inventory_module.probe_only(host)
        browser_scoped = inventory_module is not None and SITE_MODEL_INVENTORY and any(
            inventory_module.credential_models(SITE_MODEL_INVENTORY, site.host, host, site.keys,
                                               record_name="browser_model_lists", section_name=SECTION_OPENAI) is not None for site in hit)
        new_groups = _openai_scope_groups(host, keys)
        distinct = (probe_scoped or scoped_keys or browser_scoped or len({site.model_scope for site in hit}) > 1
                    or any(scope is not None for scope in new_groups))
        if hit and not distinct and not add_only and hit[-1].keys:
            site = hit[-1]
            def selected_scope(members):
                names = models_for(plan.models, SECTION_OPENAI, site.host, source_url=host,
                                   source_keys=tuple(members), track_inventory=False)
                return frozenset(model_key(name) for name in names if not is_disabled_placeholder(name))

            # Sharing the URL and the source model text does not authorize new keys.
            # Reconciliation intersects the whole provider. Mixing in a key with no
            # catalogue would also disable the original provider on the first run.
            previous = (selected_scope(site.keys) if do_update_existing and
                        (update_hosts is None or site.host in update_hosts) else site.model_scope)
            arriving = selected_scope(keys)
            distinct = (site.disabled or not arriving or previous != arriving
                        or selected_scope([*site.keys, *keys]) != arriving)
        if add_only:
            # Only the arriving keys were probed. Never assign them models from a
            # different existing group merely because the endpoint is shared.
            # A key with no usable directory gets its own disabled placeholder
            # group. It must never inherit a sibling key's real models.
            verified: dict[str, frozenset[str]] = {}
            for key in keys:
                names = ([] if _is_add_only_placeholder_scope(SECTION_OPENAI, host, key)
                         else models_for(plan.models, SECTION_OPENAI, host_of(host),
                                         source_url=host, source_keys=(key,),
                                         track_inventory=False))
                scope = frozenset(model_key(name) for name in names
                                  if not is_disabled_placeholder(name))
                verified[key] = scope or frozenset({model_key(DISABLED_MODEL_NAME)})
            new_groups = {}
            for key, scope in verified.items():
                new_groups.setdefault(scope, []).append(key)
            if hit:
                site = hit[-1]
                distinct = (site.disabled
                            or any(scope != site.model_scope for scope in verified.values()))
        if hit and not distinct:
            site = hit[-1]
            plan.openai_appended.append((site.name, host, keys))
            if site.disabled and do_unsuppress:
                log(f"[恢复] {SECTION_OPENAI}: 将启用 {site.name}")
        else:
            plan.openai_new_sites.extend((host, group) for group in new_groups.values())
            known = [s.priority for s in openai_sites if s.priority is not None]
            newp = (hit[-1].priority or 0) if hit else min(known, default=1) - 1
            plan.priorities[(SECTION_OPENAI, host)] = newp

    # 预探测：模型名收敛会改哪些地方。只为让 --dry-run 提前报出来，
    # 真正的改写在 apply_plan 的步骤 1b2。那一步不做时（保护模式下 canonicalize_models=False）
    # 这里也不登记，免得计划里预告一处不会发生的收敛。
    if update_hosts is None and canonicalize_models:
        try:
            _pl, _mfix, _mrem = canonicalize_model_names(lines)
            plan.model_name_fixes = _mfix
            plan.model_name_removed = _mrem
        except Exception:  # noqa: BLE001
            pass

    def _declares_weight(section: str, entry: "Entry") -> bool:
        """站点声明（段级或按键）明确写了 weight 的条目：以声明为准，不当作「待重开」。"""
        return "weight" in credential_props(entry.host, section, entry.api_key or "")

    def _declares_closed_route(section: str, entry: "Entry") -> bool:
        """站点声明里的通配排除优先于通用重开，除非有逐凭据成功重建。"""
        props = credential_props(entry.host, section, entry.api_key or "")
        excluded = props.get("excluded-models")
        return isinstance(excluded, list) and "*" in excluded

    def _has_no_routable_model_evidence(entry: "Entry") -> bool:
        """未验证凭据只有停用占位模型时保持 weight<=0。

        解析失败或清单为空也按无可路由模型处理，避免生成器把失效凭据
        在下一次运行中仅从 weight=0 改成 weight=1，却仍保留占位型号。
        """
        import yaml as _unsuppress_yaml
        try:
            content_end = _entry_content_end(lines, entry.start, entry.end)
            document = _unsuppress_yaml.safe_load("\n".join(lines[entry.start:content_end + 1]))
        except (_unsuppress_yaml.YAMLError, TypeError, ValueError, IndexError):
            return True
        if not isinstance(document, list) or not document or not isinstance(document[0], dict):
            return True
        models = document[0].get("models")
        if not isinstance(models, list) or not models:
            return True
        return not any(
            isinstance(model, dict)
            and isinstance(model.get("name"), str)
            and model["name"].strip()
            and not is_disabled_placeholder(model["name"])
            for model in models
        )

    if do_unsuppress:
        for section in FLAT_KEY_SECTIONS:
            for e in existing.get(section, []):
                if update_hosts is not None and not host_selected(e.host or "", update_hosts):
                    continue
                if _declares_weight(section, e):
                    continue
                if _declares_closed_route(section, e) or _has_no_routable_model_evidence(e):
                    continue
                if e.weight is not None and e.weight <= 0 and e.weight_lineno is not None:
                    plan.unsuppressed.append(e)
    else:
        # Original project behavior: an explicitly selected host is maintained
        # even when the probe fails (probe failure can be WAF/probe noise; the
        # site may still be callable). Do not keep selected entries at weight=0
        # merely because the probe failed.
        for section in FLAT_KEY_SECTIONS:
            for e in existing.get(section, []):
                if (e.host not in plan.reactivate_hosts
                        and (e.section, normalize_base_url(e.base_url or "", e.section), e.api_key or "")
                            not in plan.reactivate_entries):
                    continue
                if _declares_weight(section, e):
                    continue
                if _declares_closed_route(section, e) or _has_no_routable_model_evidence(e):
                    continue
                if e.weight is not None and e.weight <= 0 and e.weight_lineno is not None:
                    plan.unsuppressed.append(e)

    if do_regroup:
        # 预探测：哪些站点在哪些段里散成了多块。
        # 这里只是为了让 --dry-run 能提前报出来；真正的重排在 apply_plan 里做。
        for section in REGROUP_SECTIONS:
            try:
                counts = host_block_count(lines, section)
            except InjectorError:
                continue
            for h, c in sorted(counts.items()):
                if c > 1 and h:
                    plan.regrouped.append((section, h, c))

    if do_fix_base_urls:
        # 预探测：既有条目里写错的 base-url（只读扫描，供 --dry-run 预览）。
        # 真正的改写发生在 apply_plan，但预览必须也能看到 —— 否则用户在
        # --dry-run 里看不到这类改动，等于预览不完整。
        for section in FLAT_KEY_SECTIONS:
            try:
                start, end = section_bounds(lines, section)
            except InjectorError:
                continue
            for i in range(start, end):
                if lines[i].lstrip().startswith("#"):
                    continue
                fm = FIELD_RE.match(lines[i])
                if not fm or fm.group(1) != "base-url":
                    continue
                cur = unquote(fm.group(2))
                if not cur:
                    continue
                h = host_of(cur)
                if not base_path_for(h, section):
                    continue
                want = normalize_base_url(cur, section)
                if want != cur:
                    plan.base_url_fixes.append((section, h, cur, want))

    # 预探测：站点属性覆盖会重写哪些条目（只读扫描，供 --dry-run 预览）。
    # 属性覆盖对**全站**条目生效 —— 同段同站同档是不变式，只改一部分会自检失败。
    # 但只在**真有差异**时才登记：否则每次运行都重写一遍，幂等失效
    # （「无需改动」永不成立，产出内容虽然一样但工具永远认为有事要做）。
    for (host, section), spec in sorted(SITE_SECTIONS.items()):
        if not spec.props and not spec.key_props:
            continue
        try:
            start, end = section_bounds(lines, section)
        except InjectorError:
            continue
        starts = _entry_starts(lines, section, start, end)
        for n, st in enumerate(starts):
            en = starts[n + 1] if n + 1 < len(starts) else end
            bu = None
            for i in range(st, en):
                fm = FIELD_RE.match(lines[i])
                if fm and fm.group(1) == "base-url":
                    bu = unquote(fm.group(2))
                    break
            if not bu or host_of(bu) != host:
                continue
            ce = _entry_content_end(lines, st, en)
            # 与上面按条目校正参数的路径同一个判断：条目和别处之间有 YAML 锚点 / 引用关系时，
            # 重写字段行会把锚点渲染掉、让别的条目里的引用悬空。这类条目不登记文本改写
            # （计划里也就不会写“将改写 N 个条目”），声明的属性由对账阶段按解析后的内容落。
            references = _cross_entry_references(reference_tokens, st, ce)
            if references:
                _warn_references_once(section, host, references)
                continue
            if _props_would_change(lines[st:ce + 1], section, spec.props,
                                   spec.key_props):
                plan.prop_targets.append((section, host, st, ce))

    # 预探测注释勘误处数（与 annotate_stale_order_comment 共用同一判据函数，
    # 两处各写一遍曾导致判据漂移，别再拆开）。
    # 只在本次真的会补勘误时才计数：保护模式、--no-fix-comments 都不动注释（apply_plan 收到
    # fix_comments=False），这里若照样计数，计划和日志就会预告一处产物里并不存在的勘误。
    for i, l in enumerate(lines):
        if update_hosts is not None or not fix_comments:
            break
        if STALE_ORDER_MARKER not in l or not l.lstrip().startswith("#"):
            continue
        j = i + 1
        while j < len(lines) and lines[j].lstrip().startswith("#"):
            j += 1
        if not _erratum_already_present(lines, i, j):
            plan.errata += 1

    _spread_new_site_priorities(plan, existing, openai_sites)

    return plan


def _spread_new_site_priorities(
    plan: Plan,
    existing: dict[str, list["Entry"]],
    openai_sites: list["OpenAISite"],
) -> None:
    """
    让同一次运行里新增的多个站点拿到彼此不同的档位。

    背景：choose_priority/新建站点分支都以「本段既有最低档减 1」为档位，而全新
    配置里既有条目为空，于是每个新站都落在 0 档 —— priority 0 在 CPA 侧等同
    「未设置」，全部并列，站间次序彻底丢失（CPA 按 priority 降序调度）。
    这里在计划完成后统一按出现顺序下移：第一个新站取既有最低档减 1，之后每多
    一个新站再减 1。既有站点不受影响。
    """
    sources: dict[str, tuple[int, set[str]]] = {}
    for section in FLAT_KEY_SECTIONS:
        known = [e.priority for e in existing.get(section, []) if e.priority is not None]
        hosts = {e.host for e in existing.get(section, []) if e.host}
        sources[section] = ((min(known) - 1) if known else 0, hosts)
    known_openai = [s.priority for s in openai_sites if s.priority is not None]
    sources[SECTION_OPENAI] = (
        (min(known_openai) - 1) if known_openai else 0,
        {normalize_base_url(s.base_url, SECTION_OPENAI) for s in openai_sites if s.base_url},
    )

    planned = sorted(plan.priorities.items(), key=lambda kv: kv[0][0])
    seen: dict[str, int] = {}
    for (section, host), _value in planned:
        floor, source_hosts = sources.get(section, (0, set()))
        if not host or host in source_hosts:
            continue
        index = seen.get(section, 0)
        plan.priorities[(section, host)] = floor - index
        seen[section] = index + 1


def apply_plan(
    lines: list[str],
    plan: Plan,
    accounts_by_key: dict[str, Account],
    stamp: str,
    regroup: bool = True,
    fix_comments: bool = True,
    fix_base_urls: bool = True,
    canonicalize_models: bool = True,
    add_only: bool = False,
) -> list[str]:
    """
    把计划落到文本上。四步，顺序很重要：
      1. 先解除压制：weight<=0 的行就地改成 weight: 1，行尾备注挪到上一行
         （按行号从大到小改，避免影响后续行号）
      2. 合并分散的同站条目（整段重排，必须在插入之前做，否则行号全乱）
      3. 再插入新条目（此时每个站都已成块，插入点唯一）
      4. 最后给过时注释补勘误（会插入新行，必须在所有按行号的操作之后）
    """
    out = list(lines)

    # 步骤 0（已移除，2026-11-07）：旧逻辑会把大于 30 秒的冷却值强行压到 30，
    # 与“额度耗尽的账号应冷却 300 秒”相冲突，还会在 --cooldown-seconds 0 时
    # 把用户显式写的 300 改回 30。现在由 apply_runtime_policy 统一做“只抬不降”
    # 的下限（--cooldown-seconds，默认 300），这里不再改写该键。

    # 步骤 1：解除压制 —— weight<=0 就地改成 1，行尾备注（多半是停用原因）挪到上一行。
    # 与条目需要重建时的写法一致（见 compute_entry_update）。整行删掉的话备注跟着消失，
    # 而这一行本来就记在「计划内移除」里，自检查不出来。
    for e in sorted(plan.unsuppressed, key=lambda x: x.weight_lineno, reverse=True):
        note = _inline_note(out[e.weight_lineno])[1:].strip()
        out[e.weight_lineno:e.weight_lineno + 1] = ([f"{IND}# {note}"] if note else []) + [f"{IND}weight: 1"]

    # 步骤 1a：就地更新参数不符的既有条目（用户要求：上游与密钥一致，
    # 但参数/模型不正确时也要更新替换）。按当前文本重新定位 —— 步骤 1 可能多插了
    # 备注行、行号已变，所以按 api-key 逐个匹配再整段替换正文。
    # 前导注释在替换区间之外（区间从 api-key 行起），不受影响。
    if plan.updates:
        for upd in plan.updates:
            try:
                s_start, s_end = section_bounds(out, upd.section)
            except InjectorError:
                continue
            starts = [i for i in range(s_start, s_end) if ENTRY_RE.match(out[i])]
            for n2, st in enumerate(starts):
                en = starts[n2 + 1] if n2 + 1 < len(starts) else s_end
                if unquote(ENTRY_RE.match(out[st]).group(1)) != upd.api_key:
                    continue
                if upd.base_url:
                    entry_base = next((unquote(m.group(2)) for line in out[st:en]
                                       if (m := FIELD_RE.match(line)) and m.group(1) == "base-url"), None)
                    if not entry_base or normalize_base_url(entry_base, upd.section) != upd.base_url:
                        continue
                ce = _entry_content_end(out, st, en)
                # Managed field rebuilding must not erase operational notes
                # attached to replaced model/header/cooldown blocks.
                from collections import Counter
                replacement = list(upd.new_body)
                # Notes outside the replacement range remain in the original
                # trailer. Do not also emit copies from a rebuilt header map.
                has_native_defaults = any((match := FIELD_RE.match(line)) and match.group(1) == "native-header-defaults"
                                          for line in replacement)
                trailer_notes = Counter(line for line in out[ce + 1:en]
                                        if has_native_defaults and line.lstrip().startswith("#"))
                filtered = []
                for line in replacement:
                    if trailer_notes[line]:
                        trailer_notes[line] -= 1
                    else:
                        filtered.append(line)
                replacement = filtered
                new_metadata = _native_metadata_indexes(replacement)
                new_comments = _whole_comment_indexes(replacement)
                old_block = out[st:ce + 1]
                old_metadata = _native_metadata_indexes(old_block)
                old_comments = _whole_comment_indexes(old_block)
                kept_comments = Counter(line for index, line in enumerate(replacement)
                                        if index in new_comments and index not in new_metadata)
                missing_comments = []
                for index, line in enumerate(old_block):
                    if index not in old_comments or index in old_metadata:
                        continue
                    if kept_comments[line]:
                        kept_comments[line] -= 1
                    else:
                        missing_comments.append(line)
                replacement[1:1] = missing_comments
                out[st : ce + 1] = replacement
                break

    # 步骤 1b：修正既有条目写错的 base-url。
    # 放在合并相邻之前：这一步只替换单行，不改行数，之后的行号计算不受影响。
    if fix_base_urls:
        out, bfix = fix_wrong_base_urls(out)
        plan.base_url_fixes = bfix

    # 步骤 1b2：收敛模型名（合并等效写法 + 统一成目录官方写法）。
    # 必须是独立的全局道次 —— 条目更新那条路径只覆盖 accounts.txt 里有账号的站，
    # 实测 3 处等效重复全在没有账号的站上。
    if canonicalize_models:
        out, mfix, mrem = canonicalize_model_names(out)
        plan.model_name_fixes = mfix
        plan.model_name_removed = mrem

    # 步骤 1c：应用站点属性覆盖（优先级/权重/前缀/代理等）。
    # 放在更新既有条目之后、合并相邻之前 —— 与 1b 同理，只改内容、不改行序，
    # 之后的插入点计算不受影响。
    if plan.prop_targets:
        out, pchanges = apply_site_props(out)
        plan.prop_changes = pchanges

    # 步骤 2：合并相邻。
    # 放在插入之前：合并会整段重排行号，之后再算插入点才准。
    # 也放在解除压制之后：那样被恢复的条目已是最终形态，搬运的就是最终内容。
    if regroup:
        for section in REGROUP_SECTIONS:
            try:
                out, _merged = regroup_section(out, section)
            except InjectorError:
                continue

    # 步骤 3：按 (段, 主机) 分组插入「一把 Key 一个条目」的三段
    by_group: dict[tuple[str, str], list[Account]] = {}
    for section, acct in plan.added:
        if section == SECTION_OPENAI:
            continue  # openai 走步骤 3b
        host = host_of(normalize_base_url(acct.raw_base_url, section))
        by_group.setdefault((section, host), []).append(acct)

    # 插入点要在前两步之后、且在每次插入之前重新计算。
    # 做法：先算出全部插入点，按行号从大到小执行，这样每次插入都不影响
    # 还没处理的（行号更小的）插入点。
    pending: list[tuple[int, str, str, list[Account]]] = []
    for (section, host), accts in by_group.items():
        at = insertion_line_for_host(out, section, host)
        pending.append((at, section, host, accts))

    if add_only or not regroup:
        # When a new host falls back to the end of a section and the last
        # existing host also receives a new key, both insertion points tie.
        # In every no-regroup path, insert a new host first so continuation
        # keys for existing hosts stay adjacent without changing source order.
        existing_hosts = set()
        for section_name in {row[1] for row in pending}:
            try:
                entries = parse_entries(out, section_name)
            except InjectorError:
                continue
            existing_hosts.update((section_name, entry.host) for entry in entries if entry.host)
        pending.sort(key=lambda x: (x[0], (x[1], x[2]) not in existing_hosts), reverse=True)
    else:
        pending.sort(key=lambda x: x[0], reverse=True)
    for at, section, host, accts in pending:
        prio = plan.priorities[(section, host)]
        _, note = resolve_priority(section, host, parse_entries(out, section), None)
        # 同站既有条目是新凭证的参数继承源：按主机找，不按 Key 找。
        sibling = sibling_entry_values(out, section, host)
        block: list[str] = []
        for acct in accts:
            base_url = normalize_base_url(acct.raw_base_url, section)
            names = ([] if _is_add_only_placeholder_scope(section, base_url, acct.api_key)
                     else models_for(plan.models, section, host, source_url=base_url,
                                     source_keys=(acct.api_key,)))
            if add_only and not names:
                names = [DISABLED_MODEL_NAME]
            models = model_specs_for(host, section, names)
            props = credential_props(host, section, acct.api_key)
            if add_only and models and all(is_disabled_placeholder(model) for model in models):
                props = dict(props or {})
                props["weight"] = 0
                props["excluded-models"] = ["*"]
            block.extend(
                render_entry(section, acct.api_key, base_url, prio, models, stamp,
                             note, props=props,
                             current=sibling)
            )
        out[at + 1 : at + 1] = block

    # 步骤 3b：openai-compatibility。
    # 追加到现有站点的 api-key-entries，或为新站点建完整条目。
    # 同样按行号从大到小，避免前一次写入移动后面的行号。
    oa_pending: list[tuple[int, int, list[str]]] = []
    for site_name, host, keys in plan.openai_appended:
        sites = [s for s in parse_openai_sites(out) if s.base_url and
                  normalize_base_url(s.base_url, SECTION_OPENAI) == host and s.entries_line is not None]
        if not sites:
            raise InjectorError(f"{SECTION_OPENAI}: 写入时找不到原凭据组，停止追加，未写出配置。")
        site = next((s for s in reversed(sites) if s.name == site_name), None)
        if site is None:
            raise InjectorError(f"{SECTION_OPENAI}: 原凭据组已变化，停止追加，未写出配置。")
        import yaml as _openai_yaml
        root = _openai_yaml.compose("\n".join(out))
        section_node = _integrity_module()._fields(root)[SECTION_OPENAI]
        entry_node = next(node for node in section_node.value if node.start_mark.line == site.start)
        key_node = _integrity_module()._fields(entry_node)["api-key-entries"]
        if (not isinstance(key_node, _openai_yaml.nodes.SequenceNode)
                or key_node.start_mark.line < site.entries_line
                or key_node.end_mark.line > site.end):
            raise InjectorError(f"{SECTION_OPENAI}: 无法安全定位原凭据清单，未写出配置。")
        if key_node.flow_style:
            # Insert before the closing bracket. Keep existing quotes, comments,
            # proxy settings and anchors, including multiline and trailing commas.
            row, col = key_node.end_mark.line, key_node.end_mark.column - 1
            if col < 0 or out[row][col:col + 1] != "]":
                raise InjectorError(f"{SECTION_OPENAI}: 无法定位行内凭据列表末尾，未写出配置。")
            separator = ""
            if key_node.value:
                last = key_node.value[-1].end_mark
                suffix = "\n".join(out[last.line:row + 1])
                suffix = suffix[:len(suffix) - len(out[row]) + col][last.column:]
                separator = " " if any(line.partition("#")[0].strip() == "," for line in suffix.splitlines()) else ", "
            extra = ", ".join(json.dumps({"api-key": key, "weight": 1}, ensure_ascii=False) for key in keys)
            oa_pending.append((row, row + 1, [out[row][:col] + separator + extra + out[row][col:]]))
        else:
            at = _integrity_module()._end(key_node, out)
            while at > key_node.start_mark.line and (not out[at - 1].strip() or out[at - 1].lstrip().startswith("#")):
                at -= 1
            indent = " " * key_node.start_mark.column
            block = [indent + line[len(IND_SUB):] for key in keys for line in render_openai_key_lines(key)]
            oa_pending.append((at, at, block))

    for start, end, block in sorted(oa_pending, key=lambda x: x[0], reverse=True):
        plan.openai_key_removals.extend(line for line in out[start:end]
                                        if line.strip() and not line.lstrip().startswith("#"))
        out[start:end] = block

    for host, keys in plan.openai_new_sites:
        prio = plan.priorities[(SECTION_OPENAI, host)]
        site_host = host_of(host)
        base_url = normalize_base_url(host, SECTION_OPENAI)
        sites = parse_openai_sites(out)
        peers = [s for s in sites if s.base_url and normalize_base_url(s.base_url, SECTION_OPENAI) == base_url]
        names = ([] if add_only and any(
            _is_add_only_placeholder_scope(SECTION_OPENAI, base_url, key) for key in keys)
            else models_for(plan.models, SECTION_OPENAI, site_host, source_url=base_url,
                            source_keys=tuple(keys)))
        if add_only and not names:
            names = [DISABLED_MODEL_NAME]
        name = host
        note = f"新站点，取本段最低档减 1 = {prio}（不插队、不改变既有站间次序）"
        if peers:
            used = {s.name.casefold() for s in sites}
            suffix = 1
            while f'{host}-group-{suffix}'.casefold() in used:
                suffix += 1
            name = f'{host}-group-{suffix}'
            note = f"新增独立凭据组，沿用站点档位 {prio}"
        models = model_specs_for(site_host, SECTION_OPENAI, names)
        placeholder_only = bool(models) and all(is_disabled_placeholder(model) for model in models)
        block = render_openai_site(name, base_url, prio, keys, models, stamp, note,
                                   disabled=placeholder_only)
        if sites:
            prior_indent = len(out[sites[-1].start]) - len(out[sites[-1].start].lstrip())
            block = [' ' * prior_indent + line[2:] for line in block]
            at = max(s.end for s in sites) - 1
            # 回退到最后一个有内容的行，避免插进段尾注释块
            while at > 0 and (not out[at].strip() or out[at].lstrip().startswith("#")):
                at -= 1
        else:
            at = last_content_line(out, SECTION_OPENAI)
        out[at + 1 : at + 1] = block

    # Insertions at a shared section boundary can separate existing/new
    # members of one site; regroup once all credentials have landed.
    if regroup:
        for section in REGROUP_SECTIONS:
            out, _ = regroup_section(out, section)

    # 步骤 4：给过时的「按数组顺序轮转」注释补勘误。
    # 放最后：前面几步都按行号操作，这一步会插入新行，先做会让行号失效。
    if fix_comments:
        out, n_errata = annotate_stale_order_comment(out)
        plan.errata = n_errata
    else:
        plan.errata = 0     # 没补就不报：调用方按这个数打印「已为 N 处过时注释追加…」

    try:
        return _integrity_module().reconcile(sys.modules[__name__], lines, out, plan)
    except _integrity_module().ConfigError as exc:
        raise InjectorError(str(exc)) from None


# ---------------------------------------------------------------------------
# 校验
# ---------------------------------------------------------------------------

def _validate_config_layout(document: dict[str, Any]) -> None:
    """Reject verified v8 paths that the legacy provider writer cannot honor.

    config_v8.go expands api-keys.<family> by presence, even for empty values,
    and translates the listed OAuth/upstream settings before loading structs.
    Recognizing legacy structs alone does not validate that effective layout.
    """
    def reject():
        raise _integrity_module().ConfigError(
            "不支持影响 API-key 导入的 v8 provider/OAuth/upstream 布局；"
            "当前写出器使用 legacy provider 段，请先使用与其匹配的配置布局。"
            "尚未实现 v8 迁移，未写出文件。")

    # The official V8 document stores provider groups under a mapping
    # api-keys.<family>, while legacy's top-level api-keys is a flat list of
    # client API keys.  Any mapping shape is a residual V8 provider map, even
    # for a family this writer has not learned yet, so reject it as a whole.
    if isinstance(document.get("api-keys"), dict):
        reject()
    # Unrelated operator mappings under oauth/upstream/providers are real
    # legacy input and must be preserved.  Only reject paths that the current
    # V8 parser can map onto the legacy API-key provider families or the
    # known shared provider settings.  Unknown API-key families are already
    # rejected by the api-keys mapping guard above and by the live V8
    # conversion contract.
    api_key_families = ("claude", "codex", "gemini", "interactions",
                        "vertex", "xai", "meta", "openai-compatibility")
    paths = [("api-keys", family) for family in api_key_families]
    paths.extend((root + (family,)) for root in
                 (("oauth", "providers"), ("upstream",)) for family in ("claude", "codex"))
    paths.extend(("oauth", "providers", family) for family in api_key_families)
    paths.append(("providers", "codex", "optimize-multi-agent-v2"))
    for path in paths:
        current: Any = document
        for key in path:
            if not isinstance(current, dict) or key not in current:
                break
            current = current[key]
        else:
            reject()


def verify(
    original: list[str],
    result: list[str],
    plan: Plan,
    regroup_expected: bool = True,
    pending_native_websocket_routes=(),
) -> list[str]:
    """
    产出文件的自检。返回问题列表，空列表 = 全部通过。
    """
    problems: list[str] = []
    try:
        original, _migrated_headers = _integrity_module().migrate_legacy_input_headers(original)
    except _integrity_module().ConfigError as exc:
        return [f"原配置输入校验失败: {exc}"]

    # 1. YAML 可解析
    try:
        import yaml  # noqa: PLC0415
    except ImportError:
        problems.append("PyYAML 未安装，跳过 YAML 解析校验（建议 pip install pyyaml）")
        doc = None
    else:
        try:
            doc = _integrity_module().load_document(result, policy=sys.modules[__name__])
            _validate_config_layout(doc)
            _integrity_module().validate_schema(sys.modules[__name__], doc,
                pending_native_websocket_routes=pending_native_websocket_routes)
        except Exception as exc:  # noqa: BLE001
            problems.append(f"产出文件不是合法 YAML: {exc}")
            return problems
        if not isinstance(doc, dict):
            problems.append("产出文件顶层不是映射")
            return problems

    # 2. 注释零丢失
    def comments(ls: list[str]) -> list[str]:
        metadata = _native_metadata_indexes(ls)
        notes = _whole_comment_indexes(ls)
        return [line for index, line in enumerate(ls) if index in notes and index not in metadata]

    c0, c1 = comments(original), comments(result)
    if len(c1) < len(c0):
        lost = set(c0) - set(c1)
        problems.append(
            f"注释行减少了 {len(c0) - len(c1)} 行"
            + (f"，例如: {sorted(lost)[:3]}" if lost else "")
        )

    # 3. 原有内容只增不减 —— 用「计划内移除」多重集核算（空行不参与比对）。
    #    合并相邻会重排行序，不能用子序列判定。把所有计划内的行移除汇总成上限，
    #    逐行核对实际减少量不超过计划量：
    #      - 解除压制换掉的 weight 行（原行改成 weight: 1，行尾备注挪到上一行）
    #      - base-url 修正替换掉的旧行
    #      - 被更新条目的整段旧正文（受管字段本就该被替换；保留字段另有第 11 项校验）
    from collections import Counter  # noqa: PLC0415

    planned_removals: Counter = Counter()
    original_comments = _whole_comment_indexes(original)
    planned_removals.update(plan.integrity_removals)
    planned_removals.update(plan.scalar_replacements)
    planned_removals.update(plan.openai_key_removals)
    for e in plan.unsuppressed:
        if 0 <= e.weight_lineno < len(original):
            planned_removals[original[e.weight_lineno]] += 1
    for _sec, _h, old, _new in plan.base_url_fixes:
        for line in original:
            if line.lstrip().startswith("#"):
                continue
            fm = FIELD_RE.match(line)
            if fm and fm.group(1) == "base-url" and unquote(fm.group(2)) == old:
                planned_removals[line] += 1
    for upd in plan.updates:
        if upd.orig_start < 0 or upd.orig_end < upd.orig_start:
            continue
        for index in range(upd.orig_start, upd.orig_end + 1):
            line = original[index]
            s = line.strip()
            if s and index not in original_comments:
                planned_removals[line] += 1
    # 模型名收敛删掉的行（合并等效重复）计入计划内移除。
    # 不记的话「原有内容只增不减」会把这次合并报成丢内容 —— 它不是丢，
    # 是把同一型号的两种写法并成一条。
    # 键必须用**整行原文**（与 c_old / c_new 的键一致），不能 strip。
    for _l in plan.model_name_removed:
        if _l.strip():
            planned_removals[_l] += 1
    # 改名会把旧的 `- name: "claude-fable-5.1"` 整行换掉，也算计划内移除。
    for _sec, _h, _why in plan.model_name_fixes:
        if " -> " not in _why:
            continue
        _old_n = _why.split(" -> ")[0].strip()
        for line in original:
            m = _MODEL_ENTRY_RE.match(line)
            if m and unquote(m.group(2)) == _old_n:
                planned_removals[line] += 1

    # 属性覆盖会重写整段条目正文，同样计入计划内移除
    for _sec, _h, o_start, o_end in plan.prop_targets:
        for index in range(o_start, o_end + 1):
            line = original[index]
            s = line.strip()
            if s and index not in original_comments:
                planned_removals[line] += 1

    old_metadata, new_metadata = _native_metadata_indexes(original), _native_metadata_indexes(result)
    c_old = Counter(line for index, line in enumerate(original) if line.strip() and index not in old_metadata)
    c_new = Counter(line for index, line in enumerate(result) if line.strip() and index not in new_metadata)
    for line, n_old in c_old.items():
        deficit = n_old - c_new.get(line, 0)
        allowed = planned_removals.get(line, 0)
        if deficit <= allowed:
            continue
        problems.append(
            f"原有内容丢失: {line!r} 少了 {deficit} 次，计划内仅允许 {allowed} 次"
        )

    # 4. Every provider enforces identical priority per full upstream URL.
    if doc is not None:
        old_default_owners = _native_owner_index(original)
        problems.extend(_integrity_module().check_priorities(sys.modules[__name__], doc))

    # 5. base-url 形态
    for e in parse_entries(result, SECTION_CODEX):
        if e.base_url and not re.search(r"/v\d+$", e.base_url):
            problems.append(
                f"{SECTION_CODEX}: base-url {e.base_url!r} 不以 /v1 结尾"
                "（codex 执行器会拼 /responses，需要版本前缀）"
            )
    for e in parse_entries(result, SECTION_CLAUDE):
        if not e.base_url:
            continue
        if e.base_url.endswith("/"):
            problems.append(
                f"{SECTION_CLAUDE}: base-url {e.base_url!r} 以斜杠结尾"
                "（claude 执行器拼 /v1/messages 时不去尾斜杠，会产生双斜杠）"
            )
        if re.search(r"/v\d+(/|$)", e.base_url):
            problems.append(
                f"{SECTION_CLAUDE}: base-url {e.base_url!r} 含 /v1 路径"
                "（claude 执行器自己会拼 /v1/messages，这里必须是裸域名）"
            )

    # 6. 类型专有字段未跨段污染
    if doc is not None:
        for section, allowed in SECTION_FIELDS.items():
            arr = doc.get(section)
            if not isinstance(arr, list):
                continue
            for i, item in enumerate(arr):
                if not isinstance(item, dict):
                    continue
                illegal = set(item) - allowed
                if illegal:
                    problems.append(
                        f"{section}[{i}] 含不属于该段的字段 {sorted(illegal)}"
                    )

    # 7. 新增条目确实落到了对应段，且数量对得上
    if doc is not None:
        for section in TYPE_TO_SECTION.values():
            want = {(a.api_key, normalize_base_url(a.raw_base_url, section))
                    for s, a in plan.added if s == section}
            arr = doc.get(section) or []
            have = set()
            for item in arr:
                if not isinstance(item, dict) or not item.get("base-url"):
                    continue
                url = normalize_base_url(item["base-url"], section)
                if section == SECTION_OPENAI:
                    have.update((key.get("api-key"), url) for key in item.get("api-key-entries") or [])
                else:
                    have.add((item.get("api-key"), url))
            miss = want - have
            if miss:
                problems.append(
                    f"{section}: 计划新增的 {len(miss)} 个 Key 在产出中找不到"
                )

    # The native capability must match the same precedence used by planning
    # and rendering. Derive it from original entries, not from possibly
    # incomplete output, so omitting the flag cannot pass self-check.
    if doc is not None:
        try:
            old_native_doc = _integrity_module().load_document(original, validate_values=False)
        except Exception:  # noqa: BLE001
            old_native_doc = {}
        output_default_owners = _native_owner_index(result)
        for native_section, flag in _NATIVE_FLAGS.items():
            if native_section == SECTION_OPENAI:
                old_providers = {}
                used = {}
                for value in old_native_doc.get(native_section, []) or []:
                    identity = (value.get("name") or "", normalize_base_url(value.get("base-url") or "", native_section))
                    old_providers.setdefault(identity, []).append(value)
                for item in doc.get(native_section, []) or []:
                    identity = (item.get("name") or "", normalize_base_url(item.get("base-url") or "", native_section))
                    position = used.get(identity, 0)
                    used[identity] = position + 1
                    prior = old_providers.get(identity) or []
                    was = prior[position] if position < len(prior) else None
                    owner_key = (native_section, (was or {}).get("name") or "", (was or {}).get("base-url") or "")
                    owners = old_default_owners.get(owner_key, {})
                    declared = section_props(host_of(item.get("base-url") or ""), native_section)
                    props = _openai_generation_props(item, was, update_existing=plan.update_existing, default_owners=owners)
                    expected = {**(was or {}), **props}
                    label = credential_id(str(identity))
                    if flag in expected:
                        if item.get(flag) is not expected[flag]:
                            problems.append(f"{native_section}: provider#{label} 的 {flag} 未按生成规则生效")
                    elif flag in item:
                        problems.append(f"{native_section}: provider#{label} 被意外添加 {flag}")
                    if "native-header-defaults" in expected:
                        wanted = expected["native-header-defaults"]
                        if item.get("native-header-defaults") != wanted:
                            problems.append(f"{native_section}: provider#{label} 的 native-header-defaults 未按生成规则生效")
                        wanted_owners = getattr(wanted, "automatic", {} if "native-header-defaults" in declared else owners)
                        actual = output_default_owners.get((native_section, item.get("name") or "", item.get("base-url") or ""), {})
                        if actual != wanted_owners:
                            problems.append(f"{native_section}: provider#{label} 的默认头来源标记不符")
                    if expected.get(flag) is True and "headers" in expected:
                        if _header_values(item.get("headers") or {}) != _header_values(expected["headers"] or {}):
                            problems.append(f"{native_section}: provider#{label} 的显式请求头未保留")
                    if (expected.get(flag) is True and "request-scoped-errors" in expected
                            and item.get("request-scoped-errors") != expected["request-scoped-errors"]):
                        problems.append(f"{native_section}: provider#{label} 的错误处理规则未按生成规则生效")
                continue
            old_native_entries = {
                (item.get("api-key"), normalize_base_url(item.get("base-url") or "", native_section)): item
                for item in old_native_doc.get(native_section, []) or []
                if isinstance(item, dict) and item.get("api-key") and item.get("base-url")
            }
            added_native = {(account.api_key, normalize_base_url(account.raw_base_url, native_section))
                            for section, account in plan.added if section == native_section}
            for item in doc.get(native_section, []) or []:
                if not isinstance(item, dict) or not item.get("api-key") or not item.get("base-url"):
                    continue
                key = item["api-key"]
                identity = (key, normalize_base_url(item["base-url"], native_section))
                was = old_native_entries.get(identity)
                if was is None and identity in added_native:
                    # 新凭证在源文档里没有同名条目；把它同站同段的既有条目当作
                    # 期望值基线，与落盘时的 sibling_entry_values 走同一判据，
                    # 否则自检会按「新 Key 无既有值」推出空头/空规则而误报。
                    was = _document_entry_for_host(
                        old_native_doc, native_section, host_of(item["base-url"])
                    )
                host = host_of(item["base-url"])
                declared = credential_props(host, native_section, key)
                # 参数对全部既有条目校正（保护模式只冻结模型清单），所以这里不再按
                # 「本次是否勾选该站」放行 —— 每把 Key 都按同一条生成规则核对。
                if (identity in added_native or (plan.update_existing and (
                        was is not None or flag in declared
                        or declared.get("preserve-client-identity") is True))):
                    owners = old_default_owners.get((native_section, key, (was or {}).get("base-url") or ""), {})
                    expected = _generation_props(native_section, declared, was, default_owners=owners)
                else:
                    expected = was or {}
                if flag in expected and item.get(flag) is not expected[flag]:
                    problems.append(f"{native_section}: {credential_id(key)} 的 {flag} 未按生成规则生效")
                elif flag not in expected and flag in item:
                    problems.append(f"{native_section}: {credential_id(key)} 被意外添加 {flag}")
                if (expected.get(flag) is True and "request-scoped-errors" in expected
                        and item.get("request-scoped-errors") != expected["request-scoped-errors"]):
                    problems.append(f"{native_section}: {credential_id(key)} 的错误处理规则未按生成规则生效")
                if ("native-header-defaults" in expected
                        and item.get("native-header-defaults") != expected["native-header-defaults"]):
                    problems.append(f"{native_section}: {credential_id(key)} 的 native-header-defaults 未按生成规则生效")
                if "native-header-defaults" in expected:
                    wanted_owners = getattr(expected["native-header-defaults"], "automatic",
                                             {} if "native-header-defaults" in declared else old_default_owners.get(
                                                 (native_section, key, (was or {}).get("base-url") or ""), {}))
                    actual_owners = output_default_owners.get((native_section, key, item.get("base-url") or ""), {})
                    if actual_owners != wanted_owners:
                        problems.append(f"{native_section}: {credential_id(key)} 的默认头来源标记不符")

    # 8. weight<=0 已清除（站点声明明确写了 weight 的条目以声明为准，不在此列）
    if doc is not None and (plan.reactivate or plan.reactivate_hosts or plan.reactivate_entries):
        for section in FLAT_KEY_SECTIONS:
            for i, item in enumerate((doc.get(section) or [])):
                if isinstance(item, dict):
                    item_host = host_of(item.get("base-url") or "")
                    item_scope = (section, normalize_base_url(item.get("base-url") or "", section),
                                  str(item.get("api-key") or ""))
                    if (not plan.reactivate and item_host not in plan.reactivate_hosts
                            and item_scope not in plan.reactivate_entries):
                        continue
                    w = item.get("weight")
                    if isinstance(w, int) and w <= 0:
                        declared_here = credential_props(
                            host_of(item.get("base-url") or ""), section, str(item.get("api-key") or ""))
                        if "weight" in declared_here:
                            continue
                        if w == 0 and "*" in (item.get("excluded-models") or []):
                            models = item.get("models") or []
                            if ("*" in (declared_here.get("excluded-models") or [])
                                    or (models and all(isinstance(model, dict)
                                        and model.get("name") == DISABLED_MODEL_NAME for model in models))):
                                continue
                            # 原始参数已过重开策略；无法安全改写的跨行排除清单仍应关闭同一凭据。
                            if any(isinstance(prior, dict)
                                   and prior.get("api-key") == item.get("api-key")
                                   and normalize_base_url(prior.get("base-url") or "", section)
                                       == normalize_base_url(item.get("base-url") or "", section)
                                   and prior.get("excluded-models") == item["excluded-models"]
                                   for prior in old_native_doc.get(section) or []):
                                continue
                        problems.append(
                            f"{section}[{i}] 仍有 weight={w}，该凭证在加权轮询下被逐出调度池"
                        )

    # 9. 同站条目必须连续成块。
    #    合并相邻开启时，三段里每个站都应恰好一块；关闭时只要求本次动过的站成块。
    if regroup_expected:
        for section in REGROUP_SECTIONS:
            try:
                counts = host_block_count(result, section)
            except InjectorError:
                continue
            for h, c in sorted(counts.items()):
                if c > 1 and h:
                    problems.append(
                        f"{section}: 站点 {h} 仍被拆成 {c} 块，合并相邻未生效"
                    )
    else:
        # 不合并相邻（保护模式、--no-regroup）时，只要求「没有比源配置更散」：
        # 源配置里某个站本来就分成几块（例如管理面板把新 Key 追加在段尾），不重排
        # 就应该还是这几块；给它加 Key 也只应落进已有的块里。此前这里按「必须恰好一块」
        # 判，源配置里同站条目不相邻时默认运行必然自检失败。
        touched: set[tuple[str, str]] = {
            (sec, host_of(normalize_base_url(a.raw_base_url, sec)))
            for sec, a in plan.added
        }
        for section in (SECTION_CODEX, SECTION_CLAUDE):
            try:
                counts = host_block_count(result, section)
            except InjectorError:
                continue
            try:
                before_counts = host_block_count(original, section)
            except InjectorError:
                before_counts = {}
            for sec, h in sorted(touched):
                allowed = max(1, before_counts.get(h, 0))
                if sec == section and counts.get(h, 0) > allowed:
                    problems.append(
                        f"{section}: 站点 {h} 的条目被拆成 {counts[h]} 段"
                        f"（源配置里是 {before_counts.get(h, 0)} 段），新增条目应并入同站已有的块"
                    )

    # 10. 条目总数守恒：合并相邻只搬运，不得增减条目。
    for section in REGROUP_SECTIONS:
        try:
            before = len(parse_entries(original, section))
            after = len(parse_entries(result, section))
        except InjectorError:
            continue
        expected = before + sum(1 for s, _ in plan.added if s == section)
        if after != expected:
            problems.append(
                f"{section}: 条目数 {before} -> {after}，应为 {expected}"
                "（合并相邻不应增减条目）"
            )

    # 11. 每把 api-key 的内容未被篡改：搬运前后，同一 Key 的字段集必须一致。
    #     这能抓住"搬运时把注释或字段截断"这类错误。
    if doc is not None:
        try:
            import yaml as _y  # noqa: PLC0415

            old_doc = _y.safe_load("\n".join(original))
        except Exception:  # noqa: BLE001
            old_doc = None
        if isinstance(old_doc, dict):
            new_keys = {a.api_key for _, a in plan.added}
            upd_keys = {(u.section, u.api_key) for u in plan.updates}
            for section in REGROUP_SECTIONS:
                old_by_key = {
                    (it.get("api-key"), normalize_base_url(it.get("base-url") or "", section)): it
                    for it in (old_doc.get(section) or [])
                    if isinstance(it, dict)
                }
                for it in (doc.get(section) or []):
                    if not isinstance(it, dict):
                        continue
                    k = it.get("api-key")
                    identity = (k, normalize_base_url(it.get("base-url") or "", section))
                    if identity not in old_by_key:
                        continue
                    was = old_by_key[identity]
                    # 属性覆盖过的条目也要走「受管字段校验」分支，而不是
                    # 「字段集必须不变」分支 —— 属性覆盖会**新增**字段
                    # （如给原本没有 proxy-url 的条目加上），那是有意为之。
                    _props_here = credential_props(
                        host_of(it.get("base-url") or ""), section, k)
                    if "preserve-client-identity" in _props_here and (section, k) not in upd_keys:
                        if _props_here["preserve-client-identity"] is True:
                            owners = old_default_owners.get((section, k, was.get("base-url") or ""), {})
                            _props_here = _generation_props(section, _props_here, was, default_owners=owners)
                        else:
                            _props_here.pop("preserve-client-identity")
                    # The source block, including explicit False values, is the
                    # authority here. Verify unchanged rows as well as rebuilt ones.
                    protected = (plan.update_existing and protected_placeholder(was, _props_here)
                                 and (section, identity[1], k) not in getattr(plan, "reactivate_entries", ())
                                 and (plan.update_hosts is None or host_selected(host_of(identity[1]), plan.update_hosts)))
                    if protected:
                        expected_models = [{"alias": "", **item} for item in was["models"]]
                        if (it.get("models") != expected_models or it.get("weight") != 0
                                or "*" not in (it.get("excluded-models") or [])):
                            problems.append(f"{section}: {credential_id(k)} 停用占位字段或停用状态不一致")
                    if (section, k) in upd_keys:
                        owners = old_default_owners.get((section, k, was.get("base-url") or ""), {})
                        _props_here = _generation_props(section, _props_here, was, default_owners=owners)
                        # 更新过的条目：受管字段应已与权威值一致；
                        # 保留字段（websockets/prefix/proxy-url 等）应原样。
                        host = host_of(it.get("base-url") or "")
                        if not host:
                            continue
                        prio, _ = resolve_priority(
                            section, host, parse_entries(result, section), None
                        )
                        # 保护模式下本次未勾选的站，模型清单是冻结的：不去算它「按当前策略
                        # 应该是什么」（那一步在没有可用模型来源时会直接报错），只要求原样。
                        models_frozen = (plan.update_hosts is not None
                                         and not host_selected(host, plan.update_hosts))
                        models = [] if models_frozen or protected else models_for(plan.models, section, host,
                            source_url=it.get("base-url", ""), source_keys=(k,))
                        if section == SECTION_GEMINI:
                            # Compare directory resources to the actual native request IDs.
                            # Normalize the expectation only. A prefixed output is still wrong.
                            models = [name.removeprefix("models/") if model_family(name) == "gemini"
                                      else name for name in models]
                        bad: list[str] = []
                        hdrs = _header_values(it.get("headers") or {})
                        for hn, hv in _header_values(_props_here.get("headers", dict(SECTION_HEADERS[section]))).items():
                            if hdrs.get(hn) != hv:
                                bad.append(f"headers.{hn}")
                        if "native-header-defaults" in _props_here:
                            defaults = _header_values(it.get("native-header-defaults") or {})
                            for hn, hv in _header_values(_props_here["native-header-defaults"]).items():
                                if defaults.get(hn) != hv:
                                    bad.append("native-header-defaults")
                        if section == SECTION_CLAUDE:
                            if it.get("fingerprint-profile") != _props_here.get("fingerprint-profile", CLAUDE_FINGERPRINT_PROFILE):
                                bad.append("fingerprint-profile")
                            cl = it.get("cloak") or {}
                            expected_cloak = _props_here.get("cloak", {"mode": CLAUDE_CLOAK_MODE}) or {}
                            if cl.get("mode") != expected_cloak.get("mode"):
                                bad.append("cloak.mode")
                        rse = it.get("request-scoped-errors") or []
                        for st, matches, action in (() if "request-scoped-errors" in _props_here else COOLDOWN_RULES):
                            hit = [r for r in rse if r.get("status") == st]
                            if not (hit and any(
                                (r.get("action") or "") == action
                                and set(matches) <= set(r.get("match") or [])
                                for r in hit
                            )):
                                bad.append(f"rse[{st}]")
                        got_models = [
                            (m or {}).get("name") for m in (it.get("models") or [])
                        ]
                        if models_frozen:
                            # 要求与源配置**完全一致**（比「符合当前模型策略」更严）。
                            if was.get("models") != it.get("models"):
                                bad.append("models(本次未勾选该站，模型清单应保持原样)")
                        elif not protected and {model_key(m) for m in got_models} != {model_key(m) for m in models}:
                            bad.append("models(与当前模型策略不一致)")
                        if bad:
                            problems.append(
                                f"{section}: {credential_id(k)} 更新后仍未与权威值一致: "
                                + ", ".join(bad)
                            )
                        # 保留字段本应原样 —— 但被站点声明显式覆盖的字段除外，
                        # 那是用户有意改的，不算「被搬运改动」。
                        _props = credential_props(host, section, k)
                        _src_models = [(m or {}).get("name") for m in (was.get("models") or [])]
                        _source_placeholder = bool(_src_models) and all(
                            model_key(str(n)) == model_key(DISABLED_MODEL_NAME) for n in _src_models)
                        _recovered_placeholder = (_source_placeholder and got_models
                                                  and not all(model_key(m) == model_key(DISABLED_MODEL_NAME)
                                                              for m in got_models))
                        for pf in PRESERVED_FIELDS:
                            if pf in _props:
                                continue
                            if (pf == "weight" and (plan.reactivate or host in getattr(plan, "reactivate_hosts", ())
                                                        or (section, normalize_base_url((was or {}).get("base-url") or "", section), k)
                                                            in getattr(plan, "reactivate_entries", set()))
                                    and isinstance(was.get("weight"), int) and was["weight"] <= 0
                                    and isinstance(it.get("weight", 1), int) and it.get("weight", 1) >= 1):
                                continue  # 解除压制：源里是 0，产出为 1 或省略（等于 1）
                            if (pf == "weight" and it.get("weight") == 0
                                    and (("*" in (it.get("excluded-models") or []))
                                         or (got_models and all(
                                             model_key(m) == model_key(DISABLED_MODEL_NAME)
                                             for m in got_models)))):
                                # A placeholder-only credential is intentionally
                                # disabled: weight 0 makes CPAMP show the switch off.
                                continue
                            if pf in was and was.get(pf) != it.get(pf):
                                if _recovered_placeholder and pf in ("weight", "excluded-models"):
                                    continue
                                problems.append(
                                    f"{section}: {credential_id(k)} 的保留字段 {pf} 被改动"
                                )
                        # 条目重建不得丢内容：源条目里工具不管的请求头、操作者自己加的
                        # 冷却规则、connection-pool，在产出里必须原样还在。
                        if "headers" not in _props_here:
                            managed_header_names = {name.lower() for name, _value in SECTION_HEADERS[section]}
                            kept_headers = {str(name).lower(): value for name, value in (it.get("headers") or {}).items()}
                            lost = object()
                            for name, value in (was.get("headers") or {}).items():
                                low = str(name).lower()
                                text = "" if value is None else str(value)
                                if low in managed_header_names or BRACE_PLACEHOLDER_RE.match(text.strip()):
                                    continue
                                if low == "x-claude-code-session-id" and "$" not in text:
                                    continue
                                if kept_headers.get(low, lost) != value:
                                    problems.append(
                                        f"{section}: {credential_id(k)} 的自定义请求头在条目重建时丢失或被改动")
                                    break
                        if "request-scoped-errors" not in _props_here:
                            now_rules = it.get("request-scoped-errors") or []
                            if any(rule not in now_rules and not _rule_subsumed_by_authoritative(rule)
                                   for rule in (was.get("request-scoped-errors") or [])):
                                problems.append(
                                    f"{section}: {credential_id(k)} 原有的错误处理规则在条目重建时丢失")
                        if ("connection-pool" in was and "connection-pool" not in _props
                                and was.get("connection-pool") != it.get("connection-pool")):
                            problems.append(
                                f"{section}: {credential_id(k)} 的 connection-pool 在条目重建时丢失或被改动")
                        # cloak 里只有 mode 归本工具管；strict-mode、sensitive-words 等是操作者的设置。
                        if (section == SECTION_CLAUDE and "cloak" not in _props
                                and isinstance(was.get("cloak"), dict)):
                            now_cloak = it.get("cloak") if isinstance(it.get("cloak"), dict) else {}
                            absent = object()
                            if any(name != "mode" and now_cloak.get(name, absent) != value
                                   for name, value in was["cloak"].items()):
                                problems.append(
                                    f"{section}: {credential_id(k)} 的 cloak 设置（mode 以外）在条目重建时丢失或被改动")
                    elif _props_here:
                        # 只被站点属性覆盖过、没走参数校正的条目（不在账号表里）：
                        # 只校验声明的属性确实落上了。别的字段工具本就不该动，
                        # 也不该拿「受管字段」的标准去要求它。
                        bad_props = []
                        for pname, pval in _props_here.items():
                            # priority 与生成器专用属性都不落盘：priority 由条目
                            # 自身的值承载；GENERATOR_PROPS（identity-mode /
                            # preserve-client-identity）永远不写进 YAML。
                            # 不跳过这两类，「源 = 本工具上一次的产物」的第二次运行
                            # 必然报「站点属性未按声明生效」而拒绝写文件（实测复现）。
                            if pname in GENERATOR_PROPS or pname == "priority":
                                continue
                            if it.get(pname) != pval:
                                bad_props.append(
                                    f"{pname}: 期望 {pval!r} 实为 {it.get(pname)!r}"
                                )
                        if bad_props:
                            problems.append(
                                f"{section}: {credential_id(k)} 站点属性未按声明生效: "
                                + "; ".join(bad_props)
                            )
                    else:
                        a_f = {f for f in was if f not in ("weight", "priority") and f not in MANAGED_FIELDS}
                        b_f = {f for f in it if f not in ("weight", "priority") and f not in MANAGED_FIELDS}
                        if a_f != b_f:
                            problems.append(
                                f"{section}: {credential_id(k)} 的字段集变了 "
                                f"(少了 {sorted(a_f - b_f)}, 多了 {sorted(b_f - a_f)})"
                            )
                        elif was.get("models") != it.get("models"):
                            # 模型名收敛（合并等效写法 / 统一成目录官方写法）是
                            # **有意改动**，不是搬运事故。判据：按判等键比对后
                            # 相等就放行 —— 这正好是「只换写法、不换型号」。
                            _a = [str((x or {}).get("name", "")) for x in (was.get("models") or [])]
                            _b = [str((x or {}).get("name", "")) for x in (it.get("models") or [])]
                            _ak = [model_key(x) for x in _a if x]
                            _bk = [model_key(x) for x in _b if x]
                            # 去重后集合相等 = 同一批型号；且 b 不含等效重复
                            if (set(_ak) == set(_bk)
                                    and len(_bk) == len(set(_bk))):
                                pass
                            else:
                                problems.append(
                                    f"{section}: {credential_id(k)} 的模型清单在搬运中被改动"
                                )

    # 12. models 数组元素的字段合法性。
    #     未知键会被静默忽略（config_load.go 用的是不带 KnownFields 的 Unmarshal），
    #     所以必须在生成侧把住，否则写错了既不报错也不生效。
    if doc is not None:
        for section in list(REGROUP_SECTIONS) + [SECTION_OPENAI]:
            arr = doc.get(section)
            if not isinstance(arr, list):
                continue
            for i, item in enumerate(arr):
                if not isinstance(item, dict):
                    continue
                for j, mdl in enumerate(item.get("models") or []):
                    if not isinstance(mdl, dict):
                        continue
                    legal = MODEL_ENTRY_FIELDS_BY_SECTION.get(section, MODEL_ENTRY_FIELDS)
                    illegal = set(mdl) - legal
                    if illegal:
                        problems.append(
                            f"{section}[{i}].models[{j}] 含非法字段 {sorted(illegal)}"
                        )

    return problems


def _duplicate_entry_hint(plan: Plan, problems: list[str]) -> str:
    """自检没通过、而问题正落在重复条目上时，给使用者的原因说明；否则为空串。

    同一段里密钥和地址都相同的两条条目，本工具只能按条目校正其中第一条。目标是本机
    改装版（native 开关、默认头来源标记都要按条目落）或条目里有对账阶段不管的字段时，
    另一条补不齐，自检报出来的是「某凭证的某字段未按生成规则生效」这类话 —— 看不出
    真正的原因是条目重复，也看不出该怎么办。这里只在自检点名的凭证确实有重复条目时
    才给说明，免得把别的问题也归到重复上。说明里只有段名、主机、条数和凭证代号，不带密钥。
    """
    named = []
    for section, host, api_key, count in plan.duplicate_entries:
        label = credential_id(api_key)
        if any(section in problem and label in problem for problem in problems):
            named.append(f"{section} 段的 {host}（{count} 条，{label}）")
    if not named:
        return ""
    return ("\n        原因：源配置的同一段里有密钥和地址都相同的重复条目 —— " + "；".join(named) + "。"
            "本工具按「密钥 + 地址」认条目，重复时只能校正其中第一条，其余的对不上生成规则。"
            "\n        处理：在源配置里把这些重复的条目合并成一条（多余的删掉）后重新生成。")


# ---------------------------------------------------------------------------
# 预览
# ---------------------------------------------------------------------------

def print_plan(plan: Plan, config_path: str, out_path: str) -> None:
    log("=" * 72)
    log("预演（执行计划）")
    log("=" * 72)
    log(f"  源配置   : {config_path}")
    log(f"  目标配置 : {out_path}")
    if plan.legacy_header_migrations:
        log(f"  旧头迁移 : 删除 {plan.legacy_header_migrations} 个过时 Connection 或固定会话头，保留备注")
    log("")
    log("模型清单（运行时从线上权威目录算出，已排除名字含 mini/flash/fast 的低档型号）")
    for kind in ("codex", "claude", "gemini", "openai"):
        ms = plan.models.get(kind, [])
        if not ms:
            continue
        log(f"  {kind:7s} {len(ms)} 个:")
        for m in ms:
            log(f"            {m}")
    log("")
    # 站点声明：展示每个已声明站点该段实际写入的模型清单、模式与来源。
    # 这是「改了声明文件却看不出变化」的防线 —— 预览里必须能看到声明生效。
    log(f"站点自定义模型声明（来源: {SITES_SOURCE}）")
    if not SITE_SECTIONS:
        log("  （无）")
    for (h, sec) in sorted(SITE_SECTIONS):
        spec = SITE_SECTIONS[(h, sec)]
        head = f"  {h} / {sec}  mode={spec.mode}"
        if spec.base_path:
            head += f"  base-path={spec.base_path}"
        if spec.verified_on:
            head += f"  verified={spec.verified_on}"
        log(head)
        if spec.models:
            for m in spec.models:
                bits = []
                if m.alias:
                    bits.append(f"alias={m.alias}")
                if m.max_context_length:
                    tag = f"（推导自 {m.derived_ctx_from}）" if m.derived_ctx_from else ""
                    bits.append(f"ctx={m.max_context_length}{tag}")
                if m.is_compat:
                    bits.append("is-compat" + ("（自动）" if m.auto_is_compat else ""))
                if m.thinking:
                    lv = m.thinking.get("levels")
                    bits.append("thinking" + (f"={lv}" if lv else ""))
                if m.ref:
                    bits.append(f"ref={m.ref}")
                log(f"            {m.name}" + (f"  [{', '.join(bits)}]" if bits else ""))
        else:
            log("            （无模型，仅设置 base-path）")
    log("")

    if plan.added:
        log(f"新增条目 {len(plan.added)} 个:")
        # 按 (段, 主机) 分组，否则同段多站会把彼此的条目数算在一起
        by_group: dict[tuple[str, str], list[Account]] = {}
        for sec, acct in plan.added:
            h = host_of(normalize_base_url(acct.raw_base_url, sec))
            by_group.setdefault((sec, h), []).append(acct)
        for (sec, h) in sorted(by_group):
            accts = by_group[(sec, h)]
            if sec == SECTION_OPENAI:
                continue  # openai 在下面单独报
            p = plan.priorities.get((sec, h))
            log(f"  {sec}: {len(accts)} 个 Key -> {h}  priority={p}")
            for a in accts:
                log(f"      L{a.lineno}  {credential_id(a.api_key)}  "
                    f"{normalize_base_url(a.raw_base_url, sec)}")
    else:
        log("新增条目: 无")
    log("")

    if plan.skipped:
        log(f"跳过 {len(plan.skipped)} 个:")
        for sec, acct, why in plan.skipped:
            log(f"  {sec}: L{acct.lineno} {credential_id(acct.api_key)}  {why}")
        log("")

    if plan.unsuppressed:
        log(f"[恢复候选] {len(plan.unsuppressed)} 个 weight<=0 条目计划改为 1；最终仍按目录证据复核，证据不足继续停用:")
        for e in plan.unsuppressed:
            log(f"  {e.section}: 行 {e.weight_lineno + 1}  {e.host}  "
                f"weight={e.weight} -> 1")
        log("")

    if plan.openai_appended or plan.openai_new_sites:
        log("openai-compatibility 段（一站一条目，Key 追加到 api-key-entries）:")
        for name, host, keys in plan.openai_appended:
            log(f"  追加 {len(keys)} 把 Key 到现有站点 {name}（{host}）")
        for host, keys in plan.openai_new_sites:
            p = plan.priorities.get((SECTION_OPENAI, host))
            log(f"  新建站点 {host}，{len(keys)} 把 Key，priority={p}")
        log("")

    if plan.updates:
        log(f"更新既有条目 {len(plan.updates)} 个（上游与密钥已存在，但参数/模型不符）:")
        for u in plan.updates:
            log(f"  {u.section}: {credential_id(u.api_key)} @ {u.host}")
            for r in u.reasons:
                log(f"        {r}")
        log("")

    if plan.model_name_fixes:
        log(f"模型名收敛 {len(plan.model_name_fixes)} 处"
            f"（等效写法合并 + 统一成目录官方写法）:")
        for sec, h, why in plan.model_name_fixes:
            log(f"  {sec}: {h}  {why}")
        log("")

    if plan.base_url_fixes:
        log(f"修正既有条目写错的 base-url {len(plan.base_url_fixes)} 处:")
        for sec, h, old, new in plan.base_url_fixes:
            log(f"  {sec}: {old} -> {new}")
        log("")
    if plan.prop_targets:
        seen: dict[tuple[str, str], int] = {}
        for sec, h, _s, _e in plan.prop_targets:
            seen[(sec, h)] = seen.get((sec, h), 0) + 1
        log(f"站点属性覆盖（将改写 {len(plan.prop_targets)} 个条目）:")
        for (sec, h), n in sorted(seen.items()):
            props = section_props(h, sec)
            bits = []
            for k, v in props.items():
                if isinstance(v, list):
                    bits.append(f"{k}={','.join(str(x) for x in v)}")
                else:
                    bits.append(f"{k}={v}")
            log(f"  {sec}: {h}  {n} 个条目  [{'; '.join(bits)}]")
        log("")

    if plan.errata:
        log(f"注释勘误: 将追加 {plan.errata} 处源码核对说明（不删改原文）")
        log("")

    if plan.regrouped:
        log(f"合并相邻 {len(plan.regrouped)} 个站点（同站条目并到一起）:")
        for section, h, n in plan.regrouped:
            log(f"  {section}: {h}  原本散成 {n} 块 -> 合并为 1 块")
        log("  说明：调度顺序由 auth ID 哈希的字典序决定，与条目在文件里的位置无关")
        log("        （selector.go:577 排序 + helpers.go:29 生成 ID）。此步只改排版。")
        log("")


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------

def _positive_count(text: str) -> int:
    """命令行里“几把 / 几个”这类参数：必须是不小于 1 的整数。"""
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"要填不小于 1 的整数，收到 {text!r}") from None
    if value < 1:
        raise argparse.ArgumentTypeError(f"要填不小于 1 的整数，收到 {value}")
    return value


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cpa_account_injector",
        description=(
            "把 accounts.txt 的上游与 API 密钥批量注入 CLIProxyAPI 的 config.yaml。"
            "纯文本拼接保留全部注释；不对上游做任何请求（零探活）。"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "accounts.txt 格式（每行）:\n"
            "  上游地址,API密钥,类型[,类型...]\n"
            "例:\n"
            "  https://example.com,sk-xxxx,codex,claude\n"
        ),
    )
    p.add_argument("paths", nargs="*", metavar="PATH",
                   help="兼容 inject.cmd 的位置参数: config accounts [out]")
    p.add_argument("--version", action="version", version=f"cpa-injector {VERSION} ({VERSION_DATE})")
    p.add_argument("-y", "--yes", action="store_true", help="兼容批处理；写出新文件无需交互")
    p.add_argument("--config",
                   help="源 config.yaml 路径。默认用本程序同目录的 config.yaml")
    p.add_argument("--accounts",
                   help="accounts.txt 路径。默认用本程序同目录的 accounts.txt")
    p.add_argument("--out", help="产出路径。默认 out/config.new.yaml；--target official 时默认 out/config.official.yaml（两者分开，避免覆盖本机 fork 的输出）")
    p.add_argument("--output-format", choices=("auto", "legacy", "v8"), default="auto",
                   help="输出布局。auto=保留输入布局；v8 仅对 --target official 生效，并按 CLIProxyAPI 最新官方发布转换")
    p.add_argument("-i", "--in-place", action="store_true",
                   help="直接改写源文件（会先备份为 .bak-<时间戳>）")
    p.add_argument("-n", "--dry-run", action="store_true", help="只打印计划，不写配置或请求上游")
    p.add_argument("--allow-cached-contracts", action="store_true",
                   help="允许 --offline 使用上次已核验的公开源码契约缓存；默认仍要求在线核验")
    p.add_argument("--offline", action="store_true",
                   help="禁止联网。正式生成须加 --allow-cached-contracts，并提供完整来源快照与有效目录缓存")
    p.add_argument("--catalog-cache",
                   help="模型目录缓存文件路径。默认与本程序同目录的 models-cache.json")
    p.add_argument("--sites",
                   help=(
                       "站点自定义模型声明文件路径。默认用本程序同目录的 "
                       "custom_models.yaml；不存在时沿用内置站点知识。"
                   ))
    p.add_argument("--no-sites", action="store_true",
                   help="忽略站点声明文件，强制使用内置站点知识")
    p.add_argument("--contract-cache",
                   help="参数契约缓存路径。默认与本程序同目录的 contracts-cache.json")
    p.add_argument("--runtime-contract",
                   help="本地 CPA runtime 能力描述 JSON；须通过本平台二进制 SHA-256 校验才允许扩展字段")
    p.add_argument("--native-websocket-routes",
                   help="原生 WebSocket 客户端路由清单 JSON 输出路径；仅匹配 WS Runtime 可用，默认与配置输出同目录")
    p.add_argument("--native-http-routes",
                   help="Claude 账号 HTTP 路由清单 JSON 输出路径；须匹配已验证 Runtime，默认与配置输出同目录")
    p.add_argument("--contract-dir",
                   help=(
                       "已停用的兼容参数。运行时不再引用本机源码目录；"
                       "使用在线 GitHub 来源或已验证公开缓存。"
                   ))
    p.add_argument("--no-contracts", action="store_true",
                   help=(
                       "不抓在线参数契约，只用内置基线。"
                       "注意基线可能已过时（请求头版本号等）。"
                   ))
    p.add_argument("--no-vendor-sources", action="store_true",
                   help=(
                       "不抓官方厂商源（openai/codex、anthropics/claude-code、"
                       "google-gemini/gemini-api-cli），模型清单仅用主目录。"
                       "注意：不抓则无法排除官方标记 hide 的型号，"
                       "gemini 也会回落到按名字含 pro 判断。"
                   ))
    p.add_argument("--probe", action="store_true",
                   help="检测站点声明里 probe: true 的站（受禁探名单约束）。")
    p.add_argument("--probe-all", action="store_true",
                   help="批量检测全部可检测上游；默认每站每类型一条启用凭据，单线程、限速。")
    p.add_argument("--probe-site", action="append", metavar="HOST_OR_BASE",
                   help="显式选择一个站点或完整上游地址，最多发送一次只读目录请求。")
    p.add_argument("--probe-binding", metavar="SHA256",
                   help="选择按协议、上游地址和密钥绑定的凭据。多条可用线路时必填。")
    p.add_argument("--probe-catalog-only", action="store_true",
                   help="运行一次独立目录检查，仅限启用线路，只保存凭据回执，不生成配置。")
    p.add_argument("--update-site", action="append", metavar="HOST",
                   help="不发任何检测请求，只把该站纳入本次模型更新范围（可重复）："
                        "按 custom_models.yaml 的公布清单或官方目录两段式重算该站模型。"
                        "未指定的站点模型保持原样，仅校正参数。")
    p.add_argument("--probe-keys-per-site", type=_positive_count, default=None, metavar="N",
                   help="批量检测时每站每类型最多探测的 Key 数（默认 1）。")
    p.add_argument("--probe-concurrency", type=int, default=None, metavar="N",
                   help="旧选项，目录检查固定串行。")
    p.add_argument("--probe-tls", action="store_true", help="旧 TLS 检测选项，生成器会拒绝联网。")
    p.add_argument("--probe-identity", action="store_true", help="旧生成测试选项，生成器会拒绝联网。")
    p.add_argument("--codex-priority", type=int,
                   help="覆盖 codex 段的 priority（默认沿用该站现档）")
    p.add_argument("--claude-priority", type=int,
                   help="覆盖 claude 段的 priority（默认沿用该站现档）")
    p.add_argument("--no-unsuppress", action="store_true",
                   help="不重开已关闭的上游：weight<=0 的条目、整条停用的条目（excluded-models 含 *，"
                        "管理面板里的停用开关）、openai-compatibility 里 disabled: true 的站点都保持原样；"
                        "被选中更新模型的站点同样不重开")
    p.add_argument("--unsuppress", action="store_true",
                   help="尝试恢复已关闭的上游。原全量排除凭据还须有本轮同地址同类型同凭据成功目录及准入型号。"
                        "最终仍按目录证据复核，无有效模型时写占位并保持停用。不能与 --no-unsuppress 同时给出。"
                        "实际重开的条目在日志 [重开清单] 和摘要里逐站列出")
    p.add_argument("--no-regroup", action="store_true",
                   help=(
                       "不合并分散的同站条目。默认会把 gemini/codex/claude 三段里"
                       "散落多处的同站条目并到一起（纯排版，不改运行行为）。"
                   ))
    p.add_argument("--no-update-existing", action="store_true",
                   help=(
                       "不更新既有条目。默认对 accounts.txt 里已存在的账号也做参数校正："
                       "headers/冷却规则/模型/指纹/档位与权威值不符时就地更新替换；"
                       "websockets、prefix、proxy-url 等工具不掌握的字段原样保留。"
                   ))
    p.add_argument("--add-new-upstreams", action="store_true",
                   help=(
                       "独立只新增上游模式：只对原 config.yaml 没有的上游逐类型在线检测，"
                       "指定类型即使无可用模型也写 cpa-disabled-placeholder 并停用，"
                       "未声明类型只在本 Key 完整目录且最终可用时追加；既有条目不更新；不改原 config.yaml，"
                       "也不覆盖现有生成文件。支持 --target official 的 legacy 和 V8；"
                       "沿用 --output-format auto|legacy|v8，默认输出 out/config.official.add-only.yaml"
                       "（V8 为 .add-only.v8.yaml）；不运行全量探活/模型更新。"
                   ))
    p.add_argument("--preserve-unselected", dest="preserve_unselected",
                   action="store_true", default=False,
                   help=(
                       "显式保守模式：只更新本次勾选/指定的检测站点模型，未勾选站点模型保持原样；"
                       "headers/冷却/priority 等参数仍校正。默认不是这个模式：正式生成会按每条"
                       "真实证据/声明/目录规则重算全部站点模型，避免旧模型悄悄残留。"
                   ))
    p.add_argument("--update-all", dest="preserve_unselected",
                   action="store_false",
                   help="关闭默认保护，按旧行为校正所有既有站点（可能重排/改注释）。")
    p.add_argument("--no-live-model-audit", action="store_true",
                   help="跳过生成后的上游 /v1/models 实时核对（默认核对；仅用于离线/故障排查）")
    p.add_argument("--site-inventory", default=None, metavar="文件",
                   help="网站核对过的模型清单（JSON）。默认用程序目录里的 site_model_inventory.json，"
                        "更新本站时优先使用完整协议清单，否则按家族取站点网页型号。"
                        "有探活结果时在两份清单的并集内选最新和次新两档")
    p.add_argument("--refresh-site-inventory", action="store_true",
                    help="生成前按配方刷新网页目录。配合 --browser-login 使用代表账号核验普通网页站点；LinuxDo 专用站按截图分支处理；"
                        "只走站点支持的网页读取路径，不附带 API 密钥；离线和预演时不刷新")
    p.add_argument("--batch-directory-evidence", action="append", default=[], metavar="规则前目录回执",
                   help="离线复核时按原配置与完整库存核对同批在线目录。可重复传入，仅供匹配已有记录，不导入型号。")
    p.add_argument("--resume-site-inventory", action="append", default=[], metavar="上批清单",
                   help="从指定工作库存接续同凭据或同一登录身份的较新完整回执，可重复指定。保留原采集时间。")
    p.add_argument("--browser-inventory", action="store_true",
                    help="生成前读取网页模型清单；配合 --browser-login 对普通网页站点使用代表账号，LinuxDo 专用站按截图分支处理。"
                        "登录验收失败时保留历史清单及规则前证据，阻止正式配置生成")
    p.add_argument("--pre-rules-evidence", action="store_true",
                   help="在模型选型前写出实际目录证据；代表账号登录并刷新时自动启用")
    p.add_argument("--browser-login", action="store_true",
                    help="配合 --refresh-site-inventory 时要求普通网页站点取得当前代表账号登录及完整目录回执；LinuxDo 专用站不走网页登录。"
                         "遇到人机验证时暂停该站，不执行自动勾选或截图回退；未通过时保留规则前证据并阻止正式配置生成")
    p.add_argument("--read-site-models", metavar="HOST",
                   help="先匿名读取模型页。--browser-login 允许页面明确要求登录时继续；"
                        "--browser-current 只读已有窗口。单独采集只更新网站清单")
    p.add_argument("--browser-pin", help=argparse.SUPPRESS)
    p.add_argument("--browser-headful", action="store_true",
                   help="浏览器抓取时即使已有登录态也显示窗口")
    p.add_argument("--browser-current", action="store_true",
                   help="直接读取当前已登录的 Chrome 无痕窗口，不新建 Playwright profile")
    p.add_argument("--browser-sites", default=None, metavar="文件",
                   help="浏览器抓取配置，默认程序目录 browser_sites.json")
    p.add_argument("--browser-profile", default=None, metavar="目录",
                   help="Chrome 持久化 profile 目录，默认程序目录 browser-profile")
    p.add_argument("--browser-account-binding", metavar="SHA256",
                   help="单站采集使用的凭据绑定摘要，配合独立的 --browser-profile 使用")
    p.add_argument("--checkin-directory", metavar="目录", help="读取 agentrouter-checkin 的站点配方")
    p.add_argument("--browser-site", action="append", default=[], metavar="HOST",
                   help="只抓这些主机；不给则抓 browser_sites.json 里全部站点")

    p.add_argument("--no-site-inventory", action="store_true",
                   help="本次不使用网站核对清单，只按检测、站点声明和公开目录计算模型")
    p.add_argument("--no-site-docs", action="store_true",
                   help="写出配置后不更新 docs 下的站点分类文档。默认只有配置写在程序目录里、"
                        "且程序目录里有 docs 文件夹时才更新")
    p.add_argument("--no-fix-base-urls", action="store_true",
                   help=(
                       "不修正既有条目写错的 base-url。默认会把已实测确认写错的"
                       "地址改对（例如某站 gemini 协议挂在 /gemini 子路径下，"
                       "裸域名会 404 且内置冷却 12 小时）。"
                   ))
    p.add_argument("--no-fix-comments", action="store_true",
                   help=(
                       "不给过时注释补勘误。默认会在「调度按数组顺序轮转」那条"
                       "与源码不符的注释后追加勘误说明，不删改原文。"
                   ))
    p.add_argument("--allow-same-key-multi-host", action="store_true",
                   help=(
                       "允许同一段内同一把 api-key 指向多个不同上游主机。"
                       "默认关闭：同段同 Key 不追加到其他主机，同站的不同租户路径仍独立。"
                   ))
    p.add_argument("--force", action="store_true",
                   help="即使自检发现问题也写出文件（不建议）")
    p.add_argument("--target", choices=(TARGET_NATIVE, TARGET_OFFICIAL), default=TARGET_NATIVE,
                   help=(
                       "生成目标。native（默认）：配套本机 fork 运行文件，按 runtime/capabilities.json "
                       "启用 native-* 并导出运行文件；official：给服务器上的官方 CLIProxyAPI 镜像用，"
                       "不读取能力描述、不写任何 fork 专有字段，默认输出 out/config.official.yaml"
                   ))
    p.add_argument("--no-session-affinity", dest="session_affinity", action="store_false",
                   default=True,
                   help="仅 --target official：关闭会话粘性（默认开启）。关闭后同一会话可能换凭证，"
                        "Codex 的加密推理会因跨账号而报 thinking_signature_invalid")
    p.add_argument("--session-affinity", dest="session_affinity", action="store_true", default=True,
                   help="仅 --target official：显式开启会话粘性（已是默认，保留给旧脚本与旧文档的写法）")
    p.add_argument("--session-affinity-ttl", type=affinity_ttl_arg, default=None, metavar="DURATION",
                   help="仅 --target official：会话粘性有效期，如 30m、1h、2h（官方 Go duration 写法）。"
                        "不填时：缺失、旧默认 1h 或写法无效写 24h，其他自定义值保留；填写后覆盖已有值")
    p.add_argument("--cooldown-seconds", type=int, default=300, metavar="N",
                   help="仅 --target official：凭证冷却下限（秒），现有值更小会被抬到该值；0 表示不改")
    p.add_argument("--keep-debug", action="store_true",
                   help="仅 --target official：保留配置里原有的 debug 值（默认写 debug: false）")
    p.add_argument("--no-save-cooldown-status", dest="save_cooldown_status", action="store_false",
                   default=True,
                   help=(
                       "仅 --target official：写 save-cooldown-status: false，重启即清空全部冷却。"
                       "默认写 true：冷却状态落盘，重启（含镜像自动更新）后沿用未过期的冷却，"
                       "不会一启动就把已知坏凭证重新撞一遍；凭证的 key、地址、代理或请求头改过后"
                       "旧冷却自动作废"
                   ))
    p.add_argument("--no-runtime-policy", action="store_true",
                   help=(
                       "仅 --target official：不执行运行时策略（首字前心跳、会话粘性、"
                       "冷却状态持久化、debug），全局运行参数一律原样保留"
                   ))
    _client_compatibility_module().add_arguments(p)
    return p


def program_dir() -> str:
    """
    本程序自身所在目录，打包与脚本两种模式都要正确。

    打包（PyInstaller onefile）时用 sys.executable 而不是 sys.argv[0]：
      - 不能用 __file__ 或 sys._MEIPASS：onefile 会把代码解到
        %TEMP%\\_MEIxxxxx\\，退出时删掉，往那里写缓存等于白写。
      - 也不能用 sys.argv[0]：若 exe 放进 PATH 后以裸名调用（`cpa-injector`），
        cmd 传进来的 argv[0] 就是裸名 "cpa-injector.exe"，abspath 会按当前
        工作目录解析，缓存就写到了碰巧所在的目录。sys.executable 始终是
        exe 的真实完整路径。
    """
    if getattr(sys, "frozen", False):
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        # A portable dist build is often launched from dist\ while the data
        # lives one level up in the project. Use the parent only when it
        # actually contains the source config.
        parent = os.path.dirname(exe_dir)
        if not os.path.isfile(os.path.join(exe_dir, "config.yaml")) and os.path.isfile(
                os.path.join(parent, "config.yaml")):
            return parent
        return exe_dir
    return os.path.dirname(os.path.abspath(__file__))


def default_cache_path() -> str:
    return os.path.join(program_dir(), "models-cache.json")


def _sibling_module(name: str):
    """载入与主程序放在一起的可选模块（源码、隔离运行与打包后都能找到）；没有就返回 None。"""
    if name in sys.modules:
        return sys.modules[name]
    # ``python -I`` deliberately removes the script directory from ``sys.path``.
    # Sibling modules loaded below may still use ordinary imports for their own
    # siblings (for example ``site_inventory`` imports ``probe``), so make the
    # trusted program directory importable before attempting either load path.
    sibling_dir = os.path.normcase(os.path.abspath(program_dir()))
    if not any(os.path.normcase(os.path.abspath(item or os.curdir)) == sibling_dir
               for item in sys.path):
        sys.path.insert(0, sibling_dir)
    try:
        return __import__(name)
    except ImportError:
        import importlib.util  # noqa: PLC0415
        path = os.path.join(program_dir(), name + ".py")
        spec = importlib.util.spec_from_file_location(name, path) if os.path.isfile(path) else None
        if spec is None or spec.loader is None:
            return None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except Exception:  # noqa: BLE001 - 可选模块坏了不能拖垮配置生成
            sys.modules.pop(name, None)
            return None
        return module


def _site_inventory_module():
    return _sibling_module("site_inventory")


def _site_docs_module():
    return _sibling_module("site_docs")


def site_inventory_path(args) -> str | None:
    """本次运行使用的网站核对清单路径；带 --no-site-inventory 时为 None。"""
    if getattr(args, "no_site_inventory", False):
        return None
    explicit = getattr(args, "site_inventory", None)
    return os.path.abspath(explicit) if explicit else os.path.join(program_dir(), SITE_INVENTORY_FILE_NAME)


def _configured_inventory_origins(accounts, lines):
    module = _site_inventory_module()
    urls = [a.raw_base_url for a in accounts]
    for section in set(FLAT_KEY_SECTIONS).intersection(name for name, _ in find_sections(lines)):
        urls.extend(entry.base_url for entry in parse_entries(lines, section))
    urls.extend(site.base_url for site in parse_openai_sites(lines))
    return module.origin_index(urls)


def _browser_sessions(recipe, sites_path, args=None, *, selected_binding=None, selected_profile=None):
    explicit = selected_binding or getattr(args, "browser_account_binding", None)
    profile = selected_profile or getattr(args, "browser_profile", None)
    if explicit:
        sessions = [{"binding": explicit, "profile": profile}]
    else:
        sessions = recipe.get("account_sessions", [])
    if not isinstance(sessions, list):
        raise ValueError("account_sessions 必须为列表")
    result = []
    for session in sessions:
        if not isinstance(session, dict) or not re.fullmatch(r"[0-9a-f]{64}", str(session.get("binding", ""))):
            raise ValueError("凭据绑定摘要无效")
        folder = session.get("profile")
        if not isinstance(folder, str) or not folder.strip():
            raise ValueError("凭据绑定需要独立的浏览器资料目录")
        result.append({"account_binding": session["binding"],
                       "profile": Path(sites_path).parent / folder if not explicit else Path(folder)})
    if result and getattr(args, "browser_current", False):
        return result[:1]
    if result:
        import checkin_bridge
        by_binding = {entry["account_binding"]: entry for entry in result}
        binding = checkin_bridge.select_web_representative(
            Path(sites_path).parent, str(recipe.get("page") or ""), "browser_profile", list(by_binding), account=explicit)
        return [by_binding[binding]]
    return result or [{"profile": profile}]


def _browser_network_allowed(origin, args):
    pm = _load_probe_module()
    if (getattr(args, "offline", False) or getattr(args, "dry_run", False)
            or PROBE_DENY_PROBLEM or pm is None):
        return False
    if pm.website_history_only(origin):
        return False
    allowed, _why = pm.probe_allowed(origin, PROBE_DENY_EXTRA)
    if allowed:
        return True
    # The three permanent probe-deny sites are the exception: they may be
    # inspected through an explicitly requested browser login (web page only).
    if getattr(args, "browser_login", False):
        host = pm.normalize_host(origin)
        return any(host == denied or host.endswith("." + denied) for denied in pm.PROBE_DENY)
    return False


def _recent_website_inventory(host: str, inventory_path: str | None, *, max_age_days: int = 1,
                              authenticated_only: bool = False) -> bool:
    """True when a complete website listing for host was read within one day."""
    if not inventory_path or not os.path.isfile(inventory_path):
        return False
    try:
        with open(inventory_path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return False
    body = (data.get(host) or {}).get("site") or {}
    now = _dt.datetime.now(_dt.timezone.utc)
    keys = ("authenticated_listing",) if authenticated_only else ("authenticated_listing", "public_listing")
    for key in keys:
        record = body.get(key)
        if (not isinstance(record, dict) or record.get("complete") is not True
                or (authenticated_only and record.get("login_verified") is not True)
                or _is_operator_model_listing(record, key)):
            continue
        if not str(record.get("source") or "").strip():
            continue
        raw = str(record.get("fetched_at") or "").strip()
        try:
            stamp = _dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            continue
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=_dt.timezone.utc)
        if now - stamp.astimezone(_dt.timezone.utc) <= _dt.timedelta(days=max_age_days):
            return True
    return False


def _classify_site_platforms(args, origins, sites, policy) -> None:
    SITE_PLATFORM_CLASSIFICATIONS.clear()
    if getattr(args, "offline", False) or getattr(args, "dry_run", False):
        return
    if not (getattr(args, "probe_all", False) or getattr(args, "browser_inventory", False)
            or getattr(args, "probe_catalog_only", False)):
        return
    try:
        import checkin_bridge
        reference_directory = checkin_bridge.catalog_root(getattr(args, "checkin_directory", None))
        reference_sites = checkin_bridge.reference_sites(reference_directory)
    except (ImportError, OSError, ValueError):
        reference_sites = {}

    origins_by_host = {}
    for host, raw_origins in (origins or {}).items():
        normalized_host = policy.normalize_host(host)
        values = (raw_origins,) if isinstance(raw_origins, str) else raw_origins
        origins_by_host.setdefault(normalized_host, set()).update(str(value) for value in values if value)
    for host, recipe in sites.items():
        normalized_host = policy.normalize_host(host)
        origin = policy.collection_origin(normalized_host, origins_by_host, recipe)
        if origin:
            origins_by_host.setdefault(normalized_host, set()).add(origin)
    selected = {policy.normalize_host(policy.site_origin(value)) for value in
                (getattr(args, "browser_site", None) or ())}
    batch = getattr(args, "probe_all", False) or getattr(args, "probe_catalog_only", False)
    api_hosts = {policy.normalize_host(key) for key in (origins or {})}
    pm = _load_probe_module()
    if pm is None or PROBE_DENY_PROBLEM:
        return
    site_origins = origins_by_host.items()

    for host, raw_origins in sorted(site_origins, key=lambda item: str(item[0]).casefold()):
        normalized_host = policy.normalize_host(host)
        if selected and normalized_host not in selected and not (batch and normalized_host in api_hosts):
            continue
        configured_recipe = sites.get(normalized_host, {})
        if not batch and configured_recipe.get("model_source") == "probe_only" and not configured_recipe.get("page"):
            continue
        login_host = policy.normalize_host(configured_recipe.get("login_host") or normalized_host)
        recipe = dict(reference_sites.get(login_host, {}))
        recipe.update(configured_recipe)
        origins_for_host = (raw_origins,) if isinstance(raw_origins, str) else raw_origins
        for origin in sorted({str(value) for value in origins_for_host if value}):
            if (not pm.probe_allowed(normalized_host, PROBE_DENY_EXTRA)[0]
                    or not pm.probe_allowed(origin, PROBE_DENY_EXTRA)[0]):
                continue
            result = policy.classify_site_platform(
                origin, recipe, explicit_platform=configured_recipe.get("platform_type", ""),
                enabled=True, allow_network=True, deny_hosts=PROBE_DENY_EXTRA,
            )
            website_catalog = result.get("website_catalog")
            if result.get("platform") == "donehub":
                if website_catalog is None:
                    website_catalog = policy.inspect_donehub_catalog(
                        origin, enabled=True, allow_network=True, deny_hosts=PROBE_DENY_EXTRA,
                    )
                website_catalog["fetched_at"] = _dt.datetime.now().astimezone().isoformat(timespec="seconds")
                inventory_path = site_inventory_path(args)
                if inventory_path:
                    policy.record_donehub_catalog(inventory_path, normalized_host, website_catalog)
                if website_catalog.get("complete") is True:
                    log(f"[DoneHub目录] {normalized_host}: 匿名读取 {website_catalog.get('model_count', 0)} 个网站模型")
                else:
                    log(f"[DoneHub目录] {normalized_host}: 未取得完整目录（{website_catalog.get('reason', 'unknown')}，HTTP {website_catalog.get('http_status') or '无响应'}）")
            row = {
                "host": normalized_host,
                "origin": result.get("origin", origin),
                "page": configured_recipe.get("page", ""),
                "login_method": recipe.get("login_method", ""),
                "website_catalog": website_catalog,
                **result,
            }
            SITE_PLATFORM_CLASSIFICATIONS[normalized_host + "|" + str(origin)] = row
            log(f"[平台判型] {normalized_host}: {row['group']}/{row['platform']} "
                f"({row.get('status', 'unknown')}，{row.get('reason', 'classification result')})")


def _is_sub2api_site(recipe: dict[str, Any], classification: dict[str, Any]) -> bool:
    """Honor a configured Sub2API exception or a confirmed live fingerprint."""
    configured = str(recipe.get("platform_type") or "").strip().casefold()
    detected = (str(classification.get("platform") or "").strip().casefold() == "sub2api"
                and str(classification.get("status") or "").strip().casefold() == "confirmed")
    return configured == "sub2api" or detected


def _refresh_browser_inventory(args, origins=None) -> None:
    """Classify eligible endpoints before collecting their model pages."""
    global SITE_MODEL_SOURCE_RECIPES
    BROWSER_INVENTORY_FAILURES.clear()
    BROWSER_INVENTORY_STATUS.clear()
    BROWSER_INVENTORY_REQUIRED_HOSTS.clear()
    BROWSER_INVENTORY_OPERATOR_FALLBACK_HOSTS.clear()
    SITE_PLATFORM_CLASSIFICATIONS.clear()
    origins = origins or {}
    browser_enabled = bool(getattr(args, "browser_inventory", False))
    if not (browser_enabled or getattr(args, "probe_all", False)
            or getattr(args, "probe_catalog_only", False)):
        return
    sites_path = getattr(args, "browser_sites", None) or os.path.join(program_dir(), "browser_sites.json")
    policy = _site_inventory_module()
    if policy is None:
        return
    browser = _sibling_module("browser_inventory")
    try:
        if browser is not None and os.path.isfile(sites_path):
            sites = browser._load_sites(Path(sites_path))
        else:
            sites = _load_site_model_source_recipes(sites_path)
    except (OSError, ValueError) as exc:
        warn(f"浏览器配方读取失败：{type(exc).__name__}")
        sites = {}
    SITE_MODEL_SOURCE_RECIPES = sites
    # Offline and preview runs still load the local recipes so subsequent model
    # selection sees the same declarations, but they must remain independent of
    # the optional probe transport and its import-time policy state.
    if getattr(args, "offline", False) or getattr(args, "dry_run", False):
        return
    pm = _load_probe_module()
    if pm is None:
        return
    _classify_site_platforms(args, origins, sites, policy)
    # Only the standalone catalog command is exclusive.  Normal generation may
    # explicitly combine --browser-inventory/--browser-login with batch
    # probing; the web layer runs before /v1/models.
    if getattr(args, "probe_catalog_only", False) or not browser_enabled:
        return
    inventory_path = site_inventory_path(args)
    if inventory_path is None or getattr(args, "offline", False) or getattr(args, "dry_run", False):
        log("[浏览器] 本次未启用在线清单写入。")
        return
    if browser is None:
        warn("找不到 browser_inventory.py，本次没有执行浏览器抓取。")
        return
    current_only = bool(getattr(args, "browser_current", False))
    require_login = bool(getattr(args, "browser_login", False)) and not current_only
    default_targets = dict.fromkeys([*(origins or {}), *sites])
    targets = getattr(args, "browser_site", None) or [
        host for host in default_targets if require_login or not sites.get(host, {}).get("interactive_only")
    ]
    # Do not open a second login for a recipe that only names the web destination.
    if require_login and not getattr(args, "browser_site", None):
        aliases = set()
        for owner in targets:
            cfg = sites.get(owner, {})
            alias = policy.normalize_host(cfg.get("login_host") or "")
            dest = sites.get(alias, {})
            if (alias and alias != owner and alias not in origins
                    and dest.get("interactive_only") is True
                    and cfg.get("login_required") is True
                    and cfg.get("page") and cfg["page"] == dest.get("page")
                    and cfg.get("login_method") == dest.get("login_method")
                    and policy.model_page_host_allowed(owner, cfg["page"], cfg)):
                aliases.add(alias)
        targets = [host for host in targets if host not in aliases]
    for target in targets:
        host = policy.normalize_host(policy.site_origin(target))
        cfg = sites.get(host, {})
        if pm.website_history_only(host, cfg.get("login_host"), cfg.get("page"), cfg.get("login_url")):
            BROWSER_INVENTORY_STATUS[host] = {"status": "skipped", "reason": "history_only",
                                              "login_required": False, "login_verified": False}
            log(f"[仅保留历史] {host}: 不访问网页、登录入口或模型接口。")
            continue
        if (not cfg.get("page") and any(host == h or host.endswith("." + h) for h in pm.PROBE_DENY)):
            BROWSER_INVENTORY_STATUS[host] = {"status": "skipped", "reason": "permanent_deny_no_web_recipe",
                                              "login_required": False, "login_verified": False}
            log(f"[禁探] {host}: 未配置网页入口，不请求本站，不计作已登录。")
            continue
        classification = next((item for key, item in SITE_PLATFORM_CLASSIFICATIONS.items()
                               if key.startswith(host + "|")), {})
        if not _is_sub2api_site(cfg, classification) and not policy.linuxdo_screenshot_only(cfg):
            BROWSER_INVENTORY_REQUIRED_HOSTS.add(host)
    attempted_hosts = set()
    for target in targets:
        host = policy.normalize_host(policy.site_origin(target))
        cfg = sites.get(host, {})
        if BROWSER_INVENTORY_STATUS.get(host, {}).get("reason") in {"history_only", "permanent_deny_no_web_recipe"}:
            continue
        if policy.linuxdo_screenshot_only(cfg):
            from operator_listing import read_dedicated_screenshots
            listings, errors = read_dedicated_screenshots(host, SECTION_KIND) if require_login else ({}, {})
            if listings:
                BROWSER_INVENTORY_OPERATOR_FALLBACK_HOSTS.add(host)
            BROWSER_INVENTORY_STATUS[host] = {
                "status": "operator_screenshot" if listings else "skipped",
                "reason": "linuxdo_screenshot_only" if listings else "linuxdo_screenshot_missing",
                "login_required": False, "login_verified": False,
                "operator_fallback_sections": sorted(listings),
                "operator_fallback_models": {k: v["models"] for k, v in listings.items()},
                "operator_fallback_evidence": {k: {"source_kind": "operator_screenshot",
                    "status": "local_screenshot_ocr_or_sidecar", "model_count": len(v["models"]),
                    "files": v["files"]} for k, v in listings.items()},
                "operator_missing_sections": [k for k in SECTION_KIND if k not in listings],
                "operator_errors": sorted(errors),
            }
            log(f"[LinuxDo] {host}: 免网页登录，{len(listings)} 个类型有专用截图；缺图按缺证记录。")
            continue
        origin = (policy.site_origin(cfg.get("page"))
                  if cfg.get("page") and policy.model_page_host_allowed(host, cfg.get("page"), cfg)
                  else policy.collection_origin(target, origins, cfg))
        if not origin or not _browser_network_allowed(origin, args):
            reason = "network_or_scope_not_allowed"
            if host in BROWSER_INVENTORY_REQUIRED_HOSTS:
                log(f"[浏览器] {host}: 必采站点未执行，站点范围或联网权限不满足。")
                BROWSER_INVENTORY_FAILURES[host] = reason
                BROWSER_INVENTORY_STATUS[host] = {"status": "failed", "reason": reason,
                                                  "login_required": True}
            else:
                log(f"[浏览器] {host}: 跳过，站点范围或联网权限不满足。")
                BROWSER_INVENTORY_STATUS[host] = {"status": "skipped", "reason": reason}
            continue
        classification = SITE_PLATFORM_CLASSIFICATIONS.get(host + "|" + str(origin), {})
        if not classification:
            classification = next((item for key, item in SITE_PLATFORM_CLASSIFICATIONS.items()
                                   if key.startswith(host + "|")), {})
        if _is_sub2api_site(cfg, classification):
            log(f"[平台判型] {host}: Sub2API，仅执行 API 模型检测，跳过网页登录目录。")
            BROWSER_INVENTORY_STATUS[host] = {"status": "skipped", "reason": "sub2api_api_only"}
            continue
        site_login_allowed = require_login and host in BROWSER_INVENTORY_REQUIRED_HOSTS
        # A requested representative-account run must prove authenticated site
        # access for every non-exempt host, including recipes marked public.
        site_login_required = site_login_allowed
        if policy.probe_only(origin, sites_path, allow_network=True, deny_hosts=PROBE_DENY_EXTRA,
                             for_website_login=bool(cfg.get("page"))):
            reason = "probe_only_policy"
            if host in BROWSER_INVENTORY_REQUIRED_HOSTS:
                log(f"[浏览器] {host}: 站点矩阵要求网页采集，但 probe-only 策略阻止了目录读取。")
                BROWSER_INVENTORY_FAILURES[host] = reason
                BROWSER_INVENTORY_STATUS[host] = {"status": "failed", "reason": reason,
                                                  "login_required": True}
            else:
                log(f"[探活] {host}: 跳过网页清单，按 Sub2API/探活策略处理。")
                BROWSER_INVENTORY_STATUS[host] = {"status": "skipped", "reason": reason}
            continue
        if not cfg.get("page") or policy.site_origin(cfg["page"]) != origin:
            reason = "missing_same_origin_catalog_recipe"
            if host in BROWSER_INVENTORY_REQUIRED_HOSTS:
                log(f"[浏览器] {host}: 必采站点缺少同源模型目录配方，采集验收失败。")
                BROWSER_INVENTORY_FAILURES[host] = reason
                BROWSER_INVENTORY_STATUS[host] = {"status": "failed", "reason": reason,
                                                  "login_required": True}
            else:
                log(f"[浏览器] {host}: 缺少同源模型页配方，继续按其他模型来源生成。")
                BROWSER_INVENTORY_STATUS[host] = {"status": "skipped", "reason": reason}
            continue
        if (not getattr(args, "refresh_site_inventory", False)
                and _recent_website_inventory(host, inventory_path, authenticated_only=site_login_required)):
            log(f"[浏览器] {host}: 1 天内已有完整网页清单，跳过目录刷新。")
            BROWSER_INVENTORY_STATUS[host] = {"status": "skipped", "reason": "recent_complete_inventory_reused"}
            continue
        if host in attempted_hosts:
            continue
        attempted_hosts.add(host)
        site_evidence = {}
        try:
            if site_login_required and host == "anyrouter.top" and not (cfg.get("account_sessions")
                    or getattr(args, "browser_account_binding", None)):
                models = browser.collect_saved_password_site(
                    host, sites_path, inventory_path,
                    reference_directory=getattr(args, "checkin_directory", None), log=log,
                    require_authenticated=True, evidence=site_evidence)
                log(f"[浏览器] {host}: 保存密码登录后读取 {len(models)} 个网页型号")
                BROWSER_INVENTORY_STATUS[host] = {"status": "captured", "model_count": len(models),
                                                  "login_required": True, "source_kind": "website_session"}
                continue
            session = (_browser_sessions(cfg, sites_path, args)[0] if site_login_allowed
                       else {"profile": None, "account_binding": None})
            models = browser.collect_logged_in_site(
                host, sites_path, inventory_path, current_only=current_only,
                allow_login=site_login_allowed, require_authenticated=site_login_required,
                native_incognito=site_login_allowed and os.name == "nt" and not session.get("account_binding"),
                headless=not getattr(args, "browser_headful", False),
                reference_directory=getattr(args, "checkin_directory", None), login_log=log,
                evidence=site_evidence, **session)
            phase = "网页目录核验" if site_login_required else "公开目录或登录门禁检查"
            if current_only:
                phase = "当前窗口"
            log(f"[浏览器] {host}: {phase}读取 {len(models)} 个网页型号")
            BROWSER_INVENTORY_STATUS[host] = {"status": "captured", "model_count": len(models),
                                              "login_required": site_login_required,
                                              "source_kind": site_evidence.get("source_kind"),
                                              "login_verified": site_evidence.get("login_verified") is True,
                                              "complete": site_evidence.get("complete") is True}
        except Exception as exc:
            reason = browser.inventory_failure_reason(exc, site_evidence)
            diagnostics = browser.component_diagnostics(site_evidence)
            human_verification = browser._human_verification_error(exc)
            linuxdo_listing = (str(cfg.get("platform_type") or "").casefold() == "linuxdo"
                               and str(cfg.get("login_method") or "").casefold() == "linuxdo"
                               and (cfg.get("model_source") == "operator_listing"
                                    or cfg.get("allow_operator_listing") is True))
            fallback_models = {}
            fallback_evidence = {}
            fallback_available = bool(linuxdo_listing and site_login_required and not human_verification)
            if fallback_available:
                BROWSER_INVENTORY_OPERATOR_FALLBACK_HOSTS.add(host)
                for section in SECTION_KIND:
                    models = _operator_fallback_models_for_section(host, section)
                    if models:
                        fallback_models[section] = models
                        fallback_evidence[section] = _operator_fallback_evidence_for_section(host, section, models)
                fallback_available = bool(fallback_models)
                if not fallback_available:
                    BROWSER_INVENTORY_OPERATOR_FALLBACK_HOSTS.discard(host)
                else:
                    log(f"[浏览器] {host}: 本轮网页采集失败，{len(fallback_models)} 个类型有 A′ 证据，按矩阵与在线 B 取并集。")
            elif human_verification:
                log(f"[浏览器] {host}: 检测到人机验证，按确认门暂停本站，不执行自动勾选或截图回退。")
            warn(f"{host}: 浏览器抓取失败（{reason}），本次不记为成功登录回执；历史 H、在线 B 等仍按矩阵处理。")
            BROWSER_INVENTORY_FAILURES[host] = reason
            BROWSER_INVENTORY_STATUS[host] = {"status": "failed", "reason": reason,
                                              "login_required": site_login_required,
                                              "human_verification_paused": human_verification,
                                              **({"component_diagnostics": diagnostics} if diagnostics else {}),
                                              "operator_fallback_available": fallback_available,
                                              "operator_fallback_complete": fallback_available,
                                              "operator_fallback_sections": sorted(fallback_models),
                                              "operator_fallback_models": fallback_models,
                                              "operator_fallback_evidence": fallback_evidence}
    if BROWSER_INVENTORY_FAILURES:
        details = "；".join(f"{host}: {reason}" for host, reason in sorted(BROWSER_INVENTORY_FAILURES.items()))
        warn(f"代表账号网页采集有 {len(BROWSER_INVENTORY_FAILURES)} 个站点未完成；失败回执不算本轮成功，历史 H、在线 B 等仍按矩阵作为独立证据处理。{details}")
    elif getattr(args, "browser_login", False) and getattr(args, "refresh_site_inventory", False):
        log("[网页验收] 通过：本轮请求的代表账号网页登录与网页目录刷新均已完成。")


def _load_site_inventory(args) -> None:
    """载入网站核对清单；带 --refresh-site-inventory 时先按清单里登记的配方重新读公开模型页。

    清单读不了（不是合法 JSON、结构不对）就停止：把它当成「没有清单」继续，被清单收窄掉的
    旧型号会不声不响地回到配置里。要明确不用它，加 --no-site-inventory。
    刷新只读清单里登记了读取配方的公开网页，不带任何密钥；禁探名单里的站一律不读，
    名单读不出来、离线、预演时整次不刷新。
    """
    global SITE_MODEL_INVENTORY, SITE_MODEL_SOURCE_RECIPES
    SITE_MODEL_INVENTORY = {}
    sites_path = getattr(args, "browser_sites", None) or os.path.join(program_dir(), "browser_sites.json")
    SITE_MODEL_SOURCE_RECIPES = _load_site_model_source_recipes(sites_path)
    SITE_INVENTORY_USED.clear()
    refresh = bool(getattr(args, "refresh_site_inventory", False))
    path = site_inventory_path(args)
    if path is None:
        if refresh:
            warn("--no-site-inventory 与 --refresh-site-inventory 同时给出：本次不使用、也不刷新网站核对清单。")
        return
    explicit = bool(getattr(args, "site_inventory", None))
    if not os.path.isfile(path):
        if explicit:
            raise InjectorError(f"--site-inventory 指定的文件不存在：{path}。未写出文件。")
        if refresh:
            warn(f"没有找到网站核对清单（{path}），没有可刷新的内容。")
        return
    module = _site_inventory_module()
    if module is None:
        raise InjectorError(
            "找到了网站核对清单，但程序目录里缺少 site_inventory.py，无法读取它。"
            "请恢复完整程序；要明确不用这份清单，加 --no-site-inventory。未写出文件。")
    if refresh:
        blocked = ""
        if getattr(args, "offline", False) or getattr(args, "dry_run", False):
            blocked = "离线模式" if getattr(args, "offline", False) else "预演模式（--dry-run）"
            blocked += "下不发任何请求、也不改清单文件"
        elif _catalog_probe_mode_requested(args):
            blocked = "独立目录检查和网站清单刷新须分开执行"
        elif PROBE_DENY_PROBLEM:
            blocked = f"自定义禁探名单读不出来（{PROBE_DENY_PROBLEM}），名单不确定时不向任何站点发请求"
        else:
            pm = _load_probe_module()
            if pm is None:
                blocked = "找不到 probe.py，无法按禁探名单把关"
            elif any(not pm.normalize_host(item) for item in PROBE_DENY_EXTRA):
                blocked = "自定义禁探名单里有认不出来的条目，无法确认它要禁的是哪个站"
        if blocked:
            warn(f"{blocked}：本次没有刷新网站核对清单，沿用文件里现有的内容。")
        else:
            deny_extra = sorted(PROBE_DENY_EXTRA)
            try:
                notes = module.refresh(path, allowed=lambda target: pm.probe_allowed(target, deny_extra))
            except (module.InventoryError, OSError) as exc:
                raise InjectorError(f"刷新网站核对清单失败：{exc}。未写出文件。") from None
            for note in notes:
                log("[网站清单] " + note)
    try:
        inventory, problems = module.load(
            path, site_recipes=SITE_MODEL_SOURCE_RECIPES)
    except module.InventoryError as exc:
        raise InjectorError(f"{exc}。请修好这个文件，或加 --no-site-inventory 明确不用它。未写出文件。") from None
    for problem in problems:
        warn("网站核对清单：" + problem)
    for host in sorted(BROWSER_INVENTORY_FAILURES):
        if host in inventory:
            warn(f"{host}: 本次登录未完成，保留最近一次完整网页清单作为 H 历史证据。")
        else:
            warn(f"{host}: 本次登录未完成且没有 H 网页清单，按在线检测或占位符处理。")
    known = set(TYPE_TO_SECTION.values())
    for host, body in inventory.items():
        for name in body:
            if name != module.SITE_KEY and name not in known:
                warn(f"网站核对清单：{host} 下面的 {name} 不是配置段的名字，这一段不会生效"
                     f"（可以写的段名：{'、'.join(sorted(known))}）")
    SITE_MODEL_INVENTORY = inventory
    usable = [(host, name) for host, body in inventory.items() for name in body
              if name in known and module.section(inventory, host, name) is not None]
    if usable:
        log(f"[网站清单] {path}：{len({host for host, _name in usable})} 个站点、{len(usable)} 段登记了"
            "核对过的型号（只在该站模型被更新、且本次没有成功检测时使用）")


def _reopened_between(before: dict | None, after: dict | None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """输入配置里关着、最终产物里开着的条目，按段和站点计数：(weight<=0 的, disabled: true 的)。

    比的是两份解析后的配置，不看计划：未选中站点的 weight: 0 是在参数校正里改回 1 的，
    只看计划会漏。条目按「段 + 站点 + 密钥（或站点名）」对应；结果里没有密钥。
    """
    def closed_weight(entry: dict) -> bool:
        weight = entry.get("weight")
        return isinstance(weight, int) and not isinstance(weight, bool) and weight <= 0

    def index(document: dict | None) -> dict[tuple[str, str, str], list[dict]]:
        # 同一把密钥在同一个站可以有不止一条（地址路径不同，或重复写了两遍）：每条都要数到，
        # 所以同一个键下面按出现顺序放一串，前后两份逐个对应。
        found: dict[tuple[str, str, str], list[dict]] = {}
        for section in dict.fromkeys(TYPE_TO_SECTION.values()):
            for entry in (document or {}).get(section) or []:
                if not isinstance(entry, dict):
                    continue
                host = host_of(str(entry["base-url"])) if entry.get("base-url") else ""
                found.setdefault((section, host, str(entry.get("api-key") or entry.get("name") or "")), []).append(entry)
        return found

    later = index(after)
    by_weight: dict[tuple[str, str], int] = {}
    by_switch: dict[tuple[str, str], int] = {}
    for key, entries in index(before).items():
        site = (key[0], key[1] or "（没有 base-url）")
        now_all = later.get(key) or []
        # 条数对得上就逐个对应；对不上（条目被合并或拆开）时，按「关着的少了几条」算。
        if len(now_all) == len(entries):
            pairs = list(zip(entries, now_all))
            reopened_weight = sum(1 for entry, now in pairs if closed_weight(entry) and not closed_weight(now))
            reopened_switch = sum(1 for entry, now in pairs
                                  if entry.get("disabled") is True and now.get("disabled") is not True)
        elif now_all:
            reopened_weight = max(0, sum(map(closed_weight, entries)) - sum(map(closed_weight, now_all)))
            reopened_switch = max(0, sum(1 for entry in entries if entry.get("disabled") is True)
                                  - sum(1 for now in now_all if now.get("disabled") is True))
        else:
            continue
        if reopened_weight:
            by_weight[site] = by_weight.get(site, 0) + reopened_weight
        if reopened_switch:
            by_switch[site] = by_switch.get(site, 0) + reopened_switch

    def rows(counts: dict[tuple[str, str], int]) -> list[dict[str, Any]]:
        return [{"section": section, "host": host, "entries": count}
                for (section, host), count in sorted(counts.items())]

    return rows(by_weight), rows(by_switch)


def _credential_activity(document: dict, *, require_models: bool):
    def suppressed(entry: dict) -> bool:
        weight = entry.get("weight")
        return (entry.get("disabled") is True
                or isinstance(weight, int) and not isinstance(weight, bool) and weight <= 0
                or any(isinstance(value, str) and value.strip() == "*"
                       for value in (entry.get("excluded-models") or ())))

    result: dict[tuple[str, str, str], bool] = {}
    for section in dict.fromkeys(TYPE_TO_SECTION.values()):
        for entry in document.get(section) or ():
            if not isinstance(entry, dict):
                continue
            base = entry.get("base-url")
            try:
                address = normalize_base_url(base, section) if base else ""
            except InjectorError:
                continue
            models = entry.get("models") or ()
            names = [item.get("name") if isinstance(item, dict) else item for item in models]
            selectable = any(isinstance(name, str) and name.strip() and not is_disabled_placeholder(name)
                             for name in names)
            entry_active = not suppressed(entry) and (selectable or (not require_models and not names))
            for credential in entry.get("api-key-entries", (entry,)) or ():
                if not isinstance(credential, dict):
                    continue
                key = credential.get("api-key")
                if isinstance(key, str) and key:
                    scope = (section, address, key)
                    result[scope] = result.get(scope, False) or (entry_active and not suppressed(credential))
    return result

def _declared_outcomes(before, after):
    """Report only exact declared entries. Do not infer the cause from a final wildcard."""
    active = _credential_activity(after, require_models=True)
    counts = [{}, {}, {}]
    for section in dict.fromkeys(TYPE_TO_SECTION.values()):
        for row in before.get(section) or ():
            if not isinstance(row, dict) or '*' not in (row.get('excluded-models') or []) or not row.get('base-url'):
                continue
            host = host_of(row['base-url'])
            spec = site_section(host, section)
            if spec is None:
                continue
            key = row.get('api-key', '')
            excluded = spec.key_props.get(key, {}).get('excluded-models', spec.props.get('excluded-models'))
            if excluded is None:
                continue
            base = normalize_base_url(row['base-url'], section)
            opened = any(active.get((section, base, item.get('api-key'))) for item in
                         row.get('api-key-entries', (row,)) or () if isinstance(item, dict))
            bucket = counts[1 if opened else 0 if '*' in excluded else 2]
            bucket[section, host] = bucket.get((section, host), 0) + 1
    return tuple([{'section': sec, 'host': host, 'entries': number}
                  for (sec, host), number in sorted(items.items())] for items in counts)


def _effective_reopened_between(before: dict, after: dict) -> list[dict[str, Any]]:
    """Count configured credentials that went from suppressed to routable."""
    old = _credential_activity(before, require_models=False)
    reopened: dict[tuple[str, str], int] = {}
    for scope, active in _credential_activity(after, require_models=True).items():
        if active and old.get(scope) is False:
            section, address, _ = scope
            site = (section, host_of(address) if address else "（没有 base-url）")
            reopened[site] = reopened.get(site, 0) + 1
    return [{"section": section, "host": host, "entries": count}
            for (section, host), count in sorted(reopened.items())]


def _inactive_upstreams(document: dict | None) -> dict[str, Any]:
    """Sanitized count of credentials the current routing policy will not select."""
    strategy = str(((document or {}).get("routing") or {}).get("strategy") or "round-robin")
    sections = ("claude-api-key", "codex-api-key", "gemini-api-key",
                "openai-compatibility", "xai-api-key", "interactions-api-key")
    rows: list[dict[str, Any]] = []

    def add(section: str, index: int, entry: dict) -> None:
        weight = entry.get("weight")
        if weight is None:
            weight = 1
        reasons = []
        if entry.get("disabled") is True:
            reasons.append("disabled")
        if strategy == "weighted-round-robin" and (
                isinstance(weight, bool) or not isinstance(weight, (int, float)) or weight <= 0):
            reasons.append("weight<=0")
        if any(isinstance(value, str) and value.strip() == "*"
               for value in (entry.get("excluded-models") or ())):
            reasons.append("excluded-models=*")
        if not entry.get("models"):
            reasons.append("models=empty")
        if reasons:
            rows.append({"section": section, "index": index,
                         "host": host_of(str(entry.get("base-url") or "")) or "?",
                         "reasons": reasons, "weight": weight,
                         "models": len(entry.get("models") or [])})

    for section in sections:
        for index, entry in enumerate((document or {}).get(section) or []):
            if not isinstance(entry, dict):
                continue
            add(section, index, entry)
            for key in entry.get("api-key-entries") or []:
                if isinstance(key, dict):
                    merged = dict(entry)
                    merged.update(key)
                    add(section, index, merged)
    groups = (document or {}).get("api-keys")
    if isinstance(groups, dict):
        for provider, entries in groups.items():
            if not isinstance(entries, list):
                continue
            for index, group in enumerate(entries):
                if not isinstance(group, dict):
                    continue
                for key in group.get("keys") or []:
                    if isinstance(key, dict):
                        merged = dict(group)
                        merged.update(key)
                        add("api-keys." + str(provider), index, merged)

    return {
        "routing_strategy": strategy,
        "total": len(rows),
        "by_section": dict(sorted(Counter(row["section"] for row in rows).items())),
        "reasons": dict(sorted(Counter(reason for row in rows
                                       for reason in row["reasons"]).items())),
        "items": sorted(rows, key=lambda row: (row["section"], row["host"], row["index"])),
    }


def _refresh_site_docs(args, out_path: str, document: dict | None, scope: dict | None) -> None:
    """配置写在项目目录里时，更新 docs 下的站点分类文档和两份报告里的自动章节。

    写到别处的配置（临时目录、给别的机器生成的路径）不动项目文档；项目里没有 docs 目录
    也不新建。文档更新失败只告警 —— 配置已经写出，不能因为一份说明文档把结果判成失败。
    """
    if getattr(args, "no_site_docs", False):
        return
    project = os.path.realpath(program_dir())
    docs = os.path.join(project, "docs")
    try:
        inside = os.path.commonpath([project, os.path.realpath(out_path)]) == project
    except ValueError:      # 不在同一个盘
        inside = False
    if not inside or not os.path.isdir(docs):
        return
    if BROWSER_INVENTORY_FAILURES:
        warn("网页登录清单存在未完成站点，保留现有站点分类文档，避免把本次隔离误写成长期库存变化。")
        return
    module = _site_docs_module()
    if module is None:
        return
    declared: dict[str, int] = {}
    for (host, _section), spec in SITE_SECTIONS.items():
        declared[host] = declared.get(host, 0) + len(spec.models)
    inventory: dict[str, Any] = SITE_MODEL_INVENTORY
    doc_scope = dict(scope or {})
    if getattr(args, "no_site_inventory", False):
        # 本次没有按清单定模型，但各站的分类、网址和说明照样取自清单文件 —— 否则带这个参数跑一次，
        # 文档里的站点就全变成「未登记」。文档里会写明本次没有使用清单。
        doc_scope["inventory_off"] = True
        explicit = getattr(args, "site_inventory", None)
        path = os.path.abspath(explicit) if explicit else os.path.join(program_dir(), SITE_INVENTORY_FILE_NAME)
        reader = _site_inventory_module()
        if reader is not None and os.path.isfile(path):
            try:
                inventory, _problems = reader.load(path)
            except reader.InventoryError:
                inventory = {}
    try:
        notes = module.update_all(
            docs, document or {}, inventory, declared=declared,
            used={f"{host}/{section}": day for (host, section), day in dict(SITE_INVENTORY_USED).items()},
            scope=doc_scope, inventory_module=_site_inventory_module(), host_of=host_of)
    except Exception as exc:  # noqa: BLE001
        warn(f"站点分类文档没有更新（{type(exc).__name__}: {str(exc)[:120]}）；配置已正常写出。")
        return
    for note in notes:
        log("[文档] " + note)


class _TopKeyMatch:
    """与 re.Match 用法相同的最小替身：group(1) 是键名，group(2) 是冒号之后的原文。"""
    __slots__ = ("_groups",)

    def __init__(self, key: str, rest: str) -> None:
        self._groups = (key + ":" + rest, key, rest)

    def group(self, index: int) -> str:
        return self._groups[index]


class _TopKeyPattern:
    """顶层键所在行。除了常见的 `key: value`，还认带引号的键名和冒号前有空格的写法。

    这两种写法在 YAML 里与常见写法等价。只认常见写法的话，`"debug": true` 或
    `debug : true` 会被当成「没有这个键」，于是再插入一个同名键 —— CPA 用的 YAML 解析器
    遇到重复的键会直接拒绝加载整份配置。
    """
    _PATTERN = re.compile(r"""^(?:"([^"\\]+)"|'([^']+)'|([A-Za-z0-9_][A-Za-z0-9_.-]*))[ \t]*:(.*)$""")

    def match(self, line: str) -> _TopKeyMatch | None:
        found = self._PATTERN.match(line)
        if not found:
            return None
        return _TopKeyMatch(found.group(1) or found.group(2) or found.group(3), found.group(4))


_TOP_KEY_RE = _TopKeyPattern()
_UPSTREAM_SECTIONS = (SECTION_CODEX, SECTION_CLAUDE, SECTION_GEMINI, SECTION_OPENAI)


def _split_scalar(rest: str) -> tuple[str, str]:
    """把「key:」之后的原文拆成 (值原文, 行尾注释原文)。值为空时返回 ("", 注释)。"""
    value = strip_inline_comment(rest)
    if not value:
        stripped = rest.strip()
        return "", (" " + stripped if stripped.startswith("#") else "")
    start = rest.find(value)
    return value, rest[start + len(value):].rstrip()


def _top_level_block(lines: list[str], key: str) -> tuple[int, int, str] | None:
    """顶层键 key 的范围：(键所在行, 最后一条缩进内容行的下一行, 冒号后的原文)。

    块内可以夹列 0 注释（本仓配置就有这种写法）；块尾的空行与列 0 注释
    归属下一个顶层键，不算本块。键不存在时返回 None。
    """
    for index, line in enumerate(lines):
        match = _TOP_KEY_RE.match(line)
        if not match or match.group(1) != key:
            continue
        end = index + 1
        cursor = index + 1
        while cursor < len(lines):
            current = lines[cursor]
            if not current.strip() or current.startswith("#"):
                cursor += 1
                continue
            if current[:1] in (" ", "\t"):
                cursor += 1
                end = cursor
                continue
            break
        return index, end, match.group(2)
    return None


def _strip_entry_prefixes(lines: list[str]) -> tuple[list[str], list[tuple[str, str]]]:
    """去掉四类上游条目里的 prefix（原行改成同缩进注释）。返回 (新文本行, [(段, 原值), ...])。

    CPA 的 prefix 给该凭证的模型加命名空间（如 ANT/claude-opus-5-5，见官方
    internal/config/config_types.go 中 Prefix 字段说明）。用户要求生成的配置里
    模型名一律不带前缀，所以无论哪种类型的条目，这一行都不保留。
    只处理条目字段层级（4 空格缩进）的 prefix，不碰其它段里同名的键。
    """
    out = list(lines)
    removed: list[tuple[str, str]] = []
    pattern = re.compile(r"^    prefix:(.*)$")
    for section in _UPSTREAM_SECTIONS:
        block = _top_level_block(out, section)
        if block is None:
            continue
        start, end, _ = block
        found: list[tuple[str, str]] = []
        for index in range(end - 1, start, -1):
            line = out[index]
            if re.match(r"^  - prefix:", line):
                raise InjectorError(f"{section}: prefix 写在条目首行，无法安全移除；"
                                    "请把它挪到 api-key 之后再运行，未写出文件")
            match = pattern.match(line)
            if not match:
                continue
            value, tail = _split_scalar(match.group(1))
            if not value and index + 1 < len(out) and out[index + 1].startswith("      "):
                raise InjectorError(f"{section}: prefix 不是单行标量，无法安全移除，未写出文件")
            if value.startswith("&"):
                raise InjectorError(f"{section}: prefix 上定义了 YAML 锚点（{value.split()[0]}），"
                                    "删除会让引用它的地方失效；请先改写后再运行，未写出文件")
            found.append((section, unquote(value) if value else ""))
            # 换成同缩进的注释行：留下痕迹，行尾说明也不丢。
            out[index] = f"    # 已去掉 prefix: {value}（生成配置不写模型名前缀）" + (
                f" {tail.strip()}" if tail.strip() else "")
        removed.extend(reversed(found))
    return out, removed


def _fork_only_field_counts(document: dict[str, Any] | None) -> list[tuple[str, int]]:
    """统计四类上游条目中只有配套 fork 认识的字段（官方镜像不支持）。"""
    counts: dict[str, int] = {}
    for section in _UPSTREAM_SECTIONS:
        for entry in (document or {}).get(section) or []:
            if not isinstance(entry, dict):
                continue
            for name in entry:
                if _is_fork_only_field(section, name):
                    counts[name] = counts.get(name, 0) + 1
    return sorted(counts.items())


def _official_removed_keys_present(document: dict[str, Any] | None) -> list[tuple[str, str]]:
    """源配置里残留的、官方已移除的全局键：[(点分路径, 说明), ...]。"""
    found = []
    for path, reason in OFFICIAL_REMOVED_KEYS:
        if GLOBAL_YAML_TAGS is not None and path[-1] in GLOBAL_YAML_TAGS:
            continue  # 线上源码里这个键又出现了，不再当成「已移除」
        node: Any = document or {}
        for part in path[:-1]:
            node = node.get(part) if isinstance(node, dict) else None
        if isinstance(node, dict) and path[-1] in node:
            found.append((".".join(path), reason))
    return found


def write_output_summary(out_path: str, result: list[str], document: dict | None,
                         *, source_path: str, target: str, source_sha256: str | None = None,
                         extra: dict[str, Any] | None = None) -> str:
    """把本次生成的“可核对摘要”写到配置旁边：<配置名>.summary.json。

    用途：部署后用 tools/verify_deployed.py 比对线上配置，发现“本地生成与服务器实际不一致”。
    """
    import hashlib

    def section_stats(sec: str) -> dict:
        rows = (document or {}).get(sec) or []
        keys = 0
        models = set()
        for entry in rows:
            if not isinstance(entry, dict):
                continue
            if entry.get("api-key"):
                keys += 1
            keys += len(entry.get("api-key-entries") or [])
            for model in entry.get("models") or []:
                name = model if isinstance(model, str) else (model or {}).get("name")
                if name:
                    models.add(name)
        return {"entries": len(rows), "keys": keys, "models": len(models)}

    raw = "\n".join(result)
    # 只数 fork 专有字段的行；官方自己的 native-* 字段（如 native-tool-search）不算。
    official_names = {name for fields in SECTION_FIELDS.values() for name in fields}
    native_lines = sum(
        1 for line in result
        if line.lstrip().startswith("native-") and ":" in line
        and (line.strip().split(":", 1)[0] in FORK_ONLY_ENTRY_FIELDS
             or line.strip().split(":", 1)[0] not in official_names))
    prefix_fields = sum(1 for line in result
                        if line.lstrip().startswith("prefix:") and not line.lstrip().startswith("#"))
    ant_models = 0
    for sec in ("claude-api-key", "codex-api-key", "gemini-api-key", "openai-compatibility"):
        for entry in (document or {}).get(sec) or []:
            if not isinstance(entry, dict):
                continue
            for model in entry.get("models") or []:
                name = model if isinstance(model, str) else (model or {}).get("name")
                if isinstance(name, str) and name.startswith("ANT/"):
                    ant_models += 1

    with open(out_path, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()

    summary = {
        "generated_at": _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "generator_version": VERSION,
        "target": target,
        "source_config": os.path.abspath(source_path),
        "source_sha256": source_sha256,
        "output_config": os.path.abspath(out_path),
        "output_sha256": digest,
        "lines": len(result),
        "sections": {sec: section_stats(sec) for sec in
                     ("claude-api-key", "codex-api-key", "gemini-api-key", "openai-compatibility")},
        "policy": {
            "routing": (document or {}).get("routing"),
            "streaming": (document or {}).get("streaming"),
            "debug": (document or {}).get("debug"),
            "save-cooldown-status": (document or {}).get("save-cooldown-status"),
            "transient-error-cooldown-seconds": (document or {}).get("transient-error-cooldown-seconds"),
        },
        "hygiene": {
            "native_field_lines": native_lines,
            "identity_confuse_present": "identity-confuse" in ((document or {}).get("codex") or {}),
            "prefix_field_lines": prefix_fields,
            "ant_prefixed_models": ant_models,
        },
        "inactive_upstreams": _inactive_upstreams(document),
    }
    # 本次运行的处理范围：哪些站更新了模型、整条停用的条目怎样处理、用了哪些网站核对清单。
    summary.update(extra or {})
    path = os.path.splitext(out_path)[0] + ".summary.json"
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    return path


def drop_official_removed_keys(lines: list[str]) -> tuple[list[str], list[str], list[str]]:
    """--target official：把官方已移除的全局键注释掉（不静默保留）。

    官方 v8.0.4 起删除了 codex.identity-confuse。留着的效果是“启动时被忽略、只产生噪音”，
    更糟的是经管理接口保存配置时可能被拒绝，所以直接注释并保留原值说明。
    返回 (新文本行, 变更说明, 被替换掉的原行)。
    """
    out = list(lines)
    changes: list[str] = []
    replaced: list[str] = []
    for path, reason in OFFICIAL_REMOVED_KEYS:
        if len(path) != 2:
            continue
        block_key, child = path
        if GLOBAL_YAML_TAGS is not None and child in GLOBAL_YAML_TAGS:
            # 以线上源码为准：这个键若重新出现在官方配置结构里，就不再把它注释掉。
            continue
        block = _top_level_block(out, block_key)
        if block is None:
            continue
        start, end, _tail = block
        pat = re.compile(r"^(\s+)" + re.escape(child) + r":\s*(.*)$")
        for i in range(start + 1, end):
            m = pat.match(out[i])
            if not m:
                continue
            original = out[i]
            out[i] = (m.group(1) + "# " + child + ": " + m.group(2).strip() +
                      "    # 官方 v8.0.4 起已移除（v8.0.59 结构体中不存在）；保留原值仅作说明，启动时被忽略")
            replaced.append(original)
            changes.append(f"{block_key}.{child}: 已注释（官方已移除）")
            break
    return out, changes, replaced


def apply_runtime_policy(lines: list[str], *, keep_debug: bool = False,
                         session_affinity: bool = True, cooldown_seconds: int = 300,
                         session_affinity_ttl: str | None = None,
                         save_cooldown_status: bool = True
                         ) -> tuple[list[str], list[str], list[str], list[str]]:
    """--target official 的全局运行参数。只做行编辑，保留注释、缩进与行尾说明。

    返回 (新文本行, 变更说明, 被替换掉的原行, 提醒)。被替换的原行由调用方登记为
    计划内替换，否则自检第 3 项（原有内容只增不减）会拒绝写出。

    规则（依据见 docs/官方镜像部署核对-20261106.md）：
      streaming.send-keepalive-before-ft  一律 true：Cloudflare 120 秒按首字节计时，
                                          长上下文预填充常超过 120 秒，没有首字前心跳必 524。
      streaming.keepalive-seconds         已有 1~119 保留；缺失、<=0 或 >=120 写 15。
      routing.session-affinity            默认 true：Codex 的 encrypted reasoning 必须由同一账号
                                          解密，关掉会在多轮/换模型时 400；--no-session-affinity
                                          可退回不粘性（Claude 撞挂死账号时可换号）。
      routing.session-affinity-ttl        缺失、仍为旧默认 1h 或写法无效（官方会静默回到 1h）时写
                                          "24h"（长线程防过期）；其他合法自定义值保留；
                                          --session-affinity-ttl 显式指定时覆盖为该值。
      routing.session-affinity-rebind-on  写 any：任何凭证失败都换绑。quota 会导致 5xx/空流时
                                          “failover without rebinding”，响应来自 B、绑定仍是 A，
                                          下一轮 A 解不开 B 的 encrypted reasoning → 400。
      save-cooldown-status                默认 true：重启（含镜像自动更新）后沿用未过期的冷却，
                                          不会一启动就重新撞已知坏凭证；官方只恢复未过期的记录。
                                          --no-save-cooldown-status 时写 false（重启即清空冷却）。
      debug                               写 false（--keep-debug 保留原值）；缺失不补，官方默认就是 false。
    检测到 v8 规范布局（requests / observability / routing.cooldown）时跳过对应项并提醒，
    避免同一参数新旧两种写法并存。
    """
    out = list(lines)
    changes: list[str] = []
    replaced: list[str] = []
    notes: list[str] = []
    child_indent = "  "
    reported_missing: set[str] = set()

    def upstream_has(*names: str) -> bool:
        """线上 CLIProxyAPI 源码里是否还有这些配置键。

        没有线上清单时不做判断（返回 True，按原行为写）。有清单而键不在其中，说明上游
        把它改名或移除了：不写这个键，并明确告警 —— 官方镜像启动时会静默忽略不认识的键，
        经管理面板保存时又会因严格校验被拒，悄悄写进去两头都出问题。
        """
        if GLOBAL_YAML_TAGS is None:
            return True
        missing = [name for name in names if name not in GLOBAL_YAML_TAGS]
        if not missing:
            return True
        path = ".".join(names)
        if path not in reported_missing:
            reported_missing.add(path)
            notes.append("线上 CLIProxyAPI 源码里已经没有配置键 " + "、".join(missing)
                         + "（可能被改名或移除），本次没有写入或改动 " + path
                         + "；请核对上游变更")
        return False

    def insert_point() -> int:
        """新顶层块放在第一个上游段之前（连同紧挨着它的列 0 说明注释一起让开）。"""
        heads = [i for i, line in enumerate(out)
                 if (m := _TOP_KEY_RE.match(line)) and m.group(1) in _UPSTREAM_SECTIONS]
        if not heads:
            return len(out)
        index = heads[0]
        while index > 0 and out[index - 1].startswith("#"):
            index -= 1
        return index

    def block_indent(start: int, end: int) -> str:
        for line in out[start + 1:end]:
            if line.strip() and not line.lstrip().startswith("#") and line[:1] in (" ", "\t"):
                return line[:len(line) - len(line.lstrip())]
        return child_indent

    def set_child(block_key: str, child: str, value: str, *, keep=None, comment: str = "") -> None:
        if not upstream_has(block_key, child):
            return
        block = _top_level_block(out, block_key)
        if block is None:
            at = insert_point()
            new = ([f"# {comment}"] if comment else []) + [f"{block_key}:", f"{child_indent}{child}: {value}"]
            if at < len(out):
                new.append("")
            elif out and out[-1].strip():
                new.insert(0, "")
            out[at:at] = new
            changes.append(f"新增 {block_key}.{child} = {value}")
            return
        start, end, head_rest = block
        head_value, _ = _split_scalar(head_rest)
        if head_value:
            raise InjectorError(f"{block_key} 是行内写法（{block_key}: {head_value}），"
                                "无法安全改写；请改为块写法后重试，未写出文件")
        indent = block_indent(start, end)
        # 子键同样认带引号的键名与冒号前的空格（与顶层键一致），否则会再插一个同名子键。
        name = re.escape(child)
        pattern = re.compile(r"^" + re.escape(indent) + r"(?:" + name + r'|"' + name + r"\"|'" + name + r"')[ \t]*:(.*)$")
        for index in range(start + 1, end):
            match = pattern.match(out[index])
            if not match:
                continue
            old, tail = _split_scalar(match.group(1))
            if old == value or (keep is not None and keep(old)):
                return
            replaced.append(out[index])
            out[index] = f"{indent}{child}: {value}{tail}"
            changes.append(f"{block_key}.{child}: {old or '（空）'} -> {value}")
            return
        out.insert(end, f"{indent}{child}: {value}")
        changes.append(f"新增 {block_key}.{child} = {value}")

    def set_scalar(key: str, value: str, *, insert_missing: bool, anchors: tuple[str, ...] = ()) -> None:
        if not upstream_has(key):
            return
        for index, line in enumerate(out):
            match = _TOP_KEY_RE.match(line)
            if not match or match.group(1) != key:
                continue
            old, tail = _split_scalar(match.group(2))
            if not old and index + 1 < len(out) and out[index + 1][:1] in (" ", "\t"):
                raise InjectorError(f"{key} 不是标量，无法安全改写，未写出文件")
            if old == value:
                return
            replaced.append(line)
            out[index] = f"{key}: {value}{tail}"
            changes.append(f"{key}: {old or '（空）'} -> {value}")
            return
        if not insert_missing:
            return
        at = None
        for anchor in anchors:
            hit = next((i for i, line in enumerate(out)
                        if (m := _TOP_KEY_RE.match(line)) and m.group(1) == anchor
                        and _split_scalar(m.group(2))[0]), None)
            if hit is not None:
                at = hit + 1
                break
        if at is None:
            at = insert_point()
            out[at:at] = [f"{key}: {value}", ""] if at < len(out) else [f"{key}: {value}"]
        else:
            out.insert(at, f"{key}: {value}")
        changes.append(f"新增 {key} = {value}")

    def is_true(text: str) -> bool:
        return text in ("true", "True", "TRUE")

    def keepalive_ok(text: str) -> bool:
        try:
            seconds = int(unquote(text))
        except ValueError:
            return False
        return 0 < seconds < CLOUDFLARE_READ_TIMEOUT_SECONDS

    top_keys = {m.group(1) for line in out if (m := _TOP_KEY_RE.match(line))}
    routing_block = _top_level_block(out, "routing")
    # v8 布局的标志是 routing 的**直接子键** cooldown。只看这一层：更深处恰好也叫 cooldown
    # 的键不算，否则旧布局的配置会被误判成 v8，save-cooldown-status 就不写了。
    routing_has_cooldown = False
    if routing_block:
        _routing_indent = block_indent(routing_block[0], routing_block[1])
        _cooldown_child = re.compile(r"^" + re.escape(_routing_indent) + r"""(?:cooldown|"cooldown"|'cooldown')[ \t]*:""")
        routing_has_cooldown = any(_cooldown_child.match(line)
                                   for line in out[routing_block[0] + 1:routing_block[1]])

    if "requests" in top_keys:
        notes.append("检测到 v8 布局 requests:，未改 streaming.*；请在 requests.streaming 下确认 "
                     "send-keepalive-before-ft: true 且 keepalive-seconds 为 1~119")
    else:
        set_child("streaming", "keepalive-seconds", str(STREAMING_KEEPALIVE_SECONDS), keep=keepalive_ok,
                  comment="首字前 SSE 心跳：Cloudflare 120 秒内不出首字节就 524（官方 v8.0.27+）")
        set_child("streaming", "send-keepalive-before-ft", "true", keep=is_true)

    if session_affinity:
        set_child("routing", "session-affinity", "true", keep=is_true)
        set_child("routing", "session-affinity-rebind-on", '"any"',
                  keep=lambda text: unquote(text).strip().lower() == "any")
        set_child("routing", "session-affinity-subagents", "true", keep=is_true)
    else:
        set_child("routing", "session-affinity", "false",
                  keep=lambda text: text.strip().lower().startswith("false"))
    if session_affinity_ttl:
        # 显式指定（--session-affinity-ttl / 界面填写）时覆盖已有值；
        # 未指定时把旧默认 1h 升级为 24h，自定义值不粗暴覆盖。
        set_child("routing", "session-affinity-ttl", f'"{session_affinity_ttl}"',
                  keep=lambda text: unquote(text).strip() == session_affinity_ttl)
    else:
        def ttl_keep(text: str) -> bool:
            # 只升级“缺失 / 旧默认 1h / 写法无效”三种；其他合法自定义值是运维决定，保留。
            value = unquote(text).strip()
            if not value or value == SESSION_AFFINITY_TTL_LEGACY:
                return False
            try:
                affinity_ttl_arg(value)
            except argparse.ArgumentTypeError:
                return False
            return True

        set_child("routing", "session-affinity-ttl", f'"{SESSION_AFFINITY_TTL_DEFAULT}"', keep=ttl_keep)

    # 模型级冷却：一个模型（如 gpt-6.1-sol）在上游暂时不可用，
    # 不应把整个 auth 冷却掉，连带同站 alias（gpt-6.1-sol-agt）全部 503。
    # v8.0.63 支持 codex/claude.model-level-cooling。
    set_child("codex", "model-level-cooling", "true", keep=is_true)
    set_child("claude", "model-level-cooling", "true", keep=is_true)

    if routing_has_cooldown:
        notes.append("检测到 v8 布局 routing.cooldown:，未改 save-cooldown-status；请在 "
                     "routing.cooldown.save-cooldown-status 下确认为 "
                     + ("true" if save_cooldown_status else "false"))
    else:
        # 冷却状态落盘（每个凭证一个 .cds，写在认证目录里）。默认写 true，依据线上 CPA 源码：
        #   · 服务器上的 CPA 随镜像自动更新而重启。不落盘时每次重启都清空冷却，已知额度耗尽、
        #     被拦截、没有该模型的凭证会被重新撞一遍；排在前面的坏凭证多于 max-retry-credentials
        #     时，重启后的头几个请求会直接失败，对上游也是一轮无效调用。
        #   · 落盘后重启是「透明」的：只恢复尚未过期的记录，重启不会把冷却延长
        #     （sdk/cliproxy/auth/conductor_cooldown.go 的 restoreCooldownRecordLocked）。
        #   · 记录按凭证的内部 ID 对号，而 ID 由 key、base-url、代理（平铺三段还含 prefix、
        #     headers）算出（internal/watcher/synthesizer）。改对地址或请求头后 ID 就变了，
        #     旧冷却自动作废，不会挡住刚修好的上游。
        # 只改了模型清单这类不影响 ID 的内容、又想立刻清空冷却时：加 --no-save-cooldown-status，
        # 或删掉认证目录下的 *.cds 再重启。
        set_scalar("save-cooldown-status", "true" if save_cooldown_status else "false",
                   insert_missing=True,
                   anchors=("disable-cooling", "transient-error-cooldown-seconds", "max-retry-interval",
                            "max-retry-credentials", "request-retry"))

    if cooldown_seconds and cooldown_seconds > 0:
        _current = None
        for _line in out:
            _m = _TOP_KEY_RE.match(_line)
            if _m and _m.group(1) == "transient-error-cooldown-seconds":
                _current, _ = _split_scalar(_m.group(2))
                break
        _need = True
        if _current is not None:
            try:
                _need = int(unquote(_current)) < cooldown_seconds
            except ValueError:
                _need = True
        if _need:
            set_scalar("transient-error-cooldown-seconds", str(cooldown_seconds),
                       insert_missing=True,
                       anchors=("save-cooldown-status", "disable-cooling", "max-retry-interval",
                                "max-retry-credentials", "request-retry"))

    if keep_debug:
        pass
    elif "observability" in top_keys:
        notes.append("检测到 v8 布局 observability:，未改 debug；请确认 observability.logs.debug 为 false")
    else:
        set_scalar("debug", "false", insert_missing=False)
    return out, changes, replaced, notes


def build_fresh_config(stamp: str, *, apply_policy: bool = True) -> list[str]:
    """
    从零生成一份可用的 CLIProxyAPI 配置骨架。

    何时用：程序同目录下没有 config.yaml 时。整个文件夹拷到新机器后直接跑即可，
    不需要先准备配置文件。

    生成内容刻意保持最小且安全：
      - 只写启动必需的全局项 + 四个上游段的空壳（段名必须存在，注入逻辑往段内插）
      - 客户端密钥与管理密钥各随机生成一个并在日志里打印，不写死任何默认密钥
      - routing.strategy 设为 weighted-round-robin：weight 只在该策略下生效，
        而本工具依赖「weight<=0 逐出调度池」的语义
      - 不写 auth-dir / host / TLS 等有平台相关默认值的项，交给 CPA 自己的默认

    全局运行参数（首字前心跳、会话粘性、冷却时长与落盘、模型级冷却）的取值只有一个出处：
    apply_runtime_policy。骨架写完后过一遍它（默认取值），这些键的值就是策略的值，不在这里
    另抄一份。此前两处各写各的，策略后来把冷却下限抬到 300、加了模型级冷却，骨架没有跟上：
    刚写出来的骨架紧接着就被策略「改」了三处。
    apply_policy=False 只给 _main 用：它要等线上契约到了再过策略（见那里的说明）。
    """
    client_key = "sk-" + secrets.token_urlsafe(32)
    mgmt_key = secrets.token_urlsafe(32)
    log("=" * 72)
    log("未找到 config.yaml，已从零生成配置骨架")
    log("=" * 72)
    _KNOWN_SECRETS.update((client_key, mgmt_key))
    log("  已生成随机客户端密钥和管理密钥，成功后保存在目标配置中，不写入日志。")
    log("")
    lines = [
        "# CLIProxyAPI 配置 —— 由 cpa-injector 从零生成",
        f"# 生成日期: {stamp}",
        "# 本文件由工具维护：四个上游段由账号注入填充。",
        "# 完整可选项参考上游仓库的 config.example.yaml。",
        "",
        "port: 8317",
        "",
        "remote-management:",
        "  # 仅允许本机访问管理接口。需要远程管理时改为 true 并自备防护。",
        "  allow-remote: false",
        "  # 管理密钥。启动时会被哈希，明文只存在于此文件。",
        f"  secret-key: {yaml_dq(mgmt_key)}",
        "",
        "api-keys:",
        f"  - {yaml_dq(client_key)}",
        "",
        "debug: false",
        "request-log: false",
        "",
        "routing:",
        "  # weight 只在 weighted-round-robin 下生效；weight<=0 的凭证会被逐出调度池。",
        '  strategy: "weighted-round-robin"',
        "  session-affinity: true",
        f'  session-affinity-ttl: "{SESSION_AFFINITY_TTL_DEFAULT}"',
        "  # 与 apply_runtime_policy 一致写 any：quota 会让 5xx/空流只临时换号、绑定不变，",
        "  # 下一轮原账号解不开临时账号签发的 encrypted reasoning（thinking_signature_invalid）。",
        '  session-affinity-rebind-on: "any"',
        "  # 子代理（Codex agent thread、Claude Explore 等）同模型继承父会话凭证。",
        "  session-affinity-subagents: true",
        "",
        "streaming:",
        "  # 经 Cloudflare 暴露时，源站 120 秒内不出首字节就会 524；首字前每 15 秒发一行 SSE 注释保活。",
        "  # 官方 CLIProxyAPI v8.0.27 起支持 send-keepalive-before-ft，需配合 keepalive-seconds > 0。",
        f"  keepalive-seconds: {STREAMING_KEEPALIVE_SECONDS}",
        "  send-keepalive-before-ft: true",
        "  # 首字节发出前允许换一个凭证重试一次；首字节发出后不再重试，不会产生重复内容。",
        "  bootstrap-retries: 1",
        "",
        "request-retry: 1",
        "max-retry-credentials: 9",
        "max-retry-interval: 8",
        "# 重启后保留冷却名单，避免一启动就重新撞已知坏凭证。",
        "save-cooldown-status: true",
        "",
        "# 上游段。段名必须存在，注入逻辑往段内插入条目。",
        "codex-api-key:",
        "",
        "claude-api-key:",
        "",
        "gemini-api-key:",
        "",
        "openai-compatibility:",
    ]
    return _fresh_config_policy(lines)[0] if apply_policy else lines


def _fresh_config_policy(lines: list[str], **policy: Any) -> tuple[list[str], list[str]]:
    """给从零生成的骨架写上全局运行参数：取值就是 apply_runtime_policy 的取值。

    policy 是交给 apply_runtime_policy 的参数；不给就是它的默认取值。
    返回 (新文本行, 提醒)。骨架是本工具自己刚写的，这一步是「写初值」不是「改配置」，
    所以不返回变更说明，调用方也不必把被替换的行登记为计划内替换。
    提醒只有一种：线上源码里已经没有某个配置键，因而没有写它。
    """
    out, _changes, _replaced, notes = apply_runtime_policy(lines, **policy)
    return out, notes


def _load_probe_module():
    """按需加载打包或独立运行的探活模块，所有调用方共享禁探状态。"""
    return _sibling_module("probe")


def _website_models_for_new_type(host: str, section: str, address: str, key: str) -> set[str]:
    module = _site_inventory_module()
    if module is None or module.probe_only(address):
        return set()
    from browser_inventory import filter_explicit_endpoint_models

    info = module.site_info(SITE_MODEL_INVENTORY, host)
    origin = module.site_origin(address)
    several_addresses = len(SITE_SCOPE_BASES.get((host, section), ())) > 1

    def fits_scope(listing, *, bound=False):
        if (not isinstance(listing, dict) or listing.get("complete") is not True
                or module.site_origin(listing.get("source", "")) != origin
                or module.observed_endpoint_rows(listing) is None
                or not _generation_listing_allowed(host, listing)):
            return False
        base = listing.get("base-url") or listing.get("base_url")
        return normalize_base_url(base, section) == address if base else bound or not several_addresses

    session = module.generation_website_listing(SITE_MODEL_INVENTORY, host, accepts=fits_scope)
    public = info.get("public_listing")
    binding = module.credential_model_binding(address, key, section)
    bound = info.get("browser_model_lists", {}).get(binding)
    names = set()
    for listing, is_bound in ((session, False), (public, False), (bound, True)):
        if fits_scope(listing, bound=is_bound) and (not is_bound or listing.get("login_verified") is True):
            names.update(filter_explicit_endpoint_models(listing["models"], section, listing["endpoint_rows"]))
    if not several_addresses:
        names.update(operator_models_for(host, section) or ())
    return names


def discover_accounts_from_web_inventory(accounts: Iterable[Account], lines: list[str]) -> list[Account]:
    """Add a missing flat-key type when a complete website listing proves it.

    A site may publish Gemini on its pricing page while the source config only
    has Codex/Claude sections.  The existing keys at that host are reused, so
    the new section has the same credential scope.  Only missing sections are
    synthesized; existing sections stay on the normal selection path.
    """
    if not SITE_MODEL_INVENTORY:
        return []
    module = _site_inventory_module()
    if module is None:
        return []
    document = _integrity_module().load_document(lines) if any(s.strip() for s in lines) else {}
    by_host: dict[str, set[tuple[str, str]]] = {}
    existing: set[tuple[str, str]] = set()
    disabled = set()
    disabled_by_host: dict[str, list[tuple[str, str]]] = {}
    kinds = ("codex", "claude", "gemini", "openai")
    for kind in kinds:
        section = TYPE_TO_SECTION[kind]
        for row in document.get(section) or ():
            base = row.get("base-url")
            if not base:
                continue
            host = host_of(base)
            existing.add((host, section))
            if host not in SITE_MODEL_INVENTORY:
                continue
            suppressed = (row.get("weight") in (0, "0") or row.get("disabled") is True
                          or "*" in (row.get("excluded-models") or ())
                          or any(is_disabled_placeholder(m.get("name") if isinstance(m, dict) else m)
                                 for m in row.get("models") or ()))
            for entry in row.get("api-key-entries", [row]):
                key = entry.get("api-key")
                if not key:
                    continue
                if suppressed or entry.get("weight") in (0, "0") or entry.get("disabled") is True:
                    disabled.add((normalize_base_url(base, SECTION_OPENAI), key))
                    disabled_by_host.setdefault(host, []).append((base, key))
                else:
                    by_host.setdefault(host, set()).add((base, key))

    for account in accounts:
        existing.update((account.host, TYPE_TO_SECTION[kind]) for kind in account.types if kind in kinds)
        if (account.host in SITE_MODEL_INVENTORY and account.api_key and set(account.types).intersection(kinds)
                and (normalize_base_url(account.raw_base_url, SECTION_OPENAI), account.api_key) not in disabled):
            by_host.setdefault(account.host, set()).add((account.raw_base_url, account.api_key))

    # A site can have every existing key disabled while still exposing a new
    # type on its public listing (the ai.venlacy case).  Seed the host so the
    # per-kind fallback below can create that section as disabled.
    for host, keys in disabled_by_host.items():
        if keys and host in SITE_MODEL_INVENTORY:
            by_host.setdefault(host, set())

    out: list[Account] = []
    for host, candidates in by_host.items():
        if host in BROWSER_INVENTORY_FAILURES:
            continue
        for kind in kinds:
            section = TYPE_TO_SECTION[kind]
            if (host, section) in existing:
                continue
            candidates = set(candidates)
            if not candidates and operator_models_for(host, section) is not None:
                candidates = set(disabled_by_host.get(host, [])[:1])
                if candidates:
                    RECOVERY_DISABLED_SECTIONS.add((host, section))
            bindings = sorted({(normalize_base_url(base, section), key) for base, key in candidates})
            addresses = {base for base, _ in bindings}
            # Use the same address count for discovery and generation, including paths on one host.
            SITE_SCOPE_BASES.setdefault((host, section), set()).update(addresses)
            for address, key in bindings:
                evidence = _website_models_for_new_type(host, section, address, key)
                if not evidence:
                    continue
                selected = select_two_probe_tiers(sorted(evidence), kind, endpoint_models=evidence)
                if apply_catalog_version_floor(selected, kind, _scope_named_versions(selected, kind)):
                    out.append(Account(0, address, key, (kind,)))
    return out


def discover_accounts_from_probe(
    results: Iterable[Any], lines: list[str],
) -> list[Account]:
    """Add types that the current config has no section for but probe found.

    Existing types are left to the normal model-selection path. Only a type
    completely absent at a host is synthesized, and only when that probe
    returned at least one model of the type.
    """
    pm = _load_probe_module()
    if pm is None:
        return []
    existing: set[tuple[str, str]] = set()
    for section in FLAT_KEY_SECTIONS:
        try:
            for e in parse_entries(lines, section):
                if e.host:
                    existing.add((e.host, section))
        except InjectorError:
            pass
    for site in parse_openai_sites(lines):
        if site.base_url:
            existing.add((host_of(site.base_url), SECTION_OPENAI))

    out: list[Account] = []
    seen: set[tuple[str, str, str]] = set()
    probe_module = _load_probe_module()
    if probe_module is None:
        return out
    for r in results:
        if not r.attempted or r.http_status != 200 or not r.models:
            continue
        section = r.section
        kind = SECTION_ACCOUNT_TYPE.get(section)
        if kind not in ("codex", "claude", "gemini", "openai") or (r.host, section) in existing:
            continue
        if not r.host or not r.origin or not r.api_key or host_of(r.origin) != r.host:
            continue
        if r.models_source != probe_module.catalog_request_url(r.origin, section):
            continue
        spec = site_section(r.host, section)
        required = {m.name for m in spec.models if m.required} if spec else set()
        selected = select_two_probe_tiers(r.models, kind, required_models=required)
        if not apply_catalog_version_floor(selected, kind, _scope_named_versions(selected, kind)):
            continue
        address = normalize_base_url(r.origin, section)
        sig = (section, address, r.api_key)
        RECOVERY_PROBE_MODELS.setdefault(sig, set()).update(r.models)
        if sig not in seen:
            seen.add(sig)
            out.append(Account(0, r.origin, r.api_key, (kind,)))
    return out


def _wildcard_credentials(document):
    """Bind each all-model exclusion to its own provider, endpoint and credential."""
    return {(section, normalize_base_url(str(row["base-url"]), section), str(row["api-key"]))
            for section in FLAT_KEY_SECTIONS for row in document.get(section) or ()
            if isinstance(row, dict) and row.get("base-url") and row.get("api-key")
            and "*" in (row.get("excluded-models") or ())}


def probe_supported_disabled_scopes(
    document: dict[str, Any], plan_models: dict[str, list[str]],
) -> set[tuple[str, str, str]]:
    """Return disabled credential scopes with successful current, type-valid model evidence."""
    disabled_scopes: set[tuple[str, str, str]] = set()
    for section in FLAT_KEY_SECTIONS:
        for entry in document.get(section) or ():
            if not isinstance(entry, dict) or not entry.get("base-url") or not entry.get("api-key"):
                continue
            exclusions = entry.get("excluded-models") or []
            weight = entry.get("weight", 1)
            is_disabled = (entry.get("disabled") is True or "*" in exclusions
                           or isinstance(weight, (int, float)) and not isinstance(weight, bool) and weight <= 0)
            if not is_disabled:
                continue
            host = host_of(str(entry["base-url"]))
            key = str(entry["api-key"])
            declared = credential_props(host, section, key)
            declared_exclusions = declared.get("excluded-models") or []
            declared_weight = declared.get("weight")
            if ("*" in declared_exclusions
                    or isinstance(declared_weight, (int, float)) and not isinstance(declared_weight, bool)
                    and declared_weight <= 0):
                continue
            address = normalize_base_url(str(entry["base-url"]), section)
            current = next((r for r in reversed(PROBE_RESULTS)
                            if r.attempted and r.section == section and r.api_key == key and r.origin
                            and normalize_base_url(r.origin, section) == address), None)
            if (current is None or current.http_status != 200 or not current.models_source
                    or not current.models or getattr(current, "complete", True) is not True):
                continue
            selected = models_for(plan_models, section, host, source_url=address, source_keys=(key,))
            # A successful but irrelevant directory must not authorize a historical or peer selection.
            observed = {model_key(name) for name in current.models if isinstance(name, str)
                        and model_family(name) == SECTION_KIND[section]}
            supported = [name for name in selected if model_key(name) in observed]
            usable = model_specs_for(host, section, supported) if supported else ()
            if any(not is_disabled_placeholder(model) for model in usable):
                disabled_scopes.add((section, address, key))

    return disabled_scopes


def prune_disallowed_site_sections(lines: list[str]) -> tuple[list[str], int]:
    """Drop sections a known site is not allowed to expose (e.g. windhub codex)."""
    pairs: set[tuple[str, str]] = set()
    for section in FLAT_KEY_SECTIONS:
        try:
            entries = parse_entries(lines, section)
        except InjectorError:
            continue
        kind = SECTION_ACCOUNT_TYPE.get(section, SECTION_KIND[section])
        for e in entries:
            if (e.host and e.host in SITE_TYPE_ALLOWLIST and kind not in SITE_TYPE_ALLOWLIST[e.host]
                    and operator_models_for(e.host, section) is None):
                pairs.add((e.host, section))
    try:
        sites = parse_openai_sites(lines)
    except InjectorError:
        sites = []
    for s in sites:
        if (s.host and s.host in SITE_TYPE_ALLOWLIST and "openai" not in SITE_TYPE_ALLOWLIST[s.host]
                and operator_models_for(s.host, SECTION_OPENAI) is None):
            pairs.add((s.host, SECTION_OPENAI))
    pairs.difference_update(RECOVERY_EVIDENCE)
    if not pairs:
        return lines, 0
    for host, section in sorted(pairs):
        log(f"[清理] {host}/{section}: 该站不允许此类型，删除整段")
    return prune_empty_sections(lines, pairs)


def prune_empty_sections(lines: list[str], pairs: set[tuple[str, str]]) -> tuple[list[str], int]:
    """Remove entries for sections whose successful probe returned zero models of that type."""
    removed = 0
    for host, section in sorted(pairs):
        if section == SECTION_OPENAI:
            try:
                sites = [s for s in parse_openai_sites(lines) if s.host == host]
            except InjectorError:
                sites = []
            for s in sorted(sites, key=lambda x: x.start, reverse=True):
                del lines[s.start:s.end]
                removed += 1
            continue
        try:
            entries = parse_entries(lines, section)
        except InjectorError:
            continue
        chosen = [e for e in entries if e.host == host]
        for e in sorted(chosen, key=lambda x: x.start, reverse=True):
            del lines[e.start:e.end]
            removed += 1
    return lines, removed


def _catalog_probe_mode_requested(args):
    return any(getattr(args, name, False) for name in
               ("probe", "probe_all", "probe_site", "probe_binding", "probe_identity", "probe_tls", "probe_catalog_only"))


def _catalog_probe_command(args):
    if (getattr(args, "offline", False) or getattr(args, "dry_run", False)
            or len(getattr(args, "probe_site", None) or []) != 1):
        warn("独立目录检查须显式选择一个站点，且只能用于联网检查。")
        return 2
    if any(getattr(args, option, False) for option in
           ("probe", "probe_all", "probe_identity", "probe_tls", "browser_inventory",
            "refresh_site_inventory", "read_site_models", "verify_client", "in_place")):
        warn("独立目录检查不能与网页刷新、登录、客户端验证或批量检测合并执行。")
        return 2
    config = Path(args.config or os.path.join(program_dir(), "config.yaml")).resolve()
    accounts_path = Path(args.accounts or os.path.join(program_dir(), "accounts.txt")).resolve()
    inventory_path = site_inventory_path(args)
    if not inventory_path or Path(inventory_path).resolve() in (config, accounts_path):
        warn("请选择独立的网站清单文件保存凭据回执。")
        return 2
    inventory_file = Path(inventory_path)
    module = _site_inventory_module()
    if module is None or not inventory_file.parent.is_dir():
        warn("无法访问保存凭据回执的目录。")
        return 2
    try:
        if inventory_file.exists():
            module.load(str(inventory_file))
        lines = decode_text(config.read_bytes(), str(config)).splitlines()
        accounts = read_accounts(str(accounts_path)) if accounts_path.exists() or args.accounts else []
    except (OSError, ValueError, InjectorError, module.InventoryError):
        warn("无法安全读取目录检查所需的配置、账号或清单。")
        return 2
    deny, problem = read_probe_deny(args.sites)
    globals()["PROBE_DENY_EXTRA"] = deny
    globals()["PROBE_DENY_PROBLEM"] = problem
    _run_probes(args, accounts, lines, on_progress=_PROGRESS_HOOK)
    return 0 if any(item.attempted and item.http_status == 200 and item.models_source for item in PROBE_RESULTS) else 1


def _catalog_route_headers(section, item, key_item):
    """Match the headers used by audit_document, including new native entries."""
    merged = {}
    if item is None and section in FLAT_KEY_SECTIONS:
        merged.update((k.lower(), str(v)) for k, v in SECTION_HEADERS.get(section, ()))
    for source in (item, key_item):
        values = source.get('headers') if isinstance(source, dict) else None
        if isinstance(values, dict):
            merged.update((str(k).lower(), str(v)) for k, v in values.items())
    return tuple(merged.items())


def _new_accounts_missing_from_config(accounts: list["Account"], lines: list[str]) -> list["Account"]:
    """Return only account/type pairs that are absent from the current config.

    Uses the same normalized ``(section, key, base-url)`` identity as
    ``build_plan``.  This is the probe scope for the independent add-only
    mode: existing upstreams must never be sent a detection request again.
    """
    existing: set[tuple[str, str, str]] = set()
    for section in FLAT_KEY_SECTIONS:
        try:
            entries = parse_entries(lines, section)
        except InjectorError:
            entries = []
        for entry in entries:
            if entry.api_key and entry.base_url:
                existing.add((section, entry.api_key, normalize_base_url(entry.base_url, section)))
    try:
        openai_sites = parse_openai_sites(lines)
    except InjectorError:
        openai_sites = []
    for site in openai_sites:
        if not site.base_url:
            continue
        base_url = normalize_base_url(site.base_url, SECTION_OPENAI)
        for key in site.keys:
            existing.add((SECTION_OPENAI, key, base_url))

    missing: list[Account] = []
    for account in accounts:
        types = tuple(t for t in account.types if t in TYPE_TO_SECTION and
                      (TYPE_TO_SECTION[t], account.api_key,
                       normalize_base_url(account.raw_base_url, TYPE_TO_SECTION[t])) not in existing)
        if types:
            missing.append(Account(account.lineno, account.raw_base_url, account.api_key, types))
    return missing


def _discover_undeclared_probe_accounts(
    probe_accounts: list["Account"], results, usable_scopes: set[tuple[str, str]],
    usable_credentials: set[tuple[str, str, str]] | None = None,
) -> tuple[list["Account"], list[str]]:
    """Find extra types on a new upstream that the account line did not declare.

    The account file names the type for each credential.  Some sites expose a
    second or third protocol (for example a Codex key that is also valid on
    Claude or Gemini) while the account line only lists one type.  Add-only
    mode must still discover and write those types when a live directory
    proves them.  Only hosts/sections proven by this run's probe results are
    eligible, and only types that the probe actually saw models for.
    """
    kind_by_section = {section: kind for section, kind in SECTION_KIND.items()}
    declared: set[tuple[str, str, str]] = set()
    for account in probe_accounts:
        for kind in account.types:
            section = TYPE_TO_SECTION.get(kind)
            if not section:
                continue
            try:
                base = normalize_base_url(account.raw_base_url, section)
            except (InjectorError, ValueError):
                continue
            declared.add((section, host_of(base), account.api_key))
            declared.add((section, base, account.api_key))
    discovered: dict[tuple[str, str, str], "Account"] = {}
    for result in results:
        if not getattr(result, "attempted", False) or getattr(result, "http_status", None) != 200:
            continue
        section = getattr(result, "section", "")
        host = getattr(result, "host", "")
        origin = getattr(result, "origin", "") or ""
        api_key = getattr(result, "api_key", "") or ""
        kind = kind_by_section.get(section)
        if kind not in ("codex", "claude", "gemini", "openai"):
            continue
        if not host or not origin or not api_key or (section, host) not in usable_scopes:
            continue
        if host_of(origin) != host:
            continue
        address = normalize_base_url(origin, section)
        if usable_credentials is not None and (section, address, api_key) not in usable_credentials:
            continue
        if (section, host, api_key) in declared or (section, address, api_key) in declared:
            continue
        key = (section, address, api_key)
        if key in discovered:
            continue
        # The account line's raw base-url may use a different default path for
        # the same host.  Reuse it when the normalized host matches so the
        # generated entry keeps the credential's configured address shape.
        base = origin
        for account in probe_accounts:
            if account.api_key != api_key:
                continue
            try:
                account_address = normalize_base_url(account.raw_base_url, section)
            except (InjectorError, ValueError):
                continue
            if host_of(account_address) == host:
                base = account.raw_base_url
                break
        discovered[key] = Account(0, base, api_key, (kind,))
    return list(discovered.values()), sorted({(host_of(a.raw_base_url), a.types[0]) for a in discovered.values()})


def _probe_models_are_usable(section: str, models) -> bool:
    """Whether this run's complete B directory contains a final-usable model.

    A raw 200 with only low-tier, unrelated-family, or below-catalogue-floor
    names is not valid evidence for auto-adding a type the account file did not
    declare.  Declared add-only types still get a disabled placeholder; this
    helper only gates undeclared cross-type discovery and site summaries.
    """
    names = [str(name) for name in (models or ()) if name]
    if not names:
        return False
    if section == SECTION_OPENAI:
        eligible = [name for name in names if is_allowed_openai_model(name)
                    and not LOW_TIER_RE.search(name)]
        if not eligible:
            return False
        eligible = dedupe_models(eligible)
        return bool(apply_catalog_version_floor(eligible, SECTION_KIND[SECTION_OPENAI]))
    kind = SECTION_KIND.get(section)
    if not kind:
        return False
    eligible = [name for name in names
                if not LOW_TIER_RE.search(name)
                and _admitted_model_family(name, kind, set(names)) is not None]
    if not eligible:
        return False
    eligible = dedupe_models(eligible)
    return bool(apply_catalog_version_floor(eligible, kind))


def _probe_usable_scopes(results) -> set[tuple[str, str]]:
    """Hosts/sections proven usable by an actual probe result.

    This is intentionally narrower than "has a catalogue model": only a
    successful directory result from the probe can make a new upstream eligible
    for the add-only output. OpenAI compatibility follows the three matrix
    families: OpenAI/Codex, Claude and Gemini.
    """
    usable: set[tuple[str, str]] = set()
    for result in results:
        if not _complete_probe_directory(result) or not getattr(result, "models", None):
            continue
        section = getattr(result, "section", "")
        host = getattr(result, "host", "")
        if not section or not host:
            continue
        if _probe_models_are_usable(section, result.models):
            usable.add((section, host))
            # The parsed config host may include a non-default port while the
            # probe result's normalized host does not.  Mirror the alias that
            # _run_probes applies to PROBE_SUCCESS_BY_HOST.
            origin = getattr(result, "origin", "")
            if origin:
                try:
                    usable.add((section, host_of(normalize_base_url(origin, section))))
                except (InjectorError, ValueError):
                    pass
    return usable


def _probe_usable_credentials(results) -> set[tuple[str, str, str]]:
    """Exact (section, normalized base-url, api_key) triples with usable models.

    Add-only mode adds individual credentials.  A successful directory for one
    key must not admit another unverified key at the same host/section, so the
    keep/drop decision is made per credential instead of per host.
    """
    usable: set[tuple[str, str, str]] = set()
    for result in results:
        if not _complete_probe_directory(result) or not getattr(result, "models", None):
            continue
        section = getattr(result, "section", "")
        origin = getattr(result, "origin", "") or ""
        api_key = getattr(result, "api_key", "") or ""
        if not section or not origin or not api_key:
            continue
        if not _probe_models_are_usable(section, result.models):
            continue
        try:
            base = normalize_base_url(origin, section)
        except (InjectorError, ValueError):
            continue
        usable.add((section, base, api_key))
        try:
            usable.add((section, host_of(base), api_key))
        except (InjectorError, ValueError):
            pass
    return usable


def _is_add_only_placeholder_scope(section: str, base_url: str, api_key: str) -> bool:
    """Whether a declared add-only credential must stay a disabled placeholder."""
    if not ADD_ONLY_PLACEHOLDER_SCOPES:
        return False
    try:
        address = normalize_base_url(base_url, section)
    except (InjectorError, ValueError):
        return False
    return ((section, address, api_key) in ADD_ONLY_PLACEHOLDER_SCOPES
            or (section, host_of(address), api_key) in ADD_ONLY_PLACEHOLDER_SCOPES)


def _has_unrecovered_confirmed_catalog_403(inventory, host, section, base, api_key):
    """Whether an operator-confirmed 403 is newer than this credential's last complete directory."""
    meta = SITE_MODEL_INVENTORY.get(host, {}).get("site", {})
    binding = inventory.credential_model_binding(base, api_key, section)
    failures = meta.get("credential_failures", {})
    failure = failures.get(binding, {}) if isinstance(failures, dict) else {}
    if not (isinstance(failure, dict) and failure.get("section") == section
            and failure.get("http_status") == 403 and failure.get("operator_confirmed") is True
            and inventory.checked_on(failure)):
        return False
    history = meta.get("credential_model_lists", {})
    verified = history.get(binding, {}) if isinstance(history, dict) else {}
    if not verified and isinstance(history, dict):
        legacy_binding = inventory.credential_model_binding(base, api_key)
        legacy = history.get(legacy_binding, {})
        if isinstance(legacy, dict) and legacy.get("section") == section:
            verified = legacy
    if not isinstance(verified, dict) or verified.get("section", section) != section or verified.get("complete") is not True:
        verified = {}

    def observed_time(record):
        try:
            return _dt.datetime.fromisoformat(record["fetched_at"]).timestamp()
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            return float("-inf")

    last_observed = failure.get("last_observed", {})
    if (failure.get("reason") == "permission" and isinstance(last_observed, dict)
            and last_observed.get("reason") == "quota"
            and observed_time(last_observed) > observed_time(failure)):
        return False
    failure_time = observed_time(failure)
    return failure_time != float("-inf") and failure_time >= observed_time(verified)


def _probe_candidate_sort_key(item, inventory):
    route = item[1]
    return (
        bool(route.get("suppressed", False)),
        _has_unrecovered_confirmed_catalog_403(
            inventory, route["host"], route["section"],
            normalize_base_url(route["origin"], route["section"]), route["api_key"]),
    )


def _run_probes(
    args, accounts: list["Account"], lines: list[str], on_progress=None
) -> tuple[dict[str, set[str]] | None, dict[str, list[str]] | None]:
    """
    跑上游线上检测。返回 ({类型: 可达模型集}, {类型: 手动补充模型})。

    默认返回 (None, None) —— 没开检测就完全不碰网络，与旧行为逐字节一致。

    开启条件（任一，都要在本次命令行里明确给出；声明文件里保存的开关只划定范围，不算授权）：
      --probe-all           检测**全部**上游：config.yaml 里已有的 + accounts.txt
                            新增的，去掉黑名单。用户 2026-10-14 原话：
                            「如果开启检测项，是要能够对配置文件里边所有上游网址
                            除了 3 个黑名单不能检测的外以及新增加的网址上游进行检测」
      --probe-site HOST     只检测指定的站（可重复），用于单站排查
      --probe               只检测站点声明里写了 probe: true 的站；没有这样的站就不检测
    --probe-identity / --probe-tls 只是检测时多查一项，自己不划定范围，单独给出不检测。

    黑名单的站在 probe.probe_allowed() 里被拒，这里即使收到也不会发请求。
    黑名单可在 custom_models.yaml 的 global.probe-deny 里追加（界面也能改）。
    """
    globals()["PROBE_RESULTS"] = []
    globals()["PROBE_REACHABLE_BY_HOST"] = {}
    globals()["PROBE_HINTS_BY_HOST"] = {}
    globals()["SITE_MODEL_CROSSCHECK"] = {}
    REQUIRED_THIRD_MODELS.clear()
    add_only = bool(getattr(args, "add_new_upstreams", False))
    if any(getattr(args, flag, False) for flag in ("probe_identity", "probe_tls")):
        return None, None
    # The GUI sends the same explicit argument after the current confirmation.
    requested_sites = list(getattr(args, "probe_site", None) or [])
    batch = not requested_sites and (bool(getattr(args, "probe_all", False)) or add_only)
    if not requested_sites and not batch and not getattr(args, "probe", False):
        requested_sites = sorted(PROBE_ENABLED_HOSTS)
        if not requested_sites:
            return None, None
    if getattr(args, "offline", False) or getattr(args, "dry_run", False):
        warn("离线或预演模式下，未发出目录检测请求。")
        return None, None
    # Browser page collection runs before this function.  It is complementary,
    # not mutually exclusive: Sub2API sites are probe-only and need the direct
    # /v1/models check even when --browser-inventory/--browser-login is set.
    binding = getattr(args, "probe_binding", None)
    if binding is not None and not re.fullmatch(r"[0-9a-f]{64}", str(binding)):
        warn("所选凭据绑定指纹无效，本次未发送。")
        return None, None
    if PROBE_DENY_PROBLEM:
        # 名单读不出来时不能当作名单为空：被用户禁掉的站会因此收到请求。
        message = (f"自定义禁探名单读不出来（{PROBE_DENY_PROBLEM}）。名单不确定时不发任何检测请求："
                   "本次指定的线上检测未执行，模型清单未经检测。"
                   "请先修好站点声明文件（--sites 路径写错的改对或去掉）再检测。")
        if batch:
            # 全量探测是明确的检测请求。安全名单不可验证时必须中止写入并返回失败，
            # 不能只打警告后照常生成一份看起来成功的配置。
            raise InjectorError(message)
        warn(message)
        return None, None

    pm = _load_probe_module()
    if pm is None:
        warn("找不到 probe.py，无法执行线上检测。模型清单仅用目录结果。")
        return None, None

    # 名单项归一后为空（例如写成 *.example.com 的通配符）就匹配不到任何主机。
    # set_deny_hosts 会直接丢掉这种条目，等于这一行没写 —— 宁可整次不检测。
    unmatched_deny = sorted(h for h in PROBE_DENY_EXTRA if not pm.normalize_host(h))
    if unmatched_deny:
        message = ("自定义禁探名单里有认不出来的条目（" + "、".join(unmatched_deny) + "），无法确认它要禁的是哪个站。"
                   "为避免漏拦，本次指定的线上检测未执行，模型清单未经检测。"
                   "请把它改成主机名（如 example.com，子域名自动包含）后再检测。")
        if batch:
            raise InjectorError(message)
        warn(message)
        return None, None

    pm.set_deny_hosts(PROBE_DENY_EXTRA)
    requested_hosts: set[str] = set()
    if not batch:
        for item in requested_sites:
            selected = str(item).strip()
            normalized = pm.normalize_host(selected)
            if not normalized or not pm.probe_allowed(selected)[0]:
                warn(f"所选站点无效或未获允许，跳过：{selected}")
                continue
            requested_hosts.add(normalized)
        if not requested_hosts:
            warn("没有可检测的指定站点，本次未发送目录检查。")
            return None, None
    # Preserve the actual URL, credential, proxy and headers of one route.
    # Reconstructing https://host silently discarded ports, path prefixes and
    # proxy routing, and could use a Codex-only key for Claude generation.
    try:
        import yaml  # noqa: PLC0415
        config = yaml.safe_load("\n".join(lines)) or {}
        if not isinstance(config, dict):
            raise ValueError("config root")
    except Exception:  # noqa: BLE001
        warn("无法安全解析上游线路，本次跳过线上检测。")
        return None, None
    routes = {}
    def add_route(section, raw_url, key, item=None, key_item=None):
        if not isinstance(raw_url, str) or not isinstance(key, str) or not key:
            return
        origin = raw_url.strip()
        if "://" not in origin:
            origin = "https://" + origin
        route_host = pm.normalize_host(origin)
        if not batch and route_host not in requested_hosts:
            return
        if not pm.probe_allowed(origin)[0]:
            return
        base = normalize_base_url(origin, section)
        if not batch and "://" in str(requested_sites[0]) and normalize_base_url(str(requested_sites[0]), section) != base:
            return
        scope = (section, base, key)
        headers = _catalog_route_headers(section, item, key_item)
        item = item if isinstance(item, dict) else {}
        key_item = key_item if isinstance(key_item, dict) else {}
        if scope in routes:
            return
        proxy_url = ""
        for proxy_source in (key_item, item, config):
            candidate = proxy_source.get("proxy-url")
            if isinstance(candidate, str) and candidate.strip():
                # Empty credential values inherit, as in CPA's effectiveProxyURL.
                # Keep explicit direct/none and proxy URI bytes unchanged here.
                proxy_url = candidate
                break
        routes[scope] = {"host": route_host, "section": section, "origin": origin,
                         "api_key": key, "enabled": True, "headers": headers,
                         "proxy_url": proxy_url, "catalog_only": True,
                         "suppressed": any(
                             row.get("disabled") is True or row.get("weight", 1) in (0, "0", False)
                             or isinstance(row.get("weight"), (int, float)) and row["weight"] < 0
                             or "*" in (row.get("excluded-models") or ())
                             for row in (item, key_item)),
                          "force": False}

    if not add_only:
        for sec in FLAT_KEY_SECTIONS:
            for item in config.get(sec, []) or []:
                if isinstance(item, dict):
                    add_route(sec, item.get("base-url"), item.get("api-key"), item)
        for item in config.get(SECTION_OPENAI, []) or []:
            if not isinstance(item, dict):
                continue
            for key_item in item.get("api-key-entries", []) or []:
                if isinstance(key_item, dict):
                    add_route(SECTION_OPENAI, item.get("base-url"), key_item.get("api-key"), item, key_item)
    for a in accounts:
        for kind in a.types:
            section = TYPE_TO_SECTION.get(kind)
            if section:
                add_route(section, a.raw_base_url, a.api_key)
    if add_only:
        # Add-only mode must also test a newly added credential on the other
        # supported types the site may expose, even when accounts.txt named
        # only one type.  Existing credentials are never probed again.
        for a in accounts:
            for kind in ("codex", "claude", "gemini", "openai"):
                section = TYPE_TO_SECTION.get(kind)
                if section:
                    add_route(section, a.raw_base_url, a.api_key)

    inventory = _site_inventory_module()
    if inventory is None:
        warn("缺少凭据范围校验组件，本次未发送目录检查。")
        return None, None
    matches = [(scope, route) for scope, route in routes.items()
               if binding is None or inventory.credential_model_binding(scope[1], scope[2], scope[0]) == binding]
    if getattr(args, "probe_catalog_only", False) and not batch:
        # Explicit standalone checks must not submit a disabled binding, even
        # when the same key was also supplied in the supplemental account file.
        matches = [(scope, route) for scope, route in matches if not route.get("suppressed")]
    if batch:
        # One credential per host/section by default keeps the batch bounded.
        # --probe-keys-per-site can raise it explicitly.
        if add_only:
            # Add-only must verify each newly added credential, not just one
            # representative key per host/section.
            per_site = max(1, len(matches))
        else:
            per_site = max(1, int(getattr(args, "probe_keys_per_site", 1) or 1))
        chosen: dict[tuple[str, str], int] = {}
        bounded = []
        ordered_matches = sorted(matches, key=lambda item: _probe_candidate_sort_key(item, inventory))
        for scope, route in ordered_matches:
            key = (route["host"], route["section"])
            if chosen.get(key, 0) >= per_site:
                continue
            chosen[key] = chosen.get(key, 0) + 1
            bounded.append((scope, route))
        matches = bounded
    human_verification_paused = sorted({
        route["host"] for _scope, route in matches
        if BROWSER_INVENTORY_STATUS.get(route["host"], {}).get("human_verification_paused") is True
    })
    if human_verification_paused:
        for host in human_verification_paused:
            log(f"[检测] {host}: 本轮网页登录遇到人机验证，按确认门暂停本站，跳过目录请求。")
        paused = set(human_verification_paused)
        matches = [(scope, route) for scope, route in matches if route["host"] not in paused]
    if not matches:
        warn("没有可检测的启用线路，本次未发送目录检查。")
        return None, None
    if not batch and len(matches) != 1:
        warn("单站检查需要明确一条凭据绑定；本次未发送。")
        return None, None
    targets = [route for _scope, route in matches]
    if add_only or getattr(args, "probe_all", False):
        # An explicit --probe-all batch is the user's request for a full
        # read-only directory pass.  Skip only the routine per-host/section
        # 24h pacing; never clear the guard, never bypass an operator hold or
        # unfinished reservation, and keep the normal per-host request pacing.
        # Add-only uses the same bounded allowance for its new credentials.
        for route in targets:
            route["skip_interval"] = True
    for scope, _route in matches:
        bound = inventory.credential_model_binding(scope[1], scope[2], scope[0])
        log(f"[检测] {scope[1]}/{scope[0]}，凭据绑定 {bound[:12]}，只读目录请求")
    try:
        probe_workers = int(getattr(args, "probe_concurrency", None) or 4)
    except (TypeError, ValueError):
        probe_workers = 4
    probe_workers = max(1, min(8, probe_workers))
    results = pm.probe_many(targets, log=log, progress=on_progress, concurrency=probe_workers)
    if add_only:
        # A single upstream 502/503/504 is transient and must not throw away a
        # new credential.  Retry only the failed new targets, at most twice,
        # with a short bounded wait; a site-wide 403/429 still stops at once
        # (probe_many already marks those as blocked and returns no attempt).
        import time as _time
        for _round in range(2):
            retry_targets = [t for t, r in zip(targets, results)
                             if r.attempted and r.http_status in (502, 503, 504)
                             and not r.models]
            if not retry_targets:
                break
            _time.sleep(2.0)
            log(f"[只新增] 上游临时 5xx，重试 {len(retry_targets)} 个新凭据（第 {_round + 1} 次）")
            retried = pm.probe_many(retry_targets, log=log, progress=None, concurrency=probe_workers)
            by_key = {(r.section, r.origin, r.api_key): r for r in retried}
            results = [by_key.get((r.section, r.origin, r.api_key), r) if r.attempted and r.http_status in (502, 503, 504) and not r.models else r
                       for r in results]
    globals()["PROBE_RESULTS"] = list(results)
    if getattr(args, "_batch_audit_cache", None) is not None:
        import model_audit
        args._batch_audit_cache.update(model_audit.seed_catalog_cache(
            targets, PROBE_RESULTS, normalize_base_url))
    failure_path = site_inventory_path(args)
    if failure_path:
        for result in results:
            if result.attempted and result.http_status == 200 and result.models_source:
                base = normalize_base_url(result.origin, result.section)
                result_host = host_of(base)
                result_binding = inventory.credential_model_binding(base, result.api_key, result.section)
                inventory.record_credential_directory(failure_path, result_host, result_binding, {
                    "section": result.section, "source": result.models_source,
                    "fetched_at": result.probed_at, "complete": True, "models": list(result.models)})
        forbidden = [r for r in results if getattr(r, "directory_403_reason", "") and r.attempted
                     and r.http_status == 403 and r.api_key and r.origin and r.section in SECTION_KIND]
        if forbidden:
            inventory = _site_inventory_module()
            observations = []
            for result in forbidden:
                base = normalize_base_url(result.origin, result.section)
                binding = inventory.credential_model_binding(base, result.api_key, result.section)
                observations.append((host_of(base), binding, result.section, result.probed_at, result.directory_403_reason))
            inventory.record_directory_failures(failure_path, observations)

    # TLS 指纹提示：只告警建议，不自动写 proxy-url。
    # CPA 的 uTLS 没有任何配置字段可开关（internal/config/ 下零命中），
    # 检测出来也无处可填，所以只能提示用户自己配指纹改写代理。
    hints: dict[str, dict[str, Any]] = {}
    for r in results:
        if r.needs_tls_hint:
            warn(f"{r.host}: {r.tls_note}")
        if r.requires_client_identity:
            log(f"[检测] {r.host}: {r.identity_note}")
        if r.needs_tls_hint is not None or r.requires_client_identity is not None:
            hints[r.host] = {
                "needs_tls": bool(r.needs_tls_hint),
                "tls_note": r.tls_note or "",
                "needs_identity": bool(r.requires_client_identity),
                "identity_note": r.identity_note or "",
            }
            # 界面按站点声明里的主机写法查这张表（带非默认端口、IPv6 方括号），检测用的归一
            # 主机不带这些：两种写法都记，否则这类站查过了、属性窗口里却看不到检测依据。
            # 与下面可达清单、探活成功记录、「没有该类型」的别名同一个口径。
            origin = getattr(r, "origin", "")
            if origin:
                try:
                    hints[host_of(origin)] = hints[r.host]
                except (InjectorError, ValueError):
                    pass        # 提示只是参考信息：地址认不出来就不记别名，不为它中断检测
    globals()["PROBE_HINTS_BY_HOST"] = hints

    # 按站保存可达清单。**按站生效，不是全局** —— A 站探到的清单只约束 A 站，
    # 拿去约束 B 站会把 B 站本来能用的模型砍掉（各站提供的模型差别很大：
    # 实测 anyrouter.top 只有 17 个，而目录里 claude 一类就几十个）。
    per_host = pm.reachable_by_host(results)
    # 是否真正读到模型列表。未尝试不产生状态；认证或传输失败不能复用旧可达清单。
    success: dict[str, dict[str, bool]] = {}
    for r in results:
        if r.attempted:
            kind = SECTION_KIND.get(r.section)
            if kind:
                by_kind = success.setdefault(r.host, {})
                obtained = bool(r.models) or (r.http_status == 200 and bool(r.models_source))
                by_kind[kind] = by_kind.get(kind, False) or obtained
    globals()["PROBE_SUCCESS_BY_HOST"] = success
    # 成功拿到清单，但该 section 类型一个模型都没有：
    # 例如 ccll /v1/models 只有 gpt/deepseek，却仍保留 claude 段。
    empty: set[tuple[str, str]] = set()
    # 同一 host/section 会探测多把 key。只有“所有已探测 key 都没有该类型”
    # 才能判定该段不存在；任何一把 key 发现该类型都必须保留。
    observed: dict[tuple[str, str], dict[str, bool]] = {}
    for r in results:
        # 只有“探测成功且拿到非空模型清单”才能判定该类型为 0；
        # 401/403/超时是认证或网络失败，不能删除既有 section。
        if not r.attempted or not r.models:
            continue
        kind = SECTION_KIND.get(r.section)
        if not kind:
            continue
        key = (r.host, r.section)
        state = observed.setdefault(key, {"attempted": True, "has_kind": False})
        state["attempted"] = True
        if kind == "openai":
            matched = any(
                pm.classify_model(m) in ("openai", "kimi")
                or (r.section == SECTION_OPENAI and pm.classify_model(m) == "grok")
                for m in r.models
            )
        else:
            matched = any(pm.classify_model(m) == kind for m in r.models)
        if matched:
            state["has_kind"] = True
    for (host, section), state in observed.items():
        if not state["attempted"] or state["has_kind"]:
            continue
        spec = site_section(host, section)
        if spec is None or not spec.models:
            empty.add((host, section))
            log(f"[检测] {host}/{section}: 所有已探测 key 都没有该类型模型，生成时忽略该段")
        else:
            log(f"[检测] {host}/{section}: 未探测到该类型，但存在手动声明，按声明保留")
    # 条目文本里的主机写法（带非默认端口、IPv6 方括号、没写成规范形式的 IP）与检测用的归一
    # 主机不是同一个串。删段和选模型都按条目文本里的写法查这张表，所以两种写法都要记：
    # 否则这类站「探到了清单、清单里没有该类型」时既不删段也不拦目录兜底，与下面可达清单、
    # 探活成功记录的处理不一致。
    # 站点声明同样是按条目文本里的写法登记的：这种写法下有手动声明的模型时照旧按声明保留。
    # 只给「自己这条线路确实拿到了清单」的地址补：同一台主机上另一个端口没探通时，
    # 不能借别的端口的结果去删它的条目。
    declared_kept: set[tuple[str, str]] = set()
    for r in results:
        if not r.attempted or not r.models or not getattr(r, "origin", "") or (r.host, r.section) not in empty:
            continue
        legacy = (host_of(r.origin), r.section)
        if legacy in empty or legacy in declared_kept:
            continue
        spec = site_section(*legacy)
        if spec is None or not spec.models:
            empty.add(legacy)
        else:
            declared_kept.add(legacy)
            log(f"[检测] {legacy[0]}/{legacy[1]}: 未探测到该类型，但存在手动声明，按声明保留")
    globals()["PROBE_EMPTY_SECTIONS"] = empty
    if not per_host:
        log("[检测] 未取得可分类的型号；选型时分别处理有效空清单、网页清单和无证据的情形")
    # The text parser's historical host key includes an explicit port. Keep an
    # alias for model selection while transport policy always uses canonical DNS.
    for route in targets:
        legacy_host = host_of(route["origin"])
        if route["host"] in per_host:
            per_host[legacy_host] = per_host[route["host"]]
        # 「探活成功」的记录也要带上这个别名：否则带非默认端口的站点探到了清单，
        # 选模型时却不把它当作唯一来源，仍会掺进目录里的型号。
        if route["host"] in success:
            success.setdefault(legacy_host, {}).update(success[route["host"]])
    globals()["PROBE_REACHABLE_BY_HOST"] = per_host
    for h, byk in sorted(per_host.items()):
        detail = "、".join(f"{k} {len(v)}" for k, v in sorted(byk.items()))
        log(f"[检测] {h}: 模型目录可见 {detail}（不等于会话调用已验证）")
    return None, None


def plan_identity_model(section: str) -> str | None:
    """
    身份探测用哪个模型。只对 claude 段有意义，取该段最新档的第一个。
    用最新档是因为老型号可能已被站方下线，失败原因会混淆判断。
    """
    if section != SECTION_CLAUDE:
        return None
    try:
        lines = line_buckets(_VENDOR_CANDIDATE_CATALOG or {}, "claude")
    except Exception:  # noqa: BLE001
        return None
    best: tuple[tuple[int, int], str] | None = None
    for _ln, vers in lines.items():
        for ver, names in vers.items():
            for n in sorted(names):
                if best is None or ver > best[0]:
                    best = (ver, n)
    return best[1] if best else None


def strip_fork_only_fields(
    lines: list[str], official_fields: dict[str, Any] | None = None,
) -> tuple[list[str], dict[str, int]]:
    """官方目标专用：把源配置里残留的 fork 专有条目字段整块删掉。

    源配置一旦被 native 目标写过，就带上了 native-* 字段。官方镜像启动时静默
    忽略它们（功能不生效），经管理端保存时又被严格校验拒绝。过去官方目标只
    「不新写」而不清理，导致这类配置再也转不回官方格式（自检直接拒绝写出）。

    删哪些：FORK_ONLY_ENTRY_FIELDS 里列出的字段。给了 official_fields（各段的官方字段表，
    已按线上契约更新）时，再加上名字以 native- 开头、但该段官方字段表里没有的字段。
    官方自己的 native-* 字段（如 native-tool-search）不在其中，原样保留 —— 此前按
    「native- 前缀」一刀切，会把它也删掉并记成「官方镜像不认识」。

    只删条目级字段（4 空格缩进）及其更深缩进的子块。子块中间的空行、任意缩进的注释
    （CPA 保存配置时会把独立注释行左对齐到列 0）随块一起删；子块之后、属于下一个字段的
    空行与注释保留。值写在字段行上的字段没有子块，只删那一行，它下面的注释一律保留。
    条目的其余字段、注释与顺序一字不动。返回 (新行, {字段名: 删除次数})。
    """
    out: list[str] = []
    removed: dict[str, int] = {}
    section: str | None = None
    i = 0
    total = len(lines)
    while i < total:
        text = lines[i]
        top = _TOP_KEY_RE.match(text)
        if top:
            section = top.group(1)
        match = FIELD_RE.match(text)
        name = match.group(1) if match else None
        fork_only = bool(name) and (
            name in FORK_ONLY_ENTRY_FIELDS
            or (official_fields is not None and name.startswith("native-")
                and section in official_fields and name not in official_fields[section]))
        if not fork_only:
            out.append(text)
            i += 1
            continue
        removed[name] = removed.get(name, 0) + 1
        end = cursor = i + 1
        # 值就写在字段行上（`native-responses: true`、一行写完的 {…}）的字段没有子块：只删这一行。
        # 按「后面更深缩进的行都是它的子块」处理，会把写在它下面、其实属于下一个字段或
        # 下一个条目的缩进注释（连同中间的空行）一起删掉。
        value_text = _split_header_comment(text)[0].split(":", 1)[1].strip()
        if value_text and value_text[0] not in "|>":
            import yaml  # noqa: PLC0415
            try:
                one_line = yaml.safe_load(value_text) is not None or value_text in ("~", "null", "Null", "NULL")
            except yaml.YAMLError:
                one_line = False        # 没写完的行内写法（跨行的 {…} / […]）：按子块处理
            if one_line:
                i = end
                continue
        while cursor < total:
            candidate = lines[cursor]
            stripped = candidate.strip()
            if stripped and len(candidate) - len(candidate.lstrip(" ")) > len(IND):
                end = cursor + 1          # 子块内容：删除范围推到这一行之后
            elif stripped and not stripped.startswith("#"):
                break                     # 下一个字段 / 条目 / 顶层键
            cursor += 1                   # 空行或浅缩进的注释：先跳过，后面还有子块内容才一起删
        i = end
    return out, removed


def _is_fork_only_field(section: str, name: Any) -> bool:
    """这个条目级字段是不是只有配套 fork 认识（官方镜像不支持）。"""
    if not isinstance(name, str):
        return False
    if name in FORK_ONLY_ENTRY_FIELDS:
        return True
    return name.startswith("native-") and name not in SECTION_FIELDS.get(section, set())


def _verify_fork_strip(before: list[str], after: list[str], removed: set[str]) -> None:
    """清除 fork 专有字段之后核对一次数据：除了被清除的字段，别的一个都不能变。

    清除是按行做的。源配置的写法超出预期时（缩进不规则等），宁可在这里明确停下，
    也不要带着残缺的条目继续生成、让后面报一个看不出原因的 YAML 错误。
    """
    import yaml  # noqa: PLC0415

    try:
        old = yaml.safe_load("\n".join(before))
    except yaml.YAMLError:
        return      # 源配置本身不是合法 YAML，后面的输入校验会给出准确位置
    try:
        new = yaml.safe_load("\n".join(after))
    except yaml.YAMLError as error:
        raise InjectorError(
            "清除本机改装版专有字段后配置不再是合法 YAML（" + str(error).split("\n")[0]
            + "）。源配置里这些字段的写法超出了本工具能安全处理的范围，未写出文件；"
              "请先手工删掉这些字段再生成：" + "、".join(sorted(removed))) from None
    if not isinstance(old, dict) or not isinstance(new, dict):
        return
    for section in dict.fromkeys(TYPE_TO_SECTION.values()):
        was, now = old.get(section) or [], new.get(section) or []
        expected = [{key: value for key, value in entry.items() if key not in removed}
                    if isinstance(entry, dict) else entry for entry in was]
        if expected != now:
            raise InjectorError(
                f"清除本机改装版专有字段时，{section} 段里有别的内容跟着变了，未写出文件；"
                "请先手工删掉这些字段再生成：" + "、".join(sorted(removed)))
    for key in set(old) | set(new):
        if key not in TYPE_TO_SECTION.values() and old.get(key) != new.get(key):
            raise InjectorError(f"清除本机改装版专有字段时，全局键 {key} 的内容变了，未写出文件")


def _unverified_fork_fields(document: dict[str, Any]) -> list[str]:
    """源配置里出现、但本次运行的字段表不认识的 fork 专有字段（带段名与次数）。

    字段表只在「本平台运行时能力描述校验通过」时才含 native-* 字段；公开源码契约
    不能为私有能力作证。没有这份证明时，native-* 开关既不能照写（目标 CPA 可能不
    认识），也不能悄悄删掉（true 被删等于把原生转发关掉）——必须明确停下。
    """
    found: dict[tuple[str, str], int] = {}
    for section in dict.fromkeys(TYPE_TO_SECTION.values()):
        allowed = SECTION_FIELDS.get(section, set())
        for entry in document.get(section) or []:
            if not isinstance(entry, dict):
                continue
            for name in FORK_ONLY_ENTRY_FIELDS:
                if name in entry and name not in allowed:
                    found[(section, name)] = found.get((section, name), 0) + 1
    return [f"{section} 的 {name}×{count}" for (section, name), count in sorted(found.items())]


def _inline_scalar(raw: str) -> tuple[str, str]:
    """一个 YAML 行内标量：返回 (去掉行尾注释后的原文, 取值)。

    带引号的值只去引号、不解转义 —— 这里只用来比对模型名与别名，足够了。
    """
    text = raw.strip()
    if text[:1] in ("'", '"'):
        quote = text[0]
        index = 1
        while index < len(text):
            char = text[index]
            if quote == '"' and char == "\\":
                index += 2
                continue
            if char == quote:
                if quote == "'" and text[index + 1:index + 2] == "'":
                    index += 2
                    continue
                return text[:index + 1], text[1:index]
            index += 1
        return text, text[1:]
    cut = re.search(r"(?:^|\s)#", text)
    plain = (text[:cut.start()] if cut else text).strip()
    return plain, plain


def apply_generation_source_policy(lines: list[str], *, keep_disabled: bool = False,
                                   stats: dict[str, int] | None = None,
                                   declares_exclusions=None,
                                    details: dict[str, dict[tuple[str, str], int]] | None = None,
                                    reactivate_scopes: set[tuple[str, str, str]] | None = None) -> list[str]:
    """生成器对源配置做的两项修复。只作用于上游凭证段里的条目，别的段一行不动。

    1. 重开被整条停用的凭证。管理面板里「停用这把密钥」写出来的就是 excluded-models 里的
       通配 `*`，它在模型注册层把这把凭证的全部模型都排除掉。主流程仅对本轮同凭据授权范围移除星号，其余排除项
       原样保留。两种情况不动：keep_disabled=True（命令行 --no-unsuppress）；该条目所在站点
       的声明明确写了 excluded-models（declares_exclusions 返回真，以声明为准）。
    2. 补真实模型名的注册。force-mapping 只把别名注册成对外的模型 ID，调用方用真实模型名
       就到不了这把凭证；所以每个「别名 + force-mapping」的模型前面要有一条同名、别名为空
       的注册。块里任何位置已经有就不再补；重复的同名空别名注册（只有 name 和 alias 两行的）
       合并成一条。

    按条目和字段的缩进范围判断，不靠「下一行是什么」：空行、任意缩进的注释（CPA 保存配置
    时会把独立注释行左对齐到列 0）、字段顺序不同、行尾带注释，都不影响识别。
    对自己的输出再执行一遍，逐字节不变。

    stats 收到：disabled（源里被整条停用的条目数）、reopened（本次重开）、declared（按站点
    声明保持原样）、plain_added（补的真实模型名注册）、plain_merged（合并掉的重复注册）、
    unrecognized（含通配 * 但写法不能安全改写、因而保持停用并已告警的条目数）。

    行内写法的 excluded-models（[..]）按 YAML 解析结果判断有没有通配 *，改写时沿用每个成员
    的原文：引号里的逗号和方括号、行尾备注里的方括号都不会被当成分隔。跨行的行内列表不改写，
    含 * 时明确告警（不点名密钥），不会不声不响地让条目继续停用。

    details 收到逐站的明细：{"disabled" | "reopened" | "declared" | "unrecognized": {(段, 主机): 条目数}}，
    日志和摘要据此列出「哪个站重开了几个」，不只给一个总数。里面没有密钥。
    """
    upstream = set(TYPE_TO_SECTION.values())
    counts = {"disabled": 0, "reopened": 0, "declared": 0, "plain_added": 0, "plain_merged": 0,
              "unrecognized": 0}
    key_re = re.compile(r"^([A-Za-z0-9_-]+):(.*)$")
    total = len(lines)

    def depth(text: str) -> int:
        return len(text) - len(text.lstrip(" "))

    def significant(text: str) -> bool:
        stripped = text.strip()
        return bool(stripped) and not stripped.startswith("#")

    def is_item(text: str) -> bool:
        stripped = text.lstrip(" ")
        return stripped == "-" or stripped.startswith("- ")

    def nested_end(start: int, key_depth: int, limit: int) -> int:
        """键行 start 的嵌套内容到哪里结束（不含）：最后一条属于它的有效行之后。
        块后面、属于下一个字段的空行和注释不算在内。"""
        end = start + 1
        for index in range(start + 1, limit):
            text = lines[index]
            if not significant(text):
                continue
            level = depth(text)
            if level > key_depth or (level == key_depth and is_item(text)):
                end = index + 1
            else:
                break
        return end

    def models_block(start: int, end: int, out: list[str]) -> None:
        first = next((i for i in range(start, end) if significant(lines[i])), None)
        if first is None or not is_item(lines[first]):
            out.extend(lines[start:end])
            return
        item_depth = depth(lines[first])
        starts = [i for i in range(first, end)
                  if significant(lines[i]) and depth(lines[i]) == item_depth and is_item(lines[i])]
        out.extend(lines[start:first])
        items = []
        for number, begin in enumerate(starts):
            finish = starts[number + 1] if number + 1 < len(starts) else end
            head = lines[begin]
            head_content = head.lstrip(" ")[1:].lstrip(" ")
            key_depth = len(head) - len(head_content)
            core = begin + 1
            fields: dict[str, str] = {}
            simple = True
            for index in range(begin, finish):
                text = lines[index]
                if not significant(text):
                    continue
                core = index + 1
                content = head_content if index == begin else (text.strip() if depth(text) == key_depth else "")
                found = key_re.match(content)
                if not found:
                    simple = False      # 嵌套内容或认不出的写法：这条不当作「只有两行的注册」
                    continue
                fields[found.group(1)] = found.group(2)
            if any(not significant(lines[index]) for index in range(begin + 1, core)):
                simple = False          # 条目内部夹着空行或注释，合并时不删
            name_raw, name = _inline_scalar(fields["name"]) if "name" in fields else ("", "")
            alias = _inline_scalar(fields["alias"])[1] if "alias" in fields else ""
            forced = _inline_scalar(fields.get("force-mapping", ""))[1].lower() == "true"
            items.append((begin, finish, core, set(fields), name_raw, name, alias, forced, simple))
        bare_names = {name for (_b, _f, _c, _k, _r, name, alias, _forced, _s) in items if name and not alias}
        seen: set[str] = set()
        for begin, finish, core, keys, name_raw, name, alias, forced, simple in items:
            if name and not alias:
                if name in seen and simple and keys <= {"name", "alias"}:
                    counts["plain_merged"] += 1
                    out.extend(lines[core:finish])      # 条目后面的空行与备注留给下一条
                    continue
                seen.add(name)
            elif name and forced and alias != name and name not in bare_names:
                pad = " " * item_depth
                out.append("%s- name: %s" % (pad, name_raw))
                out.append('%s  alias: ""' % pad)
                bare_names.add(name)
                seen.add(name)
                counts["plain_added"] += 1
            out.extend(lines[begin:finish])

    def flow_members(inner: str) -> list[str] | None:
        """行内列表方括号里的各个成员（原文）。引号里的逗号、括号不是分隔符；没闭合返回 None。"""
        parts: list[str] = []
        current = ""
        quote = ""
        nested = 0
        position = 0
        while position < len(inner):
            char = inner[position]
            if quote:
                current += char
                if quote == '"' and char == "\\":
                    current += inner[position + 1:position + 2]
                    position += 2
                    continue
                if char == quote:
                    if quote == "'" and inner[position + 1:position + 2] == "'":
                        current += "'"
                        position += 2
                        continue
                    quote = ""
            elif char in "'\"" and not current.strip():
                quote = char
                current += char
            elif char == "," and not nested:
                parts.append(current.strip())
                current = ""
            else:
                nested += (char in "[{") - (char in "]}")
                current += char
            position += 1
        if quote or nested:
            return None
        parts.append(current.strip())
        return [part for part in parts if part]

    def excluded_field(index: int, limit: int, prefix: str, rest: str, on_dash_line: bool,
                       field_depth: int, keep: str | None, where: str, out: list[str]) -> int:
        import yaml  # noqa: PLC0415

        value = rest.strip()
        # 行尾备注从哪里开始由 YAML 记号判断，不靠「最后一个 ] 之后」：备注里也可以有方括号。
        line = lines[index].rstrip()
        column = _yaml_comment_starts([line]).get(0)
        note = line[column:] if column is not None and len(line) - column < len(value) else ""
        flow_text = value[:len(value) - len(note)].strip()
        if flow_text.startswith("["):
            members = parsed = None
            if flow_text.endswith("]"):
                try:
                    parsed = yaml.safe_load(flow_text)
                except yaml.YAMLError:
                    parsed = None
                members = flow_members(flow_text[1:-1])
            last = index
            if not isinstance(parsed, list):
                # 一行没写完的行内列表：往下找到它在哪一行闭合。
                members = None
                for last in range(index + 1, limit):
                    if "]" not in lines[last]:
                        continue
                    try:
                        parsed = yaml.safe_load("key: " + value + "\n" + "\n".join(
                            " " + lines[row] for row in range(index + 1, last + 1)))["key"]
                    except (yaml.YAMLError, TypeError, KeyError):
                        parsed = None
                        continue
                    break
                if not isinstance(parsed, list):
                    out.append(lines[index])        # 认不出是什么：不动
                    return index + 1
            if not any(isinstance(item, str) and item == "*" for item in parsed):
                out.extend(lines[index:last + 1])
                return last + 1
            counts["disabled"] += 1
            if keep:
                counts["declared"] += keep == "declared"
                out.extend(lines[index:last + 1])
                return last + 1
            # 改写前核对：按原文切出来的成员必须和 YAML 解析出来的一一对应，否则宁可不动。
            recognised = members is not None and len(members) == len(parsed)
            if recognised:
                try:
                    recognised = all(yaml.safe_load(member) == item for member, item in zip(members, parsed))
                except yaml.YAMLError:
                    recognised = False
            if not recognised:
                counts["unrecognized"] += 1
                warn(f"{where}的 excluded-models 含通配 *（整条停用），但它的行内列表写法"
                     "（跨行或嵌套）本工具不能安全改写，本次保持原样、该条目仍然停用。"
                     "要重开请把它改成一行写完的 [..]、或每项一行的写法，也可以手工删掉其中的 *。")
                out.extend(lines[index:last + 1])
                return last + 1
            kept = [member for member, item in zip(members, parsed) if item != "*"]
            counts["reopened"] += 1
            if kept or on_dash_line:
                out.append(prefix + "excluded-models: [" + ", ".join(kept) + "]" + (" " + note if note else ""))
            elif note:
                out.append(" " * field_depth + note)
            return index + 1
        if value and not value.startswith("#"):
            out.append(lines[index])            # 其它写法（null、~、标量）：不动
            return index + 1
        end = nested_end(index, field_depth, limit)
        body = list(range(index + 1, end))
        first = next((i for i in body if significant(lines[i])), None)
        if first is None or not is_item(lines[first]):
            out.extend(lines[index:end])
            return end
        item_depth = depth(lines[first])

        def member(i: int) -> bool:
            return significant(lines[i]) and depth(lines[i]) == item_depth and is_item(lines[i])

        wildcard = {i for i in body if member(i) and _inline_scalar(lines[i].lstrip(" ")[1:])[1] == "*"}
        if not wildcard:
            out.extend(lines[index:end])
            return end
        counts["disabled"] += 1
        if keep:
            counts["declared"] += keep == "declared"
            out.extend(lines[index:end])
            return end
        counts["reopened"] += 1
        remaining = [i for i in body if i not in wildcard]
        if any(member(i) for i in remaining):
            out.append(lines[index])
        elif on_dash_line:
            out.append(prefix + "excluded-models: []" + (" " + value if value else ""))
        elif value:
            out.append(" " * field_depth + value)       # 键行行尾的备注单独留一行
        out.extend(lines[i] for i in remaining)         # 块里的备注与其余排除项留在原位
        return end

    def entry(section: str, start: int, end: int, out: list[str]) -> None:
        head = lines[start]
        head_content = head.lstrip(" ")[1:].lstrip(" ")
        field_depth = len(head) - len(head_content)

        def field(index: int):
            text = lines[index]
            if not significant(text):
                return None
            if index == start:
                return key_re.match(head_content)
            return key_re.match(text.strip()) if depth(text) == field_depth else None

        base_url = api_key = ""
        for index in range(start, end):
            found = field(index)
            if found and found.group(1) == "base-url" and not base_url:
                base_url = _inline_scalar(found.group(2))[1]
            elif found and found.group(1) == "api-key" and not api_key:
                api_key = _inline_scalar(found.group(2))[1]
        keep = None
        try:
            scope = (section, normalize_base_url(base_url, section), api_key) if base_url and api_key else None
        except (AttributeError, InjectorError, TypeError, ValueError):
            scope = None
        scope_authorized = reactivate_scopes is None or scope in reactivate_scopes
        if keep_disabled:
            keep = "global"
        elif declares_exclusions is not None and declares_exclusions(
                section, host_of(base_url) if base_url else "", api_key):
            keep = "declared"
        elif not scope_authorized:
            keep = "global"
        elif (reactivate_scopes is None or not scope_authorized) and any(
                DISABLED_MODEL_NAME in text for text in lines[start:end]):
            # The placeholder exclusion is removed only after a successful model refresh.
            import yaml
            try:
                entry_data = yaml.safe_load("\n".join(lines[start:end]))[0]
            except (yaml.YAMLError, KeyError, TypeError, IndexError):
                entry_data = None
            models = entry_data.get("models") if isinstance(entry_data, dict) else None
            if isinstance(models, list) and models and all(
                    isinstance(model, dict) and model.get("name") == DISABLED_MODEL_NAME for model in models):
                keep = "placeholder"
        index = start
        while index < end:
            text = lines[index]
            found = field(index)
            if found and found.group(1) == "excluded-models":
                prefix = head[:field_depth] if index == start else " " * field_depth
                where = f"{section} 里 {host_of(base_url) if base_url else '没有 base-url'} 的一个条目"
                tallied = ("disabled", "reopened", "declared", "unrecognized")
                before = [counts[name] for name in tallied]
                index = excluded_field(index, end, prefix, found.group(2), index == start, field_depth, keep,
                                       where, out)
                if details is not None:
                    site = (section, host_of(base_url) if base_url else "")
                    for name, old in zip(tallied, before):
                        if counts[name] != old:
                            bucket = details.setdefault(name, {})
                            bucket[site] = bucket.get(site, 0) + counts[name] - old
                continue
            if found and found.group(1) == "models" and (
                    not found.group(2).strip() or found.group(2).strip().startswith("#")):
                block_end = nested_end(index, field_depth, end)
                out.append(text)
                models_block(index + 1, block_end, out)
                index = block_end
                continue
            out.append(text)
            index += 1

    out: list[str] = []
    index = 0
    while index < total:
        line = lines[index]
        top = _TOP_KEY_RE.match(line)
        out.append(line)
        if not top or top.group(1) not in upstream:
            index += 1
            continue
        end = index + 1
        while end < total and not (significant(lines[end]) and depth(lines[end]) == 0 and not is_item(lines[end])):
            end += 1
        first = next((i for i in range(index + 1, end) if significant(lines[i])), None)
        if first is None or not is_item(lines[first]):
            out.extend(lines[index + 1:end])
            index = end
            continue
        entry_depth = depth(lines[first])
        starts = [i for i in range(first, end)
                  if significant(lines[i]) and depth(lines[i]) == entry_depth and is_item(lines[i])]
        out.extend(lines[index + 1:first])
        for number, begin in enumerate(starts):
            entry(top.group(1), begin, starts[number + 1] if number + 1 < len(starts) else end, out)
        index = end
    if stats is not None:
        stats.update(counts)
    return out


def _declared_exclusion_scopes(sites_path: str | None) -> tuple[set[tuple[str, str]], set[tuple[str, str, str]]]:
    """站点声明里明确写了 excluded-models 的范围：({(段, 主机)}, {(段, 主机, 密钥)})。

    只为入口策略服务：这些条目的 excluded-models 以声明为准，入口处不替它重开。
    声明文件读不了或格式不对时返回空集合 —— 正式的声明加载在后面，会给出明确报错。
    """
    sections: set[tuple[str, str]] = set()
    keys: set[tuple[str, str, str]] = set()
    path = sites_path or os.path.join(program_dir(), SITES_FILE_NAME)
    if not os.path.isfile(path):
        return sections, keys
    try:
        import yaml  # noqa: PLC0415

        with open(path, "r", encoding="utf-8-sig") as handle:
            document = yaml.safe_load(handle) or {}
        for site in (document.get("sites") or []) if isinstance(document, dict) else ():
            if not isinstance(site, dict) or not site.get("host"):
                continue
            host = host_of(str(site["host"]))
            for section, body in (site.get("sections") or {}).items():
                if not isinstance(body, dict):
                    continue
                if isinstance(body.get("props"), dict) and "excluded-models" in body["props"]:
                    sections.add((str(section), host))
                for key, overrides in (body.get("key-props") or {}).items():
                    if isinstance(overrides, dict) and "excluded-models" in overrides:
                        keys.add((str(section), host, str(key).strip()))
    except Exception:  # noqa: BLE001
        return set(), set()
    return sections, keys


def _live_audit_entry_nodes(lines):
    import yaml
    return {key.value: value.value for key, value in yaml.compose("\n".join(lines)).value
            if key.value in SECTION_KIND and isinstance(value, yaml.SequenceNode)}


def _live_audit_yaml_end(node):
    import yaml
    if isinstance(node, yaml.MappingNode) and not node.flow_style:
        return max((_live_audit_yaml_end(value) for _, value in node.value), default=node.start_mark.line + 1)
    if isinstance(node, yaml.SequenceNode) and not node.flow_style:
        return max((_live_audit_yaml_end(value) for value in node.value), default=node.start_mark.line + 1)
    return node.end_mark.line + bool(node.end_mark.column)


def _live_audit_disabled_edits(lines, node, *, exclude=True):
    import yaml
    if node.flow_style:
        first, last = node.start_mark, node.end_mark
        if first.line != last.line:
            raise InjectorError("多行流式凭据不能安全地写入占位停用；已保留正式文件")
        entry = yaml.safe_load(lines[first.line][first.column:last.column])
        entry["weight"] = 0
        if exclude:
            entry["excluded-models"] = list(dict.fromkeys([*(entry.get("excluded-models") or ()), "*"]))
        rendered = yaml.safe_dump(entry, default_flow_style=True, allow_unicode=True,
                                  sort_keys=False, width=2**31-1).strip()
        line = lines[first.line][:first.column] + rendered + lines[last.line][last.column:]
        return [(first.line, first.line + 1, [line])]
    edits, missing = [], []
    fields = {key.value: (key, value) for key, value in node.value}
    indent = " " * node.start_mark.column
    wanted = [("weight", "0")] + ([("excluded-models", "['*']")] if exclude else [])
    for field, rendered in wanted:
        if field not in fields:
            missing.append(f"{indent}{field}: {rendered}")
            continue
        key, value = fields[field]
        first, end = key.start_mark.line, _live_audit_yaml_end(value)
        if field == "excluded-models" and isinstance(value, yaml.SequenceNode):
            if any(item.value == "*" for item in value.value):
                # Already disabled. Preserve independent exclusions and all their notes verbatim.
                continue
            if not value.flow_style:
                edits.append((end, end, [" " * value.start_mark.column + "- '*'"]))
                continue
            row, col = value.end_mark.line, value.end_mark.column - 1
            suffix = ""
            if value.value:
                mark = value.value[-1].end_mark
                fragment = "\n".join(lines[mark.line:row + 1])
                suffix = fragment[:len(fragment) - len(lines[row]) + col][mark.column:]
            comma = ", " if value.value and not any(part.partition("#")[0].strip() == ","
                                                   for part in suffix.splitlines()) else ""
            edits.append((row, row + 1, [lines[row][:col] + comma + "'*'" + lines[row][col:]]))
            continue
        if first == value.start_mark.line == value.end_mark.line:
            line = lines[first][:value.start_mark.column] + rendered + lines[first][value.end_mark.column:]
            edits.append((first, end, [line]))
        else:
            comments = [line for line in lines[first+1:end] if line.lstrip().startswith("#")]
            key_line = lines[first]
            colon = key.end_mark.column
            comments_tail = key_line[colon+1:]
            suffix = comments_tail if comments_tail.strip().startswith("#") else ""
            edits.append((first, end, [f"{key_line[:colon+1]} {rendered}{suffix}", *comments]))
    if missing:
        end = _live_audit_yaml_end(node)
        edits.append((end, end, missing))
    return edits


def _remove_model_ranges(lines: list[str], section: str, host: str,
                         names: set[str], *, entry_index=None) -> tuple[list[str], list[str]]:
    """Edit only the verified entry and leave unrelated YAML text in place."""
    import yaml
    nodes = _live_audit_entry_nodes(lines).get(section, ())
    if entry_index is None:
        matches = [(index, node) for index, node in enumerate(nodes)
                   if any(key.value == "base-url" and urlsplit(value.value).hostname == host
                          for key, value in node.value)]
        if len(matches) != 1:
            raise InjectorError(f"{host}/{section}: 模型裁剪必须指定唯一上游条目")
        entry_index = matches[0][0]
    node = nodes[entry_index]
    fields = {key.value: value for key, value in node.value}
    models = fields.get("models")
    if not isinstance(models, yaml.SequenceNode):
        return lines, []
    pairs = [(item, next((value.value for key, value in item.value if key.value == "name"), ""))
             for item in models.value if isinstance(item, yaml.MappingNode)]
    removed = [name for _, name in pairs if name in names]
    if not removed:
        return lines, []
    empty = len(removed) == len(models.value)
    # Inline provider/key/model collections share physical lines. Edit the whole
    # affected provider value in one splice; independent line edits would overlap.
    key_nodes = fields.get("api-key-entries")
    if node.flow_style or (empty and getattr(key_nodes, "flow_style", False)):
        parsed = yaml.safe_load("\n".join(lines))[section][entry_index]
        parsed["models"] = [m for m in parsed["models"] if m["name"] not in names]
        if empty:
            parsed["models"] = [{"name": DISABLED_MODEL_NAME, "alias": ""}]
            if section == SECTION_OPENAI and isinstance(parsed.get("api-key-entries"), list):
                for key in parsed["api-key-entries"]:
                    key["weight"] = 0
            else:
                parsed.update({"weight": 0, "excluded-models": list(dict.fromkeys(
                    [*(parsed.get("excluded-models") or ()), "*"]))})
        return _replace_audited_provider(lines, node, [parsed]), removed
    if models.flow_style:
        first, last = models.start_mark, models.end_mark
        if first.line != last.line:
            raise InjectorError("多行流式模型清单不能安全裁剪；已保留正式文件")
        kept = [yaml.safe_load(lines[first.line][item.start_mark.column:item.end_mark.column])
                for item, name in pairs if name not in names]
        if empty:
            kept = [{"name": DISABLED_MODEL_NAME, "alias": ""}]
        rendered = yaml.safe_dump(kept, default_flow_style=True, allow_unicode=True,
                                  sort_keys=False, width=2**31-1).strip()
        edits = [(first.line, first.line+1, [lines[first.line][:first.column] + rendered + lines[first.line][last.column:]])]
    else:
        edits = []
        for item, name in pairs:
            if name in names:
                first, end = item.start_mark.line, _live_audit_yaml_end(item)
                comments = [line for line in lines[first:end] if line.lstrip().startswith("#")]
                if empty and not edits:
                    indent = " " * models.start_mark.column
                    comments.insert(0, f"{indent}- name: {DISABLED_MODEL_NAME}")
                    comments.insert(1, f'{indent}  alias: ""')
                edits.append((first, end, comments))
    if empty:
        if section == SECTION_OPENAI and isinstance(fields.get("api-key-entries"), yaml.SequenceNode):
            for credential in fields["api-key-entries"].value:
                edits.extend(_live_audit_disabled_edits(lines, credential, exclude=False))
        else:
            edits.extend(_live_audit_disabled_edits(lines, node))
    result = list(lines)
    for first, end, replacement in sorted(edits, key=lambda item: item[:2], reverse=True):
        result[first:end] = replacement
    return result, removed


def _live_audit_permission_group(document, row):
    section, address = row["section"], row["base_url"]
    entry = document[section][row["entry_index"]]
    key = (entry.get("api-key-entries") or [entry])[row["key_index"]].get("api-key")
    inventory = _site_inventory_module()
    meta = SITE_MODEL_INVENTORY.get(host_of(address), {}).get(inventory.SITE_KEY, {})
    records = meta.get("credential_model_lists", {})
    record = (records.get(inventory.credential_model_binding(address, key, section)) or
              records.get(inventory.credential_model_binding(address, key)) or {})
    if record.get("permission_group_verified") is True and record.get("complete") is True and inventory.checked_on(record):
        group = record.get("permission_group")
        return group if isinstance(group, str) and group else None
    return None


def _run_live_model_audit(document, timeout, cache):
    import model_audit
    if PROBE_DENY_PROBLEM:
        raise InjectorError("自定义禁探名单无法核实，停止逐凭据终检，已保留正式文件")
    report = model_audit.audit_document(document, timeout, deny_extra=PROBE_DENY_EXTRA,
                                        normalize=normalize_base_url, credential_id=credential_id,
                                        accepted_website=LIVE_WEBSITE_SELECTION, cache=cache)
    inventory = _site_inventory_module()
    if inventory is not None:
        for row in report.get("rows") or []:
            try:
                entry = document[row["section"]][row["entry_index"]]
                key = (entry.get("api-key-entries") or [entry])[row["key_index"]].get("api-key")
                if key:
                    row["binding"] = inventory.credential_model_binding(row["base_url"], key, row["section"])
            except (KeyError, IndexError, TypeError):
                pass
    return report

def _complete_website_models(host: str, section: str, binding: str | None = None) -> set[str]:
    """Website models only when the record is bound to this credential/group.

    A site-wide public/authenticated listing can contain models from other
    groups (NewAPI's 441-entry page is the canonical example).  It must not
    protect a model that this key's own /v1/models cannot serve, or the runtime
    keeps returning 503 model_not_found.  Only a complete, explicitly
    permission-group-verified credential record is authoritative here.
    """
    if not binding:
        return set()
    body = (SITE_MODEL_INVENTORY.get(host) or {}).get("site") or {}
    records = body.get("credential_model_lists") or {}
    record = records.get(binding) if isinstance(records, dict) else None
    if not isinstance(record, dict) or record.get("complete") is not True:
        return set()
    if record.get("permission_group_verified") is not True:
        return set()
    return {model_key(name) for name in record.get("models") or () if isinstance(name, str)}

def _write_model_mismatch_report(output_path: str, report: list[dict]) -> None:
    """Persist per-key model mismatches next to the generated config."""
    path = os.path.join(os.path.dirname(os.path.abspath(output_path)), "model-mismatches.json")
    _write_pre_rules_evidence(path, report)


def _replace_audited_provider(lines, node, providers):
    """Splice one provider node and preserve the surrounding sequence and notes."""
    import yaml
    first, end = node.start_mark.line, _live_audit_yaml_end(node)
    original = lines[first:end]
    refs = _yaml_reference_tokens(original)
    anchors = {name for _, sigil, name in refs if sigil == "&"}
    if anchors and any(sigil == "*" and name in anchors and not first <= row < end
                       for row, sigil, name in _yaml_reference_tokens(lines)):
        raise InjectorError("兼容上游被外部 YAML 锚点引用，无法安全拆分目录")
    prefix = lines[first][:node.start_mark.column]
    parent_flow = not prefix.rstrip().endswith("-")
    if parent_flow:
        if not node.flow_style:
            raise InjectorError("无法定位上游列表项，已保留正式文件")
        last = node.end_mark
        parts = [yaml.safe_dump(provider, default_flow_style=True, allow_unicode=True,
                                sort_keys=False, width=2**31-1).strip() for provider in providers]
        # Only replace bytes inside the braces. Neighboring items may use the same line.
        line = prefix + ", ".join(parts) + lines[last.line][last.column:]
        comments = [" " * node.start_mark.column + original[row][col:]
                    for row, col in _yaml_comment_starts(original).items()
                    if (row > 0 or col >= node.start_mark.column)
                    and (first + row < last.line or col < last.column)]
        return lines[:first] + comments + line.splitlines() + lines[last.line + 1:]
    indent = prefix[:prefix.index("-")]
    notes = _yaml_comment_starts(original)
    replacement = [indent + original[row][column:] for row, column in notes.items()]
    for provider in providers:
        rendered = _render_yaml_field("provider", [provider], "")[1:]
        replacement.extend(indent + line[2:] for line in rendered)
    return lines[:first] + replacement + lines[end:]


def _split_audited_provider(lines, index, entry, groups):
    """Keep one provider per observed directory in the official provider-level schema."""
    node = _live_audit_entry_nodes(lines)[SECTION_OPENAI][index]
    # The official reader associates models with the provider's config index. Keep its
    # name, URL, key, proxy and connection pool intact so each auth ID stays stable.
    providers = []
    for missing, indices in groups.items():
        keys = [entry["api-key-entries"][i] for i in indices]
        models = [model for model in entry["models"] if model["name"] not in missing]
        if not models:
            models = [{"name": DISABLED_MODEL_NAME, "alias": ""}]
            keys = [dict(key, weight=0) for key in keys]
        providers.append(dict(entry, models=models, **{"api-key-entries": keys}))
    return _replace_audited_provider(lines, node, providers)


def _locate_pruned_credentials(document, scopes):
    """Keep audit-time indices and locate the same credential after provider splits."""
    inventory = _site_inventory_module()
    positions = {}
    if inventory is not None:
        for section in {scope["section"] for scope in scopes}:
            for index, entry in enumerate(document.get(section) or []):
                base = entry.get("base-url", "")
                for key_index, item in enumerate(entry.get("api-key-entries") or [entry]):
                    key = item.get("api-key")
                    if key and base:
                        binding = inventory.credential_model_binding(base, key, section)
                        positions.setdefault((section, binding), []).append((index, key_index))
    for scope in scopes:
        for item in scope["keys"]:
            matches = positions.get((scope["section"], item.get("binding")), [])
            item["final_entry_index"], item["final_key_index"] = matches[0] if len(matches) == 1 else (None, None)
            item["final_location"] = "unique" if len(matches) == 1 else "ambiguous" if matches else "unresolved"


def _audit_missing_scopes(document, rows):
    scopes = {}
    for row in rows:
        if row["status"] != "mismatch":
            continue
        scope = (row["section"], row["base_url"], _live_audit_permission_group(document, row))
        section, address, group = scope
        report = scopes.setdefault(scope, {"host": row["host"], "section": section,
                                          "base_url": _evidence_url(address), "group": group, "keys": []})
        report["keys"].append({"credential": row["credential"], "binding": row.get("binding"),
                               "entry_index": row["entry_index"], "key_index": row["key_index"],
                               "model_count": row["live_count"],
                               "missing": [_evidence_text(name) or "[redacted]" for name in row["missing"]]})
    return list(scopes.values())


def prune_live_mismatches(document: dict, lines: list[str], output_path: str,
                          timeout: float = 12.0, *, cache=None) -> tuple[list[str], dict, dict]:
    """Remove only models disproved by the credential serving the generated scope."""
    report = _run_live_model_audit(document, timeout, cache)
    entries = {}
    for row in report["rows"]:
        entries.setdefault((row["section"], row["entry_index"]), []).append(row)
    missing_scopes = _audit_missing_scopes(document, report["rows"])
    changed = []
    for (section, index), rows in sorted(entries.items(), reverse=True):
        mismatches = [row for row in rows if row["status"] == "mismatch"]
        if not mismatches:
            continue
        missing_by_key = {row["key_index"]: frozenset(row["missing"]) for row in mismatches}
        entry = document[section][index]
        groups = {}
        for i in range(len(entry.get("api-key-entries") or [entry])):
            # Unchecked credentials retain their own declaration.
            groups.setdefault(missing_by_key.get(i, frozenset()), []).append(i)
        if len(groups) > 1:
            lines = _split_audited_provider(lines, index, entry, groups)
        else:
            names = next(iter(groups))
            lines, removed = _remove_model_ranges(lines, section, mismatches[0]["host"], names, entry_index=index)
            if set(removed) != names:
                raise InjectorError("逐凭据裁剪无法定位全部模型原名，已保留正式文件")
        for row in mismatches:
            changed.append({"host": row["host"], "section": section, "credential": row["credential"],
                            "binding": row.get("binding"),
                            "removed": [_evidence_text(name) or "[redacted]" for name in row["missing"]]})
    if changed:
        document = _integrity_module().load_document(lines, policy=sys.modules[__name__])
    return lines, document, {"changed": changed, "observed_mismatches": missing_scopes}


def prune_policy_models(document: dict, lines: list[str], *, frozen_scopes=()) -> tuple[list[str], dict, list[dict]]:
    """Last-mile safety: enforce protocol family + two newest generations.

    Live audit handles what the upstream says.  This pass handles what the
    generator itself may still have inherited from a stale source/config or a
    catalogue fallback.  It only removes models, never adds them, so a valid
    upstream model cannot be invented here.
    """
    removed_report = []
    for section in dict.fromkeys(TYPE_TO_SECTION.values()):
        kind = SECTION_KIND.get(section)
        if kind not in ("codex", "claude", "gemini", "grok", "openai"):
            continue
        for index in range(len(document.get(section) or []) - 1, -1, -1):
            entry = document[section][index]
            if not isinstance(entry, dict):
                continue
            names = [m.get("name") for m in entry.get("models") or [] if isinstance(m, dict) and m.get("name")]
            if not names:
                continue
            host = host_of(str(entry.get("base-url") or ""))
            if frozen_scopes and entry.get("base-url"):
                base = normalize_base_url(entry["base-url"], section)
                if any((section, base, row.get("api-key")) in frozen_scopes
                       for row in entry.get("api-key-entries", [entry]) or () if isinstance(row, dict)):
                    continue
            if operator_models_for(host, section) is not None:
                continue
            declared = declared_model_specs(host, section)
            required = {m.name for m in declared.values() if getattr(m, "required", False)}
            excluded = entry.get("excluded-models") or []
            if isinstance(excluded, list) and "*" in excluded:
                admitted = [name for name in names if is_disabled_placeholder(name)]
                desired = admitted or [DISABLED_MODEL_NAME]
            else:
                admitted = [name for name in names if is_disabled_placeholder(name) or _admitted_model_family(name, kind, set(names), ())]
                desired = select_family_generations(admitted, kind, endpoint_models=set(names),
                                                      required_models=required, text_models=())
                # select_family_generations already applies the admitted required
                # exceptions. Re-appending them here would bypass the age floor.
            extra = set(names) - set(desired)
            if not extra:
                continue
            lines, removed = _remove_model_ranges(lines, section, host_of(str(entry.get("base-url") or "")),
                                                  extra, entry_index=index)
            if removed:
                removed_report.append({"section": section, "host": host_of(str(entry.get("base-url") or "")),
                                       "removed": removed})
                log(f"[模型规范] {section} {host_of(str(entry.get('base-url') or ''))}: 移除不在 "
                    "协议族/最新两代范围: " + "、".join(removed))
    if removed_report:
        document = _integrity_module().load_document(lines, policy=sys.modules[__name__])
    return lines, document, removed_report


def _agentrouter_gemini_host_ok(value: Any) -> bool:
    try:
        parts = urlsplit(str(value or "").strip())
        return parts.scheme in ("http", "https") and (parts.hostname or "").lower() == "agentrouter.org"
    except ValueError:
        return False


def _agentrouter_gemini_reference_headers(document: dict) -> dict[str, Any] | None:
    for entry in document.get(SECTION_GEMINI) or []:
        if not isinstance(entry, dict) or not _agentrouter_gemini_host_ok(entry.get("base-url")):
            continue
        headers = entry.get("headers")
        if not isinstance(headers, dict):
            continue
        if (str(headers.get("user-agent", "")).strip().lower().startswith("codex-tui")
                and str(headers.get("originator", "")).strip() == "codex-tui"
                and str(headers.get("version", "")).strip()
                and str(headers.get("accept", "")).strip().lower() == "text/event-stream"):
            return headers
    return None


def apply_agentrouter_gemini_headers(lines: list[str], reference_lines: list[str] | None = None) -> tuple[list[str], dict[str, Any]]:
    """Synchronize AgentRouter's Gemini-type request headers only.

    Scope: gemini-api-key entries whose base-url is agentrouter.org.  The
    references are the user's two hand-corrected Gemini entries (complete
    Codex CLI identity headers).  All 21 Gemini entries get exactly that
    header object; API keys, models, model metadata, priority, weight,
    request-scoped-errors, and every codex-api-key line are left untouched.
    Line-preserving edit; no YAML re-serialization of the whole file.
    """
    import copy
    import yaml
    from yaml.nodes import MappingNode, SequenceNode

    def parse_headers(source: list[str]):
        doc = yaml.safe_load("\n".join(source)) or {}
        return _agentrouter_gemini_reference_headers(doc)

    headers = parse_headers(reference_lines if reference_lines is not None else lines)
    if headers is None:
        # A freshly generated config has no hand-corrected Gemini example:
        # take the complete Codex identity from an AgentRouter Codex entry.
        doc = yaml.safe_load("\n".join(reference_lines if reference_lines is not None else lines)) or {}
        for entry in doc.get(SECTION_CODEX) or []:
            if isinstance(entry, dict) and _agentrouter_gemini_host_ok(entry.get("base-url")):
                h = entry.get("headers")
                if isinstance(h, dict) and str(h.get("user-agent", "")).lower().startswith("codex-tui"):
                    headers = h
                    break
    if headers is None:
        return lines, {"changed": False, "reason": "no_reference_headers"}
    headers = copy.deepcopy(headers)
    text = "\n".join(lines)
    try:
        document = yaml.safe_load(text) or {}
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except Exception:
        return lines, {"changed": False, "reason": "invalid_yaml"}
    if not isinstance(root, MappingNode):
        return lines, {"changed": False, "reason": "root_not_mapping"}
    gemini = [e for e in (document.get(SECTION_GEMINI) or []) if isinstance(e, dict)]
    value_node = next((v for k, v in root.value if getattr(k, "value", None) == SECTION_GEMINI), None)
    if not isinstance(value_node, SequenceNode):
        return lines, {"changed": False, "reason": "no_gemini_section"}
    nodes = list(value_node.value)
    changed = 0
    ranges: list[tuple[int, int]] = []
    for entry, node in zip(gemini, nodes):
        if not isinstance(node, MappingNode) or not _agentrouter_gemini_host_ok(entry.get("base-url")):
            continue
        if entry.get("headers") == headers:
            continue
        header_pair = next(((k, v) for k, v in node.value if getattr(k, "value", None) == "headers"), None)
        if header_pair is None:
            continue
        key_node, header_value = header_pair
        ranges.append((key_node.start_mark.line, header_value.end_mark.line))
        changed += 1
    if not ranges:
        return lines, {"changed": False, "reason": "agentrouter_gemini_headers_already_match"}
    dumped = yaml.safe_dump({"headers": headers}, allow_unicode=True, sort_keys=False,
                            default_flow_style=False, width=1000).splitlines()
    replacement = ["    " + line if line else "" for line in dumped]
    output = list(lines)
    for start, end in sorted(ranges, reverse=True):
        output[start:end] = replacement
    return output, {"changed": True, "updated_gemini_headers": changed}


def validate_live_models(document: dict, output_path: str, timeout: float = 12.0, *, cache=None) -> dict:
    """Fail before writing if a credential's generated model set exceeds its evidence."""
    report = _run_live_model_audit(document, timeout, cache)
    mismatches = [row for row in report["rows"] if row["status"] == "mismatch"]
    unchecked = [row for row in report["rows"] if row["status"] == "skipped"]
    if mismatches:
        detail = "；".join("%s/%s Key %s 缺少模型：%s" %
                          (row["host"], row["section"], row["credential"], "、".join(row["missing"]))
                          for row in mismatches)
        warn("[模型核对] 逐凭据复核仍有缺失：" + detail)
    if unchecked:
        warn(f"逐凭据终检：{len(unchecked)} 项未核验，包含停用、禁探或未读到目录的凭据")
    return {"checked": report["summary"]["checked"], "unchecked": len(unchecked),
            "mismatches": len(mismatches), "ok": report["summary"]["ok"]}


def _evidence_text(value: Any) -> str:
    if not isinstance(value, str) or not value or not value.isprintable():
        return ""
    if any(secret and secret in value for secret in _KNOWN_SECRETS):
        return ""
    if re.search(r"(?i)\b(?:sk-[\w-]{20,}|Bearer\s+[\w.-]{15,}|eyJ[\w.-]{35,})", value):
        return ""
    return value


def _evidence_url(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    try:
        parsed = urlsplit(value)
        if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None
                or parsed.password is not None):
            return ""
        return _evidence_text(urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", "")))
    except ValueError:
        return ""


def _website_collection_acceptance(args=None, current_rows=None) -> dict[str, Any]:
    requested = bool(args is not None and getattr(args, "browser_login", False)
                     and getattr(args, "refresh_site_inventory", False))
    if not requested:
        return {"requested": False, "status": "not_requested", "complete": None,
                "failure_count": 0, "failed_hosts": []}
    current_rows = current_rows or []
    captured_hosts = {
        _evidence_text(row.get("host")) for row in current_rows
        if isinstance(row, dict) and row.get("eligible_for_current_run") is True
        and row.get("status") == "captured"
        and row.get("source_kind") in {"website_session", "browser_session"}
        and row.get("login_verified") is True
        and row.get("complete") is True
        and type(row.get("page_count")) is int and row.get("page_count") > 0
    }
    failures = {_evidence_text(host): _evidence_text(reason)
                for host, reason in BROWSER_INVENTORY_FAILURES.items()}
    required_hosts = set(BROWSER_INVENTORY_REQUIRED_HOSTS)
    operator_fallback_hosts = []
    for host in required_hosts:
        status = BROWSER_INVENTORY_STATUS.get(host, {})
        if host in captured_hosts and status.get("status") == "captured":
            continue
        fallback_sections = status.get("operator_fallback_sections")
        if (status.get("operator_fallback_complete") is True
                and isinstance(fallback_sections, list) and fallback_sections):
            failures.pop(host, None)
            operator_fallback_hosts.append(host)
            continue
        if host not in failures:
            status_reason = _evidence_text(status.get("reason")) or _evidence_text(status.get("status"))
            failures[host] = status_reason or "no_complete_current_website_receipt"
    if not required_hosts and not BROWSER_INVENTORY_STATUS:
        failures["(all sites)"] = "no_site_collection_status_recorded"
    failed_hosts = sorted(host for host in failures if host)
    captured_hosts = sorted(host for host in captured_hosts if host in required_hosts)
    return {
        "requested": True,
        "status": ("failed" if failed_hosts else
                   "passed_with_operator_fallback" if operator_fallback_hosts else "passed"),
        "complete": not failed_hosts,
        "failure_count": len(failed_hosts),
        "failed_hosts": failed_hosts,
        "failure_details": [{"host": host, "reason": failures[host]} for host in failed_hosts],
        "required_hosts": sorted(required_hosts),
        "captured_hosts": captured_hosts,
        "operator_fallback_hosts": sorted(operator_fallback_hosts),
    }


def _enforce_website_collection_acceptance(acceptance: dict[str, Any]) -> None:
    """Block formal generation when a requested current website refresh is incomplete."""
    if acceptance.get("requested") is not True:
        return
    if (acceptance.get("status") in {"passed", "passed_with_operator_fallback"}
            and acceptance.get("complete") is True):
        return
    failed_hosts = [str(host) for host in acceptance.get("failed_hosts", []) if host]
    host_text = "、".join(failed_hosts) if failed_hosts else "未核验站点"
    raise InjectorError(
        f"本轮代表账号网页采集验收失败（{host_text}），规则前证据已保留；未写出正式配置。")


def _pre_rules_evidence_requested(args) -> bool:
    if args is None or getattr(args, "dry_run", False):
        return False
    if getattr(args, "pre_rules_evidence", False):
        return True
    return bool(getattr(args, "browser_login", False)
                and getattr(args, "refresh_site_inventory", False))


def _capture_pre_rules_evidence(website: list[dict], source_digest: str | None, args=None) -> dict[str, Any]:
    def names(items):
        return list(dict.fromkeys(text for item in items if (text := _evidence_text(item))))

    web_rows = []
    for event in website:
        row = {key: event[key] for key in ("mode", "status", "source_kind", "login_verified", "complete", "page_count")}
        timestamp = _evidence_text(event.get("observed_at"))
        row.update(host=_evidence_text(event.get("host")), source=_evidence_url(event.get("source")),
                   observed_at=timestamp, models=names(event.get("models") or ()))
        recipe = SITE_MODEL_SOURCE_RECIPES.get(row["host"], {})
        row["visible_directory"] = False
        if row["source_kind"] == "website_public" and event.get("visible_directory") is True:
            from browser_inventory import visible_public_directory
            row["visible_directory"] = visible_public_directory(
                row["host"], recipe, event.get("source"), row["models"], row["page_count"],
                event.get("visible_directory"), row["complete"])
        row["login_required"] = recipe.get("login_required") is True and not row["visible_directory"]
        operator_listing_exception = (row["source_kind"] == "operator_listing"
                                      and recipe.get("platform_type") == "linuxdo")
        row["eligible_for_online_union"] = bool(
            row["status"] == "captured" and row["complete"] is True and row["source"] and timestamp
            and type(row["page_count"]) is int and row["page_count"] > 0
            and recipe.get("platform_type") != "sub2api"
            and (operator_listing_exception
                 or (row["source_kind"] == "website_public" and row["visible_directory"])
                 or (row["source_kind"] == "website_session" and row["login_verified"] is True)))
        # This row came from the current collection callback. Keep a separate
        # field so retained inventory cannot look like current-run evidence.
        row["eligible_for_current_run"] = bool(row["eligible_for_online_union"])
        if event.get("endpoint_rows") is not None:
            row["endpoint_rows"] = [
                {"name": name, "endpoint_types": names(item.get("endpoint_types") or ()),
                 "available": item.get("available") if type(item.get("available")) is bool else None}
                for item in event["endpoint_rows"] if isinstance(item, dict) and (name := _evidence_text(item.get("name")))
            ]
        web_rows.append(row)

    current = {(row["host"], row["source"], row["observed_at"]) for row in web_rows}
    retained = []
    for host, scope in sorted(SITE_MODEL_INVENTORY.items()):
        site = scope.get("site") or {}
        listings = [(kind, site.get(kind)) for kind in ("public_listing", "authenticated_listing", "operator_listing")]
        listings += [("browser_model_lists", value) for value in (site.get("browser_model_lists") or {}).values()]
        listings += [("credential_model_lists", value) for value in (site.get("credential_model_lists") or {}).values()]
        for kind, item in listings:
            if not isinstance(item, dict):
                continue
            source = _evidence_url(item.get("source"))
            stamp = _evidence_text(item.get("fetched_at"))
            if (_evidence_text(host), source, stamp) in current:
                continue
            retained_row = {"host": _evidence_text(host), "source": source, "fetched_at": stamp,
                            "source_kind": kind, "section": _evidence_text(item.get("section")),
                            "model_count": len(item.get("models") or ()), "complete": item.get("complete") is True,
                            "eligible_for_current_run": False,
                            "current_run_status": ("failed_refresh" if host in BROWSER_INVENTORY_FAILURES
                                                    else "not_refreshed")}
            retained.append(retained_row)
            # Keep the website evidence section self-contained when a complete
            # cached listing is reused. Credential-specific lists remain only
            # in retained_inventory because they are not site-wide catalogues.
            if kind in {"public_listing", "authenticated_listing", "operator_listing", "browser_model_lists"}:
                retained_event = {
                    "mode": "retained",
                    "status": "retained",
                    "source_kind": ("website_session" if kind == "authenticated_listing" else
                                    "website_public" if kind == "public_listing" else kind),
                    "login_verified": item.get("login_verified") is True,
                    "complete": item.get("complete") is True,
                    "page_count": item.get("page_count"),
                    "host": _evidence_text(host),
                    "source": source,
                    "observed_at": stamp,
                    "models": names(item.get("models") or ()),
                    "visible_directory": item.get("visible_directory") is True,
                }
                if isinstance(item.get("endpoint_rows"), list):
                    retained_event["endpoint_rows"] = item["endpoint_rows"]
                recipe = SITE_MODEL_SOURCE_RECIPES.get(retained_event["host"], {})
                retained_operator_exception = (retained_event["source_kind"] == "operator_listing"
                                               and recipe.get("platform_type") == "linuxdo")
                retained_event["eligible_for_online_union"] = bool(
                    retained_event["complete"] and retained_event["source"] and retained_event["observed_at"]
                    and type(retained_event["page_count"]) is int and retained_event["page_count"] > 0
                    and recipe.get("platform_type") != "sub2api"
                    and (retained_operator_exception
                         or (retained_event["source_kind"] == "website_public" and retained_event["visible_directory"])
                         or (retained_event["source_kind"] == "website_session"
                             and retained_event["login_verified"] is True)))
                # Retained rows are historical H evidence. They never prove
                # that this batch refreshed the site. A failed refresh also
                # removes them from the online union for this batch.
                retained_event["eligible_for_current_run"] = False
                retained_event["current_run_status"] = (
                    "failed_refresh" if host in BROWSER_INVENTORY_FAILURES else "not_refreshed")
                if host in BROWSER_INVENTORY_FAILURES:
                    retained_event["eligible_for_online_union"] = False
                web_rows.append(retained_event)

    directory = []
    for item in PROBE_RESULTS:
        sent = item.attempted is True
        source = _evidence_url(item.models_source)
        models = names(item.models) if sent and item.http_status == 200 and source else []
        if not sent:
            skip = item.skipped_reason or ""
            if "禁探" in skip:
                state = "probe_denied"
            elif "冷却" in skip:
                state = "cooldown" if "无法" not in skip and "异常" not in skip else "guard_unavailable"
            else:
                state = "not_sent"
        elif item.http_status != 200:
            state = "http_error" if item.http_status is not None else "transport_error"
        elif not source:
            state = "invalid_directory"
        else:
            state = "complete_directory" if models else "empty_directory" if not item.models else "redacted_directory"
        directory.append({"host": _evidence_text(item.host), "section": _evidence_text(item.section),
                          "origin": _evidence_url(item.origin), "source": source, "attempted": sent,
                          "status": item.http_status, "evidence_status": state, "models": models,
                          "checked_at": _evidence_text(item.probed_at)})
    platform_rows = []
    for item in sorted(SITE_PLATFORM_CLASSIFICATIONS.values(), key=lambda row: (row.get("host", ""), row.get("origin", ""))):
        catalog = item.get("website_catalog") or {}
        platform_rows.append({
            "host": _evidence_text(item.get("host")),
            "origin": _evidence_url(item.get("origin")),
            "group": _evidence_text(item.get("group")),
            "platform": _evidence_text(item.get("platform")),
            "status": _evidence_text(item.get("status")),
            "reason": _evidence_text(item.get("reason")),
            "source": _evidence_url(item.get("source")),
            "http_status": item.get("http_status"),
            "transport": _evidence_text(item.get("transport")),
            "login_method": _evidence_text(item.get("login_method")),
            "page": _evidence_url(item.get("page")),
            "website_catalog": ({
                "status": _evidence_text(catalog.get("status")),
                "complete": catalog.get("complete") is True,
                "reason": _evidence_text(catalog.get("reason")),
                "source": _evidence_url(catalog.get("source")),
                "http_status": catalog.get("http_status"),
                "transport": _evidence_text(catalog.get("transport")),
                "model_count": catalog.get("model_count", 0),
                "models": list(catalog.get("models") or []),
                "fetched_at": _evidence_text(catalog.get("fetched_at")),
            } if catalog else None),
        })
    return {"schema_version": 1, "started_at": _dt.datetime.fromtimestamp(MODEL_GENERATION_STARTED_AT, _dt.timezone.utc).isoformat(),
            "captured_at": _dt.datetime.now(_dt.timezone.utc).isoformat(), "source_config_sha256": source_digest,
            "site_classifications": platform_rows, "website": web_rows,
            "website_incomplete_hosts": sorted(_evidence_text(h) for h in BROWSER_INVENTORY_FAILURES),
            "website_collection_acceptance": _website_collection_acceptance(args, web_rows),
            "website_collection_status": [
                {"host": _evidence_text(host), **dict(status)}
                for host, status in sorted(BROWSER_INVENTORY_STATUS.items())
            ],
            "directory": directory, "retained_inventory": retained}


def _write_pre_rules_evidence(path: str, outcome: dict[str, Any]) -> None:
    temp_path = None
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if os.path.islink(path) or (os.path.lexists(path) and not os.path.isfile(path)):
            raise InjectorError("规则前证据输出不是普通文件，未写出配置")
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=os.path.dirname(path),
                                         prefix=".evidence.", suffix=".tmp", delete=False) as handle:
            temp_path = handle.name
            json.dump(outcome, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.replace(temp_path, path)
    except OSError as exc:
        raise InjectorError(f"规则前证据写出失败（{type(exc).__name__}），未写出配置") from None
    finally:
        if temp_path is not None and os.path.exists(temp_path):
            os.unlink(temp_path)


def main(argv: list[str] | None = None, *, before_model_rules=None) -> int:
    global MODEL_GENERATION_STARTED_AT, SOURCE_CREDENTIAL_SCOPES
    arguments = sys.argv[1:] if argv is None else argv
    if arguments[:1] == ["prune-upstreams"]:
        _sibling_module("cli_proxy_v8")
        try:
            import cpa_upstream_cleanup as cleanup
        except ImportError:
            cleanup = _sibling_module("cpa_upstream_cleanup")
        if cleanup is None:
            raise InjectorError("上游清理模块未加载。请检查程序及其依赖。")
        return cleanup.main(arguments[1:])
    global _NATIVE_RESPONSES_DEFAULT, _NATIVE_MESSAGES_DEFAULT, _NATIVE_GEMINI_DEFAULT, _NATIVE_OPENAI_CHAT_DEFAULT
    global _NATIVE_WEBSOCKETS_DEFAULT
    _NATIVE_RESPONSES_DEFAULT = False
    _NATIVE_MESSAGES_DEFAULT = False
    _NATIVE_GEMINI_DEFAULT = False
    _NATIVE_OPENAI_CHAT_DEFAULT = False
    _NATIVE_WEBSOCKETS_DEFAULT = False
    inventory = _site_inventory_module()
    origin_token = inventory._run_origins.set({}) if inventory is not None else None
    SCOPE_MODEL_SELECTION.clear()
    LIVE_WEBSITE_SELECTION.clear()
    SITE_SCOPE_BASES.clear()
    SOURCE_CREDENTIAL_SCOPES = None
    MODEL_GENERATION_STARTED_AT = time.time()
    try:
        if inventory is None:
            return _main(argv, before_model_rules=before_model_rules)
        with inventory.detection_scope():
            return _main(argv, before_model_rules=before_model_rules)
    finally:
        SCOPE_MODEL_SELECTION.clear()
        LIVE_WEBSITE_SELECTION.clear()
        SITE_SCOPE_BASES.clear()
        MODEL_GENERATION_STARTED_AT = None
        SOURCE_CREDENTIAL_SCOPES = None
        if origin_token is not None:
            inventory._run_origins.reset(origin_token)
        _NATIVE_RESPONSES_DEFAULT = False
        _NATIVE_MESSAGES_DEFAULT = False
        _NATIVE_GEMINI_DEFAULT = False
        _NATIVE_OPENAI_CHAT_DEFAULT = False
        _NATIVE_WEBSOCKETS_DEFAULT = False


def _verified_offline_catalog(catalog, kinds):
    """Only use model groups with an intact public-source receipt in a formal offline run."""
    provenance = catalog.get("__catalog_provenance__") if isinstance(catalog, dict) else None
    groups = {key for key in catalog if not key.startswith("__")} if isinstance(catalog, dict) else set()
    if not groups or not isinstance(provenance, dict) or set(provenance) != groups:
        raise InjectorError("离线模型目录没有完整的来源和分组摘要，未写出配置。")
    for group in groups:
        receipt = provenance[group]
        digest = hashlib.sha256(json.dumps(catalog[group], sort_keys=True, ensure_ascii=False).encode("utf8")).hexdigest()
        if (not isinstance(receipt, dict) or receipt.get("source") not in CATALOG_URLS
                or receipt.get("ref") != "main" or receipt.get("sha256") != digest):
            raise InjectorError("离线模型目录分组来源或摘要无效，未写出配置。")
        try:
            stamp = _dt.datetime.fromisoformat(str(receipt["fetched_at"]).replace("Z", "+00:00"))
            if stamp.tzinfo is None or not 0 < stamp.timestamp() <= time.time() + 300:
                raise ValueError
        except (ValueError, KeyError, OverflowError, OSError):
            raise InjectorError("离线模型目录分组时间无效，未写出配置。") from None
    families = {"codex": CODEX_GROUPS, "claude": CLAUDE_GROUPS, "gemini": GEMINI_GROUPS, "xai": ("xai",)}
    needed = set(kinds)
    if "openai" in needed:
        needed.update(("codex", "claude", "gemini"))
    for kind in needed & families.keys():
        if not any(catalog.get(group) for group in families[kind]):
            raise InjectorError(f"离线模型目录缺少所需的 {kind} 分组，未写出配置。")


def _requires_current_generation_contract(args) -> bool:
    require_current = not args.dry_run
    if require_current and (args.offline or args.no_contracts):
        if getattr(args, "allow_cached_contracts", False) and not args.no_contracts:
            warn("使用已核验的公开源码缓存生成；本次未在线刷新。")
        else:
            raise InjectorError("正式生成须在线核验三个官方 GitHub 仓库；离线检查请使用 --offline --dry-run，"
                                "或显式 --allow-cached-contracts 使用上次核验快照。")
    return require_current


def _main(argv: list[str] | None = None, *, before_model_rules=None) -> int:
    global SOURCE_CREDENTIAL_SCOPES
    _force_utf8_console()
    runtime_contracts = _runtime_contracts_module()
    runtime_contracts.clear_core_schema(sys.modules[__name__])
    reset_model_state()
    globals()["ADD_ONLY_PLACEHOLDER_SCOPES"] = set()
    _KNOWN_SECRETS.clear()
    globals()["CLIENT_SOURCE_FACTS"] = {}
    # 全局配置键清单只属于本次运行取到的线上契约，不沿用上一次运行（图形界面会连续多次调用）。
    globals()["GLOBAL_YAML_TAGS"] = None
    args = build_parser().parse_args(argv)
    if getattr(args, "add_new_upstreams", False):
        if args.target != TARGET_OFFICIAL:
            raise InjectorError("--add-new-upstreams 只支持 --target official（legacy）生成完整可运行配置；未写出文件。")
        if args.in_place:
            raise InjectorError("--add-new-upstreams 不改写原 config.yaml；请使用 --out 指定独立输出路径。")
        conflicting = []
        for flag in ("probe", "probe_site", "probe_binding",
                     "update_site", "refresh_site_inventory", "resume_site_inventory",
                     "browser_inventory", "browser_login", "browser_headful", "browser_current",
                     "browser_site", "pre_rules_evidence", "verify_client", "client_evidence",
                     "unsuppress"):
            value = getattr(args, flag, None)
            if value not in (None, False, [], ""):
                conflicting.append("--" + flag.replace("_", "-"))
        if conflicting:
            raise InjectorError("--add-new-upstreams 是独立只新增模式，不能与全量检测/更新选项同用："
                                + "、".join(conflicting) + "。未发出检测请求，未写出文件。")
        if args.offline or args.dry_run:
            raise InjectorError("--add-new-upstreams 必须在线检测新增上游的每种类型，"
                                "不能与 --offline/--dry-run 同用；未发出检测请求，未写出文件。")
        if args.probe_catalog_only or args.read_site_models:
            raise InjectorError("--add-new-upstreams 是独立配置生成模式，不能与独立检测/读站选项同用。")
    add_only = bool(args.add_new_upstreams)
    if before_model_rules is not None and not args.pre_rules_evidence:
        raise InjectorError("规则前对照需要 --pre-rules-evidence")
    if args.pre_rules_evidence and (args.probe_catalog_only or args.read_site_models):
        raise InjectorError("规则前证据应随生成流程运行")
    if args.probe_catalog_only:
        return _catalog_probe_command(args)
    # Batch probing requires an explicit --probe-all (also emitted by the active GUI).
    # Identity/TLS remain single-purpose checks and are still not run in generation.
    if any(getattr(args, flag) for flag in ("probe_identity", "probe_tls")):
        warn("旧的 TLS/身份检测选项已停用，不能在普通生成中执行；请使用独立单站检查。")
        return 2
    if args.read_site_models and _catalog_probe_mode_requested(args):
        warn("独立目录检查和网页清单读取须分开运行。")
        return 2
    if args.output_format == "v8" and args.target != TARGET_OFFICIAL:
        raise InjectorError("V8 输出只支持 --target official，未写出文件。")
    if args.output_format == "v8" and args.in_place:
        raise InjectorError("V8 输出必须写入独立目标文件，不能就地覆盖 legacy 源配置。")
    if args.output_format == "v8" and args.offline and not args.allow_cached_contracts:
        raise InjectorError("V8 离线输出需要 --allow-cached-contracts 和完整的 V8 契约快照。")
    if args.output_format == "v8" and (args.verify_client or args.client_evidence):
        raise InjectorError("客户端配对验证/复用证据当前以 legacy 输出为输入，不能与 V8 输出同用。")
    if args.read_site_models:
        policy = _site_inventory_module()
        browser = _sibling_module("browser_inventory")
        sites_path = args.browser_sites or os.path.join(program_dir(), "browser_sites.json")
        if browser is None or policy is None:
            raise InjectorError("缺少网站模型采集模块")
        recipes = browser._load_sites(Path(sites_path)) if os.path.isfile(sites_path) else {}
        origin = policy.site_origin(args.read_site_models)
        if not origin:
            raise InjectorError("站点地址无效")
        host = policy.normalize_host(origin)
        cfg = recipes.get(host, {})
        origin = policy.collection_origin(args.read_site_models, {}, cfg)
        deny, problem = read_probe_deny(args.sites)
        online = not (args.offline or args.dry_run)
        pm = _load_probe_module()
        if pm is not None and pm.website_history_only(host, origin, cfg.get("login_host"), cfg.get("page"), cfg.get("login_url")):
            raise InjectorError("该站仅保留历史，未访问网页或模型接口。")
        if policy.declared_probe_only(origin, sites_path, for_website_login=args.browser_login):
            log(f"[探活] {host}: 此站无需网页清单。生成配置时使用模型探活结果。")
            return 0
        if problem or pm is None:
            raise InjectorError("站点未通过禁探名单检查，未发出请求")
        if not pm.probe_allowed(origin, deny)[0]:
            login_host = policy.normalize_host(cfg.get("login_host") or "")
            page_host = policy.normalize_host(origin)
            web_only = (args.browser_login and not args.browser_current
                        and host == "api.facai.cloudns.org" and login_host == page_host == "ai.facai.cloudns.org"
                        and origin == "https://ai.facai.cloudns.org"
                        and cfg.get("login_required") is True
                        and policy.model_page_host_allowed(host, cfg.get("page"), cfg)
                        and policy.site_origin(cfg.get("login_url")) == origin
                        and not any(h == extra or h.endswith("." + extra)
                                    for h in (host, page_host) for extra in deny))
            if not web_only:
                raise InjectorError("站点未通过禁探名单检查，未发出请求")
        if policy.probe_only(origin, sites_path, allow_network=online, deny_hosts=deny,
                             for_website_login=args.browser_login):
            log(f"[探活] {host}: 已识别 Sub2API，生成配置时使用模型探活结果。")
            return 0
        inventory_path = site_inventory_path(args)
        if inventory_path is None or args.offline or args.dry_run:
            raise InjectorError("在线读取型号需要网站清单写入权限，且不能与离线、预演或 --no-site-inventory 同用")
        if policy.site_origin(cfg.get("page")) != origin:
            raise InjectorError("尚未登记该站同源的网页模型清单")
        models = []
        for session in _browser_sessions(cfg, sites_path, args):
            names = browser.collect_logged_in_site(host, sites_path, inventory_path, current_only=args.browser_current,
                allow_login=args.browser_login, headless=not args.browser_headful,
                require_authenticated=args.browser_login and not args.browser_current,
                native_incognito=os.name == "nt" and not session.get("account_binding"),
                reference_directory=args.checkin_directory, login_log=log, **session)
            models.extend(name for name in names if name not in models)
        if not models:
            warn("本次网页清单为空。生成配置时按探活结果、站点声明和公开目录依次选型。")
            return 1
        log(f"[浏览器] {host} 读取 {len(models)} 个型号：" + "、".join(models))
        return 0
    if args.unsuppress and args.no_unsuppress:
        raise InjectorError("--unsuppress 与 --no-unsuppress 不能同时给出：一个是重开已关闭的上游，一个是保持关闭")
    keep_disabled = bool(args.no_unsuppress)
    # Keep the original exclusion in force until this run has an exact, successful directory.
    probe_reopen = not (keep_disabled or add_only or args.no_update_existing or args.offline or args.dry_run)
    if len(args.paths) > 3:
        raise InjectorError("位置参数最多三个: config accounts [out]")
    for field_name, value in zip(("config", "accounts", "out"), args.paths):
        if getattr(args, field_name):
            raise InjectorError(f"{field_name} 不能同时使用位置参数和命名参数")
        setattr(args, field_name, value)
    for field_name in ("config", "accounts", "out", "sites"):
        if not getattr(args, field_name):
            setattr(args, field_name, os.environ.get("CPA_" + field_name.upper()))
    if args.in_place and args.out:
        raise InjectorError("--in-place 和 --out 不能同时使用")
    official = args.target == TARGET_OFFICIAL
    if official and (args.runtime_contract or args.native_websocket_routes or args.native_http_routes):
        raise InjectorError("--target official 面向官方镜像，不能与配套 fork 的 --runtime-contract、"
                            "--native-websocket-routes、--native-http-routes 同时使用")
    if not official and (args.keep_debug or args.no_runtime_policy):
        warn("--keep-debug / --no-runtime-policy 只对 --target official 生效，本次忽略")
    if not official and (args.session_affinity_ttl or not args.session_affinity
                         or args.cooldown_seconds != 300 or not args.save_cooldown_status):
        warn("--no-session-affinity / --session-affinity-ttl / --cooldown-seconds / "
             "--no-save-cooldown-status 只对 --target official 生效，本次忽略")

    def _config_is_v8(path: str) -> bool:
        try:
            # Keep the probe read-only while closing the descriptor promptly.
            # The previous chained open(...).read() leaked a handle during
            # repeated fixture generation and emitted ResourceWarning.
            with open(path, "rb") as handle:
                raw = handle.read()
            if raw.startswith(BOM_UTF8):
                raw = raw[3:]
            module = _sibling_module("cli_proxy_v8")
            return bool(module and module.is_v8_text(decode_text(raw, path)))
        except (OSError, InjectorError):
            return False
        except Exception:
            return False

    # 默认路径：本程序同目录。整个文件夹拷到任何机器、任何用户名、任何盘符
    # 都成立 —— 不依赖桌面位置、家目录、注册表或盘符，零硬编码。
    cfg_arg = args.config or os.path.join(program_dir(), "config.yaml")
    acc_arg = args.accounts or os.path.join(program_dir(), "accounts.txt")
    config_path = os.path.abspath(cfg_arg)
    accounts_path = os.path.abspath(acc_arg)
    fresh_config = not os.path.isfile(config_path)
    input_is_v8 = not fresh_config and _config_is_v8(config_path)
    if args.output_format == "auto":
        args.output_format = "v8" if input_is_v8 and official else "legacy"
    if add_only and fresh_config:
        raise InjectorError("--add-new-upstreams 需要已经存在的 config.yaml；不生成新骨架，未写出文件。")

    stamp_date = _dt.date.today().isoformat()
    stamp_full = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")

    if args.in_place:
        out_path = config_path
    elif args.out:
        out_path = os.path.abspath(args.out)
    elif add_only:
        out_dir = os.path.join(program_dir(), "out")
        out_name = "config.official.add-only.v8.yaml" if args.output_format == "v8" else "config.official.add-only.yaml"
        out_path = os.path.join(out_dir, out_name)
    else:
        # 产出统一写到程序目录的 out/ 下（固定名，每次覆盖上次）。
        # 源 config.yaml 永远不动；产物可从源 + accounts.txt 随时重新生成，
        # 不保留历史版本，避免目录越跑越乱。
        out_dir = os.path.join(program_dir(), "out")
        # 服务器用的官方目标单独成文件，不覆盖本机 fork 用的 config.new.yaml。
        out_name = ("config.official.v8.yaml" if args.output_format == "v8" else
                    "config.official.yaml" if args.target == TARGET_OFFICIAL else "config.new.yaml")
        out_path = os.path.join(out_dir, out_name)
    planned_backup =f"{config_path}.bak-{stamp_full}" if args.in_place and not fresh_config else None

    # Validate paths before any write, including cache/config skeleton writes.
    real = lambda path: os.path.normcase(os.path.realpath(path))
    if add_only and args.out:
        _normal_outputs = {
            real(os.path.join(program_dir(), "out", name))
            for name in ("config.official.yaml", "config.new.yaml", "config.official.v8.yaml")
        }
        if real(out_path) in _normal_outputs:
            raise InjectorError("--add-new-upstreams 不能覆盖现有常规生成文件；"
                                "请使用默认的独立文件或另一个 --out 路径。")
    protected = [accounts_path, args.sites or os.path.join(program_dir(), SITES_FILE_NAME),
                 args.catalog_cache or default_cache_path(),
                 args.contract_cache or os.path.join(program_dir(), "contracts-cache.json"),
                 os.path.join(program_dir(), "vendor-cache.json"),
                 os.path.join(program_dir(), "client-contracts-cache.json")]
    ccache = args.contract_cache or os.path.join(program_dir(), "contracts-cache.json")
    snapshot_path = os.fspath(ccache) + ".verified.json"
    if site_inventory_path(args) and real(snapshot_path) == real(site_inventory_path(args)):
        raise InjectorError("契约快照与站点库存路径冲突，未写出文件。")
    protected.append(snapshot_path)
    writable_caches = protected[2:]
    if site_inventory_path(args):
        protected.append(site_inventory_path(args))
    data_inputs = [config_path, accounts_path, protected[1], out_path]
    if args.client_evidence:
        if args.verify_client:
            raise InjectorError("证据离线复用与新的客户端配对验证不能同时启用")
        data_inputs.append(os.path.abspath(args.client_evidence))
        protected.append(os.path.abspath(args.client_evidence))
    for cache_path in writable_caches:
        if real(cache_path) in {real(path) for path in data_inputs}:
            raise InjectorError("元数据缓存路径与输入或输出文件冲突，未写出任何文件")
    if len({real(path) for path in writable_caches}) != len(writable_caches):
        raise InjectorError("不同种类的元数据缓存不能使用相同文件")
    if real(out_path) in {real(path) for path in protected}:
        raise InjectorError("输出路径与账号、站点声明或元数据缓存冲突，未写出文件")
    if not args.in_place and real(out_path) == real(config_path):
        raise InjectorError("输出与源配置相同；需要就地修改时使用 --in-place")

    # Keep executable capability inputs out of every data/cache write target.
    # An explicit descriptor is authoritative; an invalid one never falls back.
    descriptor_candidates = [os.path.join(program_dir(), "runtime", "capabilities.json")]
    bundle_dir = getattr(sys, "_MEIPASS", None)
    if bundle_dir:
        descriptor_candidates.append(os.path.join(bundle_dir, "runtime", "capabilities.json"))
    descriptor_candidates = list(dict.fromkeys(descriptor_candidates))
    if args.runtime_contract:
        descriptor_candidates.insert(0, os.path.abspath(args.runtime_contract))
    data_and_caches = {real(path) for path in [*data_inputs, *writable_caches]}
    if any(real(path) in data_and_caches for path in descriptor_candidates):
        raise InjectorError("Runtime 能力描述路径与输入、输出或元数据缓存冲突，未写出文件")
    runtime_descriptor = (os.path.abspath(args.runtime_contract) if args.runtime_contract else
                          next((path for path in descriptor_candidates if os.path.lexists(path)), None))
    if official:
        # 官方镜像不认识配套 fork 的能力描述：不加载它，native-* 默认值保持 False，
        # 也不导出 CPA-native-*.exe、启动脚本与路由清单。
        runtime_descriptor = None
        log("[目标] 官方 CLIProxyAPI 镜像：不加载本机 fork 能力描述，不写 native-* 等 fork 专有字段")
    verified_runtime = None
    if runtime_descriptor is not None:
        try:
            verified_runtime = runtime_contracts.load_verified_contract(runtime_descriptor)
        except runtime_contracts.RuntimeContractError as exc:
            raise InjectorError(f"Runtime 能力验证失败：{exc}") from None
        if any(real(artifact.path) in data_and_caches for artifact in verified_runtime.artifacts):
            raise InjectorError("Runtime 二进制路径与输入、输出或元数据缓存冲突，未写出文件")
    has_native_websockets = verified_runtime is not None and "native-websockets" in verified_runtime.capabilities
    if args.native_websocket_routes and not has_native_websockets:
        raise InjectorError("客户端 WS 路由清单需要实际支持完整路由 schema 的已验证 WS Runtime，未写出文件")
    native_routes_path = None
    if has_native_websockets:
        native_routes_path = os.path.abspath(args.native_websocket_routes or
                                           os.path.join(os.path.dirname(out_path), "native-websocket-routes.json"))
        # Reserve even the default destination before public cache refreshes.
        # The final inventory may be empty; reserving here prevents a cache or
        # runtime input from being replaced before that can be determined.
        route_reserved = [*data_inputs, *writable_caches, *descriptor_candidates,
                          *(artifact.path for artifact in verified_runtime.artifacts)]
        if planned_backup is not None:
            route_reserved.append(planned_backup)
        try:
            runtime_contracts._reject_reserved(native_routes_path, route_reserved)
            config_reserved = [*protected, *descriptor_candidates,
                               *(artifact.path for artifact in verified_runtime.artifacts)]
            if not args.in_place:
                config_reserved.append(config_path)
            runtime_contracts._reject_reserved(out_path, config_reserved)
            if os.path.islink(out_path) or (os.path.lexists(out_path) and not os.path.isfile(out_path)):
                raise runtime_contracts.RuntimeContractError("Configuration output must be a regular file destination")
        except runtime_contracts.RuntimeContractError as exc:
            raise InjectorError(f"客户端 WS 路由清单路径冲突，未写出文件：{exc}") from None
        data_inputs.append(native_routes_path)
    has_native_http_routes = verified_runtime is not None and "native-http-route" in verified_runtime.capabilities
    if args.native_http_routes and not has_native_http_routes:
        raise InjectorError("Claude 账号 HTTP 路由清单需要匹配的已验证 Runtime，未写出文件")
    http_routes_path = None
    if has_native_http_routes:
        http_routes_path = os.path.abspath(args.native_http_routes or
                                          os.path.join(os.path.dirname(out_path), "native-http-routes.json"))
        http_reserved = [*data_inputs, *writable_caches, *descriptor_candidates,
                         *(artifact.path for artifact in verified_runtime.artifacts)]
        if planned_backup is not None:
            http_reserved.append(planned_backup)
        try:
            runtime_contracts._reject_reserved(http_routes_path, http_reserved)
        except runtime_contracts.RuntimeContractError as exc:
            raise InjectorError(f"Claude 账号 HTTP 路由清单路径冲突，未写出文件：{exc}") from None
        data_inputs.append(http_routes_path)
    client_compatibility = _client_compatibility_module()
    compatibility_reserved = [*data_inputs, *writable_caches, *descriptor_candidates,
                              *(artifact.path for artifact in verified_runtime.artifacts)] if verified_runtime is not None else [
                              *data_inputs, *writable_caches, *descriptor_candidates]
    if planned_backup is not None:
        compatibility_reserved.append(planned_backup)
    try:
        prepared_compatibility = client_compatibility.prepare_invocation(args, out_path, compatibility_reserved)
    except client_compatibility.CompatibilityError as exc:
        raise InjectorError(str(exc)) from None
    if prepared_compatibility is not None:
        data_inputs.append(str(prepared_compatibility.path))
    compatibility_report = None
    evidence_path = None
    if _pre_rules_evidence_requested(args):
        evidence_path = os.path.splitext(out_path)[0] + ".evidence.before-rules.json"
        reserved = [*compatibility_reserved, *protected, *data_inputs, str(model_evidence_path()),
                    args.browser_sites or os.path.join(program_dir(), "browser_sites.json")]
        try:
            runtime_contracts._reject_reserved(evidence_path, reserved)
        except runtime_contracts.RuntimeContractError:
            raise InjectorError("规则前证据路径与输入或输出冲突，未写出文件") from None
        if os.path.islink(evidence_path) or (os.path.lexists(evidence_path) and not os.path.isfile(evidence_path)):
            raise InjectorError("规则前证据输出不是普通文件，未写出文件")
        data_inputs.append(evidence_path)
    integrity = _integrity_module()

    # Input conversion precedes the main source refresh. Resolve the entire
    # offline snapshot here so V8 input can never fall through to a live tag.
    needs_v8 = input_is_v8 or args.output_format == "v8"
    if needs_v8 and args.offline and (args.no_contracts or not args.allow_cached_contracts):
        raise InjectorError("V8 离线转换需要 --allow-cached-contracts 和完整的 V8 契约快照，未联网、未写出文件。")
    offline_snapshot = None
    v8_sources = None
    v8_input_source = None
    if args.offline and args.allow_cached_contracts and not args.no_contracts:
        source_module = _sibling_module("contracts")
        if source_module is None:
            raise InjectorError("缺少公开源码契约模块，未写出文件。")
        try:
            offline_snapshot = source_module.load_generation_snapshot(
                snapshot_path, _client_contracts_module(source_module))
        except source_module.ContractError as exc:
            raise InjectorError(("V8 " if needs_v8 else "") + str(exc)) from None
        if needs_v8:
            v8_module = _sibling_module("cli_proxy_v8")
            if v8_module is None:
                raise InjectorError("找不到 V8 转换模块，未写出文件。")
            try:
                v8_sources = v8_module.read_v8_snapshot(offline_snapshot)
            except v8_module.V8ExportError as exc:
                raise InjectorError(str(exc)) from None

    # 读源文件。保留原始换行风格。源不存在时从零生成骨架。
    source_digest = None
    if fresh_config:
        # 全局运行参数先不写：要等线上契约到了才知道上游还认哪些配置键（见下面
        # 「骨架的全局运行参数」那一步），在这里写会把上游已经移除的键也写进去。
        lines = build_fresh_config(stamp_date, apply_policy=False)
        had_bom = False
        newline = "\n"
        trailing_nl = True
        log("[生成] 源配置不存在，将在内存中创建新配置；成功后只写目标文件")
    else:
        with open(config_path, "rb") as fh:
            raw = fh.read()
        source_digest = hashlib.sha256(raw).hexdigest()
        had_bom = raw.startswith(BOM_UTF8)
        if had_bom:
            raw = raw[3:]
        text = decode_text(raw, config_path)
        crlf = "\r\n" in text
        newline = "\r\n" if crlf else "\n"
        trailing_nl = text.endswith(("\n", "\r"))
        if input_is_v8:
            v8_module = _sibling_module("cli_proxy_v8")
            if v8_module is None:
                raise InjectorError("检测到 V8 输入，但找不到 cli_proxy_v8 兼容模块")
            try:
                if args.offline:
                    _v8_tag, v8_input_source = v8_sources["tag"], v8_sources["release"]
                else:
                    _v8_tag, v8_input_source = v8_module.fetch_latest_v8_source()
                text = v8_module.convert_v8_to_legacy(text, source_tag=_v8_tag, config_v8_source=v8_input_source)
                crlf = "\r\n" in text
                newline = "\r\n" if crlf else "\n"
                trailing_nl = text.endswith(("\n", "\r"))
                log(f"[读取] 检测到 V8 输入，已按 CLIProxyAPI {_v8_tag} 契约归一化为 legacy 处理")
            except v8_module.V8ExportError as exc:
                raise InjectorError("V8 输入无法无损转换为 legacy，未写出文件：" + str(exc)) from None
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        if lines and lines[-1] == "":
            lines.pop()

        log(f"[读取] {config_path}  {len(lines)} 行  "
            f"换行={'CRLF' if crlf else 'LF'}  BOM={'有' if had_bom else '无'}")

    original_lines = lines.copy()
    _source_stats: dict[str, int] = {}
    # 站点声明明确写了 excluded-models 的条目，以声明为准：入口处不替它重开，
    # 否则「入口去掉 *、声明又写回」每次运行都互相抵消，日志还会谎报「已重开」。
    _declared_sections, _declared_keys = (
        (set(), set()) if args.no_sites else _declared_exclusion_scopes(args.sites))
    _source_details: dict[str, dict[tuple[str, str], int]] = {}
    _declare_scope = lambda section, host, api_key: (
        (section, host) in _declared_sections or (section, host, api_key) in _declared_keys)
    if add_only:
        log("[只新增] 保留既有条目原文；不执行生成来源策略、重开或清理。")
    else:
        lines = apply_generation_source_policy(
            lines, keep_disabled=keep_disabled, stats=_source_stats,
            declares_exclusions=_declare_scope, details=_source_details, reactivate_scopes=set())

    def _by_site(kind: str) -> list[dict[str, Any]]:
        return [{"section": section, "host": host or "（没有 base-url）", "entries": count}
                for (section, host), count in sorted(_source_details.get(kind, {}).items())]

    def _site_list(rows: list[dict[str, Any]]) -> str:
        grouped: dict[str, list[str]] = {}
        for row in rows:
            grouped.setdefault(row["section"], []).append(f"{row['host']} ×{row['entries']}")
        return "；".join(f"{section}：" + "、".join(items) for section, items in grouped.items())

    # 整条停用的条目本次各自怎样处理了，逐站记下来：写进日志，也写进配置旁边的摘要。
    _closed_report = {
        "found": _source_stats.get("disabled", 0),
        "reopened": _by_site("reopened"),
        "kept_by_declaration": [],          # 这两项等产物出来再填，见预演返回之前那一段
        "opened_by_declaration": [],
        "kept_unrecognized": _by_site("unrecognized"),
        "kept_by_flag": _by_site("disabled") if keep_disabled else [],
        "probe_eligible": ([{"section": section, "host": host or "（没有 base-url）", "entries": count}
                             for (section, host), count in sorted(
                                 _source_details.get("disabled", {}).items())]
                            if probe_reopen else []),
        "reopened_by_probe": [],
    }
    if _source_stats.get("disabled"):
        log(f"[恢复] 源配置里有 {_source_stats['disabled']} 个条目被整条停用（excluded-models 含 *），"
            + ("按 --no-unsuppress 保持停用" if keep_disabled else
               "仅本轮同类型、同地址、同凭据目录成功且有准入型号才可恢复" if probe_reopen else
               "本轮不执行凭据恢复，保持停用"))
    if _source_stats.get("plain_added") or _source_stats.get("plain_merged"):
        # 这两项对全部站点生效（包括本次没被选中、模型清单冻结的站点），所以必须写进日志。
        log("[修复] 模型注册："
            + "；".join(part for part in (
                (f"给 {_source_stats['plain_added']} 个只有站点别名（force-mapping）的模型"
                 "补了真实模型名的注册") if _source_stats.get("plain_added") else "",
                (f"合并了 {_source_stats['plain_merged']} 条重复的同名注册")
                if _source_stats.get("plain_merged") else "") if part))

    if official and (not add_only or input_is_v8):
        _before_strip = lines
        lines, _fork_removed = strip_fork_only_fields(lines)
        if _fork_removed:
            log("[目标] 源配置含本机 fork 专有字段，官方镜像不认识，已清除："
                + "、".join(f"{name}×{count}" for name, count in sorted(_fork_removed.items())))
            _verify_fork_strip(_before_strip, lines, set(_fork_removed))

    if add_only and not input_is_v8:
        # The independent mode is a pure addition: do not reorder entries,
        # rewrite legacy headers, strip fork fields, or remove model prefixes
        # from the preserved part of the input.  Reject inputs that would need
        # such migration rather than silently changing them.
        legacy_header_migrations = 0
        stripped_prefixes = []
        try:
            _migrated_preview, _would_migrate = integrity.migrate_legacy_input_headers(lines)
            if _would_migrate:
                raise InjectorError("原配置含需要迁移的旧 Connection 或固定会话头；"
                                    "--add-new-upstreams 不允许改写既有条目，未写出文件。")
            _source_doc = integrity.load_document(lines, validate_values=False)
            register_secrets(_source_doc)
            remember_placeholder_sources(_source_doc)
        except integrity.ConfigError as exc:
            raise InjectorError(str(exc)) from None
    else:
        try:
            if add_only and input_is_v8:
                _migrated_preview, _would_migrate = integrity.migrate_legacy_input_headers(lines)
                if _would_migrate:
                    raise InjectorError("原配置含需要迁移的旧 Connection 或固定会话头；"
                                        "--add-new-upstreams 不允许改写既有条目，未写出文件。")
                legacy_header_migrations = 0
            else:
                lines, legacy_header_migrations = integrity.migrate_legacy_input_headers(lines)
            if legacy_header_migrations and args.no_update_existing:
                raise InjectorError("原配置含需要迁移的旧 Connection 或固定会话头；"
                "--no-update-existing 禁止更新旧条目，未写出文件。请允许更新后重试。")
            if legacy_header_migrations:
                lines = _ensure_native_for_legacy_entries(lines)
            # 规范化必须始终执行：文本合并器只认「api-key 在首位」的条目，跳过它会让
            # 合法但写法不同的既有条目认不出来、被当成新账号重复生成（自检随后报
            # 「字段集变了」）。它只改写非规范条目，规范条目的注释与顺序一字不动，
            # 因此与 --preserve-unselected「未勾选站点保持原样」并不冲突。
            lines = _normalize_flat_entry_order(lines)
            lines = integrity.prepare_sections(
                lines, [s for s in TYPE_TO_SECTION.values() if s != SECTION_XAI])
            # 模型名不加命名空间前缀：在合并前就把条目的 prefix 去掉，
            # 自检以去掉后的文本为基准，不会把这一步当成丢内容。
            if add_only and input_is_v8:
                # V8→legacy uses an indentless/alternate key order; normalize the
                # structure so inserting a new entry stays valid YAML, but keep
                # the source prefix field instead of silently stripping it from
                # the preserved V8 entries.
                stripped_prefixes = []
            else:
                lines, stripped_prefixes = _strip_entry_prefixes(lines)
            _source_doc = integrity.load_document(lines, validate_values=False)
            register_secrets(_source_doc)
            remember_placeholder_sources(_source_doc)
        except integrity.ConfigError as exc:
            raise InjectorError(str(exc)) from None
    if stripped_prefixes:
        summary: dict[tuple[str, str], int] = {}
        for section_name, value in stripped_prefixes:
            summary[(section_name, value)] = summary.get((section_name, value), 0) + 1
        log(f"[前缀] 已去掉 {len(stripped_prefixes)} 个条目的 prefix，模型名不再带命名空间前缀："
            + "；".join(f"{section_name} {value or '（空）'} × {count}"
                       for (section_name, value), count in sorted(summary.items())))

    accounts = read_accounts(accounts_path)
    log(f"[读取] {accounts_path}  {len(accounts)} 个账号")
    if any(TYPE_TO_SECTION.get(t) == SECTION_XAI for a in accounts for t in a.types):
        lines = integrity.prepare_sections(lines, [SECTION_XAI])
    if add_only:
        _present_sections = {section for section, _ in find_sections(lines)}
        _needed_sections = {TYPE_TO_SECTION[t] for a in accounts for t in a.types}
        _needed_sections.update(s for s in TYPE_TO_SECTION.values() if s != SECTION_XAI)
        _missing_sections = sorted(_needed_sections - _present_sections)
        if _missing_sections:
            lines = integrity.prepare_sections(lines, _missing_sections)
            log("[只新增] 为新增上游补建空配置段：" + "、".join(_missing_sections))

    cache = args.catalog_cache or default_cache_path()
    required_families = None
    current_revisions = None
    require_current = _requires_current_generation_contract(args)
    if not args.dry_run and (not args.offline or require_current):
        required_families = {kind for account in accounts for kind in account.types}
        for section, _ in find_sections(lines):
            if section in SECTION_ACCOUNT_TYPE:
                entries = (parse_openai_sites(lines) if section == SECTION_OPENAI
                           else parse_entries(lines, section))
                if entries:
                    required_families.add(SECTION_ACCOUNT_TYPE[section])
    catalog = fetch_catalog(cache, args.offline, required_families=required_families)
    if args.offline and require_current:
        if offline_snapshot is None:
            raise InjectorError("离线生成缺少已核验的完整快照，未写出配置。")
        _verified_offline_catalog(catalog, required_families or ())
    # 必须 global —— 不写就只是个局部变量，模块级 ACTIVE_CATALOG 一直是空字典。
    # 实测后果（2026-10-15）：
    #   · canonical_model_name() 拿不到目录，模型名统一不成官方写法
    #   · models_for() 的「目录里已存在就不追加」那道闸门永久失效 ——
    #     探测到的型号会绕过两段式与厂商源 hide 排除，被无条件写进配置
    global ACTIVE_CATALOG
    ACTIVE_CATALOG = catalog

    # 站点自定义模型声明：一次性加载并冻结进模块级常量。
    # 必须在 build_plan 之前 —— 那里要读站点白名单做「是否更新既有条目」的判定。
    # 只在 main 里加载一次，models_for / verify 内部禁止重新读文件，否则一次运行内
    # 可能拿到不同结果，出现「计划说要改 → 改完自检说还不一致」的死循环。
    # 参数契约：从 CPA 线上仓库抓源码并解析出请求头、枚举值、各段合法字段。
    # 本机解压的项目目录只作回落 —— 实测它已过时（codex UA 0.146 vs 线上 0.154）。
    if not args.no_contracts:
        # 用显式路径加载，不走 import 搜索：
        #  - 本工具以 `py -I` 运行（隔离模式不含当前目录，import 找不到同级模块）
        #  - 打包成 onefile 后 contracts.py 被打进 exe，import 可用
        # 两种情形都要能工作，所以先试普通 import，失败再按路径加载。
        _contracts = None
        try:
            import contracts as _contracts  # noqa: PLC0415
        except ImportError:
            cpath = os.path.join(program_dir(), "contracts.py")
            if os.path.isfile(cpath):
                try:
                    import importlib.util as _ilu  # noqa: PLC0415

                    _spec = _ilu.spec_from_file_location("cpa_contracts", cpath)
                    if _spec and _spec.loader:
                        _contracts = _ilu.module_from_spec(_spec)
                        sys.modules["cpa_contracts"] = _contracts
                        _spec.loader.exec_module(_contracts)
                except Exception as exc:  # noqa: BLE001
                    warn(f"加载 {cpath} 失败，使用内置基线。{exc}")
                    _contracts = None
        if _contracts is None:
            if require_current:
                raise InjectorError("缺少公开源码契约模块，未生成正式配置。")
            warn("找不到 contracts.py，跳过在线参数契约，使用内置基线。")
        else:
            if args.contract_dir:
                warn("--contract-dir 已停用：运行时只使用在线 GitHub 来源及已验证公开快照")
            try:
                if offline_snapshot is not None:
                    current_revisions = offline_snapshot["revisions"]
                    files = _contracts.SourceFiles(offline_snapshot["files"])
                    src = "离线核验快照 " + ", ".join(f"{r}@{v[:12]}" for r, v in current_revisions.items())
                else:
                    if require_current:
                        current_revisions = _contracts.current_source_revisions()
                    files, src = _contracts.fetch_sources(
                        ccache, offline=args.offline, **({"revisions": current_revisions} if require_current else {})
                    )
                # 逐条取出这次取源码时需要留意的事（读不出来的项、被移除的文件……）。必须在
                # fetch_sources 之后马上读：它记的是「最近一次」。旧版 contracts.py 或测试
                # 替身没有这个函数时按没有处理。
                # 只认确实写在这次来源说明里的条目（说明里每一条都是用「；」接上去的原文）：
                # 记录是模块级的，同一进程里别处取过源码时会留下上一次的内容，不能算到这次头上。
                source_issues = [issue for issue in
                                 getattr(_contracts, "last_source_issues", lambda: [])()
                                 if isinstance(issue, str) and issue
                                 and isinstance(src, str) and "；" + issue in src]
                # files 原样交给 parse_contracts，不复制、不过滤：它随身带着各文件「上次读懂的
                # 那份」，读不出来的项靠它沿用旧值；换成普通 dict 就退回内置基线了。
                contract = _contracts.parse_contracts(files)
                # 这些事在下面逐条按警告输出，来源那一行里不再重复（那一行里它们是用「；」接上去的）。
                for issue in source_issues:
                    src = src.replace("；" + issue, "")
                log(f"[契约] 参数来源: {src}")
                for issue in source_issues:
                    warn("[契约] " + issue)
                changed = apply_contracts(contract)

                def fact_count(name: str) -> int:
                    facts = contract.get(name)
                    return sum(len(labels) for labels in facts.values()
                               if isinstance(labels, (list, tuple))) if isinstance(facts, dict) else 0

                # 有的项这次没有从取到的源码里读出来：沿用了旧快照里的值，或改用内置基线。
                # 这时不能说「与线上一致」—— 没读出来的项根本没有比过。
                carried = fact_count("carried_source_facts")
                gaps = fact_count("unreadable_source_facts")
                caveat = "，".join(part for part in (
                    f"{carried} 项沿用上次读懂的快照取值" if carried else "",
                    f"{gaps} 项读不出来、按内置基线取值" if gaps else "") if part)
                if changed:
                    # 写「公开源码」而不是「线上」：这次可能是离线读的快照，改动里也可能有沿用旧快照的值。
                    log(f"[契约] 按公开源码更新了 {len(changed)} 项"
                        + (f"（另有 {caveat}，见上面的警告）" if caveat else "") + ":")
                    for c in changed:
                        log(f"         {c}")
                elif caveat:
                    log(f"[契约] 读得出的项与内置基线一致，无需更新；另有 {caveat}，见上面的警告")
                else:
                    log("[契约] 内置基线与公开源码一致，无需更新（在线还是快照见上面的参数来源）")
                if GLOBAL_YAML_TAGS is not None:
                    # 这份清单来自三个定义文件，取到的是在线内容还是快照以「参数来源」那一行为准；
                    # 其中某个文件的键名读不出来、沿用旧快照时另外说明。
                    carried_facts = contract.get("carried_source_facts")
                    stale_tags = isinstance(carried_facts, dict) and any(
                        alias in carried_facts for alias in getattr(_contracts, "GLOBAL_KEY_SOURCES", ()))
                    log(f"[契约] 全局配置键按公开源码核对：已取得 {len(GLOBAL_YAML_TAGS)} 个配置键名"
                        + ("（其中一部分键名沿用旧快照，见上面的警告）" if stale_tags else "")
                        + "，上游改名或移除的键不会被写入")
                else:
                    log("[契约] 本次没有取得全局配置键清单（对应的源码文件不在缓存里或未取到），"
                        "全局运行参数按内置键名写入")
                if static_identity_note():
                    log("[契约] 这些带版本号的客户端身份头在公开源码里没有出处，用的是程序内置值、不随线上更新："
                        + static_identity_note())
            except _contracts.ContractError as exc:
                if require_current:
                    raise InjectorError(str(exc)) from None
                warn(f"参数契约获取失败，使用内置基线。{exc}")

            # ---- 官方厂商源：模型清单的权威出处 ----
            # 三个官方项目各自提供主目录没有的信息：
            #   openai/codex                  -> visibility（哪些型号不该用）
            #   google-gemini/gemini-api-cli  -> group（文本模型 vs 音乐/图像）
            #   anthropics/claude-code        -> 先于目录出现的新型号
            # 任一源不可达只影响它对应的类型，不影响主目录与其它两源。
            if args.no_vendor_sources:
                log("[厂商源] 已按 --no-vendor-sources 跳过，模型清单仅用主目录")
            try:
                if args.no_vendor_sources:
                    raise _SkipVendor
                vcache = os.path.join(program_dir(), "vendor-cache.json")
                vfiles, vnotes = _contracts.fetch_vendor_sources(
                    cache_path=vcache, offline=args.offline,
                )
                for alias, note in sorted(vnotes.items()):
                    log(f"[厂商源] {alias}: {note}")
                vchanges = apply_vendor_sources(
                    _contracts.parse_vendor_sources(vfiles))
                for c in vchanges:
                    log(f"[厂商源] {c}")
                globals()["_VENDOR_CANDIDATE_CATALOG"] = catalog
                _report_vendor_candidates()
            except _SkipVendor:
                pass
            except Exception as exc:  # noqa: BLE001
                warn(f"官方厂商源获取失败，模型清单仅用主目录。{exc}")

    # Extend the existing model/parameter source inputs with verified facts
    # from the seven reference projects. No local checkout is read here.
    if not args.no_contracts and _contracts is not None:
        client_sources = _client_contracts_module(_contracts)
        try:
            manifest = client_sources.refresh_client_contracts(
                os.path.join(program_dir(), "client-contracts-cache.json"), offline=args.offline,
                **({"revisions": current_revisions} if current_revisions else {}),
                **({"verified_projects": offline_snapshot["projects"]} if offline_snapshot else {}))
        except _contracts.ContractError as exc:
            raise InjectorError(str(exc)) from None
        if require_current and not args.offline:
            if needs_v8:
                v8_module = _sibling_module("cli_proxy_v8")
                if v8_module is None:
                    raise InjectorError("找不到 V8 转换模块，未写出文件。")
                try:
                    if v8_input_source is None:
                        _v8_tag, v8_input_source = v8_module.fetch_latest_v8_source()
                    commit = current_revisions[_contracts.CPA_REPO]
                    v8_sources = v8_module.verified_v8_sources(
                        _v8_tag, v8_input_source, commit, v8_module.fetch_v8_commit_source(commit))
                except v8_module.V8ExportError as exc:
                    raise InjectorError("缺少 V8 转换契约：" + str(exc)) from None
            try:
                _contracts.save_generation_snapshot(snapshot_path, current_revisions, files, manifest,
                                                    client_sources, v8=v8_sources)
                log("[契约] 已保存本轮完整来源快照，供显式离线生成复用。")
            except (_contracts.ContractError, OSError) as exc:
                warn(f"三项目快照未更新，保留原有快照。本次不能作为新的离线依据。{exc}")
        globals()["CLIENT_SOURCE_FACTS"] = manifest.get("facts") or {}
        if not args.no_vendor_sources:
            catalog = client_sources.supplement_model_catalog(catalog, manifest)
            ACTIVE_CATALOG = catalog
        projects = manifest.get("projects") or {}
        online_files = sum(record.get("status") == "online"
                           for project in projects.values()
                           for record in (project.get("files") or {}).values())
        cached_files = sum(record.get("status") in ("cache", "bundled-cache", "stale-cache")
                           for project in projects.values()
                           for record in (project.get("files") or {}).values())
        log(f"[参考契约] {len(projects)} 个公开项目；本次在线核验 {online_files} 个文件；"
            f"公开快照回落 {cached_files} 个文件")
        # 分开说清楚是哪一个文件、出了什么事：上游移除或改名、写法变了读不懂、本次没连上，
        # 处理办法各不相同。此前只有一句“部分参考源码本次未能在线核验”，每次运行都出现，
        # 看不出是谁、也看不出要不要管。
        describe = getattr(client_sources, "describe_refresh", None)
        if callable(describe):
            reference_notes, reference_warnings = describe(manifest)
        else:       # 被替换成最小实现的模块（例如测试替身）：沿用原来的总括说法
            reference_notes = []
            reference_warnings = (["部分参考源码本次未能在线核验，保留有来源记录的公开快照；"
                                   "不把未验证事实当作新参数写入。"] if manifest.get("errors") else [])
        for line in reference_notes:
            log("[参考契约] " + line)
        for line in reference_warnings:
            warn(line)

    # 骨架的全局运行参数。源配置不存在时骨架是本工具自己写的，这些参数的初值取运行时策略的
    # 取值，不另抄一份。放在这里：线上契约已经应用，上游已经移除的配置键不会被写进去。
    # 官方目标（且没有关掉策略）按本次命令行给的策略参数取值：--cooldown-seconds 60 这样的
    # 选择直接就是骨架的初值，后面再过策略时没有可改的地方。其余情形（本机改装版目标、
    # --no-runtime-policy）那些参数本来就不生效，按策略的默认取值写 —— 骨架只有这一种写法，
    # 之后拿产物当源配置、换哪个目标再跑，策略都没有可改的地方。
    _fresh_notes: list[str] = []
    if fresh_config:
        _fresh_policy: dict[str, Any] = {}
        if official and not args.no_runtime_policy:
            _fresh_policy = dict(keep_debug=args.keep_debug, session_affinity=args.session_affinity,
                                 session_affinity_ttl=args.session_affinity_ttl,
                                 save_cooldown_status=args.save_cooldown_status)
            # 冷却下限为 0 的意思是「现有值不改」。新骨架没有现有值，仍按默认取值写。
            if args.cooldown_seconds and args.cooldown_seconds > 0:
                _fresh_policy["cooldown_seconds"] = args.cooldown_seconds
        lines, _fresh_notes = _fresh_config_policy(lines, **_fresh_policy)
        for _note in _fresh_notes:
            warn(_note)

    # Public source metadata cannot authorize a private executable capability.
    # Reapply this verified overlay after public contracts and before declarations.
    runtime_contracts.clear_core_schema(sys.modules[__name__])
    if verified_runtime is not None:
        try:
            runtime_contracts.apply_core_schema(sys.modules[__name__], verified_runtime)
        except runtime_contracts.RuntimeContractError as exc:
            raise InjectorError(f"Runtime 能力验证失败：{exc}") from None
        global _NATIVE_RESPONSES_DEFAULT, _NATIVE_MESSAGES_DEFAULT, _NATIVE_GEMINI_DEFAULT, _NATIVE_OPENAI_CHAT_DEFAULT
        global _NATIVE_WEBSOCKETS_DEFAULT
        _NATIVE_RESPONSES_DEFAULT = "native-responses" in verified_runtime.capabilities
        _NATIVE_MESSAGES_DEFAULT = "native-messages" in verified_runtime.capabilities
        _NATIVE_GEMINI_DEFAULT = "native-gemini" in verified_runtime.capabilities
        _NATIVE_OPENAI_CHAT_DEFAULT = "native-openai-chat" in verified_runtime.capabilities
        _NATIVE_WEBSOCKETS_DEFAULT = "native-websockets" in verified_runtime.capabilities
        log(f"[Runtime] 本平台二进制及能力描述校验通过，源码提交 {verified_runtime.source_commit}")

    # Legacy Connection/session migration must also finish the native flag
    # after runtime capabilities are known, not before.
    if legacy_header_migrations:
        lines = _ensure_native_for_legacy_entries(lines)

    # Discover schema before parsing declarations, so newly supported CPA
    # fields can be used immediately without editing this tool's baseline.
    if args.no_sites:
        global SITE_SECTIONS, SITES_SOURCE, PROBE_ALL, PROBE_ENABLED_HOSTS, PROBE_DENY_EXTRA
        global UPDATE_ENABLED_HOSTS
        SITE_SECTIONS = {}
        PROBE_ALL = False
        PROBE_ENABLED_HOSTS = set()
        UPDATE_ENABLED_HOSTS = set()
        PROBE_DENY_EXTRA = set()
        globals()["ACTIVE_ALIAS_SUFFIXES"] = {}
        SITES_SOURCE = "无站点声明（--no-sites）"
        log(f"[声明] {SITES_SOURCE}")
    else:
        src_desc = load_sites(args.sites, catalog)
        for site_spec in SITE_SECTIONS.values():
            register_secrets(site_spec.props)
            register_secrets(site_spec.key_props, "key-props")
        log(f"[声明] 站点自定义模型来源: {src_desc}")
        for wmsg in check_sites_against_accounts(accounts, config_lines=lines):
            warn(wmsg)
    # 禁探名单与站点模型声明分开对待：--no-sites 只是不用模型声明，不是解除禁探；
    # 声明文件读失败也不能让名单变空。带了检测参数就在这里单独读一遍。
    _refresh_probe_deny(args)
    # A batch generation cannot be trusted when its deny-list could not be read.
    # Stop before platform classification or browser inventory can make requests.
    if PROBE_DENY_PROBLEM and (args.probe_all or add_only):
        warn("自定义禁探名单无法验证，批量线上检测已停用。本次未写出配置；请先修好站点声明文件。")
        return 2
    # 网站核对清单要在名单之后载入：刷新公开模型页之前先过禁探名单。
    inventory_module = _site_inventory_module()
    website_receipts = []
    if args.resume_site_inventory:
        working_inventory = site_inventory_path(args)
        if not working_inventory or not os.path.isfile(working_inventory) or args.dry_run:
            raise InjectorError("接续回执需要已存在的工作库存和实际生成模式。")
        count = inventory_module.resume_verified_inventory(working_inventory, args.resume_site_inventory)
        log(f"[历史库存] 接续 {count} 条较新记录，保留其历史采集时间。")
    if inventory_module is not None:
        inventory_origins = _configured_inventory_origins(accounts, lines)
        inventory_module._run_origins.set(inventory_origins)
        collect_login_receipts = bool(
            args.browser_login and args.refresh_site_inventory and not args.offline and not args.dry_run)
        if (evidence_path or collect_login_receipts) and args.browser_inventory and not args.offline and not args.dry_run:
            import browser_inventory
            with browser_inventory.observe_website_catalogues(website_receipts.append):
                _refresh_browser_inventory(args, inventory_origins)
        else:
            _refresh_browser_inventory(args, inventory_origins)
    _load_site_inventory(args)
    _web_discovered = [] if add_only else discover_accounts_from_web_inventory(accounts, lines)
    if _web_discovered:
        RECOVERY_EVIDENCE.update((a.host, TYPE_TO_SECTION[t]) for a in _web_discovered for t in a.types)
        accounts = list(accounts) + _web_discovered
        log("[网页清单] 发现配置缺失的类型，已恢复：" + ", ".join(
            f"{a.host}/{a.types[0]}" for a in _web_discovered))
        _web_sections = list(dict.fromkeys(TYPE_TO_SECTION[a.types[0]] for a in _web_discovered))
        lines = integrity.prepare_sections(lines, _web_sections)

    overrides: dict[str, int] = {}
    if args.codex_priority is not None:
        overrides["codex"] = args.codex_priority
    if args.claude_priority is not None:
        overrides["claude"] = args.claude_priority

    # Use the same scope for source fallback, the plan and the actual rewrite.
    # A targeted update must not canonicalize the other sites' model blocks.
    targeted_update_requested = bool(getattr(args, "update_site", None) or
                                     getattr(args, "probe_site", None) or
                                     UPDATE_ENABLED_HOSTS)
    preserve_unselected = bool(add_only or getattr(args, "preserve_unselected", False) or
                               targeted_update_requested)
    canonicalize_existing = not preserve_unselected and not args.no_update_existing

    # Validate the original input against current source contracts before
    # any explicitly enabled upstream transport is considered.
    if official and (not add_only or input_is_v8):
        # 线上契约已经应用，各段的官方字段表是最新的。入口处只清了名单内的 fork 字段；
        # 这里再拿掉名字以 native- 开头、而官方字段表里没有的条目字段。官方自己的
        # native-* 字段（现有的 native-tool-search，以及上游以后新增的）不受影响。
        _before_late_strip = lines
        lines, _late_removed = strip_fork_only_fields(lines, official_fields=SECTION_FIELDS)
        if _late_removed:
            log("[目标] 源配置里还有官方字段表中不存在的 native-* 字段，已清除："
                + "、".join(f"{name}×{count}" for name, count in sorted(_late_removed.items())))
            _verify_fork_strip(_before_late_strip, lines, set(_late_removed))
    try:
        input_doc = integrity.load_document(lines, policy=sys.modules[__name__])
        SOURCE_CREDENTIAL_SCOPES = _source_credential_scopes(input_doc)
        _remember_source_models(input_doc, canonicalize_existing=canonicalize_existing)
        _check_existing_site_priorities(input_doc)
        _validate_config_layout(input_doc)
        integrity.validate_schema(sys.modules[__name__], input_doc)
    except integrity.ConfigError as exc:
        raise InjectorError(str(exc)) from None
    # 官方目标在入口处已把 fork 专有字段清掉并写了日志，这里只会拦到「本机改装版
    # 目标、但拿不出有效运行时能力描述」的情况。必须在生成计划之前拦：既有条目
    # 现在都会做参数校正，条目重建时这些开关会被当成受管字段带走，等不到自检发现。
    _unverified = _unverified_fork_fields(input_doc)
    if _unverified:
        raise InjectorError(
            "源配置含本机改装版 CPA 的专有字段（" + "；".join(_unverified) + "），但本次运行没有"
            "通过校验的运行时能力描述为它们作证，无法确认目标 CPA 认识这些字段。"
            "目标是官方镜像请加 --target official（会清除这些字段并写明清除了哪些）；"
            "目标是本机改装版请提供有效的运行时能力描述。未写出文件。")

    # ---- 上游线上检测（默认全关）----
    # 只探「站点声明里 probe: true」或 --probe-site 指定的站；
    # 禁探名单内的站在 probe.probe_allowed() 里被代码层拒绝，与这里的开关无关。
    args._batch_audit_cache = {}
    add_only_plan_accounts = accounts
    probe_accounts = accounts
    if add_only:
        probe_accounts = _new_accounts_missing_from_config(accounts, lines)
        log("[只新增] 需要在线检测的新上游类型 %d 条" % sum(len(a.types) for a in probe_accounts))
    reachable, manual_extra = _run_probes(
        args, probe_accounts, lines, on_progress=_PROGRESS_HOOK)
    if add_only:
        usable_scopes = _probe_usable_scopes(PROBE_RESULTS)
        usable_credentials = _probe_usable_credentials(PROBE_RESULTS)
        add_only_plan_accounts = []
        placeholder_types = []
        retained_declared = 0
        usable_declared = 0
        for account in probe_accounts:
            kept = list(account.types)
            if not kept:
                continue
            for kind in account.types:
                section = TYPE_TO_SECTION[kind]
                base = normalize_base_url(account.raw_base_url, section)
                host = host_of(base)
                if ((section, base, account.api_key) in usable_credentials
                        or (section, host, account.api_key) in usable_credentials):
                    usable_declared += 1
                else:
                    placeholder_types.append("%s/%s" % (host, kind))
                    ADD_ONLY_PLACEHOLDER_SCOPES.add((section, base, account.api_key))
                    ADD_ONLY_PLACEHOLDER_SCOPES.add((section, host, account.api_key))
            retained_declared += len(kept)
            add_only_plan_accounts.append(
                Account(account.lineno, account.raw_base_url, account.api_key, tuple(kept)))
        # A credential may also be valid for a type its accounts.txt line did
        # not declare.  Only add a type proven by this run's probe for a host
        # and section that actually returned type-valid models; never invent
        # types from unrelated directories or failed probes.
        undeclared, undeclared_labels = _discover_undeclared_probe_accounts(
            probe_accounts, PROBE_RESULTS, usable_scopes, usable_credentials)
        if undeclared:
            existing_pairs = {
                (TYPE_TO_SECTION[kind], account.api_key,
                 normalize_base_url(account.raw_base_url, TYPE_TO_SECTION[kind]))
                for account in add_only_plan_accounts for kind in account.types
            }
            for extra in undeclared:
                section = TYPE_TO_SECTION[extra.types[0]]
                sig = (section, extra.api_key, normalize_base_url(extra.raw_base_url, section))
                if sig in existing_pairs:
                    continue
                existing_pairs.add(sig)
                add_only_plan_accounts.append(extra)
            log("[只新增] 未声明类型自动发现并写入：" + "、".join(
                "%s/%s" % label for label in undeclared_labels))
        log("[只新增] 声明类型保留 %d 条（在线目录验证可用 %d 条）；无可用目录时将写 "
            "cpa-disabled-placeholder 并停用 %d 条%s" % (
                retained_declared, usable_declared, len(placeholder_types),
                ("：" + "、".join(placeholder_types)) if placeholder_types else ""))
    website_collection_acceptance = _website_collection_acceptance(args)
    pre_rules_report = None
    if evidence_path or website_collection_acceptance.get("requested") is True:
        pre_rules_report = _capture_pre_rules_evidence(website_receipts, source_digest, args)
        website_collection_acceptance = pre_rules_report["website_collection_acceptance"]
        if evidence_path:
            _write_pre_rules_evidence(evidence_path, pre_rules_report)
            log(f"[规则前证据] 已写出：{evidence_path}")
            if before_model_rules is not None:
                before_model_rules(Path(evidence_path))
    _enforce_website_collection_acceptance(website_collection_acceptance)
    configured_scopes = _configured_credential_scopes(input_doc, accounts)
    for section, base in configured_scopes:
        address = normalize_base_url(base, section)
        SITE_SCOPE_BASES.setdefault((host_of(address), section), set()).add(address)
    for result in PROBE_RESULTS:
        if result.origin and result.section in SECTION_KIND:
            address = normalize_base_url(result.origin, result.section)
            SITE_SCOPE_BASES.setdefault((host_of(address), result.section), set()).add(address)
    raw_differences = []
    SCOPE_MODEL_SELECTION.clear()
    batch_bindings, batch_evidence = _batch_directory_bindings(
        args.batch_directory_evidence, config_path, source_digest, offline=args.offline, scopes=configured_scopes)
    differences = credential_scope_conflicts(input_doc, accounts, raw_differences=raw_differences,
                                            scope_selection=SCOPE_MODEL_SELECTION, batch_bindings=batch_bindings)
    if raw_differences:
        log("[凭据原始清单差异] " + json.dumps(raw_differences, ensure_ascii=False))
    if differences:
        log("[凭据范围] 同址同协议的 Key 目录存在差异，优先使用本人本批结果、同权限本批公共范围，仅源配置已有凭据可回退本人历史：\n"
            + json.dumps(differences, ensure_ascii=False, indent=2))
    if PROBE_RESULTS and not add_only:
        _discovered = discover_accounts_from_probe(PROBE_RESULTS, lines)
        if _discovered:
            accounts = list(accounts) + _discovered
            log("[检测] 发现配置中不存在的新类型：" + ", ".join(
                f"{a.host}/{a.types[0]}" for a in _discovered))
            RECOVERY_EVIDENCE.update((a.host, TYPE_TO_SECTION[t]) for a in _discovered for t in a.types)
            lines = integrity.prepare_sections(lines, list(dict.fromkeys(
                TYPE_TO_SECTION[t] for a in _discovered for t in a.types)))
    reactivate_entries_for_run: set[tuple[str, str, str]] = set()
    protected_exclusions = _wildcard_credentials(input_doc)
    if probe_reopen and PROBE_RESULTS:
        model_plan = build_plan_models(catalog, reachable, manual_extra)
        reactivate_entries_for_run = probe_supported_disabled_scopes(input_doc, model_plan)
        _source_stats.clear()
        _source_details.clear()
        lines = apply_generation_source_policy(
            lines, stats=_source_stats, declares_exclusions=_declare_scope,
            details=_source_details, reactivate_scopes=reactivate_entries_for_run)
        try:
            input_doc = integrity.load_document(lines, policy=sys.modules[__name__])
        except integrity.ConfigError as exc:
            raise InjectorError(str(exc)) from None
        # A retained wildcard (e.g. multiline syntax) must not be removed later by a rebuild.
        remaining = _wildcard_credentials(input_doc)
        reactivate_entries_for_run.difference_update(
            scope for scope in remaining if not _declare_scope(scope[0], host_of(scope[1]), scope[2]))
        protected_exclusions.difference_update(reactivate_entries_for_run)
        PROBE_REACTIVATION_SCOPES.update(reactivate_entries_for_run)
        _closed_report["found"] = _source_stats.get("disabled", 0)
        _closed_report["reopened"] = _by_site("reopened")
        _closed_report["reopened_by_probe"] = _by_site("reopened")
        _closed_report["kept_unrecognized"] = _by_site("unrecognized")
        _closed_report["kept_by_declaration"] = _by_site("declared")
        if _source_stats.get("disabled"):
            log(f"[恢复] 源配置里有 {_source_stats['disabled']} 个整条停用凭据；"
                f"本轮在线探测且型号规则准入后恢复 {_source_stats.get('reopened', 0)} 个；"
                f"继续停用 {_source_stats.get('disabled', 0) - _source_stats.get('reopened', 0)} 个")
        if _closed_report["reopened_by_probe"]:
            log("[重开清单] 本轮成功探测并按类型/型号规则恢复 —— "
                + _site_list(_closed_report["reopened_by_probe"]))
    # `--update-site` and `--probe-site` are targeted model updates by contract.
    # Keep every other existing site's model block frozen even when the caller
    # did not also spell out `--preserve-unselected`. `--probe-all` remains the
    # explicit full-refresh override below.
    update_hosts = set() if add_only else None
    if preserve_unselected and not add_only:
        if getattr(args, "probe_all", False):
            update_hosts = None
        else:
            def _selected_host(value):
                text = str(value or "").strip()
                if not text:
                    return ""
                return host_of(text if "://" in text else "https://" + text)

            # 被选中的站点及其来源。--update-site 与声明里的 update: true 都不检测，
            # 只把该站纳入「本次更新模型」的范围（按站点声明或线上目录两段式重算）。
            requested: dict[str, str] = {}
            for result in PROBE_RESULTS:
                if result.attempted and result.http_status == 200 and result.models_source:
                    requested.setdefault(_selected_host(result.origin or result.host), "--probe-site")
            for value in getattr(args, "update_site", None) or []:
                requested.setdefault(_selected_host(value), "--update-site")
            for value in sorted(UPDATE_ENABLED_HOSTS):
                requested.setdefault(_selected_host(value), "站点声明 update: true")
            requested.pop("", None)

            # 配置和账号表里实际出现的主机。条目主机带非默认端口（example.com:8443），
            # 而选中项通常只写域名 —— 不带端口的选中项匹配该域名下的全部端口，否则这类
            # 站点被选中、甚至被检测之后模型仍然冻结，而且没有任何提示。
            known_hosts: set[str] = set()
            for section_name in dict.fromkeys(TYPE_TO_SECTION.values()):
                for entry_value in input_doc.get(section_name) or []:
                    if isinstance(entry_value, dict) and entry_value.get("base-url"):
                        known_hosts.add(host_of(normalize_base_url(str(entry_value["base-url"]), section_name)))
            for account in accounts:
                for kind in account.types:
                    known_hosts.add(host_of(normalize_base_url(account.raw_base_url, TYPE_TO_SECTION[kind])))
            update_hosts = set()
            unmatched: list[str] = []
            for wanted, origin in requested.items():
                matched = {known for known in known_hosts
                           if known == wanted or re.sub(r":\d+$", "", known) == wanted}
                update_hosts.add(wanted)
                update_hosts |= matched
                if not matched:
                    unmatched.append(f"{wanted}（{origin}）")
            declared_effective = sorted(
                wanted for wanted, origin in requested.items()
                if origin == "站点声明 update: true"
                and any(known == wanted or re.sub(r":\d+$", "", known) == wanted for known in known_hosts))
            if declared_effective:
                log(f"[声明] {len(declared_effective)} 个站点声明了 update: true，"
                    "本次按声明或线上目录两段式更新它们的模型（不发检测请求）："
                    + "、".join(declared_effective))
            if unmatched:
                warn("这些被选中的站点在配置和账号表里都找不到对应条目，本次对它们不起作用"
                     "（检查域名是否写错）：" + "、".join(unmatched))
            if requested and args.no_update_existing:
                warn("带了 --no-update-existing：既有条目不更新，选中站点（update: true / "
                     "--update-site / --probe-site）只影响本次新增的账号")
    # 本次哪些站的模型会重算、哪些保持原样，明白写出来：保护模式下没被选中的站点模型不动，
    # 不写的话看不出「这个站的旧型号为什么还在」。
    _existing_hosts: set[str] = set()
    for section_name in dict.fromkeys(TYPE_TO_SECTION.values()):
        for entry_value in input_doc.get(section_name) or []:
            if isinstance(entry_value, dict) and entry_value.get("base-url"):
                _existing_hosts.add(host_of(normalize_base_url(str(entry_value["base-url"]), section_name)))
    if update_hosts is None:
        models_scope: dict[str, Any] = {
            "mode": "update-all", "updated_sites": sorted(_existing_hosts), "frozen_sites": []}
    else:
        models_scope = {"mode": "preserve-unselected",
                        "updated_sites": sorted(_existing_hosts & update_hosts),
                        "frozen_sites": sorted(_existing_hosts - update_hosts)}
    if args.no_update_existing:
        # 带了 --no-update-existing：既有条目一个都不动，不管是不是全量模式。
        models_scope.update(updated_sites=[], frozen_sites=sorted(_existing_hosts))
    if update_hosts is not None or args.no_update_existing:
        if models_scope["frozen_sites"]:
            log(f"[保护] 本次重算模型的站点 {len(models_scope['updated_sites'])} 个"
                + ("：" + "、".join(models_scope["updated_sites"]) if models_scope["updated_sites"] else "")
                + f"；模型清单保持原样的站点 {len(models_scope['frozen_sites'])} 个："
                + "、".join(models_scope["frozen_sites"])
                + ("。带了 --no-update-existing：既有条目一律不动，去掉这个参数才会更新" if args.no_update_existing
                   else "。要更新后者：--update-site 站点、在站点声明里打开该站的 update 开关，或 --update-all"))
    if not add_only and not args.no_update_existing and SCOPE_MODEL_SELECTION:
        lines = _separate_openai_scopes(lines, input_doc, update_hosts)
    if add_only:
        plan = build_plan(
            lines, add_only_plan_accounts, catalog, overrides,
            False, args.allow_same_key_multi_host, False, False, False,
            reachable, manual_extra, set(),
            fix_comments=False, canonicalize_models=False,
            keep_suppressed=True, reactivate_entries=set(), add_only=True,
        )
        # Only additions are allowed in this independent mode.  All fields
        # that would rewrite, reorder, re-open, or correct existing entries
        # are deliberately released even if a declaration or an upstream
        # contract would normally request them.
        plan.updates = []
        plan.unsuppressed = []
        plan.regrouped = []
        plan.base_url_fixes = []
        plan.errata = 0
        plan.prop_targets = []
        plan.prop_changes = []
        plan.model_name_fixes = []
        plan.model_name_removed = []
        plan.priority_overrides = {}
        plan.legacy_header_migrations = 0
        plan.reactivate = False
        plan.reactivate_hosts = set()
        plan.reactivate_entries = set()
        plan.update_existing = False
        plan.update_hosts = set()
    else:
        plan = build_plan(
            lines, accounts, catalog, overrides,
            args.unsuppress,
            args.allow_same_key_multi_host,
            not args.no_regroup and not preserve_unselected,
            # base-url 写错会让该条目每个请求都 404（内置冷却 12 小时），属于必须
            # 修正的错误参数，与「未勾选站点不换模型」无关 —— 保护模式下也照常修。
            not args.no_fix_base_urls,
            not args.no_update_existing,
            reachable,
            manual_extra,
            update_hosts,
            # 与下面 apply_plan 的同名参数同一个取值：计划里预告的勘误、模型名收敛必须是真会做的。
            fix_comments=not args.no_fix_comments and not preserve_unselected,
            canonicalize_models=canonicalize_existing,
            keep_suppressed=keep_disabled,
            reactivate_entries=reactivate_entries_for_run,
        )
    plan.legacy_header_migrations = legacy_header_migrations
    print_plan(plan, config_path, out_path)
    if add_only and not plan.added:
        log("[只新增] 没有发现原配置缺少的上游；未写出任何文件，原 config.yaml 和现有生成文件保持不变。")
        return 0
    if add_only and not args.no_live_model_audit:
        # Add-only already verified each new credential/type through the live
        # directory probe above.  Skip the later whole-config live audit: it
        # would re-check existing upstreams and could take the full run down
        # when an old site is unavailable.  The flag keeps the add-only output
        # path deterministic and local to the new entries.
        args.no_live_model_audit = True
        log("[只新增] 新类型已由逐凭据在线目录检测核验；本次不运行全量实时模型审计。")

    # 提前退出：只有在「本次运行确实什么都不用做」时才成立。
    # 判据必须覆盖 build_plan 能产出的**全部**变更类型 —— 曾经只查 added 与
    # unsuppressed，导致「有既有条目待更新 / base-url 待修正 / 待合并 / 待补勘误」
    # 时也被判为「无需改动」而直接退出，那些修正永远不会被写出。
    no_change = not any((
        plan.added, plan.unsuppressed, plan.updates, plan.base_url_fixes,
        plan.regrouped, plan.openai_appended, plan.openai_new_sites,
        plan.errata, plan.prop_targets, plan.model_name_fixes,
        plan.legacy_header_migrations,
    ))
    if no_change:
        log("合并内容已一致；仍将校验并生成目标文件。")

    accounts_by_key = {a.api_key: a for a in accounts}
    result = apply_plan(
        lines, plan, accounts_by_key, stamp_date,
        regroup=not args.no_regroup and not preserve_unselected,
        fix_comments=not args.no_fix_comments and not preserve_unselected,
        fix_base_urls=not add_only and not args.no_fix_base_urls,
        canonicalize_models=canonicalize_existing,
        add_only=add_only,
    )
    if plan.updates:
        log(f"[更新] 就地校正了 {len(plan.updates)} 个既有条目（参数/模型与权威值不符）")
    if plan.base_url_fixes:
        log(f"[修正] 改对了 {len(plan.base_url_fixes)} 处写错的 base-url:")
        for sec, h, old, new in plan.base_url_fixes:
            log(f"         {sec}: {old} -> {new}")
    if plan.errata:
        log(f"[勘误] 已为 {plan.errata} 处过时注释追加源码核对说明")

    if add_only:
        log("[只新增] 全局运行参数与源配置保持一致，不改写运行时策略。")
    elif official and args.no_runtime_policy:
        log("[策略] --no-runtime-policy：全局运行参数原样保留")
    elif official:
        result, policy_changes, policy_replaced, policy_notes = apply_runtime_policy(
            result, keep_debug=args.keep_debug, session_affinity=args.session_affinity,
            cooldown_seconds=args.cooldown_seconds,
            session_affinity_ttl=args.session_affinity_ttl,
            save_cooldown_status=args.save_cooldown_status)
        result, removed_changes, removed_replaced = drop_official_removed_keys(result)
        plan.scalar_replacements.extend(removed_replaced)
        for _change in removed_changes:
            log("[清理] " + _change)
        # 与冷却时长收敛同一口径：被替换的原行登记为计划内替换。
        plan.scalar_replacements.extend(policy_replaced)
        for change in policy_changes:
            log("[策略] " + change)
        for note in policy_notes:
            if note not in _fresh_notes:        # 写骨架初值时已经提醒过的不说第二遍
                warn(note)
        if not policy_changes:
            # 措辞里不能出现「无需改动」这四个字：图形界面拿它判断「这次什么都没写」，
            # 会在文件已经写出的情况下弹出「没有写任何文件」。
            log("[策略] 全局运行参数已符合官方镜像部署要求，没有要调整的项")

    log("[自检] 开始")
    pending_ws = set()
    if _NATIVE_WEBSOCKETS_DEFAULT and not add_only:
        before_ws = integrity.load_document(result, policy=sys.modules[__name__])
        original_ws = {}
        for entry in input_doc.get(SECTION_CODEX) or []:
            identity = (entry.get("api-key"), normalize_base_url(entry.get("base-url") or "", SECTION_CODEX))
            original_ws.setdefault(identity, []).append(entry)
        for index, entry in enumerate(before_ws.get(SECTION_CODEX) or []):
            identity = (entry.get("api-key"), normalize_base_url(entry.get("base-url") or "", SECTION_CODEX))
            declared = credential_props(host_of(entry.get("base-url") or ""), SECTION_CODEX, entry.get("api-key"))
            if (entry.get("native-websockets") is True and "native-websocket-route" not in entry
                    and declared.get("native-websockets") is True and "native-websocket-route" not in declared
                    and all("native-websocket-route" not in source for source in original_ws.get(identity, []))):
                pending_ws.add(index)
    # 自检的「同站条目成块」要求必须与实际做没做合并相邻一致：保护模式下不重排，
    # 就不能按「每站恰好一块」去判，否则源配置里同站条目不相邻时默认运行必然失败。
    # New rows already get their disabled state from the generation plan.
    # Post-processing all rows would rewrite weights on frozen credentials.
    if not add_only and plan.update_existing:
        result = recover_placeholder_entries(result)
        result = disable_recovery_sections(
            result,
            preserve_scopes=getattr(plan, "reactivate_entries", set()),
            preserve_hosts=getattr(plan, "reactivate_hosts", set()),
            preserve_all=bool(getattr(plan, "reactivate", False)),
        )
        result = disable_placeholder_entries(
            result,
            protected_exclusions=protected_exclusions,
            update_hosts=plan.update_hosts if plan.update_existing else set(),
            preserve_scopes=getattr(plan, "reactivate_entries", set()),
            preserve_hosts=getattr(plan, "reactivate_hosts", set()),
            preserve_all=bool(getattr(plan, "reactivate", False)),
        )
    problems = verify(lines, result, plan,
                      regroup_expected=not args.no_regroup and not preserve_unselected,
                      pending_native_websocket_routes=pending_ws)
    if problems:
        log(f"[自检] 发现 {len(problems)} 个问题:")
        for p in problems:
            log("   - " + p)
        raise InjectorError("自检未通过，未写出文件；--force 不能绕过配置安全校验。"
                            + _duplicate_entry_hint(plan, problems))
    if _NATIVE_WEBSOCKETS_DEFAULT and not add_only:
        # Existing preservation checks cover the normal merger. This separate
        # AST edit proves that only planned WS fields change before the exact
        # executable schema gate validates the complete final document.
        before_ws = integrity.load_document(result, policy=sys.modules[__name__])
        added_ws = {(account.api_key, normalize_base_url(account.raw_base_url, SECTION_CODEX))
                    for section, account in plan.added if section == SECTION_CODEX}
        eligible_ws = {index for index, entry in enumerate(before_ws.get(SECTION_CODEX) or [])
                       if index in pending_ws or plan.update_existing or (entry.get("api-key"), normalize_base_url(
                           entry.get("base-url") or "", SECTION_CODEX)) in added_ws}
        try:
            result, ws_changed = integrity.apply_native_websocket_routes(
                sys.modules[__name__], result, enabled=True, eligible_indices=eligible_ws)
        except integrity.ConfigError as exc:
            raise InjectorError(f"原生 WS 路由生成失败，未写出文件：{exc}") from None
        if ws_changed:
            log(f"[Runtime] 已在内存中生成或收窄 {ws_changed} 个原生 WS 账号路由")
    if has_native_http_routes and not add_only:
        http_routes = _native_http_routes_module()
        before_http = integrity.load_document(result, policy=sys.modules[__name__])
        added_http = {(account.api_key, normalize_base_url(account.raw_base_url, SECTION_CLAUDE))
                      for section, account in plan.added if section == SECTION_CLAUDE}
        eligible_http = {index for index, entry in enumerate(before_http.get(SECTION_CLAUDE) or [])
                         if plan.update_existing or (entry.get("api-key"), normalize_base_url(
                             entry.get("base-url") or "", SECTION_CLAUDE)) in added_http}
        try:
            result, http_changed = http_routes.apply_native_http_routes(
                sys.modules[__name__], result, enabled=True, eligible_indices=eligible_http)
        except integrity.ConfigError as exc:
            raise InjectorError(f"Claude 账号 HTTP 路由生成失败，未写出文件：{exc}") from None
        if http_changed:
            log(f"[Runtime] 已在内存中生成或收窄 {http_changed} 个 Claude 账号 HTTP 路由")
    # Public metadata may be newer than the shipped CPA. Validate the actual
    # output against that runtime's source schema before reporting success,
    # dry-run return, runtime delivery, backup, or any configuration write.
    priority_report = []
    # --no-update-existing freezes every pre-existing account field. The
    # global priority pass can rewrite those rows (including YAML anchors),
    # so only normalize priorities when existing entries may be updated.
    if not preserve_unselected and not args.no_update_existing:
        result, priority_report = normalize_priorities_in_lines(result)
    final_document = integrity.load_document(result, policy=sys.modules[__name__])
    if verified_runtime is not None:
        try:
            runtime_contracts.validate_output_schema(
                sys.modules[__name__], verified_runtime, final_document)
        except runtime_contracts.RuntimeContractError as exc:
            raise InjectorError(f"目标 CPA Runtime 参数校验失败，未写出配置：{exc}") from None
    if official:
        fork_fields = _fork_only_field_counts(final_document)
        if fork_fields:
            detail = "、".join(f"{name} {count} 处" for name, count in fork_fields)
            raise InjectorError(
                "--target official：输出仍含官方 CLIProxyAPI 不支持的 fork 专有字段（" + detail + "）。"
                "官方镜像启动时会静默忽略它们，经 /v8/management 保存配置会被拒绝。"
                "请先从源配置或站点声明中删掉这些字段，或改用默认的 --target native。未写出配置。")
        for dotted, reason in _official_removed_keys_present(final_document):
            warn(f"{dotted}：{reason}；建议从服务器配置中删除")
    log("[自检] 全部通过")

    # A native Responses configuration must ship with the exact verified CPA
    # binary that authorizes that flag. Preflight every deployment target before
    # creating a runtime copy, then finish deployment before backup/config writes.
    needs_native_runtime = any(entry.get(flag) is True for section, flag in _NATIVE_FLAGS.items()
                               for entry in final_document.get(section, []) or [])
    needs_native_runtime = needs_native_runtime or any(entry.get("native-websockets") is True
                                                       for entry in final_document.get(SECTION_CODEX, []) or [])
    runtime_reserved = [*data_inputs, *writable_caches, *descriptor_candidates,
                        *(artifact.path for artifact in verified_runtime.artifacts)] if verified_runtime is not None else []
    if planned_backup is not None:
        runtime_reserved.append(planned_backup)
        if has_native_websockets and os.path.lexists(planned_backup):
            try:
                if (os.path.islink(planned_backup) or not os.path.isfile(planned_backup)
                        or Path(planned_backup).read_bytes() != Path(config_path).read_bytes()):
                    raise InjectorError("备份目标已有不同内容，未写出配置、清单或运行时文件")
            except OSError:
                raise InjectorError("备份目标无法完成交付预检，未写出文件") from None
    launcher_path, launcher_data, runtime_paths, prepared_routes = None, None, [], None
    prepared_http_routes = None
    if needs_native_runtime:
        if verified_runtime is None:
            raise InjectorError("原生 HTTP 配置缺少已验证的匹配 Runtime，未写出配置")
        try:
            launcher_path, launcher_data = runtime_contracts.prepare_launcher(
                verified_runtime, out_path, reserved_paths=runtime_reserved)
            runtime_paths = runtime_contracts.prepare_runtime_export(
                verified_runtime, os.path.dirname(out_path),
                reserved_paths=[*runtime_reserved, launcher_path])
        except runtime_contracts.RuntimeContractError as exc:
            raise InjectorError(f"Runtime 交付预检失败，未写出配置：{exc}") from None
    if native_routes_path is not None:
        try:
            route_manifest = integrity.native_websocket_route_manifest(final_document)
            if route_manifest["routes"] or args.native_websocket_routes or os.path.lexists(native_routes_path):
                manifest_reserved = [path for path in runtime_reserved if real(path) != real(native_routes_path)]
                manifest_reserved.extend(runtime_paths)
                if launcher_path is not None:
                    manifest_reserved.append(launcher_path)
                prepared_routes = runtime_contracts.prepare_route_manifest(
                    native_routes_path, route_manifest, reserved_paths=manifest_reserved)
        except (integrity.ConfigError, runtime_contracts.RuntimeContractError) as exc:
            raise InjectorError(f"客户端 WS 路由清单预检失败，未写出配置：{exc}") from None
    if http_routes_path is not None:
        try:
            http_manifest = _native_http_routes_module().native_http_route_manifest(final_document)
            if http_manifest["routes"] or args.native_http_routes or os.path.lexists(http_routes_path):
                http_manifest_reserved = [path for path in runtime_reserved if real(path) != real(http_routes_path)]
                http_manifest_reserved.extend(runtime_paths)
                if launcher_path is not None:
                    http_manifest_reserved.append(launcher_path)
                prepared_http_routes = runtime_contracts.prepare_route_manifest(
                    http_routes_path, http_manifest, reserved_paths=http_manifest_reserved, kind="http")
        except (integrity.ConfigError, runtime_contracts.RuntimeContractError) as exc:
            raise InjectorError(f"Claude 账号 HTTP 路由清单预检失败，未写出配置：{exc}") from None

    if prepared_compatibility is not None:
        result, compatibility_report = client_compatibility.verify_and_apply(
            sys.modules[__name__], result, accounts, verified_runtime, prepared_compatibility.request)
        final_document = integrity.load_document(result, policy=sys.modules[__name__])
        if verified_runtime is not None:
            runtime_contracts.validate_output_schema(sys.modules[__name__], verified_runtime, final_document)
        log(f"[客户端验证] {compatibility_report['category']}；只验证所选账号和模型，不轮换密钥或模型。")
        if not args.dry_run:
            interim_report = dict(compatibility_report, verified_delta_ready=compatibility_report['applied'],
                                  applied=False, output_written=False)
            try:
                client_compatibility.write_report(prepared_compatibility, interim_report)
            except client_compatibility.CompatibilityError as exc:
                raise InjectorError(str(exc)) from None
        if compatibility_report['category'] not in ('equivalent_basic_task', 'skipped'):
            raise InjectorError("客户端配对验证未通过；已保留不含密钥的报告，未写配置或运行时。")

    if args.client_evidence:
        evidence = client_compatibility._evidence_module()
        result, evidence_summary = evidence.apply_evidence(sys.modules[__name__], result, accounts,
            verified_runtime, args.client_evidence, args.reference_cli)
        final_document = integrity.load_document(result, policy=sys.modules[__name__])
        if verified_runtime is not None:
            runtime_contracts.validate_output_schema(sys.modules[__name__], verified_runtime, final_document)
        # 只有类别（ignored）看不出为什么没有复用。禁探名单读不出来这一种原因在这一行里点明；
        # 具体读不出来的原因（含声明文件路径）已经在读名单时按警告说过，不再重复一遍。
        _evidence_why = ("（自定义禁探名单读不出来，见上面的警告）"
                         if evidence_summary.get("reason") == "deny_policy_unavailable" else "")
        log(f"[客户端证据] {evidence_summary['category']}{_evidence_why}；离线复用，不发送上游请求。")

    live_model_audit = None
    if not add_only and not args.no_live_model_audit and not args.offline and not args.dry_run:
        live_audit_cache = args._batch_audit_cache
        result, final_document, live_prune = prune_live_mismatches(
            final_document, result, out_path, cache=live_audit_cache)
        live_model_audit = validate_live_models(final_document, out_path, cache=live_audit_cache)
        if live_model_audit["mismatches"]:
            _write_model_mismatch_report(out_path, live_prune["observed_mismatches"])
            raise InjectorError("裁剪后仍有凭据声明超出其目录，已保存差异，未写出配置")
        if verified_runtime:
            runtime_contracts.validate_output_schema(sys.modules[__name__], verified_runtime, final_document)
        log("[模型核对] 实时目录：%d 个凭据通过，%d 个凭据未核验" % (
            live_model_audit["ok"], live_model_audit["unchecked"]))
    else:
        warn("已跳过生成后的实时模型核对；产物可能包含旧声明，不能当作已核对")
    # Apply the final model policy on every non-dry run, including --no-live-
    # model-audit.  This prevents source/chche fallbacks from reintroducing
    # generations older than the current two.
    if not args.dry_run and not add_only:
        frozen_scopes = {(section, base, key)
                         for (section, base), keys in _configured_credential_scopes(input_doc, ()).items()
                         if not plan.update_existing or (plan.update_hosts is not None and host_of(base) not in plan.update_hosts)
                         for key in keys}
        result, final_document, _policy_prune = prune_policy_models(
            final_document, result, frozen_scopes=frozen_scopes)
    if not add_only:
        # Only fix AgentRouter's Gemini-type headers.  The two user-corrected
        # Gemini entries are the reference; do not add/delete accounts/models,
        # do not touch codex-api-key, priority, weight or request error rules.
        result, _gemini_header_report = apply_agentrouter_gemini_headers(
            result, reference_lines=original_lines)
        if _gemini_header_report.get("changed"):
            final_document = _integrity_module().load_document(result, policy=sys.modules[__name__])
            log("[AgentRouter Gemini] 仅同步 Gemini 类型请求头：%d 个条目已改为手工验证的 Codex 头。" % (
                _gemini_header_report.get("updated_gemini_headers", 0)))
    if live_model_audit is not None:
        _locate_pruned_credentials(final_document, live_prune["observed_mismatches"])
        _write_model_mismatch_report(out_path, live_prune["observed_mismatches"])
    v8_output_text = None
    v8_release_tag = None
    if args.output_format == "v8" and not args.dry_run:
        v8_module = _sibling_module("cli_proxy_v8")
        if v8_module is None:
            raise InjectorError("找不到 CLIProxyAPI V8 转换模块，未写出配置。")
        legacy_text = newline.join(result) + (newline if trailing_nl else "")
        try:
            if v8_sources is None:
                if args.offline:
                    raise v8_module.V8ExportError("V8 离线转换源码缺失")
                v8_output_text, v8_release_tag = v8_module.convert_with_latest_release(legacy_text)
            else:
                v8_release_tag, commit = v8_sources["tag"], v8_sources["commit"]
                v8_output_text = v8_module.convert_legacy_yaml(
                    legacy_text, source_tag=v8_release_tag, config_v8_source=v8_sources["release"])
                head_text = v8_module.convert_legacy_yaml(
                    legacy_text, source_tag=commit, config_v8_source=v8_sources["head"])
                if head_text != v8_output_text:
                    raise v8_module.V8ExportError(f"默认分支 {commit[:12]} 与发布版 {v8_release_tag} 生成的配置不同，已保留目标文件")
        except v8_module.V8ExportError as exc:
            raise InjectorError("按 CLIProxyAPI 最新官方 V8 契约转换失败，未写出配置：" + str(exc)) from None
        log(f"[V8 输出] 按 CLIProxyAPI {v8_release_tag} 的官方布局转换并保留注释。")

    # Guard the delivered document even if a later property or runtime pass changed an exclusion.
    if protected_exclusions:
        remaining = _wildcard_credentials(final_document)
        present = _credential_activity(final_document, require_models=False)
        if any(scope in present and (scope not in remaining or present[scope]) for scope in protected_exclusions):
            raise InjectorError("原全量排除凭据缺少本轮同凭据有效目录，禁止恢复，未写出配置。")
    # Report declarations separately from placeholders added during generation.
    _kept_rows, _opened_rows, _inactive_rows = [], [], []
    _closed_report["reopened_weight"], _closed_report["reopened_disabled"] = _reopened_between(
        input_doc, final_document)
    try:
        original_document = integrity.load_document(original_lines, policy=sys.modules[__name__], validate_values=False)
    except integrity.ConfigError:
        _closed_report["reopened_final"] = None
    else:
        _closed_report["reopened_final"] = _effective_reopened_between(original_document, final_document)
        if not keep_disabled and _by_site('declared'):
            _kept_rows, _opened_rows, _inactive_rows = _declared_outcomes(original_document, final_document)
    _closed_report["kept_by_declaration"] = _kept_rows
    _closed_report["opened_by_declaration"] = _opened_rows
    _closed_report["inactive_after_declaration"] = _inactive_rows
    for _label, _rows in (("按站点声明保持停用（声明的 excluded-models 里有 *）", _kept_rows),
                          ("按站点声明打开（声明的 excluded-models 里没有 *，停用开关换成了声明的排除清单）", _opened_rows),
                          ("声明未排除全部型号，最终仍停用", _inactive_rows),
                          ("weight<=0 改回 1", _closed_report["reopened_weight"]),
                          ("去掉了 disabled: true", _closed_report["reopened_disabled"])):
        if _rows:
            log(f"[重开清单] {_label} —— " + _site_list(_rows))

    if args.dry_run:
        log("--dry-run，已验证完整结果及全部交付路径，未写配置、清单或运行时文件，未请求上游。")
        return 0

    if needs_native_runtime:
        try:
            runtime_paths = runtime_contracts.export_runtime(
                verified_runtime, os.path.dirname(out_path), reserved_paths=[*runtime_reserved, launcher_path])
            runtime_contracts.write_launcher(
                launcher_path, launcher_data, reserved_paths=[*runtime_reserved, *runtime_paths])
        except runtime_contracts.RuntimeContractError as exc:
            raise InjectorError(f"Runtime 交付失败，未写出配置：{exc}") from None
        for runtime_path in runtime_paths:
            log(f"[Runtime] 已交付匹配运行时：{runtime_path}")
        log(f"[Runtime] 请手动使用此启动脚本加载本次配置：{launcher_path}")
    if prepared_routes is not None:
        try:
            runtime_contracts.write_route_manifest(prepared_routes, reserved_paths=manifest_reserved)
        except runtime_contracts.RuntimeContractError as exc:
            raise InjectorError(f"客户端 WS 路由清单写出失败，未写出配置：{exc}") from None
        log(f"[Runtime] 客户端 WS 路由清单：{prepared_routes.path}")
    if prepared_http_routes is not None:
        try:
            runtime_contracts.write_route_manifest(prepared_http_routes, reserved_paths=http_manifest_reserved)
        except runtime_contracts.RuntimeContractError as exc:
            raise InjectorError(f"Claude 账号 HTTP 路由清单写出失败，未写出配置：{exc}") from None
        log(f"[Runtime] Claude 账号 HTTP 路由清单：{prepared_http_routes.path}")

    # 生成过程可能持续数分钟；若源配置在这期间被编辑，旧的内存快照写出去会
    # 产生“模型凭空多出来/少掉”的假象。写前再次比对源文件指纹，变化则拒绝写。
    if source_digest is not None:
        with open(config_path, "rb") as fh:
            current_digest = hashlib.sha256(fh.read()).hexdigest()
        if current_digest != source_digest:
            raise InjectorError(
                f"源配置在生成期间被修改，未写出任何文件：{config_path}\n"
                "        请关闭编辑器中的未保存修改后重新运行；"
                "本次输出基于旧快照，继续写会覆盖新内容。"
            )

    if args.in_place and not fresh_config:
        backup = planned_backup
        try:
            shutil.copy2(config_path, backup)
        except OSError as exc:
            raise InjectorError(
                f"备份失败，未改动任何文件: {backup}\n"
                f"        {exc}\n"
                "        就地改写必须先备份成功。若目标目录只读（例如装在 "
                "Program Files 下），\n"
                "        改用 --out 写到可写位置，或以管理员身份运行。"
            ) from None
        log(f"[备份] {backup}")

    body = v8_output_text if v8_output_text is not None else newline.join(result) + (newline if trailing_nl else "")
    written_lines = body.splitlines()
    data = body.encode("utf-8")
    if had_bom:
        data = BOM_UTF8 + data

    # 先写临时文件再原子替换。两者同目录，os.replace 才是原子的。
    # 任一步失败都要清掉临时文件，不然会在用户目录里留下 .tmp 垃圾。
    tmp = None
    try:
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="wb", dir=os.path.dirname(out_path),
                                         prefix=".cpa-injector-", suffix=".tmp", delete=False) as fh:
            tmp = fh.name
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, out_path)
    except OSError as exc:
        try:
            if tmp and os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        raise InjectorError(
            f"写出失败: {out_path}\n"
            f"        {exc}\n"
            "        目标目录可能不可写（只读共享、Program Files、权限不足），"
            "或磁盘已满。\n"
            "        用 --out 指定一个可写路径后重试。原配置未被改动。"
        ) from None

    if prepared_compatibility is not None:
        compatibility_report.update(output_written=True, written_configuration_sha256=hashlib.sha256(data).hexdigest())
        if compatibility_report['applied'] is True:
            selected_account = next(account for account in accounts
                                    if account.lineno == prepared_compatibility.request.account_row)
            compatibility_report['evidence_hmac_sha256'] = client_compatibility._evidence_module().sign_result(
                compatibility_report, selected_account.api_key)
        try:
            renewed = client_compatibility.prepare_invocation(args, out_path, compatibility_reserved)
            client_compatibility.write_report(renewed, compatibility_report)
        except client_compatibility.CompatibilityError as exc:
            raise InjectorError("配置已写出，但客户端验证报告更新失败：" + str(exc)) from None
        log(f"[客户端验证] 不含密钥的报告：{prepared_compatibility.path}")
    # 先取副本再用：界面的主线程可能同时在算预览。
    _inventory_used = [{"host": host, "section": section, "checked_on": day}
                       for (host, section), day in sorted(dict(SITE_INVENTORY_USED).items())]
    _crosscheck = [{"host": host, "section": section, **values}
                   for (host, section), values in sorted(dict(SITE_MODEL_CROSSCHECK).items())]
    multi_key_range_conflicts = []
    _range_groups = {}
    for _section, _rows in final_document.items():
        if not isinstance(_rows, list):
            continue
        for _row in _rows:
            if not isinstance(_row, dict):
                continue
            _base = str(_row.get("base-url") or "").strip()
            if not _base or not _row.get("models"):
                continue
            _names = tuple(sorted({str(_m.get("name") or "") for _m in _row["models"] if isinstance(_m, dict)}))
            _key = (_section, host_of(_base))
            _range_groups.setdefault(_key, set()).add(_names)
    for (_section, _host), _sets in sorted(_range_groups.items()):
        if len(_sets) > 1:
            multi_key_range_conflicts.append({"section": _section, "host": _host,
                                              "ranges": [list(_s) for _s in sorted(_sets)]})
    required_drops = []
    for (decl_host, decl_section), decl_spec in sorted(getattr(globals().get("SITE_SECTIONS"), "items", lambda: [])()):
        for declared in getattr(decl_spec, "models", ()) or ():
            if not getattr(declared, "required", False):
                continue
            present = any(host_of(row.get("base-url", "")) == decl_host
                          and any(model_key(m.get("name", "")) == model_key(declared.name)
                                  for m in row.get("models", []))
                          for row in final_document.get(decl_section, []))
            if not present:
                required_drops.append({"host": decl_host, "section": decl_section,
                                       "model": declared.name, "reason": "required 声明存在，但最终输出未包含"})
    summary_extra = {"models_scope": models_scope,
                     "live_model_audit": live_model_audit,
                     "required_model_drops": required_drops,
                     "multi_key_range_conflicts": multi_key_range_conflicts,
                     "live_model_prune": locals().get("live_prune"),
                     "priority_policy": {"minimum": 2, "step": 6, "changes": priority_report},
                     "closed_upstreams": _closed_report,
                     "site_inventory_used": _inventory_used,
                     "website_collection_failures": [
                         {"host": host, "reason": reason}
                         for host, reason in sorted(BROWSER_INVENTORY_FAILURES.items())],
                     "website_collection_status": [
                         {"host": host, **dict(status)}
                         for host, status in sorted(BROWSER_INVENTORY_STATUS.items())],
                      "website_collection_acceptance": website_collection_acceptance,
                     "model_crosscheck": _crosscheck,
                     "required_third_exceptions": [
                         {"host": host, "section": section, "model": name, "reason": "第三新由 required 保留"}
                         for host, section, name in sorted(REQUIRED_THIRD_MODELS)
                         if any(host_of(row.get("base-url", "")) == host and
                                any(model_key(m.get("name", "")) == model_key(name) for m in row.get("models", []))
                                for row in final_document.get(section, []))],
                     "output_format": args.output_format}
    if raw_differences:
        summary_extra["credential_directory_differences"] = raw_differences
    if v8_release_tag:
        summary_extra["cli_proxy_api_release"] = v8_release_tag
    if current_revisions:
        summary_extra["official_source_commits"] = current_revisions
        summary_extra["official_source_mode"] = "verified-offline" if offline_snapshot else "online"
        if offline_snapshot:
            summary_extra["official_source_verified_at"] = offline_snapshot["verified_at"]
    if batch_evidence:
        summary_extra["batch_directory_evidence"] = batch_evidence
    summary_path = write_output_summary(out_path, written_lines, final_document,
                                        source_path=config_path, target=args.target,
                                        source_sha256=source_digest,
                                        extra=summary_extra)
    log(f"[摘要] {summary_path}")
    if _inventory_used:
        log("[网站清单] 本次按核对清单定模型的站点：" + "、".join(
            f"{row['host']}/{row['section']}" + (f"（{row['checked_on']} 核对）" if row["checked_on"] else "")
            for row in _inventory_used))
    if not add_only:
        _refresh_site_docs(args, out_path, final_document, models_scope)
    log(f"[写出] {out_path}  {len(written_lines)} 行  "
        f"(+{len(written_lines) - len(lines)} 行)")
    log("")
    if (reopened_final := _closed_report["reopened_final"]) is not None:
        log(f"实际重开 {sum(row['entries'] for row in reopened_final)} 个凭据")
    log("完成。请在启用前核对新文件，特别是 priority 档位与模型清单。")
    return 0


if __name__ == "__main__":
    _force_utf8_console()
    try:
        sys.exit(main())
    except InjectorError as exc:
        print(f"\n[错误] {exc}", file=sys.stderr)
        sys.exit(2)
    except (OSError, ValueError) as exc:
        print(f"\n[错误] {redact_sensitive(exc)}", file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        print("\n已中断。", file=sys.stderr)
        sys.exit(130)
