#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
contracts.py — 从 CPA / CPAMP 线上仓库抓取参数契约

为什么要在线抓：本机的 CLIProxyAPI-main / CPA-Manager-Plus-main 是一次性解压的快照，
随时可能被删、也会随上游迭代过时。实测就发现一处：本机快照的 codex User-Agent 常量已是
0.154.0，而目标 config.yaml 里全部条目仍写 0.146.0。

抓的是**源码文件本身**，用正则把常量解析出来，不执行任何代码。
参数源码从 GitHub raw 静态入口下载。CPAMP 的 latest release 标签通过 GitHub API 解析一次后再
读取 raw 文件；参数文件的 404 不会因此触发 contents API 回退，也不会探测上游业务接口。

抓不到时按三级回落：线上 -> 本地缓存 -> 内置基线。每一级都会在输出里说明，
绝不假装拿到了最新值。
"""

from __future__ import annotations

import json
import hashlib
import tempfile
import base64
import math
import os
import re
import sys
import time
import urllib.error
import urllib.request
import urllib.parse
from typing import Any

CPA_REPO = "router-for-me/CLIProxyAPI"
CPAMP_REPO = "cpamp-hq/cpamp"
CPAMP_REF = "latest"
SUB2API_REPO = "Wei-Shaw/sub2api"

# raw 入口。jsdelivr 作为 GitHub 被墙时的备路。
RAW_HOSTS = (
    "https://raw.githubusercontent.com/{repo}/{ref}/{path}",
    "https://cdn.jsdelivr.net/gh/{repo}@{ref}/{path}",
)

# 要抓的文件，以及各自能解析出什么
CPA_FILES = {
    "claude_request": "internal/runtime/executor/claude_executor_request.go",
    "codex_request": "internal/runtime/executor/codex_executor_request.go",
    "gemini_executor": "internal/runtime/executor/gemini_executor.go",
    "openai_compat": "internal/runtime/executor/openai_compat_executor.go",
    "utls_client": "internal/runtime/executor/helps/utls_client.go",
    "config_types": "internal/config/config_types.go",
    "fingerprint": "internal/config/claude_fingerprint_profile.go",
    "rse": "sdk/cliproxy/auth/conductor_request_scoped_errors.go",
    "device_profile": "internal/runtime/executor/helps/claude_device_profile.go",
    # models.json 的 Codex 分组由这个泛型结构体声明，staticModelsJSON 通过嵌入引用它。
    # 与 model_definitions 一样按公开源码最新版本读取，不固定 commit/版本。
    "codex_modelcatalog": "sdk/cliproxy/modelcatalog/codex.go",
    "model_definitions": "internal/registry/model_definitions.go",
    "cooldown": "sdk/cliproxy/auth/conductor_cooldown.go",
    "cloaking": "internal/runtime/executor/claude_executor_cloaking.go",
    "model_registry": "internal/registry/model_registry.go",
    "credential_weight": "internal/credentialweight/weight.go",
    "proxyutil": "sdk/proxyutil/proxy.go",
    # 全局（非条目级）配置键的定义处：debug / save-cooldown-status / 重试与冷却时长在
    # config.go，streaming.* 在 sdk_config.go，routing.* 与 model-level-cooling 在上面的
    # config_types.go。生成器写入这些键之前要先确认「线上还有这个键」，不能只靠写死的名字。
    "config_root": "internal/config/config.go",
    "sdk_config": "internal/config/sdk_config.go",
}

# 这三个文件合起来覆盖生成器会写的全部全局配置键。
GLOBAL_KEY_SOURCES = ("config_root", "sdk_config", "config_types")

# Manager fields describe its serializer, not additional CPA YAML capabilities.
CPAMP_FILES = {
    "cpamp_providers": "apps/web/src/services/api/providers.ts",
    "cpamp_provider_types": "apps/web/src/types/provider.ts",
}

# ---------------------------------------------------------------------------
# 官方厂商源：模型清单的权威出处
# ---------------------------------------------------------------------------
# 为什么要这三个：router-for-me/models 是唯一给出跨厂商统一结构的清单，适合做
# 骨架；但它既会漏新型号，也不带「这个型号是否对外公开」的信息。实测三处（2026-10-14）：
#   - openai/codex 的 models.json 带 visibility 字段：gpt-daybreak-blue-latest、
#     gpt-daybreak-red-latest、codex-auto-review 都是 hide，不该进配置。
#     router-for-me 侧没有这个字段，当前靠「没有 gpt- 前缀」「没有版本号」
#     侥幸排掉，是偶然不是规则。
#   - google-gemini/gemini-api-cli 的 catalog.go 带 group 字段（Gemini / Music /
#     Image / Video），可取代脆弱的 `"pro" in id` 过滤 —— 正是那个过滤把
#     gemini-4-argon（官方描述 "new frontier model"，比 3.1-pro 更新一代）排掉了。
#   - anthropics/claude-code 的 CHANGELOG 会先于目录出现新型号
#     （实测 claude-fable-5-mythos-5 在 CHANGELOG 里有、router-for-me 里没有）。
#
# 用法边界：官方源做三件事 —— 排除 hide、补充未收录型号、修正类型归属。
# 它们**不替代**主目录，也不自动注入「仅在 CHANGELOG 出现过一次」的型号
# （那种证据不足以判定可路由，自动写进去有 503 风险），只作为候选交界面手动勾选。
VENDOR_SOURCES = {
    "codex_models": {
        "repo": "openai/codex",
        "path": "codex-rs/models-manager/models.json",
        "kind": "codex",
    },
    "claude_changelog": {
        "repo": "anthropics/claude-code",
        "path": "CHANGELOG.md",
        "kind": "claude",
    },
    "gemini_catalog": {
        "repo": "google-gemini/gemini-api-cli",
        "path": "internal/cli/catalog.go",
        "kind": "gemini",
    },
    "gemini_cli_models": {
        "repo": "google-gemini/gemini-cli",
        "path": "packages/core/src/config/models.ts",
        "kind": "gemini",
    },
}

DEFAULT_TTL = 6 * 3600  # 兼容旧调用；在线刷新不再因快照 TTL 跳过复核
_LAST_FETCH_PROVENANCE: dict[str, dict[str, Any]] = {}
# 最近一次 fetch_sources 里需要使用者留意的说明，逐条存放；一切正常时为空。
_LAST_SOURCE_ISSUES: list[str] = []
_UNAVAILABLE_SOURCE_HOSTS: set[str] = set()
_SOURCE_API_CACHE: dict[str, tuple[float, bytes | None, float]] = {}
_SOURCE_API_BLOCKED_UNTIL: float = 0.0
_SOURCE_HTTP_CACHE: dict[str, dict[str, Any]] = {}
# 本轮刷新里各 URL 最近一次失败的 HTTP 状态码（成功、连接失败都不记）。
# 用来区分「主机连不上」与「主机是通的、只是没有这个文件」。
_SOURCE_HTTP_FAILURES: dict[str, int] = {}
# 明确表示「这个路径上没有文件」的状态码。
_NOT_FOUND_STATUSES = frozenset({404, 410})
# GitHub API 上一次失败时的状态码，与 30 秒的失败缓存同寿命。新一轮刷新会清掉上面那张表，
# 而失败缓存还在、不会重新请求：没有这份记录，同一个文件在紧接着的下一轮里就从
# 「被上游移除」变成了「没连上」。
_SOURCE_API_FAILURE_STATUS: dict[str, int] = {}


def begin_source_refresh() -> None:
    """Start one online refresh, preserving validators and known rate limits."""
    _UNAVAILABLE_SOURCE_HOSTS.clear()
    _LAST_FETCH_PROVENANCE.clear()
    _SOURCE_HTTP_FAILURES.clear()
    # Deduplicate API fallback requests within one refresh, never across runs.
    for url, cached in list(_SOURCE_API_CACHE.items()):
        if cached[1] is not None:
            del _SOURCE_API_CACHE[url]


class ContractError(RuntimeError):
    pass


def _git_ls_remote_revision(repo: str, tag: str | None = None) -> str | None:
    """Use the exact selected ref. Prefer the commit of an annotated tag."""
    import subprocess
    if tag is not None and not re.fullmatch(r"[A-Za-z0-9_.+-]{1,160}", tag):
        return None
    ref = "refs/tags/" + tag if tag is not None else "HEAD"
    refs = [ref, ref + "^{}"] if tag is not None else [ref]
    try:
        result = subprocess.run(
            ["git", "ls-remote", "--exit-code", f"https://github.com/{repo}.git", *refs],
            capture_output=True, text=True, timeout=20,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    found = {}
    for line in (result.stdout or "").splitlines():
        parts = line.split()
        if len(parts) != 2 or parts[1] not in refs:
            continue
        value, name = parts
        if not re.fullmatch(r"[0-9a-f]{40}", value) or found.setdefault(name, value) != value:
            return None
    return found.get(ref + "^{}", found.get(ref)) if ref in found else None


def _git_ls_remote_head(repo: str) -> str | None:
    return _git_ls_remote_revision(repo)


def _release_page_tag(repo: str) -> str | None:
    """Read only the CPAMP releases/latest redirect. Never follow Location."""
    if repo != CPAMP_REPO:
        return None
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    base = f"https://github.com/{repo}/releases/"
    request = urllib.request.Request(base + "latest", method="HEAD", headers={"User-Agent": "cpa-account-injector"})
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=15):
            return None
    except urllib.error.HTTPError as exc:
        try:
            if exc.code not in (301, 302, 303, 307, 308):
                return None
            dest = exc.headers.get("Location") or ""
            tag = re.fullmatch(re.escape(base) + r"tag/([A-Za-z0-9_.+-]{1,160})", dest)
            return tag[1] if tag and tag[1] not in (".", "..", "HEAD") else None
        finally:
            exc.close()
    except (OSError, ValueError):
        return None


def _latest_release_tag(repo: str) -> str | None:
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    raw = _get_bytes(url, 20)
    if not raw:
        if _SOURCE_HTTP_FAILURES.get(url) in (403, 429) or time.time() < _SOURCE_API_BLOCKED_UNTIL:
            return _release_page_tag(repo)
        return None
    try:
        value = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError):
        return None
    tag = value.get("tag_name") if isinstance(value, dict) else None
    if not isinstance(tag, str) or tag in (".", "..", "HEAD") or not re.fullmatch(r"[A-Za-z0-9_.+-]{1,160}", tag):
        return None
    return tag


def current_source_revisions() -> dict[str, str]:
    """Resolve the CPA and Sub2API default branches and the CPAMP release tag."""
    begin_source_refresh()
    revisions = {}
    for repo in (CPA_REPO, CPAMP_REPO, SUB2API_REPO):
        revision_ref = CPAMP_REF if repo == CPAMP_REPO else "HEAD"
        if revision_ref == "latest":
            revision_ref = _latest_release_tag(repo)
            if not revision_ref or revision_ref == "HEAD":
                raise ContractError(f"无法从 GitHub 确认 {repo} 最新发布标签，未生成正式配置")
        url = f"https://api.github.com/repos/{repo}/commits/{urllib.parse.quote(revision_ref, safe='')}"
        try:
            commit = json.loads(_get_bytes(url, 20) or b"{}").get("sha")
        except (ValueError, TypeError, AttributeError):
            commit = None
        if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
            # A release tag and the default branch can point to different code.
            commit = (_git_ls_remote_head(repo) if revision_ref == "HEAD" else
                      _git_ls_remote_revision(repo, revision_ref))
        if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise ContractError(f"无法从 GitHub 确认 {repo}@{revision_ref} 提交，未生成正式配置")
        revisions[repo] = commit
    return revisions


# ---------------------------------------------------------------------------
# 抓取
# ---------------------------------------------------------------------------

def _public_source_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(url)
        query_ok = not parsed.query
        if parsed.hostname == "api.github.com":
            query_ok = ((all(key == "ref" for key in urllib.parse.parse_qs(parsed.query))
                         and re.match(r"^/repos/[^/]+/[^/]+/contents/.+", parsed.path) is not None)
                        or (not parsed.query and re.fullmatch(
                            r"/repos/[^/]+/[^/]+/git/blobs/[0-9a-fA-F]{40}", parsed.path) is not None)
                        or (not parsed.query and re.fullmatch(
                            r"/repos/[^/]+/[^/]+/releases/latest", parsed.path) is not None)
                        or (not parsed.query and parsed.path in {
                            f"/repos/{repo}/commits/{CPAMP_REF if repo == CPAMP_REPO else 'HEAD'}"
                            for repo in (CPA_REPO, CPAMP_REPO, SUB2API_REPO)})
                        or (not parsed.query and any(
                            re.fullmatch(r"/repos/" + re.escape(repo) + r"/commits/[A-Za-z0-9_.+%-]{1,160}",
                                         parsed.path) is not None
                            for repo in (CPA_REPO, CPAMP_REPO, SUB2API_REPO))))
        return (parsed.scheme == "https" and parsed.hostname in
                {"raw.githubusercontent.com", "cdn.jsdelivr.net", "api.github.com"}
                and parsed.username is None and parsed.password is None
                and parsed.port in (None, 443) and query_ok
                and not parsed.fragment
                and (parsed.hostname != "cdn.jsdelivr.net" or parsed.path.startswith("/gh/")))
    except (TypeError, ValueError):
        return False


class _SourceRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _public_source_url(newurl):
            raise urllib.error.URLError("source redirect outside public source hosts")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _get_bytes(url: str, timeout: int) -> bytes | None:
    global _SOURCE_API_BLOCKED_UNTIL
    if not _public_source_url(url):
        return None
    api = urllib.parse.urlsplit(url).hostname == "api.github.com"
    now = time.time()
    if api:
        cached = _SOURCE_API_CACHE.get(url)
        if cached and cached[0] > now:
            if cached[1] is None and url in _SOURCE_API_FAILURE_STATUS:
                _SOURCE_HTTP_FAILURES[url] = _SOURCE_API_FAILURE_STATUS[url]
            return cached[1]
        _SOURCE_API_FAILURE_STATUS.pop(url, None)
        if now < _SOURCE_API_BLOCKED_UNTIL:
            return None
    previous = _SOURCE_HTTP_CACHE.get(url) or {}
    headers = {
        "User-Agent": "cpa-account-injector",
        "Accept": "application/vnd.github+json" if api else "text/plain, application/vnd.github.raw",
    }
    for key, field in (("If-None-Match", "etag"), ("If-Modified-Since", "last_modified")):
        value = previous.get(field)
        if isinstance(value, str) and value and '\r' not in value and '\n' not in value:
            headers[key] = value

    def remember(data: bytes, status: int, response_headers) -> bytes:
        verified_at = time.time()
        info = {"data": data, "http_status": status, "online_verified_at": verified_at,
                "verification_status": "verified-online"}
        for header, field in (("ETag", "etag"), ("Last-Modified", "last_modified")):
            value = response_headers.get(header) or previous.get(field)
            if isinstance(value, str):
                info[field] = value
        _SOURCE_HTTP_CACHE[url] = info
        if api:
            _SOURCE_API_CACHE[url] = (verified_at + 60, data, verified_at)
        return data

    try:
        req = urllib.request.Request(
            url,
            headers=headers,
        )
        opener = urllib.request.build_opener(_SourceRedirectHandler())
        with opener.open(req, timeout=timeout) as resp:
            if resp.status != 200:
                _SOURCE_HTTP_FAILURES[url] = int(resp.status)
                return None
            data = resp.read(8 * 1024 * 1024 + 1)
            if len(data) > 8 * 1024 * 1024:
                return None
            _SOURCE_HTTP_FAILURES.pop(url, None)
            return remember(data, 200, resp.headers)
    except urllib.error.HTTPError as exc:
        if (exc.code == 304 and isinstance(previous.get("data"), bytes)
                and ("If-None-Match" in headers or "If-Modified-Since" in headers)):
            exc.close()
            _SOURCE_HTTP_FAILURES.pop(url, None)
            return remember(previous["data"], 304, exc.headers)
        _SOURCE_HTTP_FAILURES[url] = int(exc.code)
        if api:
            _SOURCE_API_FAILURE_STATUS[url] = int(exc.code)
            if exc.code in (403, 429) and (exc.code == 429 or exc.headers.get("X-RateLimit-Remaining") == "0"
                                           or exc.headers.get("Retry-After")):
                until = time.time() + 60
                try:
                    until = max(until, float(exc.headers.get("X-RateLimit-Reset") or 0))
                except (TypeError, ValueError, OverflowError):
                    pass
                retry_after = exc.headers.get("Retry-After")
                if retry_after:
                    try:
                        until = max(until, time.time() + float(retry_after))
                    except (TypeError, ValueError, OverflowError):
                        try:
                            from email.utils import parsedate_to_datetime
                            until = max(until, parsedate_to_datetime(retry_after).timestamp())
                        except (TypeError, ValueError, OverflowError):
                            pass
                _SOURCE_API_BLOCKED_UNTIL = until
            _SOURCE_API_CACHE[url] = (max(time.time() + 30, _SOURCE_API_BLOCKED_UNTIL), None, time.time())
        return None
    except (urllib.error.URLError, OSError, ValueError):
        if api:
            _SOURCE_API_CACHE[url] = (time.time() + 30, None, time.time())
        return None


def _github_contents_url(url: str) -> tuple[str, dict[str, str]] | None:
    parsed = urllib.parse.urlsplit(url)
    parts = parsed.path.strip('/').split('/')
    if parsed.hostname == 'raw.githubusercontent.com' and len(parts) >= 4:
        owner, repo, ref = parts[:3]
        path = '/'.join(parts[3:])
    elif parsed.hostname == 'cdn.jsdelivr.net' and len(parts) >= 4 and parts[0] == 'gh' and '@' in parts[2]:
        owner = parts[1]
        repo, ref = parts[2].split('@', 1)
        path = '/'.join(parts[3:])
    else:
        return None
    target = ('https://api.github.com/repos/' + urllib.parse.quote(owner, safe='') + '/'
              + urllib.parse.quote(repo, safe='') + '/contents/'
              + urllib.parse.quote(path, safe='/') + '?'
              + urllib.parse.urlencode({'ref': ref}))
    return target, {'repo': owner + '/' + repo, 'ref': ref, 'path': path}


def source_not_found(url: str) -> bool:
    """本轮刷新里，这个地址是否被明确告知「没有这个文件」（HTTP 404 / 410）。

    与「连不上」不同：主机是通的，上游仓库在这个路径上已经没有文件（被移除或改名）。
    """
    return _SOURCE_HTTP_FAILURES.get(url) in _NOT_FOUND_STATUSES


def _get(url: str, timeout: int = 25) -> str | None:
    """Fetch only public source bytes, with a credential-free GitHub API fallback."""
    if not _public_source_url(url):
        return None
    host = urllib.parse.urlsplit(url).hostname or ''
    if host not in _UNAVAILABLE_SOURCE_HOSTS:
        data = _get_bytes(url, min(timeout, 8))
        if data is not None:
            info = _SOURCE_HTTP_CACHE.get(url) or {}
            _LAST_FETCH_PROVENANCE[url] = {'source_url': url, 'transport': host,
                'online_verified_at': info.get('online_verified_at') or time.time(),
                'verification_status': 'verified-online', 'http_status': info.get('http_status', 200)}
            return data.decode('utf-8', errors='replace')
        if source_not_found(url):
            # 主机明确回答「没有这个文件」。这不是主机故障：不把整台主机记成不可用，也不
            # 再去 GitHub API 把同一个问题问一遍。此前上游删掉一个参考文件后，这一轮里排在
            # 它后面的全部文件都被改走 API —— 匿名访问每小时只有 60 次配额，连着运行几次就
            # 被限流，之后模型目录和参数契约只能回落到旧缓存（2026-11-24 实测）。
            return None
        _UNAVAILABLE_SOURCE_HOSTS.add(host)
    fallback = _github_contents_url(url)
    if fallback is None:
        return None
    target, provenance = fallback
    # 源站已经对同一个文件明确回答「没有」时，镜像连不上或被限流也不必再问 API：答案不会变，
    # 只会消耗匿名访问每小时 60 次的配额。上游移除一个文件之后，这种请求每次运行都会重复一遍。
    origin = RAW_HOSTS[0].format(repo=provenance['repo'], ref=provenance['ref'], path=provenance['path'])
    if origin != url and source_not_found(origin):
        return None
    data = _get_bytes(target, timeout)
    if data is None:
        if _SOURCE_HTTP_FAILURES.get(target) in _NOT_FOUND_STATUSES:
            # 源站连不上、改问 API，而 API 明确回答没有这个文件：这同样是「被移除或改名」，
            # 记到原地址上，调用方才不会把它报成「连不上」。
            _SOURCE_HTTP_FAILURES[url] = _SOURCE_HTTP_FAILURES[target]
        return None
    try:
        item = json.loads(data)
        contents_url = target
        sha = str(item.get("sha", "")) if isinstance(item, dict) else ""
        if isinstance(item, dict) and item.get("encoding") == "none" and not item.get("content"):
            expected = "https://api.github.com/repos/" + provenance["repo"] + "/git/blobs/" + sha
            if not re.fullmatch(r"[0-9a-fA-F]{40}", sha) or item.get("git_url") != expected:
                return None
            data = _get_bytes(expected, timeout)
            if data is None:
                return None
            item = json.loads(data)
            if not isinstance(item, dict) or item.get("sha") != sha:
                return None
            target = expected
        if (not isinstance(item, dict) or item.get('encoding') != 'base64'
                or not isinstance(item.get('content'), str)):
            return None
        content = base64.b64decode(''.join(item['content'].split()), validate=True)
        if len(content) > 8 * 1024 * 1024:
            return None
        provenance.update({'source_url': target, 'transport': 'api.github.com',
                           'contents_url': contents_url,
                           'sha': str(item.get('sha', '')), 'sha_kind': 'git-blob',
                           'fetched_at': (_SOURCE_API_CACHE.get(target) or (0, None, time.time()))[2],
                           'online_verified_at': (_SOURCE_HTTP_CACHE.get(target) or {}).get(
                               'online_verified_at', time.time()),
                           'verification_status': 'verified-online',
                           'http_status': (_SOURCE_HTTP_CACHE.get(target) or {}).get('http_status', 200)})
        _LAST_FETCH_PROVENANCE[url] = provenance
        _SOURCE_HTTP_FAILURES.pop(url, None)
        return content.decode('utf-8', errors='replace')
    except (ValueError, TypeError):
        return None


def _supports_legacy_provider_schema(text: str) -> bool:
    return all(re.search(r'\btype\s+' + name + r'\s+struct\s*\{', text)
               for name in ('ClaudeKey', 'CodexKey', 'GeminiKey', 'OpenAICompatibility'))


def _parameter_source_error(alias: str, text: Any) -> str | None:
    """Reject error bodies before they become executable parameter evidence.

    This is a minimum source-format check, not a Go/TypeScript compiler.
    config_types additionally passes the legacy provider-schema gate below.
    """
    if not isinstance(text, str) or not text.strip() or len(text.encode('utf-8')) > 8 * 1024 * 1024:
        return 'empty or oversized public source'
    if re.search(r'<(?:!doctype\s+html|html|head|body)\b', text, re.I):
        return 'HTML response is not public source code'
    if alias == 'config_types':
        # Keep the dedicated layout-compatibility diagnostic and fallback.
        return None
    if alias in CPA_FILES:
        if not (re.search(r'^\s*package\s+[A-Za-z_]\w*\s*(?://[^\n]*)?$', text, re.M)
                and re.search(r'^\s*(?:const|var|type|func)\s+(?:[A-Za-z_]\w*|\()', text, re.M)):
            return 'expected Go package and declarations not found'
        return None
    if alias in CPAMP_FILES:
        if not re.search(r'^\s*(?:export\s+)?(?:declare\s+)?(?:async\s+)?(?:const|let|var|type|interface|class|function)\s+[A-Za-z_$][\w$]*', text, re.M):
            return 'expected TypeScript declarations not found'
        return None
    return 'unregistered parameter source alias'


def _format_timestamp(value: Any, pattern: str, utc: bool = False) -> str | None:
    """把缓存里读出来的时间写成日期；不是合法时间时返回 None，由调用方写成「未知」。

    缓存文件可能被手工改过、损坏，或者把毫秒当成秒写了进去。这类值会让 time.localtime
    抛 OSError / OverflowError —— 说明文字里少一个日期，不该让整次运行中断。明显在将来
    的时间同样不可信（有的平台能把它格式化成几万年后的日期），一并当作未知。
    """
    try:
        if isinstance(value, bool):
            return None
        number = float(value)
        if not math.isfinite(number) or number <= 0 or number > time.time() + 86400:
            return None
        return time.strftime(pattern, time.gmtime(number) if utc else time.localtime(number))
    except (TypeError, ValueError, OverflowError, OSError):
        return None


class SourceFiles(dict):
    """fetch_sources 交出的 {别名: 源码文本}，另带各文件「上次读懂的那份」。

    上游改了某一项的写法之后，新文件照常采用，只是那一项读不出来。understood 里留着读得出
    它的旧文本，parse_contracts 只为读不出来的项去那里取值；understood_times 是这些文本
    各自取得的时间，用来在说明里写清沿用的是哪一天的快照。
    每个文件留的是一个由新到旧的列表，不是一份：同一个文件里的两项可能先后在不同的日子变得
    读不出来，各自最后一次读得出的文本不是同一份。只留一份的话，后变的那一项只能取到更早的
    旧值，或者干脆取不到。
    它仍然是一个普通的 dict：只认 {别名: 文本} 的调用方不受影响。
    """

    def __init__(self, files: Any = (), understood: dict[str, Any] | None = None,
                 understood_times: dict[str, Any] | None = None) -> None:
        super().__init__(files)
        self.understood: dict[str, list[str]] = {}
        self.understood_times: dict[str, list[float]] = {}
        for alias, texts in (understood or {}).items():
            times = (understood_times or {}).get(alias)
            if isinstance(texts, str):          # 也接受一个文件只给一份文本的写法
                texts, times = [texts], [times]
            times = list(times) if isinstance(times, (list, tuple)) else []
            kept = [(item, times[index] if index < len(times) else 0.0)
                    for index, item in enumerate(texts or []) if isinstance(item, str) and item.strip()]
            if kept:
                self.understood[alias] = [item for item, _when in kept]
                self.understood_times[alias] = [_when if isinstance(_when, (int, float)) else 0.0 for _item, _when in kept]


# 每个文件最多留几份「读懂过的」旧文本。一份源码几十 KB；同一个文件里先后有三项以上各自在
# 不同的日子变得读不出来、而本工具一直没有更新，这种情况下才会用满。
_UNDERSTOOD_KEPT = 3


def _unreadable_facts(alias: str, text: str,
                      companions: dict[str, str] | None = None) -> list[str]:
    """这一份源码里，本工具要读却读不出来的项（给人看的名字）；全部读得出来时为空。

    companions 是同一轮里其它已取得的源码（缓存 + 已取到的新内容）。模型目录
    分组需要 model_definitions 与 codex.go 两个文件才能判定，单独看一份文本无法
    证明 CodexPlans 的字段；给齐companions 才不会把“旁边还有来源”误判成缺失。
    """
    context = dict(companions or {})
    context[alias] = text
    try:
        return list((parse_contracts(context).get('unreadable_source_facts') or {}).get(alias, []))
    except ContractError:
        # 模型目录绑定失败是 fail-closed 的；逐文件检查阶段先保留旧文本，最终
        # parse_contracts 会在完整文件集上再次判定并报错，不会静默回退默认分组。
        return [_CATALOG_GROUPS_LABEL] if alias == "model_definitions" else []


def last_source_issues() -> list[str]:
    """最近一次 fetch_sources 里需要使用者留意的说明，逐条给出；一切正常时为空列表。

    包括：读不出来、因而沿用上次读懂的快照取值的项（带快照时间）；读不出来、也没有读懂过
    的旧内容、因而改用内置基线值的项；被上游移除或改名的文件；没能取到又没有快照的文件；
    解析失败的下载内容。每一条都点名「仓库 的 路径」。这些内容同样写在 fetch_sources
    返回的说明里，这里只是分条提供，方便调用方按警告输出。
    """
    return list(_LAST_SOURCE_ISSUES)


def _snapshot_digest(body: dict) -> str:
    encoded = json.dumps(body, ensure_ascii=True, sort_keys=True, allow_nan=False).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def _check_generation_snapshot(body, client_sources):
    if not isinstance(body, dict) or type(body.get("format")) is not int or body["format"] != 1:
        raise ContractError("离线契约快照格式无效")
    stamp = body.get("verified_at")
    if not (type(stamp) in (float, int) and 0 < stamp <= time.time() + 300):
        raise ContractError("离线契约快照没有有效的核验时间")
    if "expires_at" in body:
        expiry = body["expires_at"]
        if type(expiry) not in (float, int) or not expiry > max(time.time(), stamp):
            raise ContractError("离线契约快照已过期或有效期无效")
    revisions = body.get("revisions")
    required = {CPA_REPO, CPAMP_REPO, SUB2API_REPO}
    if (not isinstance(revisions, dict) or set(revisions) != required or
            not all(isinstance(v, str) and re.fullmatch(r"[0-9a-f]{40}", v) for v in revisions.values())):
        raise ContractError("离线契约快照缺少三个项目的完整提交记录")
    files, urls = body.get("files"), body.get("verified_sources")
    specs = {alias: (CPA_REPO, path) for alias, path in CPA_FILES.items()}
    specs.update({alias: (CPAMP_REPO, path) for alias, path in CPAMP_FILES.items()})
    if (not isinstance(files, dict) or not isinstance(urls, dict) or
            set(files) != set(specs) or set(urls) != set(specs)):
        raise ContractError("离线契约快照源码不完整或含未核验的回落文件")
    for alias, (repo, path) in specs.items():
        if (urls[alias] != RAW_HOSTS[0].format(repo=repo, ref=revisions[repo], path=path)
                or _parameter_source_error(alias, files[alias])):
            raise ContractError(f"离线契约快照文件或提交来源无效：{alias}")
    if (not _supports_legacy_provider_schema(files["config_types"]) or
            parse_contracts(files).get("unreadable_source_facts")):
        raise ContractError("离线契约快照缺少完整可读的参数定义")
    client_sources.validate_generation_projects(body.get("projects"), revisions)


def save_generation_snapshot(path, revisions, files, manifest, client_sources, *, v8=None):
    """Keep a coherent three-repository receipt apart from partial preview caches."""
    body = {"format": 1, "verified_at": time.time(), "revisions": revisions,
            "files": dict(files), "verified_sources": getattr(files, "verified_sources", {}),
            "projects": {k: manifest.get("projects", {}).get(k) for k in ("cpa", "cpamp", "sub2api")}}
    if v8 is not None:
        body["v8"] = v8
    _check_generation_snapshot(body, client_sources)
    payload = {"snapshot": body, "sha256": _snapshot_digest(body)}
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=parent, mode="w", encoding="utf-8", delete=False) as handle:
            temporary = handle.name
            json.dump(payload, handle, ensure_ascii=True, allow_nan=False)
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary and os.path.isfile(temporary):
            os.unlink(temporary)


def load_generation_snapshot(path, client_sources):
    """Fail closed before generation. No live lookup or fallback to unpinned defaults."""
    try:
        if os.path.getsize(path) > 64 * 1024 * 1024:
            raise ContractError("离线契约快照过大")
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
        body = payload.get("snapshot") if isinstance(payload, dict) else None
        if not isinstance(body, dict) or _snapshot_digest(body) != payload.get("sha256"):
            raise ContractError("离线契约快照完整性校验失败，未写出配置")
        _check_generation_snapshot(body, client_sources)
        return body
    except (OSError, UnicodeError, TypeError, ValueError, OverflowError, AttributeError, KeyError, RecursionError):
        raise ContractError("缺少可核验的完整离线契约快照或快照已损坏，未联网，未写出配置。"
                            "请先在可联网环境核验三个官方项目并建立快照。") from None


def fetch_sources(
    cache_path: str | None,
    offline: bool = False,
    ttl: int = DEFAULT_TTL,
    ref: str = "main",
    local_fallback_dirs: tuple[str, ...] = (),
    log=print,
    *, revisions: dict[str, str] | None = None,
) -> tuple[SourceFiles, str]:
    """
    取回全部契约源文件。返回 ({别名: 源码文本}, 数据来源说明)。

    在线运行每次复核公开源码；失败时只回落带时间戳的公开源码快照。
    ttl / local_fallback_dirs 仅为旧调用兼容，不跳过复核、不读取本机项目目录。

    返回的文件表是 SourceFiles：除了各文件当前的文本，还带着「上次读懂的那份」，供
    parse_contracts 为读不出来的项逐项沿用旧值。直接把它交给 parse_contracts 即可。
    """
    specs = {alias: (CPA_REPO, path) for alias, path in CPA_FILES.items()}
    specs.update({alias: (CPAMP_REPO, path) for alias, path in CPAMP_FILES.items()})
    if revisions is not None:
        if offline:
            # A loose preview cache cannot satisfy a caller requesting exact revisions.
            raise ContractError("指定提交的离线生成须读取已核验的完整快照，不能使用预览缓存")
        result = {}
        cached_sources = None
        verified_sources = {}
        for alias, (repo, path) in specs.items():
            commit = revisions.get(repo, "")
            if not re.fullmatch(r"[0-9a-f]{40}", commit):
                raise ContractError(f"{repo} 缺少有效提交")
            url = RAW_HOSTS[0].format(repo=repo, ref=commit, path=path)
            _LAST_FETCH_PROVENANCE.pop(url, None)
            text = _get(url)
            issue = _parameter_source_error(alias, text)
            if issue:
                # A single raw-source response can be empty/truncated while the
                # pinned commit is still verified.  Use the last verified
                # snapshot for that file instead of aborting the whole run.
                if cached_sources is None:
                    cached_sources, _cached_note = fetch_sources(
                        cache_path, offline=True, ttl=ttl, ref=ref,
                        local_fallback_dirs=local_fallback_dirs, log=lambda _m: None)
                fallback = (cached_sources.get(alias) if hasattr(cached_sources, "get") else None)
                if fallback:
                    log(f"[契约] {repo}@{commit[:12]} {path}: {issue}；沿用已核验快照")
                    result[alias] = fallback
                    continue
                raise ContractError(f"{repo}@{commit[:12]} {path}: {issue}")
            result[alias] = text
            info = _LAST_FETCH_PROVENANCE.get(url) or {}
            if info.get("verification_status") == "verified-online" and info.get("online_verified_at"):
                verified_sources[alias] = url
        if not _supports_legacy_provider_schema(result["config_types"]):
            raise ContractError("当前官方提交的提供方字段结构无法解析")
        gaps = parse_contracts(result).get("unreadable_source_facts") or {}
        if gaps:
            raise ContractError("当前官方提交的参数无法完整解析: " + ", ".join(sorted(gaps)))
        files = SourceFiles(result)
        files.verified_sources = verified_sources
        return files, "GitHub " + ", ".join(f"{r}@{revisions[r]}" for r in (CPA_REPO, CPAMP_REPO))
    cached: dict[str, str] = {}
    # 缓存按文件记账：每个文件各自的取得时间与来源记录。旧格式的缓存只有整份快照的时间，
    # 那个时间就是其中每个文件的时间。
    cached_times: dict[str, float] = {}
    cached_provenance: dict[str, Any] = {}
    # 缓存里另存的「上次读懂的那份」（last_understood）：某个文件现在的内容里有读不出来
    # 的项时，上一次读得出这些项的那份文本和它取得的时间。没有这个键的旧缓存就是空的。
    understood: dict[str, list[str]] = {}
    understood_times: dict[str, list[float]] = {}
    # 缓存文件本身完整、只是整份被拒收（时间比本机超前、属于另一个 ref）时为真：
    # 这种缓存不能被一次只取到一部分文件的运行覆盖掉。
    cache_rejected_whole = False
    cached_source = "来源未记录"
    local_note = "；本机项目目录参数已忽略" if local_fallback_dirs else ""

    def where(alias: str) -> str:
        return f"{specs[alias][0]} 的 {specs[alias][1]}"

    def moment(value: Any) -> str:
        return _format_timestamp(value, "%Y-%m-%d %H:%M") or "时间未知"

    def stamp(alias: str) -> str:
        return moment(cached_times.get(alias))

    def cached_note(aliases: list[str]) -> str:
        """这些文件来自缓存：说明是什么时候取的；时间不一致时点名哪些是更早的快照。"""
        newest = max((cached_times.get(alias, 0.0) for alias in aliases), default=0.0)
        older = [alias for alias in aliases if cached_times.get(alias, 0.0) < newest]
        when = _format_timestamp(newest, "%Y-%m-%d %H:%M") or "时间未知"
        if not older:
            return f"缓存（{when} 抓取自 {cached_source}，本次未在线复核，内容可能已过时）"
        return (f"缓存（最近一次取得 {when}，抓取自 {cached_source}，本次未在线复核，内容可能已过时；"
                f"其中 {len(older)} 个文件是更早的快照: "
                + ", ".join(f"{alias}（{stamp(alias)}）" for alias in older) + "）")

    def gap_issues(result: SourceFiles) -> tuple[str, str]:
        """点名实际交出去的文件里读不出来的项，按实际用的是哪份值分成两条。

        一条是沿用上次读懂的快照取值的项（写明快照时间），一条是没有读懂过的旧内容、
        随后按程序里写死的基线取值的项。不说的话，日志与全部读懂时一模一样。
        两条都以 parse_contracts 对这份结果的实际处理为准，不另行推断。
        """
        parsed = parse_contracts(result)
        picked = parsed.get('carried_source_index') or {}

        def taken_at(alias: str, label: str) -> str:
            times = result.understood_times.get(alias) or []
            index = (picked.get(alias) or {}).get(label, 0)
            return moment(times[index] if index < len(times) else None)

        def carried_text(alias: str, labels: list[str]) -> str:
            moments = [taken_at(alias, label) for label in labels]
            if len(set(moments)) <= 1:
                return f"{where(alias)}（沿用: {'、'.join(labels)}；快照取自 {moments[0] if moments else moment(None)}）"
            # 同一个文件里的几项不是同一天变得读不出来的：各写各的快照时间。
            return (f"{where(alias)}（沿用: "
                    + "、".join(f"{label}〔快照取自 {when}〕" for label, when in zip(labels, moments)) + "）")

        kept = [carried_text(alias, labels)
                for alias, labels in (parsed.get('carried_source_facts') or {}).items() if alias in specs]
        named = [f"{where(alias)}（读不出: {'、'.join(labels)}）"
                 for alias, labels in (parsed.get('unreadable_source_facts') or {}).items() if alias in specs]
        return (("以下文件里有上游改了写法、本工具读不出来的项，这些项沿用上次读懂的快照里的取值"
                 "（同一文件里读得出的项不受影响）: " + ", ".join(kept)) if kept else "",
                ("注意：以下文件里有本工具要用却读不出来的项（上游可能改了写法），"
                 "这些项本次使用程序内置的基线值: " + ", ".join(named)) if named else "")

    def attention(*issues: str) -> str:
        """把需要使用者留意的几条说明拼进返回的说明，同时逐条记下来。

        返回的说明是一整行，调用方通常按普通日志输出；逐条记下来的这份（见
        last_source_issues）让调用方可以把它们单独按警告输出，不必从整行里找关键词。
        """
        kept = [issue for issue in issues if issue]
        _LAST_SOURCE_ISSUES[:] = kept
        return "".join("；" + issue for issue in kept)

    _LAST_SOURCE_ISSUES.clear()
    read_cache_path = cache_path
    bundled_root = getattr(sys, '_MEIPASS', None)
    if (not read_cache_path or not os.path.isfile(read_cache_path)) and bundled_root:
        candidate = os.path.join(bundled_root, 'contracts-cache.json')
        if os.path.isfile(candidate):
            read_cache_path = candidate
    if read_cache_path and os.path.isfile(read_cache_path):
        try:
            with open(read_cache_path, "r", encoding="utf-8") as fh:
                blob = json.load(fh)
            if not isinstance(blob, dict) or not isinstance(blob.get("files"), dict):
                raise ValueError("invalid contract cache")
            # 走到这里，文件是一份结构完整的快照；下面再因时间或 ref 被拒收，内容本身并没有坏。
            cache_rejected_whole = any(isinstance(value, str) and value.strip() for value in blob["files"].values())
            fetched_at = float(blob.get("fetched_at", 0))
            now = time.time()
            cache_age = now - fetched_at
            if not math.isfinite(cache_age) or fetched_at <= 0 or cache_age < -300:
                raise ValueError("invalid cache timestamp")
            source = str(blob.get("source", "来源未记录"))
            cached_ref = blob.get("ref")
            if cached_ref is None:
                match = re.search(re.escape(CPA_REPO) + r"@([^\s]+)", source)
                cached_ref = match.group(1) if match else "main"
            if cached_ref != ref:
                raise ValueError("cache belongs to another source ref")
            usable = {key: value for key, value in blob["files"].items()
                      if key in specs and isinstance(value, str) and value.strip()}
            times = blob.get("file_times") if isinstance(blob.get("file_times"), dict) else {}
            origins = blob.get("provenance") if isinstance(blob.get("provenance"), dict) else {}

            def own_time(value: Any) -> float:
                """缓存里按文件记的时间；不合法（非数字、超出范围、明显在将来）时为 0。"""
                try:
                    own = float(value) if not isinstance(value, bool) else 0.0
                except (TypeError, ValueError, OverflowError):
                    own = 0.0
                return own if math.isfinite(own) and 0 < own <= now + 300 else 0.0

            for key in usable:
                # 按文件的时间不合法时退回整份快照的时间。
                cached_times[key] = own_time(times.get(key, 0)) or fetched_at
                if isinstance(origins.get(key), dict):
                    cached_provenance[key] = origins[key]
            remembered = blob.get("last_understood") if isinstance(blob.get("last_understood"), dict) else {}
            kept_texts: dict[str, list[str]] = {}
            kept_times: dict[str, list[float]] = {}
            for key, entry in remembered.items():
                # 形状不对的记录直接略过：少沿用一项会被点名，不该让整份缓存作废。
                # 时间不合法时文本照用，说明里写成「时间未知」。
                # 一条记录是最近的那份（text / time），更早的几份放在 older 里；只认前两个键
                # 的旧版程序读到的仍是一份可用的记录。
                if key not in usable or not isinstance(entry, dict):
                    continue
                older = entry.get("older") if isinstance(entry.get("older"), list) else []
                for item in [entry] + [extra for extra in older if isinstance(extra, dict)]:
                    if isinstance(item.get("text"), str) and item["text"].strip():
                        kept_texts.setdefault(key, []).append(item["text"])
                        kept_times.setdefault(key, []).append(own_time(item.get("time", 0)))
            cached, cached_source = usable, source
            understood, understood_times = kept_texts, kept_times
            cache_rejected_whole = False
        except (OSError, ValueError, TypeError, OverflowError):
            cached = {}

    if cached and offline:
        missing = sorted(set(specs) - set(cached))
        note = cached_note(list(cached)) + (f"；缺 {len(missing)} 个源文件" if missing else "")
        result = SourceFiles(cached, understood, understood_times)
        # 缓存里没有的文件（上次联网时没取到，或已被上游移除）：点名，并说清其中的项用的是什么。
        absent_issue = ("缓存里没有以下文件（上次联网时没能取到，或上游已经移除），其中的项本次使用程序内置的基线值: "
                        + ", ".join(f"{alias}（{where(alias)}）" for alias in missing)) if missing else ""
        return result, note + attention(*gap_issues(result), absent_issue) + local_note

    if offline:
        raise ContractError(
            "--offline 模式下没有可用的公开源码契约快照。\n"
            "        先联网建立缓存；运行时不读取本机参考项目目录。" + local_note
        )

    begin_source_refresh()
    files: dict[str, str] = {}
    provenance: dict[str, Any] = {}
    # 本次在线取到并采用的文件。只有这些文件的内容和时间会被写进缓存。
    online: list[str] = []
    misses: list[str] = []
    parse_failures: list[str] = []
    # 主机明确回答「没有这个文件」的源：上游把它移除或改名了，与「连不上」分开报告。
    removed: list[str] = []
    # 已经按「被移除」或「解析失败」点过名的文件，不在「没能取到」里再说一遍。
    reported: set[str] = set()
    # 本次运行之后各文件「上次读懂的那份」：随结果交给 parse_contracts，并写进缓存。
    next_understood: dict[str, list[str]] = {}
    next_times: dict[str, list[float]] = {}
    used_host = ""
    resolved_refs: dict[str, str] = {}
    for alias, (repo, path) in specs.items():
        text = None
        parse_error = None
        source_ref = resolved_refs.get(repo)
        if source_ref is None:
            source_ref = CPAMP_REF if repo == CPAMP_REPO else ref
            if source_ref == "latest":
                source_ref = _latest_release_tag(repo) or "main"
            resolved_refs[repo] = source_ref
        for tpl in RAW_HOSTS:
            url = tpl.format(repo=repo, ref=source_ref, path=path)
            text = _get(url)
            if text:
                parse_error = _parameter_source_error(alias, text)
                if parse_error:
                    text = None
                    continue
                used_host = _LAST_FETCH_PROVENANCE.get(url, {}).get('transport', url.split("/")[2])
                break
        if text:
            # 「下载到了」不等于「读懂了」。上游给常量改名之后文件仍是合法源码，但要用的值
            # 读不出来；照单全收的话取值会悄悄退回程序里写死的基线，上次读懂的那份也被
            # 盖掉，之后离线运行同样读不出。
            # 处理以「项」为单位，不以文件为单位：新内容照常采用（文件里读得出的项全部跟随
            # 线上），只把上次读得出这些项的那份文本另外留着，供读不出来的那几项取值。
            # 此前是整份不采用新内容，于是上游真的移除或改名一项之后，这个文件永远停在旧
            # 快照上，文件里其它项的更新也跟着冻结。
            # 可以取值的旧文本由新到旧排：先是缓存里这个文件现在的内容（上一次采用的那份），再是
            # 已经留着的更早的几份。每个读不出来的项，取最近一份读得出它的文本；用不上的不留。
            # 新内容不再少读任何项时一份都不留 —— 上游恢复了写法，或本工具已经读得懂新写法。
            # config_types 与目标配置架构不兼容时另有整份回落的处理（见下），这里不插手：
            # 只在新旧两份都是受支持的架构时才比较。
            candidates: list[tuple[str, float]] = []
            if alias in cached:
                candidates.append((cached[alias], cached_times.get(alias, 0.0)))
            candidates.extend(zip(understood.get(alias, []), understood_times.get(alias, [])))
            companion_files = dict(cached)
            companion_files.update(files)
            still_missing = (_unreadable_facts(alias, text, companion_files)
                             if candidates else [])
            wanted: list[tuple[str, float]] = []
            for candidate, taken in candidates:
                if not still_missing or len(wanted) >= _UNDERSTOOD_KEPT:
                    break
                if candidate == text or any(candidate == kept_text for kept_text, _when in wanted):
                    continue
                if alias == 'config_types' and not (_supports_legacy_provider_schema(text)
                                                    and _supports_legacy_provider_schema(candidate)):
                    continue
                unread_there = _unreadable_facts(alias, candidate, companion_files)
                helped = [label for label in still_missing if label not in unread_there]
                if helped:
                    wanted.append((candidate, taken))
                    still_missing = [label for label in still_missing if label not in helped]
            if wanted:
                next_understood[alias] = [candidate for candidate, _when in wanted]
                next_times[alias] = [taken for _candidate, taken in wanted]
            files[alias] = text
            online.append(alias)
            provenance[alias] = _LAST_FETCH_PROVENANCE.get(url, {
                'repo': repo, 'ref': ref, 'source_url': url, 'transport': used_host})
        else:
            misses.append(alias)
            if alias in cached and alias in understood:
                # 这个文件本次沿用缓存里的内容，它留着的那几份也原样带上。
                next_understood[alias] = list(understood[alias])
                next_times[alias] = list(understood_times.get(alias, []))
            # 文件级的问题都点名「仓库 的 路径」，并说清这个文件现在用的是哪份内容。
            place = (f"{alias}（{repo} 的 {path}；"
                     + (f"沿用 {stamp(alias)} 的快照" if alias in cached else "没有快照") + "）")
            if parse_error:
                reported.add(alias)
                parse_failures.append(f"{place}: {parse_error}")
            elif source_not_found(RAW_HOSTS[0].format(repo=repo, ref=ref, path=path)):
                reported.add(alias)
                removed.append(place)
    # A transient empty/HTML response from raw.githubusercontent.com must not
    # erase the last understood config_types snapshot.  Keep the cached copy for
    # that file and continue; the caller reports the partial verification.
    if not str(files.get('config_types') or '').strip() and str(cached.get('config_types') or '').strip():
        files['config_types'] = cached['config_types']
    # Any transient empty source response should fall back to the last
    # understood snapshot per file; a partial online run must not erase a
    # previously verified contract.
    for alias in specs:
        if not str(files.get(alias) or '').strip() and str(cached.get(alias) or '').strip():
            files[alias] = cached[alias]
    removed_issue = ('上游仓库里已经没有这些文件（被移除或改名，需要更新本工具的来源登记）: '
                     + ', '.join(removed)) if removed else ''
    removed_note = '；' + removed_issue if removed_issue else ''

    if files.get('config_types') and not _supports_legacy_provider_schema(files['config_types']):
        fallback = cached if _supports_legacy_provider_schema(cached.get('config_types', '')) else {}
        if _supports_legacy_provider_schema(fallback.get('config_types', '')):
            # 整份回落到缓存里的快照：那份快照里沿用旧值的项照旧沿用。
            result = SourceFiles(fallback, understood, understood_times)
            return result, ('公开源码配置架构与目标 legacy API-key 格式不兼容；未覆盖缓存；'
                            '回落已支持的公开源码快照，本次未在线复核该快照，内容可能已过时'
                            + attention(*gap_issues(result)) + local_note)
        raise ContractError('公开源码缺少目标 legacy provider structs，未覆盖缓存；'
                            '请使用与已安装 CPA 匹配的公开源码 ref 或缓存快照。' + local_note)

    complete = bool(online) and len(online) == len(specs)
    if online:
        verified_at = time.time()
        # 原有缓存内容完整、只是整份被拒收（本机时间被回调、缓存来自时间偏快的机器等），而这次又
        # 只取到一部分文件：不覆盖。覆盖了，原来那份完整快照就没了，时间恢复正常后也用不回来。
        if cache_path and (complete or not cache_rejected_whole):
            # 缓存按文件更新：本次在线取到并读懂的文件写入新内容和新时间，其余的保留缓存里
            # 原有的内容和各自的时间。此前只要有一个文件取不到或读不懂就整份不写，于是一个
            # 文件被上游移除之后缓存永远停在那一天，离线或断网时其余文件也全部退回旧内容；
            # 全新目录里则永远建不起缓存。
            kept = [alias for alias in specs if alias in cached and alias not in provenance]
            stored = {alias: (files[alias] if alias in provenance else cached[alias])
                      for alias in specs if alias in provenance or alias in cached}
            file_times = {alias: (verified_at if alias in provenance else cached_times.get(alias, verified_at))
                          for alias in stored}
            origins = dict(provenance)
            origins.update({alias: cached_provenance[alias] for alias in kept if alias in cached_provenance})
            # 整份快照的两个时间沿用原来的含义（只认它们的旧版程序、打包进 exe 的快照都按它
            # 说明新旧），取其中最旧那个文件的时间：全部在线取到时就是此刻，与原来一致；
            # 只取到一部分时不会把旧内容说成刚核对过。
            oldest = min(file_times.values())
            snapshot = {
                "fetched_at": oldest,
                "online_verified_at": oldest,
                "verification_status": ("verified-online" if complete
                                        else "partially-verified-online"),
                "source": f"{CPA_REPO}@{ref} via {used_host}",
                "ref": ref,
                "provenance": origins,
                "file_times": file_times,
                "files": stored,
            }
            # 「上次读懂的那份」单独存放，不混进 files：files 始终是各文件最新采用的内容，
            # 只认 files 的旧版程序读到的仍是一份完整快照。没有要留的就不写这个键。
            last_understood = {}
            for alias in stored:
                texts, times = next_understood.get(alias) or [], next_times.get(alias) or []
                if not texts:
                    continue
                records = [{"text": item, "time": times[index] if index < len(times) else 0.0}
                           for index, item in enumerate(texts)]
                last_understood[alias] = dict(records[0], **({"older": records[1:]} if records[1:] else {}))
            if last_understood:
                snapshot["last_understood"] = last_understood
            temp_path = None
            try:
                import tempfile
                os.makedirs(os.path.dirname(os.path.abspath(cache_path)), exist_ok=True)
                with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False,
                        dir=os.path.dirname(os.path.abspath(cache_path)), suffix=".tmp") as fh:
                    temp_path = fh.name
                    json.dump(snapshot, fh, ensure_ascii=False)
                os.replace(temp_path, cache_path)
            except (OSError, ValueError, TypeError):
                # 缓存写不进去不影响本次结果。ValueError 包括编码失败：旧缓存被外部改坏、文本里
                # 带着写不成 UTF-8 的字符时，原样回写会在这里出错。
                pass
            finally:
                if temp_path and os.path.isfile(temp_path):
                    try:
                        os.unlink(temp_path)
                    except OSError:
                        pass
        if complete:
            result = SourceFiles(files, next_understood, next_times)
            return result, (f"线上 {CPA_REPO} + {CPAMP_REPO}@{ref}（{used_host}）；本次在线复核完成"
                            + attention(*gap_issues(result)) + local_note)

    # Preserve last-known-good public snapshots during a source outage.
    cache_fallback: list[str] = []
    for alias in misses:
        if alias in cached:
            files[alias] = cached[alias]
            cache_fallback.append(alias)
    if files:
        note = f"公开源码 {CPA_REPO} + {CPAMP_REPO}@{ref}：本次在线复核 {len(online)} 个文件"
        if cache_fallback:
            # 只有一部分回落时点名是哪几个；全部回落就不必逐个列了。
            names = f"（{', '.join(cache_fallback)}）" if len(cache_fallback) < len(files) else ""
            note += f"；{len(cache_fallback)} 个{names}回落{cached_note(cache_fallback)}"
        unavailable = sorted(set(specs) - set(files))
        if unavailable:
            note += f"；{len(unavailable)} 个源不可用: {', '.join(unavailable)}"
        failed_issue = ('源码解析失败（未采用下载内容）: ' + ', '.join(parse_failures)) if parse_failures else ''
        # 没取到、也没有快照可用的文件（被移除的、解析失败的已经另外点名）：其中的项只能用内置基线。
        unreachable = [f"{alias}（{where(alias)}）" for alias in unavailable if alias not in reported]
        unreachable_issue = ('以下文件本次没能取到（网络不通或被限流），也没有可用的快照，'
                             '其中的项本次使用程序内置的基线值: ' + ', '.join(unreachable)) if unreachable else ''
        result = SourceFiles(files, next_understood, next_times)
        return result, (note + attention(failed_issue, *gap_issues(result), removed_issue, unreachable_issue)
                        + local_note)
    raise ContractError(
        "无法获取参数契约：公开源码不可达且无可用快照，本次未在线复核。\n"
        "        联网后重试；运行时不读取本机参考项目目录。"
        + ('；源码解析失败: ' + ', '.join(parse_failures) if parse_failures else '') + removed_note + local_note
    )


def _from_local_dirs(dirs: tuple[str, ...]) -> dict[str, str]:
    """Explicit offline audit helper; runtime refresh functions never call it."""
    got: dict[str, str] = {}
    paths = {**CPA_FILES, **CPAMP_FILES}
    for d in dirs:
        if not d or not os.path.isdir(d):
            continue
        for alias, rel in paths.items():
            if alias in got:
                continue
            p = os.path.join(d, rel.replace("/", os.sep))
            if os.path.isfile(p):
                try:
                    with open(p, "r", encoding="utf-8", errors="replace") as fh:
                        got[alias] = fh.read()
                except OSError:
                    pass
    return got


# ---------------------------------------------------------------------------
# 官方厂商源：抓取与解析
# ---------------------------------------------------------------------------

def fetch_vendor_sources(
    cache_path: str | None = None,
    offline: bool = False,
    ttl: int = DEFAULT_TTL,
    local_fallback_dirs: tuple[str, ...] = (),
    log=print,
) -> tuple[dict[str, str], dict[str, str]]:
    """
    抓官方厂商源。返回 ({别名: 原文}, {别名: 来源说明})。

    每个源各自独立降级：某个抓不到只影响它对应的类型，不影响其它两个，
    也不影响主目录。如实报告每个源的来源，抓不到就说抓不到。

    ttl / local_fallback_dirs 仅为旧调用兼容；每次在线运行实际复核公开来源，
    不读取本机已解压项目。网络失败可保留带原始时间的公开源码快照。
    """
    import hashlib
    import sys
    import tempfile
    import math

    def valid(alias: str, text: Any) -> bool:
        if not isinstance(text, str) or not text.strip():
            return False
        parsers = {"codex_models": parse_codex_models,
                   "gemini_catalog": parse_gemini_catalog,
                   "claude_changelog": parse_claude_changelog}
        if alias == "gemini_cli_models":
            return bool(re.search(r"['\"]gemini-[a-z0-9.-]+['\"]", text))
        parser = parsers.get(alias)
        return bool(parser(text)) if parser else False

    files: dict[str, str] = {}
    notes: dict[str, str] = {}
    sources: dict[str, dict[str, Any]] = {}

    def timestamp(info: dict[str, Any]) -> float:
        try:
            value = float(info.get("fetched_at", 0))
            return value if math.isfinite(value) else 0.0
        except (ValueError, TypeError, OverflowError):
            return 0.0

    def snapshot_note(alias: str) -> str:
        info = sources[alias]
        # 缓存里的时间可能不合法（毫秒当成秒、手工改动、损坏）：写成「未知」，不让它中断运行，
        # 也不因此丢掉这份快照。
        when = _format_timestamp(timestamp(info), "%Y-%m-%dT%H:%M:%SZ", utc=True) or "未知（旧缓存）"
        digest = str(info.get("sha256") or hashlib.sha256(files[alias].encode("utf-8")).hexdigest())
        revision = f"；ref={info.get('ref', '未知')}；git-blob={info.get('git_sha', '未知')}"
        return (f"缓存来源 {info.get('source', '未知')}{revision}；抓取 {when}；"
                f"sha256={digest[:12]}（本次未在线复核，可能过时）")
    candidates = [cache_path]
    if getattr(sys, "_MEIPASS", None):
        candidates.append(os.path.join(sys._MEIPASS, "vendor-cache.json"))
    for path in dict.fromkeys(p for p in candidates if p):
        try:
            with open(path, "r", encoding="utf-8-sig") as fh:
                blob = json.load(fh)
            for alias, text in (blob.get("files") or {}).items():
                if alias not in files and valid(alias, text):
                    files[alias] = text
                    info = (blob.get("sources") or {}).get(alias) or {}
                    sources[alias] = dict(info) if isinstance(info, dict) else {}
                    sources[alias].setdefault("fetched_at", blob.get("fetched_at", 0))
                    sources[alias].setdefault("source", path)
                    notes[alias] = snapshot_note(alias)
        except (OSError, ValueError, TypeError, AttributeError):
            continue

    refreshed = False
    if not offline:
        begin_source_refresh()
        for alias, spec in VENDOR_SOURCES.items():
            text = None
            used = ""
            # 取到了正文但读不懂（上游改了写法），与「没取到」分开记。
            fetched_unreadable = False
            for tpl in RAW_HOSTS:
                url = tpl.format(repo=spec["repo"], ref="main", path=spec["path"])
                text = _get(url)
                if valid(alias, text):
                    used = url
                    break
                if isinstance(text, str) and text.strip():
                    fetched_unreadable = True
                text = None
            if text is not None:
                files[alias] = text
                fetch_info = (globals().get("_LAST_FETCH_PROVENANCE") or {}).get(used) or {}
                sources[alias] = {"source": fetch_info.get("source_url") or used,
                    "repo": spec["repo"], "path": spec["path"],
                    "ref": fetch_info.get("ref") or "main", "git_sha": fetch_info.get("sha"),
                    "transport": fetch_info.get("transport"),
                    "fetched_at": fetch_info.get("fetched_at") or time.time(),
                    "online_verified_at": fetch_info.get("online_verified_at") or time.time(),
                    "verification_status": "verified-online",
                    "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}
                notes[alias] = (f"本次在线复核 {spec['repo']}（{sources[alias]['source']}；ref={sources[alias]['ref']}；"
                    f"git-blob={sources[alias]['git_sha'] or '未知'}；sha256={sources[alias]['sha256'][:12]}）")
                refreshed = True
            else:
                # 三种情况处理办法不同，分开说并点名文件：上游把文件移除或改名了（重试没有用，
                # 要更新的是本工具登记的路径）；文件还在但写法变了读不懂；本次没连上。
                place = f"{spec['repo']} 的 {spec['path']}"
                if source_not_found(RAW_HOSTS[0].format(repo=spec["repo"], ref="main", path=spec["path"])):
                    what = f"上游仓库里已经没有 {place}（被移除或改名，需要更新本工具登记的路径）"
                elif fetched_unreadable:
                    what = f"已取到 {place}，但上游改了写法、本工具读不懂，没有采用新内容"
                else:
                    what = f"本次没能取到 {place}（网络不通或被限流），下次联网会重试"
                notes[alias] = (f"{what}；{snapshot_note(alias)}" if alias in files
                                else f"{what}；无缓存快照，本次未在线复核")

    for alias in VENDOR_SOURCES:
        notes.setdefault(alias, "离线模式，无可用缓存快照，本次未在线复核")
        if local_fallback_dirs:
            notes[alias] += "；本机项目目录参数已忽略"

    if files and cache_path and refreshed:
        temp_path = None
        try:
            os.makedirs(os.path.dirname(os.path.abspath(cache_path)),
                        exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False,
                    dir=os.path.dirname(os.path.abspath(cache_path)), suffix=".tmp") as fh:
                temp_path = fh.name
                json.dump({"fetched_at": time.time(), "files": files, "sources": sources},
                          fh, ensure_ascii=False)
            os.replace(temp_path, cache_path)
        except OSError:
            pass
        finally:
            if temp_path and os.path.isfile(temp_path):
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass

    return files, notes


def parse_codex_models(text: str) -> dict[str, dict[str, Any]]:
    """
    解析 openai/codex 的 models.json。返回 {slug: {visibility, context_window, ...}}。

    visibility 是关键字段：实测 2026-10-14 官方把 gpt-daybreak-blue-latest、
    gpt-daybreak-red-latest、codex-auto-review 标为 "hide"，其余 8 个为 "list"。
    标 hide 的不该写进配置。
    """
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    arr = data.get("models") if isinstance(data, dict) else data
    if not isinstance(arr, list):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for item in arr:
        if not isinstance(item, dict):
            continue
        slug = item.get("slug")
        if not isinstance(slug, str) or not slug:
            continue
        out[slug] = {
            "visibility": item.get("visibility"),
            "supported_in_api": item.get("supported_in_api"),
            "context_window": item.get("context_window"),
            "max_context_window": item.get("max_context_window"),
            "display_name": item.get("display_name"),
            "prefer_websockets": item.get("prefer_websockets"),
        }
    return out


# catalog.go 里的条目形如
#   {"value": "gemini-4-argon", "description": "...", "default": false, "group": "Gemini"}
_GEMINI_ENTRY_RE = re.compile(
    r'\{"value":\s*"([^"]+)"'                    # 型号名
    r'(?:[^{}]*?"default":\s*(true|false))?'     # 是否默认
    r'[^{}]*?"group":\s*"([^"]+)"\s*\}'          # 分组
)


def parse_gemini_catalog(text: str) -> dict[str, dict[str, Any]]:
    """
    解析 google-gemini/gemini-api-cli 的 catalog.go。
    返回 {型号: {group, default}}。

    group 字段把 Gemini 文本模型与 Music（lyria）/ Image / Video 分开，
    可取代 `"pro" in id` 这种脆弱过滤 —— 那个过滤把官方描述为
    "new frontier model" 的 gemini-4-argon 直接排掉了。
    """
    out: dict[str, dict[str, Any]] = {}
    for m in _GEMINI_ENTRY_RE.finditer(text):
        name, dflt, group = m.group(1), m.group(2), m.group(3)
        out[name] = {"group": group, "default": dflt == "true"}
    return out


_CLAUDE_MODEL_RE = re.compile(
    r"\b(claude-(?:opus|sonnet|haiku|fable)-[0-9][0-9a-z.-]*"
    r"|claude-[0-9]-[0-9]-(?:opus|sonnet|haiku)[0-9a-z-]*)\b"
)


def parse_claude_changelog(text: str) -> dict[str, int]:
    """
    从 anthropics/claude-code 的 CHANGELOG 抽 claude 型号名及出现次数。

    出现次数是证据强度：只出现一次的（实测 claude-fable-5-mythos-5）
    不足以判定它是可路由的正式型号，调用方应把它作为候选交用户手动确认，
    而不是自动注入 —— 写进配置却不被站方支持会 503。
    """
    out: dict[str, int] = {}
    for m in _CLAUDE_MODEL_RE.finditer(text):
        name = m.group(1).rstrip(".-")
        out[name] = out.get(name, 0) + 1
    return out


def parse_vendor_sources(files: dict[str, str]) -> dict[str, Any]:
    """把三个官方源解析成结构化结果。缺某个源就跳过对应项，不编造。"""
    out: dict[str, Any] = {}
    if files.get("codex_models"):
        got = parse_codex_models(files["codex_models"])
        if got:
            out["codex_models"] = got
            out["codex_hidden"] = sorted(
                s for s, v in got.items() if v.get("visibility") == "hide")
            out["codex_listed"] = sorted(
                s for s, v in got.items() if v.get("visibility") == "list")
    if files.get("gemini_catalog"):
        got = parse_gemini_catalog(files["gemini_catalog"])
        if got:
            out["gemini_catalog"] = got
            out["gemini_text_models"] = sorted(
                n for n, v in got.items() if v.get("group") == "Gemini")
    if files.get("gemini_cli_models"):
        names = re.findall(r"['\"](gemini-[a-z0-9.-]+)['\"]", files["gemini_cli_models"])
        catalog = out.setdefault("gemini_catalog", {})
        for name in names:
            catalog.setdefault(name, {"group": "Gemini", "default": False})
        out["gemini_text_models"] = sorted(n for n, info in catalog.items()
                                           if info.get("group") == "Gemini")
    if files.get("claude_changelog"):
        got = parse_claude_changelog(files["claude_changelog"])
        if got:
            out["claude_changelog"] = got
    return out


# ---------------------------------------------------------------------------
# 解析
# ---------------------------------------------------------------------------

def _go_const(text: str, name: str) -> str | None:
    """取 Go 源里 `name = "value"` 的值（const 块或赋值均可）。"""
    m = re.search(
        rf'^\s*{re.escape(name)}\s*=\s*"((?:[^"\\]|\\.)*)"', text, re.MULTILINE
    )
    return m.group(1) if m else None


def _go_str_slice(text: str, name: str) -> list[str]:
    """取 `var name = []string{ "a", "b", ... }` 的全部元素，保序。"""
    m = re.search(
        rf'{re.escape(name)}\s*=\s*\[\]string\{{(.*?)\n\}}', text, re.S
    )
    if not m:
        return []
    return re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(1))


def _identity_defaults(text: str) -> dict[str, str]:
    """
    抽 claude 执行器里 identityHeader("名", "默认值") 的全部配对。
    这是「哪些头有内置默认值」的权威来源 —— 有默认值的不必手写，没有的必须手写。
    """
    out: dict[str, str] = {}
    for m in re.finditer(
        r'identityHeader\(\s*"([^"]+)"\s*,\s*"((?:[^"\\]|\\.)*)"\s*\)', text
    ):
        out[m.group(1)] = m.group(2)
    # hdrDefault(hd.X, "600") 这种带配置回退的，取字面量兜底值
    for m in re.finditer(
        r'identityHeader\(\s*"([^"]+)"\s*,\s*hdrDefault\([^,]+,\s*"([^"]*)"\s*\)\s*\)',
        text,
    ):
        out.setdefault(m.group(1), m.group(2))
    return out


def _go_struct_fields(text: str) -> dict[str, dict[str, str]]:
    structs: dict[str, dict[str, str]] = {}
    for struct in re.finditer(r"type\s+(\w+)\s+struct\s*\{(.*?)^\s*\}", text, re.S | re.M):
        fields: dict[str, str] = {}
        for field in re.finditer(
            r'^\s*\w+\s+([^`\n]+?)\s+`[^`\n]*?yaml:"([^",]+)[^"\n]*"',
            struct.group(2), re.M,
        ):
            if field.group(2) != "-":
                fields[field.group(2)] = field.group(1).strip()
        if fields:
            structs[struct.group(1)] = fields
    return structs


def _go_struct_body(text: str, name: str) -> str | None:
    """Return the body of one named Go struct, including generic declarations.

    The struct may carry type parameters (``CodexPlans[T any, M ...]``), so the
    declaration is located by name and the body by brace matching rather than a
    single regex over the type-parameter list.
    """
    match = re.search(rf"(?m)^\s*type\s+{re.escape(name)}\b", text)
    if not match:
        return None
    struct_match = re.search(r"\bstruct\s*\{", text[match.end():])
    if not struct_match:
        return None
    start = match.end() + struct_match.end()
    depth = 1
    for index in range(start, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start:index]
    return None


_CATALOG_GROUPS_LABEL = "模型目录的分组名（staticModelsJSON 的 json 标签）"
# The canonical alias is registered in CPA_FILES.  The extra names keep direct
# parse_contracts callers/tests compatible without pinning a repository version.
_CODEX_PLANS_SOURCE_ALIASES = (
    "codex_modelcatalog", "model_catalog_codex", "codex_plans", "codex_catalog",
)


def _go_json_struct_fields(
        body: str) -> list[tuple[str | None, str, bool, str | None]]:
    """Parse Go struct fields into (raw json name, declaration, embedded, Go name).

    ``raw json name`` is None when the field has no ``json`` tag, ``"-"`` when
    it is explicitly excluded, and the first tag option otherwise.  Only the
    declaration itself is inspected.  Function bodies and runtime builtins in
    the same source file are outside the struct body and therefore never become
    catalog groups.
    """
    fields: list[tuple[str | None, str, bool, str | None]] = []
    for raw in body.splitlines():
        line = raw.strip()
        if not line or line.startswith("//") or line.startswith("/*"):
            continue
        tag_match = re.search(r"`([^`]*)`", line)
        tag_text = ""
        if tag_match:
            tag_text = tag_match.group(1)
            declaration = line[:tag_match.start()].strip()
        else:
            declaration = line.split("//", 1)[0].strip()
        if not declaration:
            continue
        json_name = None
        if tag_text:
            tag = re.search(r'\bjson:"([^"]*)"', tag_text)
            if tag:
                json_name = tag.group(1).split(",", 1)[0].strip()
        # A named field has a top-level identifier followed by whitespace and
        # its type.  Embedded fields (including generic instantiations whose
        # arguments contain spaces) have no top-level whitespace.
        depth = 0
        split = None
        for index, char in enumerate(declaration):
            if char in "[(":
                depth += 1
            elif char in "])":
                depth = max(0, depth - 1)
            elif char.isspace() and depth == 0:
                head, tail = declaration[:index].strip(), declaration[index:].strip()
                if head and tail:
                    split = (head, tail)
                    break
        if split is None:
            embedded_base = declaration.strip().lstrip("*").split("[", 1)[0]
            embedded_base = embedded_base.strip().lstrip("*").strip()
            fields.append((json_name, declaration, True,
                           embedded_base.rpartition(".")[2] or None))
        else:
            fields.append((json_name, declaration, False,
                           split[0].split(",", 1)[0].strip() or None))
    return fields


def _catalog_json_tag(raw_name: str | None, declaration: str,
                      struct_name: str) -> str | None:
    """Validate one catalog struct's JSON tag; ``json:"-"`` excludes the field."""
    if raw_name is None:
        raise ContractError(
            f"{struct_name} 的字段缺少 json 标签: {declaration}"
        )
    if raw_name == "-":
        return None
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", raw_name):
        raise ContractError(
            f"{struct_name} 的 json 标签不合法: {raw_name!r}（字段: {declaration}）"
        )
    return raw_name


def _codex_plans_members(source: str) -> dict[str, str]:
    """Resolve CodexPlans' Go field name -> JSON catalog tag mapping."""
    body = _go_struct_body(source, "CodexPlans") if isinstance(source, str) else None
    if body is None:
        raise ContractError(
            "模型目录缺少 CodexPlans 定义：staticModelsJSON 嵌入了 CodexPlans，"
            "但未能从 sdk/cliproxy/modelcatalog/codex.go 解析出 CodexPlans 结构体"
        )
    members: dict[str, str] = {}
    seen_tags: set[str] = set()
    for raw_name, declaration, embedded, go_name in _go_json_struct_fields(body):
        if embedded:
            raise ContractError(
                "无法证明 CodexPlans 的内嵌模型目录来源: " + declaration
            )
        if not go_name or go_name[0].islower():
            continue
        tag = _catalog_json_tag(raw_name, declaration, "CodexPlans")
        if tag is None:
            continue
        if tag in seen_tags:
            raise ContractError(f"CodexPlans 存在重复的 json 标签: {tag}")
        if go_name in members:
            raise ContractError(f"CodexPlans 存在重复的字段: {go_name}")
        seen_tags.add(tag)
        members[go_name] = tag
    if not members:
        raise ContractError("CodexPlans 没有可绑定的模型目录字段")
    return members


def _codex_plans_tags(source: str) -> list[str]:
    """Resolve CodexPlans' JSON catalog groups from its own source file."""
    return list(_codex_plans_members(source).values())


def _catalog_groups_from_sources(
        files: dict[str, str]) -> tuple[list[str], list[str]] | None:
    """Merge staticModelsJSON's fields/tags with an embedded CodexPlans type.

    Both upstream shapes are supported:
      * explicit fields on staticModelsJSON (CodexFree, CodexPro, ...);
      * a generic embedded ``modelcatalog.CodexPlans[ModelInfo, *ModelInfo]``
        whose JSON tags live in sdk/cliproxy/modelcatalog/codex.go.

    An unknown embedding or a missing/unreadable CodexPlans source is fatal:
    silently returning the remaining providers would make the generator fall
    back to hard-coded codex groups.  The second returned list is the CodexPlans
    tag set for downstream binding; it never assumes a codex-* prefix.
    """
    model_definitions = files.get("model_definitions", "")
    if not isinstance(model_definitions, str):
        return None
    body = _go_struct_body(model_definitions, "staticModelsJSON")
    if body is None:
        return None
    codex_source = ""
    for alias in _CODEX_PLANS_SOURCE_ALIASES:
        value = files.get(alias)
        if isinstance(value, str) and value.strip():
            codex_source = value
            break
    groups: list[str] = []
    seen: set[str] = set()
    codex_groups: list[str] = []
    codex_seen: set[str] = set()

    def add(tag: str, is_codex: bool = False) -> None:
        if tag in seen:
            raise ContractError(f"模型目录存在重复的 json 标签: {tag}")
        seen.add(tag)
        groups.append(tag)
        if is_codex and tag not in codex_seen:
            codex_seen.add(tag)
            codex_groups.append(tag)

    records = _go_json_struct_fields(body)
    has_embedded_codex = any(embedded for _raw, _decl, embedded, _go in records)
    codex_members: dict[str, str] | None = None
    if codex_source:
        # Once this source is present it must be readable. Silently treating a
        # malformed CodexPlans as "legacy explicit shape" would drop the dynamic
        # Codex binding and keep stale fallback groups.
        codex_members = _codex_plans_members(codex_source)

    for raw_name, declaration, embedded, go_name in records:
        if not embedded:
            if not go_name or go_name[0].islower():
                continue
            tag = _catalog_json_tag(raw_name, declaration, "staticModelsJSON")
            if tag is None:
                continue
            add(tag, is_codex=bool(codex_members and go_name in codex_members))
            continue
        embedded_type = declaration.strip().lstrip("*").strip()
        base = embedded_type.split("[", 1)[0].strip().lstrip("*").strip()
        qualifier, _, name = base.rpartition(".")
        if name != "CodexPlans" or qualifier not in ("", "modelcatalog"):
            raise ContractError(
                "无法证明 staticModelsJSON 的内嵌模型目录来源: " + declaration
            )
        if raw_name is not None:
            raise ContractError(
                "内嵌的 CodexPlans 不支持额外 json 标签: " + declaration
            )
        if not codex_source:
            raise ContractError(
                "模型目录缺少来源：staticModelsJSON 嵌入了 CodexPlans，"
                "但未取得 sdk/cliproxy/modelcatalog/codex.go"
            )
        if codex_members is None:
            # has_embedded_codex is true, so this only occurs if the source
            # appeared empty while being checked above.
            codex_members = _codex_plans_members(codex_source)
        for tag in codex_members.values():
            add(tag, is_codex=True)
    if not groups:
        raise ContractError("staticModelsJSON 没有可用的模型目录 JSON 标签")
    if has_embedded_codex and not codex_groups:
        raise ContractError("staticModelsJSON 的内嵌 CodexPlans 没有可绑定标签")
    if codex_members is not None and not has_embedded_codex and not codex_groups:
        raise ContractError(
            "staticModelsJSON 的显式字段无法与 CodexPlans 字段名动态绑定"
        )
    return groups, codex_groups


def _typescript_field_lists(text: str) -> dict[str, list[str]]:
    arrays = {m.group(1): m.group(2) for m in re.finditer(
        r'(?:export\s+)?const\s+(\w+)\s*=\s*\[(.*?)\]\s*as\s+const\s*;', text, re.S)}
    aliases = {m.group(1): m.group(2) for m in re.finditer(
        r'(?:export\s+)?const\s+(\w+)\s*=\s*(\w+)\s*;', text)}

    def resolve(name: str, seen: set[str]) -> set[str]:
        if name in seen:
            return set()
        seen = seen | {name}
        if name in aliases:
            return resolve(aliases[name], seen)
        body = arrays.get(name, "")
        values = set(re.findall(r"['\"]([^'\"]+)['\"]", body))
        for parent in re.findall(r'\.\.\.(\w+)', body):
            values.update(resolve(parent, seen))
        return values

    return {name: sorted(resolve(name, set())) for name in arrays.keys() | aliases.keys()}


def parse_contracts(files: dict[str, str], previous: dict[str, str] | None = None) -> dict[str, Any]:
    """把抓到的源码解析成结构化契约。缺某个文件就跳过对应项，不编造。

    文件给了、但本工具要用的项读不出来时（上游改了常量名或写法），该项同样不编造，并且
    记进 unreadable_source_facts：{别名: [读不出来的项]}。调用方据此点名 —— 这些项随后
    用的是程序里写死的基线值，不说的话日志与全部读懂时没有区别。只登记确实有下游使用的项。

    previous 是 {别名: 读懂过的旧源码文本}，一个文件可以给一份，也可以给由新到旧的几份；
    每个读不出来的项取最近一份读得出它的。给了它，读不出来的项就逐项去旧文本里取：
    旧文本读得出的，取值沿用旧文本的，并从 unreadable_source_facts 挪到
    carried_source_facts（同样是 {别名: [项]}）；旧文本也读不出的，留在原处。文件里读得出
    的项一律以 files 为准，旧文本不参与 —— 上游改掉一项的写法，不该让同文件其它项停在旧值。
    没有显式给 previous 时，取 files 自带的那份（fetch_sources 交出的 SourceFiles）；
    两者都没有，结果与不沿用时完全相同。
    """
    c: dict[str, Any] = {}
    unreadable: dict[str, list[str]] = {}
    # 读不出来的项各自怎样从旧文本补回：(别名, 项, 补回办法)。补回办法拿到旧文本单独解析出
    # 的契约和旧文本本身，返回（补回了什么没有, 这一项是否还有读不出来的部分）。
    pending: list[tuple[str, str, Any]] = []

    def unread(alias: str, label: str, carry: Any = None) -> None:
        unreadable.setdefault(alias, []).append(label)
        if carry is not None:
            pending.append((alias, label, carry))

    def take(key: str):
        """补回办法：这一项对应契约里的一个键，旧文本读得出就整个拿过来。"""
        def carry(old: dict[str, Any], _text: str) -> tuple[bool, bool]:
            if not old.get(key):
                return False, True
            c[key] = old[key]
            return True, False
        return carry

    def manager_only() -> dict[str, list[str]]:
        return {
            section: sorted(set(fields) - set(c.get("section_fields", {}).get(section, [])))
            for section, fields in c["manager_section_fields"].items()
            if section in c.get("section_fields", {})
        }

    if files.get('config_types'):
        c['schema_compatible'] = _supports_legacy_provider_schema(files['config_types'])
        c['schema_generation'] = 'legacy-api-key' if c['schema_compatible'] else 'unverified-provider-schema'

    cr = files.get("claude_request", "")
    if cr:
        # Claude Code CLI 的 UA 与各 beta 标记。
        # UA 实际定义在 device_profile.go，这里若取不到就不要写 None 进去，
        # 否则后面 device_profile 分支的 setdefault 会被这个 None 挡住。
        ua = _go_const(cr, "claudeCodeUserAgent")
        if ua:
            c["claude_user_agent"] = ua
        betas = {}
        for m in re.finditer(
            r'^\s*(claude[A-Za-z0-9]*Beta)\s*=\s*"([^"]+)"', cr, re.MULTILINE
        ):
            betas[m.group(1)] = m.group(2)
        c["claude_betas"] = betas
        c["claude_identity_defaults"] = _identity_defaults(cr)
        if not c["claude_identity_defaults"]:
            unread("claude_request", "Claude 请求头的内置默认值（identityHeader 调用）",
                   take("claude_identity_defaults"))
        # 传输协商的 Accept / Accept-Encoding 字面量
        c["claude_accept"] = _go_const(cr, "defaultAccept") or "application/json"
        c["claude_accept_encoding"] = (
            _go_const(cr, "defaultAcceptEncoding") or "gzip, deflate, br, zstd"
        )

    kr = files.get("codex_request", "")
    if kr:
        c["codex_user_agent"] = _go_const(kr, "codexUserAgent")
        c["codex_originator"] = _go_const(kr, "codexOriginator")
        if not c["codex_user_agent"]:
            unread("codex_request", "Codex User-Agent（常量 codexUserAgent）", take("codex_user_agent"))
        if not c["codex_originator"]:
            unread("codex_request", "Codex originator（常量 codexOriginator）", take("codex_originator"))

    ut = files.get("utls_client", "")
    if ut:
        # 真实 Claude Code 的请求头顺序 —— 据此决定该写哪些头
        c["claude_header_order"] = _go_str_slice(ut, "claudeCodeMessagesHeaderOrder")

    dp = files.get("device_profile", "")
    if dp:
        # 设备画像基线：x-stainless-os / arch / runtime-version / package-version。
        # 这四个头在 claude 执行器里没有 identityHeader 默认值，不手写就不会发出，
        # 所以必须从这里取权威基线值。
        prof = {}
        for key, const, header in (
            ("os", "defaultClaudeFingerprintOS", "x-stainless-os"),
            ("arch", "defaultClaudeFingerprintArch", "x-stainless-arch"),
            ("runtime_version", "defaultClaudeFingerprintRuntimeVersion", "x-stainless-runtime-version"),
            ("package_version", "defaultClaudeFingerprintPackageVersion", "x-stainless-package-version"),
            ("user_agent", "defaultClaudeFingerprintUserAgent", "user-agent"),
        ):
            v = _go_const(dp, const)
            if v:
                prof[key] = v
            else:
                def carry_profile(old: dict[str, Any], _text: str, key: str = key) -> tuple[bool, bool]:
                    # 画像是逐个常量取的：只补读不出来的这一个，其余常量仍用新内容里的值。
                    value = (old.get("claude_device_profile") or {}).get(key)
                    if not value:
                        return False, True
                    c["claude_device_profile"][key] = value
                    if key == "user_agent":
                        c.setdefault("claude_user_agent", value)
                    return True, False
                unread("device_profile", f"Claude {header}（常量 {const}）", carry_profile)
        c["claude_device_profile"] = prof
        # Claude Code 的 UA 也可能定义在这里
        if prof.get("user_agent"):
            c.setdefault("claude_user_agent", prof["user_agent"])

    fp = files.get("fingerprint", "")
    if fp:
        constants = dict(re.findall(r'^\s*(\w+)\s*=\s*"([^"\n]*)"', fp, re.M))
        allowed: set[str] = set()
        normalize = re.search(r'func NormalizeClaudeFingerprintProfile\([^)]*\).*?\n\}', fp, re.S)
        if normalize:
            for clause in re.findall(r'^\s*case\s+([^:\n]+):', normalize.group(0), re.M):
                for token in clause.split(','):
                    token = token.strip()
                    if token in constants:
                        allowed.add(constants[token])
                    elif token.startswith('"') and token.endswith('"'):
                        allowed.add(token[1:-1])
        if allowed:
            c["fingerprint_profiles"] = sorted(allowed)
        else:
            unread("fingerprint", "fingerprint-profile 的合法取值（NormalizeClaudeFingerprintProfile 的分支）",
                   take("fingerprint_profiles"))

    ck = files.get("cloaking", "")
    if ck:
        # cloak.mode 的合法取值。权威定义在 claude_executor_cloaking.go 的
        # switch strings.ToLower(strings.TrimSpace(cloakMode)) 里：
        # case "always" / case "never" / default(即 auto)。
        # 只取显式分支；auto 是 default 分支，单独补上。
        modes = []
        for clause in re.finditer(r'case\s+((?:"[a-z]+"\s*,?\s*)+):\s*\n\s*policy\.Cloak\s*=', ck):
            modes.extend(re.findall(r'"([a-z]+)"', clause.group(1)))
        if modes:
            c["cloak_modes"] = sorted(set(modes) | {"auto"})
        else:
            unread("cloaking", "cloak.mode 的合法取值（switch 里给 policy.Cloak 赋值的分支）", take("cloak_modes"))

    rse = files.get("rse", "")
    if rse:
        acts = re.findall(
            r'RequestScopedAction\w+\s*=\s*"([a-z-]+)"', rse
        )
        if acts:
            c["rse_actions"] = acts
        else:
            unread("rse", "冷却规则 action 的合法取值（RequestScopedAction 常量）", take("rse_actions"))

    cd = files.get("cooldown", "")
    if cd:
        # Cloudflare 人机验证页的识别关键词。CPA 用它判断上游是否返回了挑战页，
        # 权威定义在 isCloudflareChallengeErrorMessage 函数体内。
        # 工具把它写进 request-scoped-errors 的 match 列表：不匹配任何规则时，
        # 整页挑战 HTML（实测 2MB，含 base64 字体）会被原样透传给客户端。
        m = re.search(
            r"func isCloudflareChallengeErrorMessage\([^)]*\)[^{]*\{(.*?)\n\}",
            cd,
            re.S,
        )
        if m:
            kws = re.findall(r'Contains\(lower,\s*"([^"]+)"\)', m.group(1))
            if kws:
                c["cloudflare_keywords"] = kws
        if "cloudflare_keywords" not in c:
            unread("cooldown", "Cloudflare 挑战页的识别关键词（isCloudflareChallengeErrorMessage）",
                   take("cloudflare_keywords"))

    ct = files.get("config_types", "")
    if ct:
        structs = _go_struct_fields(ct)
        c["config_structs"] = structs
        # 各段 struct 的合法字段，用于防止跨段污染
        secs = {}
        section_types = {}
        section_structs = (
            ("ClaudeKey", "claude-api-key"),
            ("CodexKey", "codex-api-key"),
            ("GeminiKey", "gemini-api-key"),
            ("OpenAICompatibility", "openai-compatibility"),
        )
        for struct, key in section_structs:
            if struct in structs:
                secs[key] = sorted(structs[struct])
                section_types[key] = structs[struct]
        if secs:
            c["section_fields"] = secs
            c["section_field_types"] = section_types
        if len(secs) < 4:
            def carry_sections(old: dict[str, Any], _text: str) -> tuple[bool, bool]:
                # 按段补：已经有的段（新内容里读得出的，或更近一份旧文本补上的）不动，只有还缺的
                # 段取这份旧文本的字段表。schema_compatible 不动 —— 架构是否兼容只看新内容。
                old_fields = old.get("section_fields") or {}
                old_types = old.get("section_field_types") or {}
                have: dict[str, Any] = dict(c.get("section_fields") or {})
                have_types: dict[str, Any] = dict(c.get("section_field_types") or {})
                took = False
                for struct, key in section_structs:
                    if key not in have and old_fields.get(key):
                        have[key], have_types[key] = old_fields[key], old_types.get(key, {})
                        c["config_structs"].setdefault(struct, have_types[key])
                        took = True
                if took:
                    ordered = [key for _struct, key in section_structs if key in have]
                    c["section_fields"] = {key: have[key] for key in ordered}
                    c["section_field_types"] = {key: have_types.get(key, {}) for key in ordered}
                return took, len(have) < len(section_structs)
            unread("config_types", "各段条目的合法字段（ClaudeKey / CodexKey / GeminiKey / OpenAICompatibility）",
                   carry_sections)

        def carry_structs(key: str, names: tuple[str, ...]):
            """补回办法：整个键取旧文本的，连同它依据的 struct 定义（新内容里没有时）。"""
            def carry(old: dict[str, Any], _text: str) -> tuple[bool, bool]:
                if not old.get(key):
                    return False, True
                c[key] = old[key]
                for name in names:
                    if name in (old.get("config_structs") or {}):
                        c["config_structs"].setdefault(name, old["config_structs"][name])
                return True, False
            return carry

        # Keep per-provider model schemas; the runtime ignores foreign fields.
        mdl = {}
        model_structs = (
            ("ClaudeModel", "claude"),
            ("CodexModel", "codex"),
            ("GeminiModel", "gemini"),
            ("OpenAICompatibilityModel", "openai"),
        )
        for struct, key in model_structs:
            if struct in structs:
                mdl[key] = sorted(structs[struct])
        if mdl:
            c["model_entry_fields"] = mdl
        if len(mdl) < len(model_structs):
            def carry_models(old: dict[str, Any], _text: str) -> tuple[bool, bool]:
                # 四类 models 元素各有各的 struct：只补缺的那一类，读得出的仍用新内容里的。
                old_models = old.get("model_entry_fields") or {}
                have = dict(c.get("model_entry_fields") or {})
                took = False
                for struct, key in model_structs:
                    if key not in have and old_models.get(key):
                        have[key] = old_models[key]
                        if struct in (old.get("config_structs") or {}):
                            c["config_structs"].setdefault(struct, old["config_structs"][struct])
                        took = True
                if took:
                    c["model_entry_fields"] = {key: have[key] for _struct, key in model_structs if key in have}
                return took, len(have) < len(model_structs)
            lost = "、".join(struct for struct, key in model_structs if key not in mdl)
            unread("config_types", f"models 元素的合法字段（{lost if mdl else 'ClaudeModel 等 struct'}）", carry_models)

        # openai 段 api-key-entries 子条目的字段
        if "OpenAICompatibilityAPIKey" in structs:
            c["openai_key_entry_fields"] = sorted(structs["OpenAICompatibilityAPIKey"])
        else:
            unread("config_types", "api-key-entries 子条目的合法字段（OpenAICompatibilityAPIKey）",
                   carry_structs("openai_key_entry_fields", ("OpenAICompatibilityAPIKey",)))

    registry_structs = _go_struct_fields(files.get('model_registry', ''))
    if registry_structs:
        structs = c.setdefault('config_structs', {})
        structs.update({'registry.' + name: fields for name, fields in registry_structs.items()})
    elif files.get('model_registry'):
        def carry_registry(old: dict[str, Any], _text: str) -> tuple[bool, bool]:
            found = {name: fields for name, fields in (old.get('config_structs') or {}).items()
                     if name.startswith('registry.')}
            if not found:
                return False, True
            c.setdefault('config_structs', {}).update(found)
            return True, False
        unread("model_registry", "模型注册表里带 yaml 标签的 struct 字段", carry_registry)

    # 全局配置键清单：三个定义文件里出现过的全部 yaml 标签。生成器用它核对自己要写的
    # 全局键（streaming.* / routing.* / save-cooldown-status / debug 等）线上是否还在。
    # 三个文件缺任何一个就不给清单 —— 不拿不完整的清单去否定一个键。
    global_texts = [files.get(alias, '') for alias in GLOBAL_KEY_SOURCES]
    if all(global_texts):
        tags: set[str] = set()
        for text in global_texts:
            tags.update(re.findall(r'yaml:"([A-Za-z0-9][A-Za-z0-9_-]*)', text))
        if tags:
            c['global_yaml_tags'] = sorted(tags)
    for alias in GLOBAL_KEY_SOURCES:
        # 清单是三个文件合起来的；其中一个文件里一个键名都读不出，清单就少了它那一部分。
        if files.get(alias) and not re.search(r'yaml:"[A-Za-z0-9][A-Za-z0-9_-]*', files[alias]):
            def carry_tags(_old: dict[str, Any], text: str) -> tuple[bool, bool]:
                # 只把这一个文件贡献的那部分键名并进清单；另外两个文件的部分仍来自新内容。
                # 三个文件没有到齐时本来就不给清单，这里也不凑。
                found = set(re.findall(r'yaml:"([A-Za-z0-9][A-Za-z0-9_-]*)', text))
                if not found or not all(global_texts):
                    return False, True
                c['global_yaml_tags'] = sorted(found.union(c.get('global_yaml_tags') or ()))
                return True, False
            unread(alias, "全局配置键名（yaml 标签）", carry_tags)
    weight = files.get('credential_weight', '')
    limit = re.search(r'\bMax\s+int64\s*=\s*([\d_]+)', weight)
    if limit:
        c['credential_weight_max'] = int(limit.group(1).replace('_', ''))
    elif weight:
        unread("credential_weight", "凭证权重上限（Max）", take("credential_weight_max"))
    proxyutil = files.get('proxyutil', '')
    switch = re.search(r'switch parsedURL\.Scheme\s*\{(.*?)\n\s*default:', proxyutil, re.S)
    if switch:
        c['proxy_schemes'] = sorted(set(re.findall(r'"([a-z0-9]+)"', switch.group(1))))
    elif proxyutil:
        cases = re.search(r'switch parsedURL\.Scheme\s*\{(.*?)\}', proxyutil, re.S)
        if cases:
            c['proxy_schemes'] = sorted(set(re.findall(r'"([a-z0-9]+)"', cases.group(1))))
    if proxyutil and not c.get('proxy_schemes'):
        unread("proxyutil", "代理地址支持的协议（switch parsedURL.Scheme）", take("proxy_schemes"))

    manager = files.get("cpamp_providers", "")
    if manager:
        lists = _typescript_field_lists(manager)
        mapping = {"claude-api-key": "CLAUDE_KEY_FIELDS", "codex-api-key": "CODEX_KEY_FIELDS",
                   "gemini-api-key": "GEMINI_KEY_FIELDS", "openai-compatibility": "OPENAI_PROVIDER_FIELDS"}
        c["manager_section_fields"] = {section: lists[name] for section, name in mapping.items()
                                       if name in lists}
        if len(c["manager_section_fields"]) < len(mapping):
            def carry_manager(old: dict[str, Any], _text: str) -> tuple[bool, bool]:
                # 四个段各有各的清单：只补缺的那一段。补完由统一的收尾重算管理端独有字段。
                old_lists = old.get("manager_section_fields") or {}
                took = False
                for section in mapping:
                    if section not in c["manager_section_fields"] and old_lists.get(section):
                        c["manager_section_fields"][section] = old_lists[section]
                        took = True
                return took, len(c["manager_section_fields"]) < len(mapping)
            lost = "、".join(name for section, name in mapping.items() if section not in c["manager_section_fields"])
            unread("cpamp_providers",
                   "管理端各段的字段清单（" + (lost if c["manager_section_fields"] else "*_KEY_FIELDS / OPENAI_PROVIDER_FIELDS") + "）",
                   carry_manager)
        c["manager_only_fields"] = manager_only()

    md = files.get("model_definitions", "")
    if md:
        # models.json 的分组名。权威定义在 internal/registry/model_definitions.go 的
        # staticModelsJSON struct —— CPA 自己按这些 json tag 反序列化 models.json。
        # 最新上游把 Codex 分组的字段/标签放在 sdk/cliproxy/modelcatalog/codex.go 的
        # 泛型 CodexPlans 里，再由 staticModelsJSON 嵌入；两种形状都按源码合并。
        # 未知嵌入或缺少 CodexPlans 来源会抛 ContractError，不能只留下其它 provider。
        resolved = _catalog_groups_from_sources(files)
        if resolved:
            groups, codex_groups = resolved
            c["catalog_groups"] = groups
            if codex_groups:
                # Downstream binds CODEX_GROUPS to this resolved CodexPlans tag
                # set; it must not infer membership from a codex-* prefix.
                c["codex_plan_groups"] = codex_groups
        if "catalog_groups" not in c:
            def carry_catalog(old: dict[str, Any], text: str) -> tuple[bool, bool]:
                if not old.get("catalog_groups"):
                    return False, True
                c["catalog_groups"] = old["catalog_groups"]
                if old.get("codex_plan_groups"):
                    c["codex_plan_groups"] = old["codex_plan_groups"]
                else:
                    old_files = {alias: files[alias]
                                 for alias in _CODEX_PLANS_SOURCE_ALIASES
                                 if isinstance(files.get(alias), str)}
                    old_files["model_definitions"] = text
                    try:
                        old_resolved = _catalog_groups_from_sources(old_files)
                    except ContractError:
                        old_resolved = None
                    if old_resolved and old_resolved[1]:
                        c["codex_plan_groups"] = old_resolved[1]
                return True, False
            unread("model_definitions", _CATALOG_GROUPS_LABEL, carry_catalog)

    gx = files.get("gemini_executor", "")
    if gx:
        c["gemini_api_version"] = _go_const(gx, "glAPIVersion")
        if not c["gemini_api_version"]:
            unread("gemini_executor", "Gemini API 版本（常量 glAPIVersion）", take("gemini_api_version"))

    if previous is None:
        previous = getattr(files, 'understood', None)
    carried: dict[str, list[str]] = {}
    carried_index: dict[str, dict[str, int]] = {}
    if pending and isinstance(previous, dict):
        earlier: dict[tuple[str, int], dict[str, Any]] = {}
        for alias, label, carry in pending:
            texts = previous.get(alias)
            if isinstance(texts, str):
                texts = [texts]
            # 由新到旧逐份找：取最近一份读得出这一项的；一项由几部分组成时，后面的旧文本
            # 只补还缺的部分。
            for index, text in enumerate(texts if isinstance(texts, (list, tuple)) else ()):
                if not isinstance(text, str) or not text.strip():
                    continue
                if (alias, index) not in earlier:
                    # 旧文本单独解析（普通 dict，不再往更早追溯）。
                    earlier[(alias, index)] = parse_contracts({alias: text})
                took, remaining = carry(earlier[(alias, index)], text)
                if took and label not in carried.get(alias, []):
                    carried.setdefault(alias, []).append(label)
                    carried_index.setdefault(alias, {})[label] = index
                if not remaining:
                    unreadable[alias].remove(label)
                    break
        if carried and "manager_section_fields" in c:
            # 管理端独有字段是相对各段字段算出来的，两边任何一个补回之后都要重算。
            c["manager_only_fields"] = manager_only()
        unreadable = {alias: labels for alias, labels in unreadable.items() if labels}

    if unreadable:
        c["unreadable_source_facts"] = unreadable
    if carried:
        c["carried_source_facts"] = carried
        # 每个沿用的项取自第几份旧文本（0 是最近的一份）：说明里据此写出各自的快照时间。
        c["carried_source_index"] = carried_index
    return c
