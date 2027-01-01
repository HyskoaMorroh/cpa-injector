#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
probe.py — 上游站点线上检测（默认全关，逐站显式授权）

为什么要有它：模型清单与若干参数无法靠静态目录确定。
站方实际提供哪些模型、是否要求特定客户端身份、裸 TLS 是否被拒，
这些只有真发一次请求才知道。

安全边界（硬约束，代码层强制，不只是界面置灰）：

1. PROBE_DENY 里的站**任何情况下都不探测**。
   jianzhile.vip、facai.cloudns.org（含所有子域）、motomoto.lol 均禁探。
   Jianzhile 保留历史实测零模型状态（2026-12-04 确认）。

2. 默认全关。没有任何站被自动探测。调用方必须逐站传入 enabled=True。

3. 节奏抄 codex_keepalive v3.74.0 的实测值（E:\\output\\codex_keepalive_v3.74.0）：
   - 探活间隔 2s（codex_memory.py:23 TIMING_DEFAULTS["interval"]）
   - 429 退避 = max(配置值 或 max(interval, min(60, 2**失败数)), 服务端 Retry-After)
     （codex_network.py:25-28）
   - 单站并发 1（codex_poll.py:1812，用真 CLI 时强制 inflight_limit=1）
   节奏保守是防封的主要手段，不要调激进。

4. 只发**最小**请求。模型清单走 GET /v1/models（是否计费由上游决定）；
   可用性探测走 1 token 的最小生成请求。绝不跑压测、绝不并发轰。

TLS 说明：Python 的密码套件/ALPN 对比不等于真实 Node 或浏览器指纹，
  不足以证明线路需要伪装。此诊断默认关闭，只在显式调用时返回观察值，
  不自动修改 proxy-url、fingerprint-profile 或 cloak。CPA 实际支持的参数
  应从当前源码契约核对，不能把一次握手当作客户端兼容性验证。
"""

from __future__ import annotations

import base64
import http.client
import json
import ipaddress
import math
import os
import random
import sqlite3
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import timezone
from email.utils import parsedate_to_datetime
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

# ---------------------------------------------------------------------------
# 永久禁探名单 —— 代码层强制，开关无效
# ---------------------------------------------------------------------------

PROBE_DENY: frozenset[str] = frozenset({
    "jianzhile.vip",
    "facai.cloudns.org",
    "motomoto.lol",
})

PROBE_DENY_REASON = "用户指定该站不允许检测探活（封号风险）"

# 用户在界面/声明文件里追加的黑名单。与内置 PROBE_DENY 一样强制。
PROBE_DENY_EXTRA: set[str] = set()


# A browser exception to the permanent API denylist must never imply consent.
WEBSITE_HISTORY_ONLY: frozenset[str] = frozenset({"facai.cloudns.org"})


def website_history_only(*targets: str) -> bool:
    """Check the configured owner, web alias and destination before any browser action."""
    return any(host == blocked or host.endswith("." + blocked)
               for target in targets if target for host in (normalize_host(target),)
               for blocked in WEBSITE_HISTORY_ONLY)


def add_deny_hosts(hosts: Iterable[str]) -> list[str]:
    """追加自定义禁探站。返回实际新增的（归一化后）主机名。"""
    added: list[str] = []
    for h in hosts or ():
        n = normalize_host(h)
        if n and n not in PROBE_DENY and n not in PROBE_DENY_EXTRA:
            PROBE_DENY_EXTRA.add(n)
            added.append(n)
    return sorted(added)


def set_deny_hosts(hosts: Iterable[str]) -> None:
    """整体替换自定义黑名单（不改内置那三个）。"""
    PROBE_DENY_EXTRA.clear()
    add_deny_hosts(hosts)


def deny_list() -> dict[str, list[str]]:
    """当前黑名单全貌，供界面展示。内置与自定义分开，用户能分清哪个能删。"""
    return {
        "builtin": sorted(PROBE_DENY),
        "extra": sorted(PROBE_DENY_EXTRA),
    }


def probe_allowed(host: str, extra: Iterable[str] = ()) -> tuple[bool, str]:
    """
    这个站能不能探测。返回 (允许, 原因)。

    主机名归一后比对：大小写无关、去端口。禁探名单优先于一切开关。
    内置名单与用户自定义名单同等强制。

    extra：调用方另外带来的自定义名单（原样的名单项，可以是中文域名、带端口或整条 URL）。
    客户端配对验证不经过 set_deny_hosts，它把生成器读到的名单从这里传进来 ——
    所有「这个站能不能碰」的判断都走这一个函数，名单项和待检主机用同一套归一规则，
    不会出现检测路径拦得住、另一条路径因为写法不同而放行的情况。
    名单项归一后为空（认不出来）时一律判为不允许：把它当作没写等于悄悄放行。
    """
    h = normalize_host(host)
    if not h:
        return False, "主机名为空"
    if any(h == d or h.endswith("." + d) for d in PROBE_DENY):
        return False, PROBE_DENY_REASON
    custom = set(PROBE_DENY_EXTRA)
    for raw in extra or ():
        rule = normalize_host(raw)
        if not rule:
            return False, "自定义黑名单里有无法识别的条目，无法确认该站是否允许检测"
        custom.add(rule)
    if any(h == d or h.endswith("." + d) for d in custom):
        return False, "该站在你的自定义黑名单里"
    return True, ""


# IPv4 的「数字写法」里的一段：0x 开头是十六进制，其余是十进制或（0 开头的）八进制。
_IPV4_NUMBER = re.compile(r"0x[0-9a-f]*|[0-9]+")


def _canonical_ip(address) -> str:
    """IP 地址的唯一写法。IPv4 映射的 IPv6（::ffff:a.b.c.d）连到的就是那个 IPv4，按 IPv4 记。"""
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped) if mapped is not None else address.compressed


def _ipv4_from_numbers(host: str) -> str | None:
    """
    把 IPv4 的数字写法归一成点分十进制。

    返回 None：不是数字写法，按域名处理。
    返回空串：每一段都是数字，却拼不出一个确定的地址，调用方按「认不出来」拒绝。

    为什么要有它：127.1、2130706433、0x7f000001、0177.0.0.1 这些写法，操作系统都不查 DNS，
    直接连 127.0.0.1。禁探名单里写的是 127.0.0.1、上游地址写成其中任何一种时（或者反过来），
    按字符串比对就对不上，被禁的地址照样收到请求。
    规则沿用 inet_aton，这里自己算、不问操作系统（更不解析域名）：一到四段；
    0x 开头按十六进制、0 开头按八进制、其余按十进制；前面每段占一个字节，最后一段填满剩下的字节。
    只有**每一段都是数字**才算数字写法，带字母的名字（server.1、1.2.3.example）仍是域名。
    超出范围、段数过多、八进制里出现 8 或 9 的写法，各系统的处理不一致，不猜它指向哪里。
    """
    parts = host.split(".")
    if not all(_IPV4_NUMBER.fullmatch(part) for part in parts):
        return None
    if len(parts) > 4:
        return ""
    values: list[int] = []
    for part in parts:
        try:
            if part.startswith("0x"):
                values.append(int(part[2:] or "0", 16))
            elif len(part) > 1 and part.startswith("0"):
                values.append(int(part, 8))
            else:
                values.append(int(part))
        except ValueError:
            return ""
    last = values.pop()
    if any(value > 255 for value in values) or last >= 256 ** (4 - len(values)):
        return ""
    number = last
    for index, value in enumerate(values):
        number += value << (8 * (3 - index))
    return str(ipaddress.IPv4Address(number))


def normalize_host(raw: str) -> str:
    """
    Canonical DNS/IP host for policy checks, including URL spelling variants.

    禁探名单的条目和待检测的地址都经过这一个函数再比较，所以同一台主机的不同写法
    必须得到同一个结果：域名统一成小写 punycode、去掉末尾的点；IP 地址统一成规范形式
    （见 _ipv4_from_numbers 和 _canonical_ip）。认不出来的一律返回空串，调用方按不允许处理。
    """
    s = str(raw or "").strip().strip('"').strip("'")
    if not s:
        return ""
    if any(ord(c) < 33 for c in s) or "\\" in s:
        return ""
    try:
        parsed = urllib.parse.urlsplit(s if "://" in s or s.startswith("//") else "//" + s)
        # 不带方括号的 IPv6（2001:db8::2）。URL 语法会把第一个冒号之后当成端口，主机只剩
        # 「2001」—— 名单里看着有这一行，实际谁也拦不住。两个以上冒号又没有方括号的写法
        # 不可能是「主机:端口」，整体按 IPv6 认；认不出来又明显是在写 IPv6 的，不截短、直接拒绝。
        authority = parsed.netloc.rpartition("@")[2].lower()
        if authority.count(":") >= 2 and "[" not in authority:
            if "%" not in authority:
                try:
                    return _canonical_ip(ipaddress.IPv6Address(authority))
                except ValueError:
                    pass
            if re.fullmatch(r"[0-9a-f]{0,4}", authority.split(":", 1)[0]):
                return ""
        host = urllib.parse.unquote(parsed.hostname or "").rstrip(".").lower()
        if not host or any(c in host for c in "/\\@?#%"):
            return ""
        try:
            return _canonical_ip(ipaddress.ip_address(host))
        except ValueError:
            host = host.encode("idna").decode("ascii").lower().rstrip(".")
        numeric = _ipv4_from_numbers(host)
        if numeric is not None:
            return numeric
        if not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", host):
            return ""
        return host
    except (ValueError, UnicodeError):
        return ""


def _url_policy(url: str, *, allow_credentials: bool = False) -> tuple[bool, str]:
    """Validate the actual transport destination, never just its display host."""
    try:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme.lower() not in ("https", "http") or not parsed.netloc:
            return False, "仅允许明确的 HTTP(S) 上游地址"
        if not allow_credentials and (parsed.username is not None or parsed.password is not None):
            return False, "上游 URL 不允许包含用户名或密码"
        if parsed.fragment or any(ord(c) < 33 for c in url) or "\\" in url:
            return False, "上游 URL 含有不支持的片段或字符"
        parsed.port  # Validate malformed/out-of-range ports without connecting.
    except (ValueError, TypeError):
        return False, "上游 URL 无效"
    return probe_allowed(url)


_HOST_LOCKS: dict[str, Any] = {}
_HOST_LAST_FINISHED: dict[str, float] = {}
_HOST_COOLDOWN_UNTIL: dict[str, float] = {}
_HOST_LOCKS_GUARD = threading.Lock()


def _host_lock(host: str):
    with _HOST_LOCKS_GUARD:
        return _HOST_LOCKS.setdefault(normalize_host(host), threading.RLock())


def _wait_for_host(host: str) -> None:
    previous = _HOST_LAST_FINISHED.get(normalize_host(host))
    if previous is not None:
        # 最小间隔之上再加随机抖动：下限不变，只会更慢。
        wanted = PACE_INTERVAL * (1.0 + random.uniform(0.0, PACE_JITTER))
        delay = wanted - (time.monotonic() - previous)
        if delay > 0:
            time.sleep(delay)


def _redact(text: Any, secrets: Iterable[str] = ()) -> str:
    out = str(text)
    for value in sorted({str(s) for s in secrets if s}, key=len, reverse=True):
        out = out.replace(value, "[REDACTED_SECRET]")
    return out


# ---------------------------------------------------------------------------
# 节奏（抄 keepalive 实测值，保守优先）
# ---------------------------------------------------------------------------

PACE_INTERVAL = 2.0          # **同一个站**两次请求之间的最小间隔（秒）
PACE_TIMEOUT = 10.0          # 单次请求超时。正常站响应 < 1 秒，10 秒已很宽松；
                             # 原为 30 秒 —— 实测 api.zzzcoding.org 握手超时白等 30s，
                             # 14 个目标累起来就是「卡住好几分钟」的主因之一。
PACE_MAX_429_WAIT = 60.0     # 429 退避上限
# 站方回 429 却不带 Retry-After 时的退避。本轮之内用不着它：被 429 之后该站剩余目标已全部
# 停掉（见 probe_many）。它管的是同一进程里的**下一轮** —— 界面里再点一次「生成」。
# 原先按公式只有 2 秒，一轮检测自己就不止 2 秒，等于没有退避：刚限流过本机的站，
# 每点一次就再挨一个请求。站方没说等多久时取退避上限：限流窗口常见是按分钟算的，
# 多等的代价只是这一分钟内该站显示「仍在退避中」、沿用未检测时的行为。
# 站方给了 Retry-After 的照它说的办，不受这个值影响。
PACE_429_NO_HINT_WAIT = PACE_MAX_429_WAIT
# 跨站并发。**站内仍然单并发**（probe_site 内部是顺序的），
# 所以对任意单个站的请求频率与 PACE_CONCURRENCY=1 时完全一致 ——
# 防封的核心约束（每站 2 秒间隔、不轰同一个站）原样保留。
# 变的只是「同时有几个站在各自被探」。
# 取 4：明显变快，又不至于同时开太多连接到别人的中转站。
PACE_CONCURRENCY = 4
# 未指定上限时，每站额外执行身份对话的凭据数量。目录请求逐凭据执行。
PACE_KEYS_PER_SITE = 2
# 站内间隔的随机抖动上限（占 PACE_INTERVAL 的比例）。固定节拍本身就是机器特征。
PACE_JITTER = 0.5
# 这些状态码说明站方已在拦截本机：立刻停止对该站的剩余请求，不再加码。
BLOCK_STATUSES = (403, 429)
# 发真实生成请求时的回复上限。1 个 token 是探活特征；128 与常见客户端的短答一致。
PROBE_MAX_TOKENS = 128
PROBE_QUESTION_FILE = "probe_questions.json"
_PROBE_QUESTIONS: list[str] | None = None
_PROBE_QUESTIONS_USED: set[str] = set()


def _probe_question_paths() -> list[str]:
    import os
    import sys
    roots = []
    if getattr(sys, "frozen", False):
        roots.append(os.path.dirname(os.path.abspath(sys.executable)))
        bundle = getattr(sys, "_MEIPASS", None)
        if bundle:
            roots.append(bundle)
    roots.append(os.path.dirname(os.path.abspath(__file__)))
    return [os.path.join(root, PROBE_QUESTION_FILE) for root in dict.fromkeys(roots)]


def load_probe_questions() -> list[str]:
    """读内嵌题库（只取基础题：题面短、像日常提问）。读不到返回空表。"""
    global _PROBE_QUESTIONS
    if _PROBE_QUESTIONS is not None:
        return _PROBE_QUESTIONS
    questions: list[str] = []
    for path in _probe_question_paths():
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        items = data.get("items") if isinstance(data, dict) else None
        if not isinstance(items, list):
            continue
        basic = [str(i.get("question", "")).strip() for i in items
                 if isinstance(i, dict) and i.get("tier", "basic") == "basic"]
        questions = [q for q in dict.fromkeys(basic) if q]
        if questions:
            break
    _PROBE_QUESTIONS = questions
    return questions


def pick_probe_question() -> str:
    """随机取一道本进程内还没用过的题；全用过就重新开始。题库缺失返回空串。"""
    questions = load_probe_questions()
    if not questions:
        return ""
    unused = [q for q in questions if q not in _PROBE_QUESTIONS_USED]
    if not unused:
        _PROBE_QUESTIONS_USED.clear()
        unused = questions
    choice = random.choice(unused)
    _PROBE_QUESTIONS_USED.add(choice)
    return choice
# TLS 握手超时。与 PACE_TIMEOUT 分开：握手是纯 TCP+TLS，正常 1 秒内完成，
# 不需要给 10 秒。实测 api.zzzcoding.org 每次握手都要等满超时。
HANDSHAKE_TIMEOUT = 5.0


def retry_429_delay(failures: int, server_delay: float | None = None) -> float:
    """
    429 退避秒数。公式抄 codex_network.py:25-28：
    指数退避但不短于探活间隔、不超过 60 秒，且服务端 Retry-After 优先（取大）。
    """
    local = max(PACE_INTERVAL, min(PACE_MAX_429_WAIT, 2 ** min(max(failures, 0), 6)))
    return max(local, server_delay or 0.0)


def retry_after_seconds(value: str | None, *, max_delay: float | None = 3600.0) -> float | None:
    """Parse seconds or an HTTP date without accepting NaN/infinity."""
    if not value:
        return None
    try:
        n = float(value.strip())
    except (TypeError, ValueError):
        try:
            date = parsedate_to_datetime(value)
            if date.tzinfo is None:
                date = date.replace(tzinfo=timezone.utc)
            n = max(0.0, date.timestamp() - time.time())
        except (TypeError, ValueError, OverflowError):
            return None
    if n < 0 or not math.isfinite(n):
        return None
    return min(n, max_delay) if max_delay is not None else n


# ---------------------------------------------------------------------------
# 结果结构
# ---------------------------------------------------------------------------

@dataclass
class ProbeResult:
    """一个站一个段的探测结果。每个字段都标明来源，不猜。"""
    host: str
    section: str
    attempted: bool = False          # 真的发过请求吗
    skipped_reason: str = ""         # 没发的原因（禁探/未开启/缺密钥）
    reachable: bool | None = None    # None = 未判定
    http_status: int | None = None
    models: list[str] = field(default_factory=list)   # GET /v1/models 拿到的
    models_source: str = ""          # 模型清单的来源端点
    latency_ms: int | None = None
    needs_tls_hint: bool | None = None   # True = 裸 TLS 被拒但浏览器式握手通
    tls_note: str = ""
    requires_client_identity: bool | None = None  # True = 站方只认特定客户端
    identity_note: str = ""
    errors: list[str] = field(default_factory=list)
    origin: str = ""
    api_key: str = ""
    probed_at: str = ""              # 绝对时间，ISO 8601 本地时区
    # 本目标内确认属于站点级 WAF/限流的响应。普通凭据权限 403 只影响本段。
    # 不能用 http_status 代替：取清单成功后 http_status 是 200，之后身份检测被拦就看不出来了。
    blocked_status: int | None = None
    directory_403_reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "host": self.host, "section": self.section,
            "attempted": self.attempted, "skipped_reason": self.skipped_reason,
            "reachable": self.reachable, "http_status": self.http_status,
            "models": list(self.models), "models_source": self.models_source,
            "latency_ms": self.latency_ms,
            "needs_tls_hint": self.needs_tls_hint, "tls_note": self.tls_note,
            "requires_client_identity": self.requires_client_identity,
            "identity_note": self.identity_note,
            "errors": list(self.errors), "probed_at": self.probed_at,
            "blocked_status": self.blocked_status,
            "directory_403_reason": self.directory_403_reason,
        }


CATALOG_MIN_INTERVAL = 24 * 60 * 60
CATALOG_TRANSIENT_RETRY_INTERVAL = 5 * 60
_CATALOG_OPERATOR_HOLD = 1
_CATALOG_PENDING = 2
_CATALOG_ACCOUNT_RESTRICTIONS = {
    "account_banned", "account_deactivated", "account_disabled", "account_locked",
    "account_on_hold", "account_restricted", "account_suspended", "account_terminated",
}


def _catalog_probe_db():
    state_dir = Path(os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_DATA_HOME")
                     or Path.home() / ".local" / "share") / "cpa-injector"
    state_dir.mkdir(parents=True, exist_ok=True)
    return state_dir / "catalog-probe.sqlite3"


def _clear_catalog_probe(host, section=""):
    from contextlib import closing
    with closing(sqlite3.connect(_catalog_probe_db(), timeout=3)) as connection, connection:
        connection.execute("DELETE FROM probe_guard WHERE host = ?", (host,))
        if section:
            connection.execute("""CREATE TABLE IF NOT EXISTS probe_catalog_attempts (
                host TEXT NOT NULL, section TEXT NOT NULL, attempted_at REAL NOT NULL,
                available_after REAL NOT NULL DEFAULT 0,
                PRIMARY KEY (host, section)
            )""")
            connection.execute("DELETE FROM probe_catalog_attempts WHERE host = ? AND section = ?",
                               (host, section))


def _catalog_attempt_times(host):
    from contextlib import closing
    try:
        database = _catalog_probe_db()
        if not database.is_file():
            return {}
        with closing(sqlite3.connect(database, timeout=3)) as connection:
            return dict(connection.execute(
                "SELECT section, attempted_at FROM probe_catalog_attempts WHERE host = ?", (host,)
            ))
    except (OSError, sqlite3.Error):
        return {}  # The host guard tolerates an older database without attempt history.


def _claim_catalog_probe(host, section="", *, skip_interval=False):
    """Reserve one host request and enforce the daily interval per protocol section.

    skip_interval is only used for the remaining credential/type checks of an
    already-started add-only batch: the first request still obeys the normal
    cooldown and site hold rules, while the same run can verify the other new
    keys of that host without waiting a full day.
    """
    from contextlib import closing
    with closing(sqlite3.connect(_catalog_probe_db(), timeout=3)) as connection, connection:
        connection.execute("""CREATE TABLE IF NOT EXISTS probe_guard (
            host TEXT PRIMARY KEY, available_after REAL NOT NULL, operator_hold INTEGER NOT NULL
        )""")
        connection.execute("""CREATE TABLE IF NOT EXISTS probe_catalog_attempts (
            host TEXT NOT NULL, section TEXT NOT NULL, attempted_at REAL NOT NULL,
            available_after REAL NOT NULL DEFAULT 0,
            PRIMARY KEY (host, section)
        )""")
        connection.execute("BEGIN IMMEDIATE")
        now = time.time()
        attempt_columns = {row[1] for row in connection.execute(
            "PRAGMA table_info(probe_catalog_attempts)"
        )}
        if "available_after" not in attempt_columns:
            connection.execute(
                "ALTER TABLE probe_catalog_attempts ADD COLUMN available_after REAL NOT NULL DEFAULT 0"
            )
            connection.execute(
                "UPDATE probe_catalog_attempts SET available_after = attempted_at + ?",
                (CATALOG_MIN_INTERVAL,),
            )
        previous = connection.execute(
            "SELECT available_after, operator_hold FROM probe_guard WHERE host = ?", (host,)
        ).fetchone()
        if previous and previous[1] == 0 and previous[0] > now:
            latest_attempt = connection.execute(
                "SELECT MAX(attempted_at) FROM probe_catalog_attempts WHERE host = ?", (host,)
            ).fetchone()[0]
            legacy_cooldown_end = (latest_attempt + CATALOG_MIN_INTERVAL + max(60.0, PACE_TIMEOUT * 2)
                                   if latest_attempt is not None else None)
            if legacy_cooldown_end is not None and previous[0] <= legacy_cooldown_end:
                connection.execute(
                    "UPDATE probe_guard SET available_after = ? WHERE host = ? AND operator_hold = 0",
                    (now, host),
                )
                previous = (now, previous[1])
        if previous and previous[1] == _CATALOG_PENDING:
            return "站点上次目录检查未保存完成状态，等待人工核对。"
        if previous and previous[1]:
            return "站点返回过身份、访问或配额异常，等待人工核对。"
        if previous and previous[0] > now and not skip_interval:
            return "站点仍在目录检测冷却期，未发送请求。"
        if section and not skip_interval:
            attempted = connection.execute(
                "SELECT available_after FROM probe_catalog_attempts WHERE host = ? AND section = ?",
                (host, section),
            ).fetchone()
            if attempted and attempted[0] > now:
                return "该站点此类型仍在目录检测冷却期，未发送请求。"
        connection.execute(
            """INSERT INTO probe_guard VALUES (?, ?, ?)
               ON CONFLICT(host) DO UPDATE SET available_after = excluded.available_after,
                   operator_hold = excluded.operator_hold""",
            (host, now, _CATALOG_PENDING),
        )
        if section:
            connection.execute(
                """INSERT INTO probe_catalog_attempts (host, section, attempted_at, available_after)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(host, section) DO UPDATE SET attempted_at = excluded.attempted_at,
                       available_after = excluded.available_after""",
                (host, section, now, now + CATALOG_MIN_INTERVAL),
            )
    return None


def _finish_catalog_probe(host, code, headers, *, operator_hold=False, section="", skip_interval=False):
    from contextlib import closing
    retry = None
    if code in (429, 503):
        retry = retry_after_seconds((headers or {}).get("retry-after"), max_delay=None)
    if code == 429:
        site_delay = max(CATALOG_MIN_INTERVAL, retry or 0)
    elif code == 503 and retry is not None:
        site_delay = retry
    else:
        site_delay = 0
    if code is None or code == 404 or code is not None and code >= 500:
        section_delay = max(CATALOG_TRANSIENT_RETRY_INTERVAL, retry or 0)
    else:
        section_delay = CATALOG_MIN_INTERVAL
    with closing(sqlite3.connect(_catalog_probe_db(), timeout=3)) as connection, connection:
        updated = connection.execute(
            """UPDATE probe_guard
               SET available_after = max(available_after, ?), operator_hold = ?
               WHERE host = ? AND operator_hold = ?""",
            (time.time() + site_delay,
             _CATALOG_OPERATOR_HOLD if operator_hold else 0, host, _CATALOG_PENDING),
        )
        if updated.rowcount != 1:
            raise sqlite3.IntegrityError("Pending provider reservation missing")
        if section:
            updated_attempt = connection.execute(
                "UPDATE probe_catalog_attempts SET available_after = ? WHERE host = ? AND section = ?",
                (time.time() + section_delay, host, section),
            )
            if updated_attempt.rowcount != 1:
                raise sqlite3.IntegrityError("Pending provider section reservation missing")


# ---------------------------------------------------------------------------
# 低层请求
# ---------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Even same-origin redirects require another request; never follow them.
        return None


def _transport_proxy_url(proxy_url: str) -> str:
    if isinstance(proxy_url, str) and proxy_url.strip().lower() in ("direct", "none"):
        return ""
    return proxy_url


def _proxy_policy(proxy_url):
    if not proxy_url:
        return True
    try:
        from proxy_transport import parse_proxy_url
        route = parse_proxy_url(proxy_url)
        host = '[' + route.host + ']' if route.host and ':' in route.host else route.host
        return route.mode == 'direct' or probe_allowed(host)[0]
    except (ValueError, TypeError):
        return False


class _ExplicitHTTPProxyHandler(urllib.request.ProxyHandler):
    """An explicit route must not inherit environment proxy bypass rules."""

    def proxy_open(self, req, proxy, type):
        parsed = urllib.parse.urlsplit(proxy)
        if parsed.scheme.lower() != "http" or not parsed.hostname:
            raise ValueError("元数据检测仅支持明确的 HTTP 代理传输")
        if parsed.username is not None:
            user = urllib.parse.unquote(parsed.username)
            password = urllib.parse.unquote(parsed.password or "")
            token = base64.b64encode((user + ":" + password).encode("utf-8")).decode("ascii")
            req.add_header("Proxy-Authorization", "Basic " + token)
        req.set_proxy(parsed.netloc.rsplit("@", 1)[-1], "http")
        return None


def _opener(proxy_url: str = ""):
    proxy_url = _transport_proxy_url(proxy_url)
    handlers: list[Any] = [_NoRedirect()]
    if proxy_url:
        if urllib.parse.urlsplit(proxy_url).scheme.lower() in ('https', 'socks5', 'socks5h'):
            from proxy_probe_adapter import ProxyOpener
            return ProxyOpener(proxy_url)
        handlers.append(_ExplicitHTTPProxyHandler(
            {"http": proxy_url, "https": proxy_url}))
    else:
        handlers.append(urllib.request.ProxyHandler({}))   # 显式不走环境代理
    return urllib.request.build_opener(*handlers)


def summarize_error_body(body: bytes, code: int | None) -> str:
    """
    从错误响应正文里抽一句能直接给用户看的说明。

    为什么必须做：实测这些站的错误正文里藏着用户最需要的那句话，
    只报「HTTP 403」等于把关键信息丢掉（2026-10-14 全量探测）：
      ai.hybgzs.com 403: 「当前令牌本时段不可调用，可调用时段为：09:00~18:00」
                          —— 是时段限制，不是密钥错、不是参数错
      fate.xxxxa.art 523: Cloudflare「Error 523: Origin is unreachable」
                          —— 站方服务器挂了，与配置无关
      api.justwoker.icu 403: Cloudflare「Error 1010: browser_signature_banned」
                          —— 该站按浏览器签名拦，可能要 proxy-url
    这些结论决定了用户下一步该做什么，比状态码有用得多。
    """
    if not body:
        return ""
    text = body[:2048].decode("utf-8", errors="replace").strip()
    if not text:
        return ""
    # HTML 页面（人机验证页 / Cloudflare 错误页）：绝不要把标签倒出来 ——
    # 那对用户毫无用处。实测 ai.hybgzs.com 返回 <title>安全验证</title> 的页面，
    # fate.xxxxa.art 返回 Cloudflare 的 523 页面。只说清「这是 HTML 页面」，
    # 带上标题，用户就知道是站方拦了而不是自己配错了。
    low = text[:400].lower()
    if low.startswith("<!doctype") or low.startswith("<html") or "<html" in low:
        m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
        title = " ".join(m.group(1).split())[:80] if m else ""
        out = "返回的是 HTML 页面而非 API 响应"
        if title:
            out += f"（页面标题「{title}」）"
        return out
    # JSON 正文优先取语义字段，别把整坨 JSON 塞进日志
    try:
        data = json.loads(text)
    except ValueError:
        one = " ".join(text.split())
        return one[:160]
    if isinstance(data, dict):
        err = data.get("error")
        if isinstance(err, dict):
            msg = err.get("message") or err.get("type")
            if isinstance(msg, str) and msg.strip():
                return " ".join(msg.split())[:160]
        if isinstance(err, str) and err.strip():
            return " ".join(err.split())[:160]
        # Cloudflare 的错误页：标题 + 细节最有信息量
        title = data.get("title")
        detail = data.get("detail")
        if isinstance(title, str) and title.strip():
            out = title.strip()
            if isinstance(detail, str) and detail.strip():
                out += " — " + detail.strip()
            return " ".join(out.split())[:200]
        msg = data.get("message")
        if isinstance(msg, str) and msg.strip():
            return " ".join(msg.split())[:160]
    one = " ".join(text.split())
    return one[:160]


def _request(
    url: str,
    headers: dict[str, str],
    data: bytes | None = None,
    proxy_url: str = "",
    timeout: float = PACE_TIMEOUT,
    *,
    enabled: bool = False,
) -> tuple[int | None, bytes, dict[str, str], str, int]:
    """
    发一次请求。返回 (状态码, 响应体, 响应头, 错误说明, 耗时毫秒)。
    不抛异常 —— 探测的失败本身就是结果。

    错误说明里带上响应正文摘要（见 summarize_error_body），
    因为站方常把真正的原因写在正文里（时段限制、Cloudflare 错误码等）。
    """
    proxy_url = _transport_proxy_url(proxy_url)
    allowed, reason = _url_policy(url)
    if enabled is not True or not allowed:
        return None, b"", {}, reason or "该站未开启线上检测（默认关）", 0
    if not _proxy_policy(proxy_url):
        return None, b"", {}, "代理 URL 无效或在禁探名单内", 0
    # Custom headers may also carry credentials under provider-specific names.
    secrets = [str(v) for v in headers.values() if v]
    secrets += [v[7:] for v in list(secrets) if v.lower().startswith("bearer ")]
    if proxy_url:
        proxy = urllib.parse.urlsplit(proxy_url)
        secrets.extend(x for x in (proxy.username, proxy.password) if x)
        secrets.extend(urllib.parse.unquote(x) for x in (proxy.username, proxy.password) if x)
        if proxy.username is not None:
            raw = (urllib.parse.unquote(proxy.username) + ':' + urllib.parse.unquote(proxy.password or '')).encode('utf-8')
            secrets.append(base64.b64encode(raw).decode('ascii'))
    host = normalize_host(url)
    with _host_lock(host):
        cooldown = _HOST_COOLDOWN_UNTIL.get(host, 0.0) - time.monotonic()
        if cooldown > 0:
            return 429, b"", {"retry-after": str(cooldown)}, "HTTP 429: 该站仍在退避中，未发送请求", 0
        _wait_for_host(host)
        try:
            result = _request_once(url, headers, data, proxy_url, timeout, secrets, enabled=True)
            if result[0] == 429:
                server_delay = retry_after_seconds(result[2].get("retry-after"))
                if server_delay is None:
                    server_delay = PACE_429_NO_HINT_WAIT
                delay = retry_429_delay(1, server_delay)
                _HOST_COOLDOWN_UNTIL[host] = time.monotonic() + delay
            return result
        finally:
            _HOST_LAST_FINISHED[host] = time.monotonic()


def _request_once(url, headers, data, proxy_url, timeout, secrets, *, enabled=False):
    proxy_url = _transport_proxy_url(proxy_url)
    allowed, reason = _url_policy(url)
    if enabled is not True or not allowed:
        return None, b"", {}, reason or "线上检测未开启（默认关）", 0
    if not _proxy_policy(proxy_url):
        return None, b"", {}, "代理 URL 无效或在禁探名单内", 0
    t0 = time.monotonic()
    try:
        req = urllib.request.Request(url, data=data, headers=headers,
                                     method="POST" if data is not None else "GET")
        with _opener(proxy_url).open(req, timeout=timeout) as resp:
            body = resp.read(1024 * 256)
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            ms = int((time.monotonic() - t0) * 1000)
            return resp.status, body, hdrs, "", ms
    except urllib.error.HTTPError as exc:
        body = b""
        try:
            body = exc.read(1024 * 256)
        except Exception:  # noqa: BLE001
            pass
        finally:
            exc.close()
        hdrs = {k.lower(): v for k, v in (exc.headers or {}).items()}
        ms = int((time.monotonic() - t0) * 1000)
        hint = _redact(summarize_error_body(body, exc.code), secrets)
        err = f"HTTP {exc.code}" + (f": {hint}" if hint else "")
        return exc.code, body, hdrs, err, ms
    except urllib.error.URLError as exc:
        ms = int((time.monotonic() - t0) * 1000)
        return None, b"", {}, _redact(f"{type(exc.reason).__name__}: {exc.reason}", secrets), ms
    except http.client.HTTPException as exc:
        # 站方或中间设备回的不是合规的 HTTP（状态行是乱码、分块长度不对、响应头超长）。
        # 这一族异常既不是 OSError 也不是 ValueError，不接住就会一路穿出去让整次生成中止；
        # 它和连不上是同一类结果：这个站这次没探成。
        ms = int((time.monotonic() - t0) * 1000)
        return None, b"", {}, _redact(
            f"站方返回的不是合规的 HTTP 响应（{type(exc).__name__}: {exc}）", secrets), ms
    except (OSError, ValueError) as exc:
        ms = int((time.monotonic() - t0) * 1000)
        return None, b"", {}, _redact(f"{type(exc).__name__}: {exc}", secrets), ms


# ---------------------------------------------------------------------------
# TLS 握手对比（只用于「要不要建议配 proxy-url」的提示）
# ---------------------------------------------------------------------------

# 浏览器式密码套件顺序。不是真 JA3 伪装（纯 Python 做不到），
# 但能区分「站方拒绝非常规 TLS 配置」这一类失败。
_BROWSERISH_CIPHERS = (
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:"
    "AES256-GCM-SHA384:AES128-SHA:AES256-SHA"
)


def _handshake(host: str, port: int, browserish: bool,
               timeout: float = HANDSHAKE_TIMEOUT, *, enabled: bool = False) -> tuple[bool, str]:
    """做一次 TLS 握手。返回 (成功, 说明)。证书校验始终开启。"""
    allowed, reason = probe_allowed(host)
    if enabled is not True or not allowed:
        return False, reason or "TLS 检测未开启（默认关）"
    with _host_lock(host):
        if _HOST_COOLDOWN_UNTIL.get(normalize_host(host), 0.0) > time.monotonic():
            return False, "该站仍在退避中，未发送 TLS 握手"
        _wait_for_host(host)
        try:
            return _handshake_once(normalize_host(host), port, browserish, timeout, enabled=True)
        finally:
            _HOST_LAST_FINISHED[normalize_host(host)] = time.monotonic()


def _handshake_once(host, port, browserish, timeout, *, enabled=False):
    allowed, reason = probe_allowed(host)
    if enabled is not True or not allowed:
        return False, reason or "TLS 检测未开启（默认关）"
    try:
        ctx = ssl.create_default_context()
        if browserish:
            ctx.set_alpn_protocols(["h2", "http/1.1"])
            try:
                ctx.set_ciphers(_BROWSERISH_CIPHERS)
            except ssl.SSLError:
                pass
        else:
            ctx.set_alpn_protocols(["http/1.1"])
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                return True, f"{tls.version()} / {(tls.cipher() or ('?',))[0]}"
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"


def tls_fingerprint_hint(host: str, port: int = 443, *, enabled: bool = False) -> tuple[bool | None, str]:
    """
    判断该站是否可能在 TLS 层筛客户端。

    两次配置对比均只提供观察值。纯 Python 不能在这里复刻真实客户端
    的 TLS 指纹，因此不据此返回「需要伪装」的肯定结论，也不修改配置。
    """
    allowed, reason = probe_allowed(host)
    if enabled is not True or not allowed:
        return None, reason or "TLS 检测未开启（默认关）"
    ok_plain, note_plain = _handshake(host, port, False, enabled=True)
    ok_browser, note_browser = _handshake(host, port, True, enabled=True)
    if ok_plain and ok_browser:
        return None, f"两种 TLS 配置都通（{note_plain}）；此测试不能验证客户端指纹兼容性"
    if not ok_plain and ok_browser:
        return None, (f"标准 TLS 配置失败（{note_plain}），另一配置成功"
                      f"（{note_browser}）；不能据此认定客户端指纹要求，请核对真实客户端和代理线路")
    if ok_plain and not ok_browser:
        return None, f"标准 TLS 配置成功、另一配置失败（{note_browser}）；无法判断客户端指纹要求"
    return None, f"两种握手都失败（{note_plain} / {note_browser}）—— 网络不通，判不了"


# ---------------------------------------------------------------------------
# 模型清单探测
# ---------------------------------------------------------------------------

_MODELS_PATHS = ("/v1/models", "/models")
_GEMINI_MODELS_PATHS = ("/v1beta/models", "/v1/models", "/models")


def _endpoint_url(origin: str, endpoint: str) -> str:
    parsed = urllib.parse.urlsplit(origin)
    path = parsed.path.rstrip("/")
    path = re.sub(r"/v1beta$", "", path)
    path = re.sub(r"/v1(?:/(?:responses(?:/compact)?|messages|chat/completions))?$", "", path)
    return urllib.parse.urlunsplit(parsed._replace(path=path + endpoint, fragment=""))


def catalog_request_url(origin: str, section: str) -> str:
    """The directory endpoint used for this CPA section and configured base."""
    return _endpoint_url(origin, "/v1beta/models" if section == "gemini-api-key" else "/v1/models")


def _probe_auth_headers(origin: str, api_key: str, headers: dict[str, str] | None,
                        section: str = "") -> dict[str, str]:
    """Use the CPA API-key executor's authentication, unless explicitly supplied.

    CPA's Claude executor uses x-api-key only for the HTTPS first-party API
    with an API-key credential; third-party bases use Bearer. Gemini's native
    executor uses x-goog-api-key. No key-prefix or gateway-name inference is
    performed. An unspecified section keeps the OpenAI-compatible Bearer rule.
    This helper does not model OAuth credential ownership or refresh.
    """
    explicit = {str(name).lower(): value for name, value in (headers or {}).items()}
    result = {"accept": "application/json"}
    credential_names = {"authorization", "x-api-key", "x-goog-api-key"}
    if api_key and not credential_names.intersection(explicit):
        parsed = urllib.parse.urlsplit(origin)
        first_party_claude = (section == "claude-api-key" and parsed.scheme.lower() == "https"
                             and parsed.hostname == "api.anthropic.com" and parsed.port in (None, 443)
                             and parsed.username is None and parsed.password is None)
        if section == "gemini-api-key":
            result["x-goog-api-key"] = api_key
        elif first_party_claude:
            result["x-api-key"] = api_key
        else:
            result["authorization"] = f"Bearer {api_key}"
    result.update(explicit)
    return result


def _directory_403_reason(body: bytes) -> str:
    try:
        data = json.loads(body)
    except (ValueError, UnicodeError):
        return "unknown"
    if not isinstance(data, dict):
        return "unknown"
    error = data.get("error")
    fields = [data.get(k) for k in ("code", "type", "message", "detail")]
    if isinstance(error, dict):
        fields.extend(error.get(k) for k in ("code", "type", "message"))
    elif isinstance(error, str):
        fields.append(error)
    text = " ".join(v[:512].lower().replace("_", " ") for v in fields if isinstance(v, str))
    quota = re.search(r"insufficient (?:quota|balance|credits?)|quota (?:exceeded|exhausted)|余额不足|额度不足|配额不足", text)
    permission = re.search(r"insufficient permissions?|permission denied|model access denied|not authorized to access|无权访问|权限不足|无模型权限", text)
    if bool(quota) == bool(permission):
        return "unknown"
    return "quota" if quota else "permission"


def _site_wide_403(body: bytes, headers=None) -> bool:
    """Recognize explicit WAF/challenge responses without treating API-key 403s as host blocks."""
    response_headers = {str(key).lower(): str(value).lower() for key, value in (headers or {}).items()}
    if "challenge" in response_headers.get("cf-mitigated", ""):
        return True
    text = body.decode("utf-8", errors="replace").lower()
    if re.search(r"\bwaf\b|web application firewall|browser_signature_banned|error\s*10(?:10|20)\b|cf-chl-", text):
        return True
    cloudflare_context = "cloudflare" in text or "cloudflare" in response_headers.get("server", "")
    return cloudflare_context and bool(re.search(
        r"attention required|just a moment|challenge|blocked|access denied|ray id", text
    ))


def _site_wide_block(code, body=b"", headers=None) -> bool:
    if any(str(k).lower() == "cf-mitigated" and str(v).lower() == "challenge"
           for k, v in (headers or {}).items()):
        return True
    return code == 429 or code == 403 and _site_wide_403(body, headers)


def _catalog_payload_status(code, body):
    """Apply the same business status checks to protocol and generic catalogues."""
    payload = None
    if code == 200 or (code is not None and 400 <= code < 600):
        try:
            payload = json.loads(body)
        except (ValueError, UnicodeError):
            pass
    account_restricted = False
    provider_error = False
    if isinstance(payload, dict):
        error = payload.get("error")
        signals = [payload.get("code"), payload.get("type")]
        if isinstance(error, dict):
            signals.extend((error.get("code"), error.get("type")))
        else:
            signals.append(error)
        account_restricted = any(
            isinstance(signal, str) and signal.strip().lower() in _CATALOG_ACCOUNT_RESTRICTIONS
            for signal in signals
        )
        provider_error = account_restricted or error not in (None, "") or ("success" in payload and payload["success"] is not True)
    return payload, account_restricted, provider_error


def _complete_model_rows(payload):
    """Return model rows only when pagination evidence proves the directory is complete."""
    if isinstance(payload, list):
        return payload
    if not isinstance(payload, dict):
        return None
    envelopes = [payload]
    rows = [payload[key] for key in ("data", "models", "result") if isinstance(payload.get(key), list)]
    data = payload.get("data")
    if isinstance(data, dict) and isinstance(data.get("models"), list):
        envelopes.append(data)
        rows.append(data["models"])
    if any(obj.get("success", True) is not True or obj.get("error") not in (None, "")
           for obj in envelopes):
        return None
    if len(rows) != 1:
        return None
    items = rows[0]
    metadata = list(envelopes)
    # Only traverse paging containers, never provider fields inside a model row.
    for source in metadata:
        for key in ("pagination", "meta", "metadata", "page_info", "pageInfo", "links"):
            child = source.get(key)
            if isinstance(child, dict):
                if len(metadata) >= 32:
                    return None
                metadata.append(child)
    continuation_keys = ("next", "next_cursor", "nextCursor", "next_page", "nextPage",
                         "next_page_token", "nextPageToken", "next_url", "nextUrl",
                         "next_page_url", "nextPageUrl", "next_token", "nextToken",
                         "continuation_token", "continuationToken", "cursor")
    for source in metadata:
        for key in ("has_more", "hasMore", "hasNextPage", "has_next_page",
                    "hasPreviousPage", "has_previous_page"):
            if key in source and type(source[key]) is not bool:
                return None
            if source.get(key) is True:
                return None
        if any(source.get(key) not in (None, "", False, [], {}) for key in continuation_keys):
            return None
    current_keys = ("page", "current_page", "currentPage")
    page_count_keys = ("total_pages", "totalPages", "pages", "last_page", "lastPage",
                       "page_count", "pageCount")
    current_values = [source[key] for source in metadata for key in current_keys if key in source]
    page_count_values = [source[key] for source in metadata for key in page_count_keys if key in source]
    if current_values or page_count_values:
        if (len(current_values) != 1 or len(page_count_values) != 1
                or type(current_values[0]) is not int or type(page_count_values[0]) is not int
                or current_values[0] != 1 or page_count_values[0] != 1):
            return None
    total_keys = ("total", "total_count", "totalCount", "total_items", "totalItems")
    totals = [source[key] for source in metadata for key in total_keys if key in source]
    if any(type(total) is not int or total < 0 or total != len(items) for total in totals):
        return None
    return items


def probe_catalog_once(host, section, origin, api_key, headers=(), proxy_url="", enabled=False, log=None, force=False,
                       *, timeout=PACE_TIMEOUT, skip_interval=False):
    """User-selected read-only catalogue request with a durable provider budget."""
    normalized = normalize_host(origin)
    result = ProbeResult(host=normalized, section=section, origin=origin, api_key=api_key)
    result.probed_at = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    allowed, reason = _url_policy(origin)
    if enabled is not True or not api_key or not allowed or normalized != normalize_host(host):
        result.skipped_reason = reason or "未授权或凭据范围不一致。"
        return result
    if not _proxy_policy(_transport_proxy_url(proxy_url)):
        result.skipped_reason = "已配置代理不可用。"
        return result

    configured = {str(key).lower(): str(value).strip() for key, value in headers}
    auth = {key: configured[key] for key in ("authorization", "x-api-key", "x-goog-api-key") if key in configured}
    if len(auth) > 1 or any(
            value not in (api_key, f"Bearer {api_key}") if key == "authorization" else value != api_key
            for key, value in auth.items()):
        result.skipped_reason = "保存的授权请求头与所选凭据不一致。"
        return result
    if configured.get("anthropic-version"):
        auth["anthropic-version"] = configured["anthropic-version"]
    request_headers = _probe_auth_headers(origin, api_key, auth, section)
    # Some Codex sites sit behind Cloudflare and reject the generic
    # ``cpa-injector`` client.  Reuse the site's reviewed client identity when
    # the config provides it; this is the same identity the inference path uses.
    for name in ("user-agent", "originator", "version", "accept"):
        if configured.get(name):
            request_headers[name] = configured[name]
    request_headers.setdefault("user-agent", "cpa-injector")
    request_headers["accept-encoding"] = "identity"
    url = catalog_request_url(origin, section)

    try:
        if force:
            _clear_catalog_probe(normalized, section)
        result.skipped_reason = _claim_catalog_probe(normalized, section, skip_interval=skip_interval) or ""
    except (OSError, sqlite3.Error):
        result.skipped_reason = "目录检测冷却状态无法读取或保存，本次未发送。"
    if result.skipped_reason:
        if log:
            log(f"[检测] {result.host}/{section}: {result.skipped_reason}")
        return result

    result.attempted = True
    code, body, response_headers, _error, elapsed = _request(
        url, request_headers, None, proxy_url, timeout, enabled=True,
    )
    primary_code = code
    payload, account_restricted, provider_error = _catalog_payload_status(code, body)
    hold = account_restricted or _site_wide_block(code, body, response_headers)
    # The reservation covers both reads. A challenge or site-wide hold is final.
    if not hold and code in (400, 401, 403, 404, 405):
        fallback_url = _endpoint_url(origin, "/v1/models")
        if fallback_url != url:
            fallback_headers = dict(request_headers)
            fallback_headers.pop("x-goog-api-key", None)
            fallback_headers["authorization"] = f"Bearer {api_key}"
            code, body, response_headers, _error, elapsed = _request(
                fallback_url, fallback_headers, None, proxy_url, timeout, enabled=True,
            )
            url = fallback_url
            payload, account_restricted, provider_error = _catalog_payload_status(code, body)
            hold = account_restricted or _site_wide_block(code, body, response_headers)
    result.latency_ms = elapsed
    result.http_status = code
    if code == 403:
        result.directory_403_reason = _directory_403_reason(body) or "unknown"
    if hold:
        result.blocked_status = code
    try:
        _finish_catalog_probe(normalized, code, response_headers, operator_hold=hold, section=section,
                              skip_interval=skip_interval)
    except (OSError, sqlite3.Error):
        result.errors.append("服务端状态未能写入，站点保持待人工核对。")

    if code == 200 and not provider_error and not hold:
        rows = _complete_model_rows(payload)
        if rows is not None:
            names = []
            for row in rows:
                found = _extract_model_ids([row])
                if len(found) != 1 or len(found[0]) > 256 or not found[0].isprintable() or any(
                        char.isspace() for char in found[0]):
                    break
                names.append(found[0])
            else:
                result.models = list(dict.fromkeys(names))
                result.models_source = url
                result.reachable = True
                if log and primary_code != code:
                    log(f"[检测] {result.host}/{section}: 主目录端点 HTTP {primary_code}，改用通用 /v1/models 取得 {len(result.models)} 个模型")
    if not result.models_source:
        if account_restricted:
            result.errors.append(f"HTTP {code}：上游报告账号受限，等待人工核对。")
        elif hold:
            result.errors.append(f"HTTP {code}：等待人工核对身份、访问权限或配额。")
        else:
            result.errors.append(f"HTTP {code}：未验证目录清单。" if code is not None else "目录连接未完成。")
        result.reachable = False if code is not None else None
    if log:
        summary = f"取得 {len(result.models)} 个模型" if result.models_source else result.errors[-1]
        log(f"[检测] {result.host}/{section}: {summary}")
    return result


def probe_models(
    origin: str,
    api_key: str,
    headers: dict[str, str] | None = None,
    proxy_url: str = "",
    timeout: float = PACE_TIMEOUT,
    *,
    enabled: bool = False,
    section: str = "",
    forbidden_evidence: list[str] | None = None,
    blocked_evidence: list[bool] | None = None,
) -> tuple[list[str], int | None, str, str]:
    """
    拿站方真实提供的模型清单。返回 (模型名列表, 状态码, 命中端点, 错误说明)。

    走 GET /v1/models。是否计费、接受哪种认证头由服务商决定。
    以该条线路保存的请求头为准；没有指定时提供常见 API Key 头。
    """
    allowed, reason = _url_policy(origin)
    if enabled is not True or not allowed:
        return [], None, "", reason or "该站未开启线上检测（默认关）"
    hdr = _probe_auth_headers(origin, api_key, headers, section)
    # urllib reads raw bytes. Request plain JSON for this directory lookup,
    # even when the configured inference client advertises zstd or Brotli.
    hdr["accept-encoding"] = "identity"

    last_err = ""
    last_code: int | None = None
    empty_source = ""
    paths = _GEMINI_MODELS_PATHS if section == "gemini-api-key" else _MODELS_PATHS
    for index, path in enumerate(paths):
        if index:
            time.sleep(PACE_INTERVAL)
        url = _endpoint_url(origin, path)
        code, body, response_headers, err, _ms = _request(url, hdr, None, proxy_url, timeout, enabled=True)
        last_code, last_err = code, err
        if code == 403:
            if forbidden_evidence is not None:
                forbidden_evidence.append(_directory_403_reason(body))
            if blocked_evidence is not None:
                blocked_evidence.append(_site_wide_403(body, response_headers))
        # 认证/授权类失败换路径也不会变好，直接返回，省一次请求（防封）
        if code in (401, 403, 429) or (code is not None and 300 <= code < 400):
            return [], code, "", err or f"HTTP {code}"
        # 连接/握手阶段就失败（code is None）：换路径同样连不上，立即返回。
        # 实测 api.zzzcoding.org 因此在两条路径上各白等 10 秒超时 ——
        # 它 TCP/TLS 层就不通，路径写成什么都不可能成功。
        # 只有「站方回了 HTTP 但路径不对(404)」或「200 但形状不认识」才值得换路径。
        if code is None:
            return [], None, "", err or "连接失败"
        if code not in (200, 404, 405):
            return [], code, "", err or f"HTTP {code}"
        if code != 200 or not body:
            continue
        try:
            data = json.loads(body.decode("utf-8", errors="replace"))
        except ValueError as exc:
            last_err = f"响应不是 JSON: {exc}"
            continue
        ids = _extract_model_ids(data)
        if ids:
            return ids, code, url, ""
        # 200 但空列表：站方不走这个端点暴露清单（实测 api.123nhh.com 与
        # api.justwoker.icu 都返回 {"data":[],"object":"list","success":true}）。
        # 这与「形状不认识」是两回事，分开报，用户才知道该换个办法。
        if _is_empty_model_list(data):
            empty_source = url
        else:
            last_err = "响应里没有可识别的模型 id"
    return ([], 200, empty_source, "") if empty_source else ([], last_code, "", last_err)


def _is_empty_model_list(data: Any) -> bool:
    """响应是不是「合法的空清单」形态（而不是形状不认识）。"""
    if isinstance(data, dict):
        for key in ("data", "models", "result"):
            v = data.get(key)
            if isinstance(v, list):
                return len(v) == 0
    if isinstance(data, list):
        return len(data) == 0
    return False


def _extract_model_ids(data: Any) -> list[str]:
    """从 /v1/models 的各种响应形态里抽模型 id。认 OpenAI 与 Anthropic 两种。"""
    out: list[str] = []
    seen: set[str] = set()

    def take(v: Any) -> None:
        if isinstance(v, str) and v and v not in seen:
            seen.add(v)
            out.append(v)

    if isinstance(data, dict):
        for key in ("data", "models", "result"):
            arr = data.get(key)
            if isinstance(arr, list):
                for item in arr:
                    if isinstance(item, dict):
                        take(item.get("id") or item.get("name")
                             or item.get("model"))
                    elif isinstance(item, str):
                        take(item)
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                take(item.get("id") or item.get("name") or item.get("model"))
            elif isinstance(item, str):
                take(item)
    return out


# ---------------------------------------------------------------------------
# 客户端身份探测（anyrouter 类「站方只认特定客户端」）
# ---------------------------------------------------------------------------

def claude_client_metadata(session_id: str | None = None) -> dict[str, str]:
    """
    造 CPA 原生客户端检测器认的 metadata.user_id。

    形状要求来自 CLIProxyAPI 的 isValidUserID
    （internal/runtime/executor/helps/cloak_utils.go:41-57）：
      device_id    : 64 位小写十六进制
      account_uuid : 空串或合法 UUID
      session_id   : 合法 UUID
    keepalive 项目用的同一形状（codex_claude.py:19-22），文档说这是
    「针对部分 Claude 中转线路拒绝普通会话格式的问题」（使用说明.md:311）。

    注意：这是**请求体**字段，config.yaml 的 headers: 改不了它。
    CPA 在判定调用方非原生客户端时会自己合成（generateFakeUserID），
    本函数只用于探测该站是否确实要求这个字段。
    """
    sid = session_id or str(uuid.uuid4())
    return {"user_id": json.dumps(
        {"device_id": uuid.uuid4().hex + uuid.uuid4().hex,
         "account_uuid": "", "session_id": sid},
        separators=(",", ":"))}


CLAUDE_AGENT_CONTEXT = (
    "You are a Claude agent, built on Anthropic's Claude Agent SDK."
)


def probe_client_identity(
    origin: str,
    api_key: str,
    model: str,
    claude_headers: Iterable[tuple[str, str]],
    proxy_url: str = "",
    timeout: float = PACE_TIMEOUT,
    *,
    enabled: bool = False,
    observed: list[int] | None = None,
    site_wide_blocks: list[bool] | None = None,
) -> tuple[bool | None, str, int | None]:
    """
    测该站是否「只认特定客户端」。返回 (需要客户端身份, 说明, 状态码)。

    observed：传一个列表进来，两次请求各自拿到的状态码会依次记进去。
    返回值里只有一个状态码（A 成功时是 A 的），B 被 403 / 429 就看不出来；
    调用方要靠这份完整记录判断「该站是不是已经在拦本机」。

    两次最小请求（各 1 token），只差请求体里的客户端外壳：
      A. 朴素体：只有 model / max_tokens / messages
      B. 客户端体：加 system 的 Agent SDK 身份块 + metadata.user_id

    A 失败而 B 成功 -> True，该站校验客户端身份。
    两者都成功      -> False。
    两者都失败      -> None（别把网络问题误报成身份问题）。

    为什么这么测：CPA 的识别器要求四个强信号同时成立
    （claude_client_detection.go:157）：x-app:cli + 合法 claude-cli UA +
    anthropic-beta 含 claude-code-20250219 + 请求体 metadata.user_id 合法。
    前三个是 header、本工具已经在写；第四个是**请求体**，只有 CPA 自己能合成。
    这个测试仅比较两种请求体，不能证明真实 CLI、TLS 或完整会话兼容性。
    """
    allowed, reason = _url_policy(origin)
    if enabled is not True or not allowed:
        return None, reason or "客户端身份检测未开启（默认关）", None
    url = _endpoint_url(origin, "/v1/messages")
    parsed = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    if not any(k == "beta" for k, _ in query):
        query.append(("beta", "true"))
    url = urllib.parse.urlunsplit(parsed._replace(query=urllib.parse.urlencode(query)))
    hdr = _probe_auth_headers(origin, api_key, dict(claude_headers), "claude-api-key")
    hdr.setdefault("content-type", "application/json")

    # 提问取自内嵌题库，回复上限给足。过去两次都发 "hi" 且只要 1 个 token ——
    # 这是典型的探活特征，容易被站方风控当作机器探测。题库读不到就不发请求，
    # 宁可不测也不退回极简探针。两次请求用同一道题，对比才公平。
    question = pick_probe_question()
    if not question:
        return None, "检测提问库 probe_questions.json 读不到，为避免发出探活特征请求，本次不做身份检测", None

    plain = {"model": model, "max_tokens": PROBE_MAX_TOKENS,
             "messages": [{"role": "user", "content": question}]}
    shaped = {"model": model, "max_tokens": PROBE_MAX_TOKENS,
              "messages": [{"role": "user", "content": question}],
              "system": [{"type": "text", "text": CLAUDE_AGENT_CONTEXT}],
              "metadata": claude_client_metadata()}

    code_a, body_a, headers_a, err_a, _ma = _request(
        url, hdr, json.dumps(plain).encode(), proxy_url, timeout, enabled=True)
    if observed is not None and code_a is not None:
        observed.append(code_a)
        if site_wide_blocks is not None:
            site_wide_blocks.append(_site_wide_block(code_a, body_a, headers_a))
    if code_a is None or code_a in (401, 429) or _site_wide_block(code_a, body_a, headers_a) or (
            code_a is not None and (300 <= code_a < 400 or code_a >= 500)):
        return None, _redact(f"朴素请求未能安全完成（{err_a or code_a}）；停止后续生成请求", (api_key,)), code_a
    time.sleep(PACE_INTERVAL * (1.0 + random.uniform(0.0, PACE_JITTER)))
    code_b, body_b, headers_b, err_b, _mb = _request(
        url, hdr, json.dumps(shaped).encode(), proxy_url, timeout, enabled=True)
    if observed is not None and code_b is not None:
        observed.append(code_b)
        if site_wide_blocks is not None:
            site_wide_blocks.append(_site_wide_block(code_b, body_b, headers_b))

    ok_a = code_a is not None and 200 <= code_a < 300
    ok_b = code_b is not None and 200 <= code_b < 300

    if ok_a and ok_b:
        return False, "当前配置下两种请求体均成功；尚未验证真实 CLI、TLS 或完整会话兼容性", code_a
    if not ok_a and ok_b:
        snippet = _redact(summarize_error_body(body_a, code_a), (api_key,))
        return True, (f"朴素请求失败（{_redact(err_a, (api_key,)) or code_a}: {snippet}），"
                      "带 Agent SDK 身份块与 metadata.user_id 的请求成功 —— "
                       "请求体格式可能影响兼容性；这不能证明真实 Claude Code CLI、TLS 或完整会话兼容"), code_b
    if ok_a and not ok_b:
        return False, (f"朴素请求成功、客户端外壳请求失败（{err_b or code_b}）—— "
                       "与客户端身份无关，可能是该站不接受 system 数组或 metadata"), code_a
    return None, (f"两种请求都失败（A: {err_a or code_a} / B: {err_b or code_b}）"
                  " —— 判不了是身份问题还是密钥/额度/网络问题"), code_a


# ---------------------------------------------------------------------------
# 对外主入口
# ---------------------------------------------------------------------------

def probe_site(
    host: str,
    section: str,
    origin: str,
    api_key: str,
    enabled: bool = False,
    headers: Iterable[tuple[str, str]] = (),
    proxy_url: str = "",
    timeout: float = PACE_TIMEOUT,
    want_tls_hint: bool = False,
    want_identity: bool = False,
    identity_model: str = "",
    log=None,
    models_from: ProbeResult | None = None,
) -> ProbeResult:
    """
    探一个站的一个段。**enabled 为 False 就什么都不做**（默认路径）。

    禁探名单优先于 enabled：PROBE_DENY 里的站无论开关怎么设都拒绝。

    want_identity 默认关：它要发两次真实生成请求（各 1 token），
    比拉模型清单更"重"，只在用户明确要查「客户端识别」问题时打开。

    models_from：同一条线路（段、站、地址、密钥都相同）本轮已经得到的结果。给了就沿用
    它的模型清单和 TLS 观察值，不再请求 —— 身份检测是单独排的一轮目标，不沿用的话
    每把 Key 的模型清单会被原样再问一遍，白白多出三分之一的请求。
    """
    proxy_url = _transport_proxy_url(proxy_url)
    res = ProbeResult(host=normalize_host(host) or host, section=section,
                      origin=origin, api_key=api_key)
    res.probed_at = time.strftime("%Y-%m-%dT%H:%M:%S%z")

    allowed, reason = probe_allowed(res.host)
    if not allowed:
        res.skipped_reason = reason
        if log:
            log(f"[检测] {res.host}: 跳过 —— {reason}")
        return res
    if enabled is not True:
        res.skipped_reason = "该站未开启线上检测（默认关）"
        return res
    valid_origin, origin_reason = _url_policy(origin)
    if not valid_origin or normalize_host(origin) != res.host:
        res.skipped_reason = origin_reason or "探测主机与实际上游 URL 不一致"
        return res
    if not api_key:
        res.skipped_reason = "该站没有可用密钥，无法检测"
        return res

    res.attempted = True
    if log:
        log(f"[检测] {res.host}/{section}: 开始")

    # 1. 模型清单
    if models_from is not None:
        models = list(models_from.models)
        res.models = list(models)
        res.models_source = models_from.models_source
        res.reachable = models_from.reachable
        res.http_status = models_from.http_status
        res.errors.extend(models_from.errors)
        res.needs_tls_hint = models_from.needs_tls_hint
        res.tls_note = models_from.tls_note
        res.blocked_status = models_from.blocked_status
        if log:
            log(f"[检测] {res.host}/{section}: 沿用本轮已取到的模型清单（{len(models)} 个），不重复请求")
    else:
        forbidden = []
        site_blocks = []
        models, code, src, err = probe_models(
            origin, api_key, dict((k.lower(), v) for k, v in headers),
            proxy_url, timeout, enabled=True, section=section, forbidden_evidence=forbidden,
            blocked_evidence=site_blocks)
        res.http_status = code
        if code == 403:
            res.directory_403_reason = forbidden[0] if forbidden else "unknown"
        if code == 429 or code == 403 and site_blocks and site_blocks[0]:
            res.blocked_status = code
        if models or (code == 200 and src and not err):
            res.models = models
            res.models_source = src
            res.reachable = True
            if log:
                log(f"[检测] {res.host}/{section}: 取到 {len(models)} 个模型（{src}）")
        else:
            if err:
                res.errors.append(f"模型清单: {err}")
            res.reachable = False if code is not None else None
            if log:
                log(f"[检测] {res.host}/{section}: 未取到模型清单（{err or code}）")

    # 2. TLS 指纹提示 —— 只在**连 HTTP 响应都没拿到**时才查。
    #    拿到 403/404/500 说明 TLS 层明明是通的，再握手两次纯属浪费
    #    （实测 ai.hybgzs.com 的 403 就会白跑两次握手）。
    #    http_status 为 None = 连接或握手阶段就失败了，那才可能是指纹问题。
    if models_from is None and want_tls_hint is True and not models and res.http_status is None:
        time.sleep(PACE_INTERVAL)
        port = 443
        m = re.search(r":(\d+)$", (origin.split("://", 1)[-1].split("/")[0]))
        if m:
            port = int(m.group(1))
        if proxy_url or urllib.parse.urlsplit(origin).scheme.lower() != "https":
            hint, note = None, "已配置代理或非 HTTPS 上游，跳过与实际线路不一致的直连 TLS 检测"
        else:
            hint, note = tls_fingerprint_hint(res.host, port, enabled=True)
        res.needs_tls_hint = hint
        res.tls_note = note
        if log:
            if hint:
                # True：查出了指纹筛选，有可操作的建议
                log(f"[检测] {res.host}: {note}")
            elif hint is None:
                # None：TLS 层也没通。必须打出来 —— 原先 `if hint and log`
                # 把这条吞了（None 是假值），用户只看到「未取到模型清单」，
                # 不知道工具查过 TLS、也分不清是网络问题还是指纹筛选。
                log(f"[检测] {res.host}: TLS 层同样不通 —— {note}")
            # False（两种握手都通）不打：那是常态，打了只是刷屏

    # 3. 客户端身份 —— 仅 claude 段、且显式要求时
    if want_identity is True and section == "claude-api-key":
        identity_model = identity_model or next((m for m in models if classify_model(m) == "claude"), "")
    if want_identity is True and section == "claude-api-key" and identity_model:
        if res.blocked_status is not None or res.http_status in (401, 403, 429):
            # 认证、权限或配额失败后，同一凭据没有必要继续发送生成型身份请求。
            # 其中 429 和明确的站点级 403 还会阻止该站剩余目标；普通权限 403 不跨账号扩散。
            status = res.blocked_status if res.blocked_status is not None else res.http_status
            res.identity_note = (f"取清单时已返回 HTTP {status}，"
                                 "为避免重复请求，未发身份检测请求")
            if log:
                log(f"[检测] {res.host}/身份: 跳过 —— {res.identity_note}")
            return res
        time.sleep(PACE_INTERVAL)
        seen: list[int] = []
        site_wide_blocks: list[bool] = []
        need, note, icode = probe_client_identity(
            origin, api_key, identity_model, headers, proxy_url, timeout, enabled=True,
            observed=seen, site_wide_blocks=site_wide_blocks)
        res.requires_client_identity = need
        res.identity_note = note
        if res.http_status is None:
            res.http_status = icode
        # 身份检测的 403 表明该站对请求形态作出拒绝；完成必要的 A/B 对照后，
        # 不再对同站其它 Key 发送生成型请求。目录阶段的账号权限 403 仍按账号隔离。
        hit = next((code for code in seen if code in (403, 429)), None)
        if hit is not None:
            res.blocked_status = int(hit)
        if log:
            log(f"[检测] {res.host}/身份: {note}")

    return res


def probe_many(
    targets: list[dict[str, Any]],
    log=None,
    progress=None,
    concurrency: int = PACE_CONCURRENCY,
) -> list[ProbeResult]:
    """
    探测多个目标。**跨站并发、站内串行**。

    防封约束没有放松：每个站内部仍然一次只发一个请求、仍然守 PACE_INTERVAL
    秒间隔。并发的只是不同站之间 —— 每个站看到的请求频率与串行时一模一样。

    为什么要改：原实现全串行，14 个目标 × (2 秒间隔 + 最长 30 秒超时)
    = 40 秒到 8.5 分钟。用户实测界面「未响应」好几分钟、运行记录全空白。

    targets 每项: {host, section, origin, api_key, enabled, headers,
                   proxy_url, want_identity, identity_model}
    progress: 可选回调 progress(done, total, host, ok) —— 每站探完调一次。
              图形界面用它画进度条；命令行不传就什么都不做。
    """
    out: list[ProbeResult] = []
    total = len(targets)
    if total == 0:
        return out

    # 429 与明确的站点级 WAF 403 会阻止同站剩余请求；普通目录权限 403 按账号隔离。
    # 身份检测出现 403 后，probe_site 会在完成必要对照后把该站标为停止。调用方持有站内锁，
    # 所以这里读写 blocked 不会与同站其它请求交错。
    blocked: dict[str, int] = {}
    # 同一条线路本轮第一次得到的结果。之后同线路的目标（身份检测那一轮）沿用它的
    # 模型清单，不再请求。同样只在持有该站站内锁时读写。
    fetched: dict[tuple, ProbeResult] = {}

    def _route_key(t: dict[str, Any]) -> tuple | None:
        try:
            headers = tuple(sorted((str(k).lower(), str(v)) for k, v in t.get("headers", ())))
        except (TypeError, ValueError):
            return None         # 请求头不是成对的：不认作同一条线路，照常各自请求
        return (normalize_host(t.get("host", "")), str(t.get("section", "")),
                str(t.get("origin", "")), str(t.get("api_key", "")),
                str(t.get("proxy_url", "")), headers)

    def _one(t: dict[str, Any]) -> ProbeResult:
        host_key = normalize_host(t.get("host", ""))
        if host_key in blocked:
            skipped = ProbeResult(host=str(t.get("host", "")), section=str(t.get("section", "")))
            skipped.errors.append(
                f"已停止：该站此前返回 HTTP {blocked[host_key]}，为避免加重拦截不再请求")
            if log:
                log(f"[检测] {skipped.host}/{skipped.section}: 跳过 —— 该站已返回 "
                    f"HTTP {blocked[host_key]}，停止对它的剩余请求")
            return skipped
        result = _probe_one(t)
        # 任何一步被拦都算：取清单被拦（没拿到模型且状态码命中），或者清单拿到了、
        # 之后的身份检测被拦（只体现在 blocked_status 上）。
        status = getattr(result, "blocked_status", None)
        if status is None and not result.models and result.http_status == 429:
            status = result.http_status
        if status in BLOCK_STATUSES:
            blocked[host_key] = int(status)
        return result

    def _probe_one(t: dict[str, Any]) -> ProbeResult:
        if t.get("catalog_only") is True:
            return probe_catalog_once(
                t.get("host", ""), t.get("section", ""), t.get("origin", ""), t.get("api_key", ""),
                t.get("headers", ()), t.get("proxy_url", ""), enabled=t.get("enabled") is True, log=log,
                force=t.get("force") is True, skip_interval=t.get("skip_interval") is True,
            )
        route = _route_key(t)
        earlier = fetched.get(route) if route is not None else None
        extra = {"models_from": earlier} if earlier is not None else {}
        result = probe_site(
            host=t.get("host", ""), section=t.get("section", ""),
            origin=t.get("origin", ""), api_key=t.get("api_key", ""),
            enabled=t.get("enabled") is True,
            headers=t.get("headers", ()),
            proxy_url=t.get("proxy_url", ""),
            timeout=float(t.get("timeout", PACE_TIMEOUT)),
            want_tls_hint=t.get("want_tls_hint") is True,
            want_identity=bool(t.get("want_identity", False)),
            identity_model=t.get("identity_model", ""),
            log=log,
            **extra,
        )
        if route is not None and earlier is None and getattr(result, "attempted", False):
            fetched[route] = result
        return result

    def _guarded(t: dict[str, Any]) -> ProbeResult:
        """拿着该站的站内锁跑一个目标；出什么异常都折成这个目标的失败结果。"""
        try:
            with _host_lock(t.get("host", "")):
                return _one(t)
        except Exception as exc:  # noqa: BLE001
            # 探测本身不该抛 —— 单站异常不能拖垮整轮，更不能让整次生成中止。
            # 串行与并发两条路径共用这一层：只有一个目标时走的就是串行路径。
            r = ProbeResult(host=str(t.get("host", "")),
                            section=str(t.get("section", "")))
            r.attempted = True
            secrets = [t.get("api_key", "")]
            try:
                secrets += [v for _k, v in t.get("headers", ())]
            except (TypeError, ValueError):
                pass
            r.errors.append(_redact(f"{type(exc).__name__}: {exc}", secrets))
            return r

    groups: dict[str | int, list[tuple[int, dict[str, Any]]]] = {}
    for i, target in enumerate(targets):
        key = normalize_host(target.get("host", "")) if target.get("catalog_only") is True else i
        groups.setdefault(key, []).append((i, target))
    for key, group in groups.items():
        if isinstance(key, str) and len({target.get("section") for _, target in group}) > 1:
            previous = _catalog_attempt_times(key)
            group.sort(key=lambda item: previous.get(item[1].get("section"), 0))

    n = min(8, max(1, int(concurrency)))

    # 跨站并发。结果要按 targets 原序返回（下游按序展示），
    # 所以用下标回填而不是 append。
    results: list[ProbeResult | None] = [None] * total
    done = 0
    lock = threading.Lock()

    def _task(i: int, t: dict[str, Any]) -> None:
        nonlocal done
        r = _guarded(t)
        results[i] = r
        with lock:
            done += 1
            if progress:
                progress(done, total, r.host, bool(r.models))

    def _run_group(group: list[tuple[int, dict[str, Any]]]) -> None:
        for i, target in group:
            # 单并发：保持原样（含站间 2 秒间隔），供 --probe-concurrency 1 使用
            if n == 1 and done:
                time.sleep(PACE_INTERVAL)
            _task(i, target)

    if n == 1 or total == 1:
        for group in groups.values():
            _run_group(group)
    else:
        with ThreadPoolExecutor(max_workers=n) as ex:
            futs = [ex.submit(_run_group, group) for group in groups.values()]
            for f in futs:
                f.result()          # _guarded 已兜住异常，这里只是等它结束

    return [r for r in results if r is not None]


def classify_model(model_id: str) -> str | None:
    """
    按**型号名**判断它属于哪个类型。返回 codex / claude / gemini / kimi / grok，
    认不出返回 None。

    为什么必须按名字分类、不能按「探测时用的段」分类：实测 anyrouter.top 的
    GET /v1/models 一个端点返回全部类型混在一起（2026-10-14：13 个 claude +
    1 个 gemini + 3 个 gpt）。若把这 17 个都算成 codex 段的可达集，
    codex 的 sol/luna/terra 三条产品线会因「一个都不在集合里」而全部触发
    「整线不可达」回落，把站方根本没有的 gpt-6.1-sol / gpt-5.6-* 照样写进去，
    正是要避免的 503。

    站方自造型号按前缀归类并保留：
      gpt-6-astra-cc-format     -> 走 claude 的 messages 端点，但名字是 gpt-*
      claude-fable-5-1-reversed -> claude
    `-cc-format` 后缀是 claude 类型的约定（实测 gpt-6-astra 打 messages 端点
    返回 404），所以它判为 claude，不是 codex。
    """
    m = (model_id or "").strip().lower()
    if not m:
        return None
    # Gemini's native /v1beta/models returns resource names as
    # "models/<model>". Strip that resource prefix before family checks so
    # "models/gemini-4-neon-high" is not misclassified as generic openai.
    if (m.startswith("models/gemini-") and m.count("/") == 1
            and len(m) > len("models/gemini-")):
        m = m[len("models/"):]
    if m.endswith("-cc-format"):
        return "claude"
    if m.startswith("claude-"):
        return "claude"
    if m.startswith("gpt-") or m.startswith("codex-"):
        return "codex"
    if m.startswith("gemini-"):
        return "gemini"
    if m.startswith("kimi-"):
        return "kimi"
    if m.startswith("grok-"):
        return "grok"
    # 非 Claude/Codex/Gemini 的模型按用户规则归入 OpenAI 兼容池：
    # DeepSeek、Kimi、Grok、Meta、Mistral 等都可走 openai 段。
    return "openai"


def reachable_by_kind(
    results: Iterable[ProbeResult],
    section_to_kind: dict[str, str] | None = None,
) -> dict[str, set[str]]:
    """
    把探测结果汇成 {类型: 可达模型名集合}，直接喂给
    cpa_account_injector.select_models_with_reachability()。

    分类按**型号名**（classify_model），不按探测时用的段 —— 见那里的说明。

    只收真探过且拿到清单的；跳过的站不贡献任何约束
    —— 这很关键：没探的站不能被当成「不可达」而砍掉它的模型。

    section_to_kind 参数保留以兼容旧调用，实际不再使用。
    """
    out: dict[str, set[str]] = {}
    for r in results:
        if not r.attempted or not r.models:
            continue
        for name in r.models:
            kind = classify_model(name)
            if kind:
                out.setdefault(kind, set()).add(name)
    return out


def reachable_by_host(
    results: Iterable[ProbeResult],
) -> dict[str, dict[str, set[str]]]:
    """
    按站汇总：{主机: {类型: 可达模型集}}。

    为什么要按站而不只按类型：各中转站提供的模型差别很大（实测 anyrouter.top
    只有 17 个，而目录里 claude 一类就有几十个）。A 站探到的清单只能约束
    A 站，拿去约束 B 站会把 B 站本来能用的模型砍掉。

    models_for() 本来就是按站算的，这个结构正好对得上。
    """
    # 同一站现在会探测每一把 key。站点可用模型取“所有成功 key 的交集”；
    # 只有一把 key 成功时退化为该 key 的清单。这样不会把某个 key 不支持
    # 的模型写给全站，也不会因为一把 key 失败就清空整站。
    out: dict[str, dict[str, set[str]]] = {}
    for r in results:
        if not r.attempted or not r.models:
            continue
        per = out.setdefault(r.host, {})
        by_kind: dict[str, set[str]] = {}
        for name in r.models:
            kind = classify_model(name)
            if kind:
                by_kind.setdefault(kind, set()).add(name)
        for kind, names in by_kind.items():
            if kind not in per:
                per[kind] = set(names)
            else:
                per[kind] &= names
    return out
