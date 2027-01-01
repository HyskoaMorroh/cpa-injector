#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""网站核对过的模型清单（site_model_inventory.json）的读、查、刷新。

这份清单记的是「人打开站点的模型页（或登录后的定价页）看到的型号」。它和站点声明
（custom_models.yaml）分工不同：声明写的是自定义型号和例外，清单写的是站方公布的范围。
生成器只在某个站的模型被重新计算时用它，取用顺序是：

    本次检测成功的结果  >  标了 complete: true 的网站清单  >  站点声明  >  公开目录两段式

文件里没有任何密钥。结构::

    {
      "example.com": {
        "site": {                                  # 可选：站点分类文档用
          "category": "A",                         # A 公开网页可看 / B 靠检测 / C 需登录 / D 暂时无法核对
          "page": "https://example.com/pricing",   # 人工核对时打开的网址
          "note": "……",
          "public_listing": {                       # 可选：站方公布，未关联协议或账号
            "source": "https://example.com/pricing",
            "fetched_at": "2026-11-26T18:20:00+08:00",
            "models": ["gpt-x"]
          }
        },
        "codex-api-key": {
          "source": "https://example.com/pricing（登录后）",
          "fetched_at": "2026-11-26T18:20:00+08:00",
          "complete": true,                        # 只有 true 才生效
          "models": ["gpt-x", "gpt-x-pro"],
          "refresh": {                             # 可选：--refresh-site-inventory 用的读取配方
            "url": "https://example.com/models",   # 只读公开网页，不带密钥
            "pattern": "data-model=\\"([^\\"]+)\\"", # 正则，第一个括号里是型号名
            "exclude": ["gpt-x-preview"],          # 页面上列了、但不该写进配置的型号
            "user-agent": "……"                     # 可选
          }
        }
      }
    }

站点名、网址、读取规则都写在这份数据文件里；本模块里没有任何站点名或型号名。
"""

from __future__ import annotations

import hashlib
import http.client
from copy import deepcopy
import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.parse
import urllib.request
from functools import lru_cache
from contextvars import ContextVar
from contextlib import contextmanager
from pathlib import Path
import sys
from datetime import datetime
from typing import Any, Callable

DEFAULT_NAME = "site_model_inventory.json"
SITE_KEY = "site"
REFRESH_KEY = "refresh"
CATEGORIES = ("A", "B", "C", "D")
DEFAULT_USER_AGENT = "Mozilla/5.0 (compatible; cpa-injector site-inventory)"
MAX_PAGE_BYTES = 4 * 1024 * 1024
FETCH_TIMEOUT = 20
_MODEL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+\-]{0,119}$")


class InventoryError(Exception):
    """清单文件读不了、或者内容不是约定的结构。"""


def normalize_host(value: Any) -> str:
    """清单里的站点键：小写主机名（可带端口），不带协议和路径。"""
    text = str(value or "").strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    return text.split("/", 1)[0].split("?", 1)[0].strip()


@lru_cache(maxsize=4)
def _probe_hosts(path, stamp):
    with path.open(encoding="utf-8-sig") as stream:
        recipes = json.load(stream)
    return frozenset(normalize_host(h) for h, row in recipes.items()
                     if isinstance(row, dict) and row.get("model_source") == "probe_only")


_run_origins = ContextVar("inventory_origins", default={})
_checks = ContextVar("site_settings_checks", default=None)


@contextmanager
def detection_scope():
    if _checks.get() is not None:
        yield
        return
    token = _checks.set({})
    try:
        yield
    finally:
        _checks.reset(token)


def site_origin(value):
    """Extract only the HTTP(S) origin from a configured endpoint."""
    if not isinstance(value, str) or not value.strip():
        return ""
    value = value.strip()
    if any(ord(c) <= 32 or c == "\\" for c in value):
        return ""
    try:
        parts = urllib.parse.urlsplit(value if "://" in value else "https://" + value)
        if (parts.scheme not in ("http", "https") or not parts.hostname or parts.username is not None
                or parts.password is not None or parts.query or parts.fragment):
            return ""
        # Origin canonicalization is a local parse-only operation. Do not load
        # the optional online probe module here because offline launcher runs
        # must remain independent of probe.py and its network policy state.
        host = normalize_host(parts.hostname)
        if not host or parts.netloc.endswith(":") or parts.port == 0:
            return ""
        authority = f"[{host}]" if ":" in host else host
        if parts.port not in (None, 443 if parts.scheme == "https" else 80):
            authority += f":{parts.port}"
        return f"{parts.scheme}://{authority}"
    except (ValueError, UnicodeError):
        return ""


def linuxdo_screenshot_only(recipe):
    return (isinstance(recipe, dict) and recipe.get("linuxdo_screenshot_only") is True
            and recipe.get("platform_type") == "linuxdo"
            and recipe.get("login_method") == "linuxdo"
            and (recipe.get("model_source") == "operator_listing"
                 or recipe.get("allow_operator_listing") is True))


def declared_probe_only(host, sites_path=None, *, for_website_login=False):
    """Return the configured probe preference without blocking an eligible web login."""
    if not host:
        return False
    paths = [Path(__file__).with_name("browser_sites.json")]
    if getattr(sys, "frozen", False):
        paths.append(Path(sys.executable).with_name("browser_sites.json"))
    if sites_path:
        paths.append(Path(sites_path))
    for path in dict.fromkeys(paths):
        if not path.is_file():
            continue
        with path.open(encoding="utf-8-sig") as stream:
            recipes = json.load(stream)
        row = recipes.get(normalize_host(host)) if isinstance(recipes, dict) else None
        if for_website_login and linuxdo_screenshot_only(row):
            return True
        if (isinstance(row, dict)
                and str(row.get("availability_status") or "").strip().casefold() == "temporarily_unavailable"):
            return True
        if (isinstance(row, dict) and row.get("model_source") == "probe_only"
                and row.get("platform_type") == "sub2api"):
            return True
        if (for_website_login and isinstance(row, dict)
                and str(row.get("page") or "").strip()):
            # model_source controls generation preference.  A configured page
            # remains eligible for the authenticated catalogue pass.
            return False
        if isinstance(row, dict) and row.get("model_source") == "probe_only":
            return True
    return False


def probe_only(host, sites_path=None, *, allow_network=False, deny_hosts=(), for_website_login=False):
    if declared_probe_only(host, sites_path, for_website_login=for_website_login):
        return True
    origin = site_origin(host)
    if not origin:
        return False
    if "://" not in host:
        origins = _run_origins.get().get(normalize_host(origin), ())
        if len(origins) > 1:
            return False
        if origins:
            origin = next(iter(origins))
    # Offline callers may still reuse a result already recorded in the current
    # detection scope.  They must never import probe.py merely to classify a
    # host, because that module owns the optional online transport and can have
    # import-time policy or environment side effects.
    checks = _checks.get()
    if checks is not None and origin in checks:
        return checks[origin]
    if not allow_network:
        return False
    from sub2api_detection import detect_sub2api
    from probe import probe_allowed
    if not probe_allowed(origin, deny_hosts)[0]:
        return False
    if checks is not None and origin in checks:
        return checks[origin]
    result = detect_sub2api(origin, enabled=True, allow_network=allow_network, deny_hosts=deny_hosts)
    if checks is not None and (result or allow_network):
        checks[origin] = result
    return result


def origin_index(urls):
    by_host = {}
    for url in urls:
        origin = site_origin(url)
        if origin:
            by_host.setdefault(normalize_host(origin), set()).add(origin)
    return by_host


def collection_origin(value, configured, recipe=None):
    """Resolve an explicit origin, or a unique configured origin for a host-only selector."""
    origin = site_origin(value)
    if not origin or "://" in value:
        return origin
    host = normalize_host(origin)
    choices = configured.get(host)
    if choices:
        return next(iter(choices)) if len(choices) == 1 else ""
    recipe = recipe or {}
    page = site_origin(recipe.get("page"))
    return page if page and model_page_host_allowed(host, page, recipe) else origin


def model_page_host_allowed(host, page_url, recipe=None):
    """Check the model page against its upstream host or an explicit site alias."""
    expected_host = normalize_host(host)
    page_host = normalize_host(site_origin(page_url))
    if not expected_host or not page_host:
        return False
    if expected_host == page_host:
        return True
    configured_hosts = (recipe or {}).get("model_page_hosts", ())
    if isinstance(configured_hosts, str):
        configured_hosts = (configured_hosts,)
    return page_host in {normalize_host(item) for item in configured_hosts if normalize_host(item)}


def _windows_system_proxy_json(origin, path, *, timeout):
    if sys.platform != "win32":
        return None
    shell = shutil.which("pwsh") or shutil.which("powershell")
    if not shell:
        return None
    uri = origin.rstrip("/") + path
    script = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$result = @{ http_status = 0; content_type = ''; payload = $null }
$handler = $null
$client = $null
$request = $null
$response = $null
try {
    $handler = New-Object System.Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect = $false
    $handler.UseProxy = $true
    $handler.Proxy = [System.Net.WebRequest]::DefaultWebProxy
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds([double]$env:CPA_SITE_CLASSIFIER_TIMEOUT)
    $request = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Get, $env:CPA_SITE_CLASSIFIER_URI)
    [void]$request.Headers.Accept.ParseAdd('application/json')
    $response = $client.SendAsync($request, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
    $result.http_status = [int]$response.StatusCode
    if ($null -ne $response.Content.Headers.ContentType) {
        $result.content_type = [string]$response.Content.Headers.ContentType.MediaType
    }
    $content_length = $response.Content.Headers.ContentLength
    $body_size_ok = $null -eq $content_length -or $content_length -le 1048576
    if (($result.http_status -eq 200) -and ($result.content_type -eq 'application/json') -and $body_size_ok) {
        try {
            $body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            if ($body.Length -le 1048576) {
                $result.payload = ConvertFrom-Json -InputObject $body -AsHashtable -Depth 32
            }
        } catch {}
    }
} catch {
    $result.error_type = $_.Exception.GetType().Name
    $inner = $_.Exception
    while ($null -ne $inner.InnerException) { $inner = $inner.InnerException }
    $result.inner_error_type = $inner.GetType().Name
} finally {
    if ($null -ne $response) { $response.Dispose() }
    if ($null -ne $request) { $request.Dispose() }
    if ($null -ne $client) { $client.Dispose() }
    if ($null -ne $handler) { $handler.Dispose() }
}
$result | ConvertTo-Json -Compress -Depth 40
"""
    environment = dict(os.environ)
    environment["CPA_SITE_CLASSIFIER_URI"] = uri
    environment["CPA_SITE_CLASSIFIER_TIMEOUT"] = str(max(1, int(timeout)))
    try:
        completed = subprocess.run(
            [shell, "-NoProfile", "-NonInteractive", "-Command", script],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=max(5, int(timeout) + 5), check=False, env=environment,
        )
        lines = [line.strip() for line in completed.stdout.decode("utf-8-sig", errors="replace").splitlines()
                 if line.strip().startswith("{")]
        if not lines:
            return {"error_type": "powershell_empty_result"}
        result = json.loads(lines[-1])
        return result if isinstance(result, dict) else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {"error_type": "powershell_transport_error"}


def _donehub_status_matches(payload):
    data = payload.get("data") if isinstance(payload, dict) else None
    fields = ("version", "system_name", "github_oauth", "linuxDo_oauth", "turnstile_check")
    return (isinstance(payload, dict) and payload.get("success") is True
            and isinstance(payload.get("message"), str) and isinstance(data, dict)
            and isinstance(data.get("version"), str) and bool(data.get("version"))
            and isinstance(data.get("system_name"), str)
            and all(type(data.get(field)) is bool for field in fields[2:]))


def inspect_donehub_catalog(origin, *, enabled=False, allow_network=False, deny_hosts=(), timeout=5.0):
    """Read the anonymous public model directory from DoneHub's available_model endpoint."""
    from probe import probe_allowed
    from browser_inventory import STRUCTURED_MODEL_ID

    normalized = __import__("sub2api_detection")._origin(origin)
    source = normalized + "/api/available_model" if normalized else ""
    if enabled is not True or allow_network is not True:
        return {"status": "not_checked", "complete": False, "source": source,
                "reason": "disabled" if enabled is not True else "network_not_allowed", "models": []}
    if not normalized or type(timeout) not in (int, float) or not 0 < timeout <= 60:
        return {"status": "not_checked", "complete": False, "source": source,
                "reason": "invalid_request", "models": []}
    if not probe_allowed(normalized, deny_hosts)[0]:
        return {"status": "not_checked", "complete": False, "source": source,
                "reason": "probe_denied", "models": []}

    address = urllib.parse.urlsplit(normalized)
    connection_type = http.client.HTTPSConnection if address.scheme == "https" else http.client.HTTPConnection
    result = {}
    connection = connection_type(address.hostname, address.port, timeout=timeout)
    try:
        connection.request("GET", "/api/available_model", headers={"Accept": "application/json"})
        response = connection.getresponse()
        status = response.status
        content_type = response.getheader("Content-Type", "").split(";")[0].strip().lower()
        payload = None
        if status == 200 and content_type == "application/json":
            body = response.read(1024 * 1024 + 1)
            if len(body) <= 1024 * 1024:
                try:
                    payload = json.loads(body)
                except (ValueError, UnicodeError, RecursionError):
                    pass
        result = {"http_status": status, "content_type": content_type, "payload": payload}
    except (OSError, ValueError, UnicodeError, http.client.HTTPException, RecursionError):
        result = {"http_status": None, "content_type": "", "payload": None}
    finally:
        connection.close()

    if (result.get("http_status") != 200 or result.get("payload") is None) and sys.platform == "win32":
        fallback = _windows_system_proxy_json(normalized, "/api/available_model", timeout=timeout)
        if fallback is not None:
            fallback["transport"] = "windows_system_proxy"
            result = fallback
    status = result.get("http_status")
    payload = result.get("payload")
    data = payload.get("data") if isinstance(payload, dict) else None
    valid_envelope = (isinstance(payload, dict) and payload.get("success") is True
                      and isinstance(payload.get("message"), str) and isinstance(data, dict))
    valid_rows = (valid_envelope and all(
        isinstance(name, str) and STRUCTURED_MODEL_ID.fullmatch(name)
        and isinstance(row, dict) and isinstance(row.get("groups"), list)
        and all(isinstance(group, str) for group in row["groups"])
        and isinstance(row.get("owned_by"), str)
        and (row.get("price") is None or isinstance(row.get("price"), dict))
        for name, row in data.items()))
    if status == 404:
        state, reason = "not_detected", "route_not_found"
    elif not valid_rows:
        state = "unavailable" if status != 200 else "unrecognized"
        reason = "http_error" if status != 200 else "signature_mismatch"
    else:
        state, reason = "complete", "donehub_available_model_signature"
    return {"status": state, "complete": state == "complete", "reason": reason,
            "source": source, "http_status": status, "model_count": len(data) if valid_rows else 0,
            "models": list(data.keys()) if valid_rows else [], "transport": result.get("transport", "direct")}


def record_donehub_catalog(path, host, observation):
    """Keep the latest DoneHub catalogue attempt and the latest complete public catalogue."""
    normalized_host = normalize_host(host)
    source = str(observation.get("source") or "").strip()
    stamp = _receipt_time(observation)
    models = observation.get("models")
    source_path = urllib.parse.urlsplit(source).path.rstrip("/")
    if not normalized_host or stamp is None or normalize_host(site_origin(source)) != normalized_host:
        raise InventoryError("DoneHub目录回执缺少有效站点来源或采集时间。")
    complete = (observation.get("complete") is True and stamp is not None
                and source_path == "/api/available_model" and observation.get("status") == "complete"
                and isinstance(models, list) and all(isinstance(name, str) and name.strip() for name in models))
    attempt = {
        "source": source,
        "fetched_at": observation.get("fetched_at"),
        "status": str(observation.get("status") or "unavailable"),
        "complete": bool(complete),
        "reason": str(observation.get("reason") or "unknown"),
        "http_status": observation.get("http_status"),
        "transport": str(observation.get("transport") or "unknown"),
        "model_count": len(models) if complete else 0,
        "models": list(dict.fromkeys(models)) if complete else [],
    }
    with edit_inventory(path) as entries:
        meta = entries.setdefault(normalized_host, {}).setdefault(SITE_KEY, {})
        meta["donehub_catalog_attempt"] = attempt
        if complete:
            meta["donehub_catalog"] = attempt.copy()


def _inspect_donehub_status(origin, *, timeout, deny_hosts=()):
    from probe import probe_allowed

    if not probe_allowed(origin, deny_hosts)[0]:
        return {"detected": False, "status": "not_checked", "reason": "probe_denied"}
    address = urllib.parse.urlsplit(origin)
    connection_type = http.client.HTTPSConnection if address.scheme == "https" else http.client.HTTPConnection
    connection = connection_type(address.hostname, address.port, timeout=timeout)
    try:
        connection.request("GET", "/api/status", headers={"Accept": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            state = "not_detected" if response.status == 404 else "unavailable"
            reason = "route_not_found" if response.status == 404 else "http_error"
            return {"detected": False, "status": state, "reason": reason,
                    "http_status": response.status}
        content_type = response.getheader("Content-Type", "").split(";")[0].strip().lower()
        if content_type != "application/json":
            return {"detected": False, "status": "unrecognized", "reason": "unexpected_content_type",
                    "http_status": response.status}
        body = response.read(1024 * 1024 + 1)
        if len(body) > 1024 * 1024:
            return {"detected": False, "status": "unrecognized", "reason": "response_too_large",
                    "http_status": response.status}
        try:
            payload = json.loads(body)
        except (ValueError, UnicodeError, RecursionError):
            return {"detected": False, "status": "unrecognized", "reason": "invalid_json",
                    "http_status": response.status}
        signature = _donehub_status_matches(payload)
        return {"detected": bool(signature), "status": "confirmed" if signature else "unrecognized",
                "reason": "donehub_status_signature" if signature else "signature_mismatch",
                "http_status": response.status}
    except (OSError, ValueError, UnicodeError, http.client.HTTPException, RecursionError):
        return {"detected": False, "status": "unavailable", "reason": "transport_error", "http_status": None}
    finally:
        connection.close()


def classify_site_platform(origin, recipe=None, *, explicit_platform="", enabled=False,
                           allow_network=False, deny_hosts=(), cache_dir=None, timeout=5.0):
    """Classify site family and retain whether its fingerprint was actually verified."""
    from sub2api_detection import inspect_sub2api, _origin, public_settings_matches

    normalized = _origin(origin)
    if enabled is not True:
        return {"group": "other", "platform": "unverified", "status": "not_checked",
                "reason": "disabled", "origin": normalized or ""}
    if not normalized:
        return {"group": "other", "platform": "unverified", "status": "not_checked",
                "reason": "invalid_origin", "origin": ""}
    if type(timeout) not in (int, float) or not 0 < timeout <= 60:
        return {"group": "other", "platform": "unverified", "status": "not_checked",
                "reason": "invalid_timeout", "origin": normalized}

    from probe import probe_allowed
    if not probe_allowed(normalized, deny_hosts)[0]:
        return {"group": "other", "platform": "unverified", "status": "not_checked",
                "reason": "probe_denied", "origin": normalized}
    configured_platform = str(explicit_platform or "").strip().casefold()
    if configured_platform == "linuxdo" or (isinstance(recipe, dict) and recipe.get("platform_type") == "linuxdo"):
        return {"group": "linuxdo", "platform": "linuxdo", "status": "configured",
                "reason": "platform_type_configuration", "origin": normalized}
    sub2api = inspect_sub2api(normalized, enabled=True, allow_network=allow_network,
                              deny_hosts=deny_hosts, cache_dir=cache_dir, timeout=timeout)
    sub2api_transport = "direct"
    if (sub2api.get("status") in ("unavailable", "unrecognized") and allow_network is True
            and sys.platform == "win32"):
        fallback = _windows_system_proxy_json(normalized, "/api/v1/settings/public", timeout=timeout)
        if isinstance(fallback, dict):
            proxy_status = fallback.get("http_status")
            proxy_payload = fallback.get("payload")
            if (proxy_status == 200 and "application/json" in str(fallback.get("content_type") or "").lower()
                    and public_settings_matches(proxy_payload)):
                from sub2api_detection import remember_confirmed_sub2api
                remember_confirmed_sub2api(normalized, cache_dir=cache_dir, deny_hosts=deny_hosts)
                sub2api.update(detected=True, status="confirmed", http_status=200,
                               reason="public_settings_signature", origin=normalized,
                               source=normalized + "/api/v1/settings/public")
                sub2api_transport = "windows_system_proxy"
            elif proxy_status == 404:
                sub2api.update(detected=False, status="not_detected", http_status=404,
                               reason="route_not_found", origin=normalized,
                               source=normalized + "/api/v1/settings/public")
                sub2api_transport = "windows_system_proxy"
            elif proxy_status:
                sub2api.update(detected=False, status="unavailable" if proxy_status != 200 else "unrecognized",
                               http_status=proxy_status, reason="system_proxy_http_error" if proxy_status != 200
                               else "system_proxy_unrecognized_response", origin=normalized,
                               source=normalized + "/api/v1/settings/public")
                sub2api_transport = "windows_system_proxy"
    if sub2api.get("detected") is True:
        return {"group": "sub2api", "platform": "sub2api", "status": "confirmed",
                "reason": sub2api.get("reason"), "source": sub2api.get("source"),
                "http_status": sub2api.get("http_status"), "transport": sub2api_transport,
                "origin": normalized}

    donehub = ({"detected": False, "status": "not_checked", "reason": "network_not_allowed"}
               if allow_network is not True else _inspect_donehub_status(
                   normalized, timeout=timeout, deny_hosts=deny_hosts))
    donehub_transport = "direct"
    if (donehub.get("status") in ("unavailable", "unrecognized") and allow_network is True
            and sys.platform == "win32"):
        fallback = _windows_system_proxy_json(normalized, "/api/status", timeout=timeout)
        if isinstance(fallback, dict):
            proxy_status = fallback.get("http_status")
            proxy_payload = fallback.get("payload")
            signature = (proxy_status == 200
                         and "application/json" in str(fallback.get("content_type") or "").lower()
                         and _donehub_status_matches(proxy_payload))
            if signature:
                donehub.update(detected=True, status="confirmed", http_status=200,
                               reason="donehub_status_signature", source=normalized + "/api/status")
                donehub_transport = "windows_system_proxy"
            elif proxy_status == 404:
                donehub.update(detected=False, status="not_detected", http_status=404,
                               reason="route_not_found", source=normalized + "/api/status")
                donehub_transport = "windows_system_proxy"
            elif proxy_status:
                donehub.update(detected=False, status="unavailable" if proxy_status != 200 else "unrecognized",
                               http_status=proxy_status, reason="system_proxy_http_error" if proxy_status != 200
                               else "system_proxy_unrecognized_response", source=normalized + "/api/status")
                donehub_transport = "windows_system_proxy"
    donehub_catalog = None
    if donehub.get("detected") is not True and allow_network is True:
        donehub_catalog = inspect_donehub_catalog(
            normalized, enabled=True, allow_network=True, deny_hosts=deny_hosts, timeout=timeout,
        )
        if donehub_catalog.get("complete") is True:
            donehub.update(detected=True, status="confirmed", http_status=donehub_catalog.get("http_status"),
                           reason="donehub_available_model_signature", source=donehub_catalog.get("source"))
            donehub_transport = donehub_catalog.get("transport", "direct")
    if donehub.get("detected") is True:
        result = {"group": "other", "platform": "donehub", "status": "confirmed",
                  "reason": donehub.get("reason"), "source": donehub.get("source") or normalized + "/api/status",
                  "http_status": donehub.get("http_status"), "transport": donehub_transport, "origin": normalized}
        if donehub_catalog is not None:
            result["website_catalog"] = donehub_catalog
        return result

    recipe = recipe if isinstance(recipe, dict) else {}
    login_method = str(recipe.get("login_method") or "").strip().casefold()
    if configured_platform in {"sub2api", "linuxdo", "donehub", "other"}:
        group = "sub2api" if configured_platform == "sub2api" else "linuxdo" if configured_platform == "linuxdo" else "other"
        platform = "donehub" if configured_platform == "donehub" else configured_platform
        blocked = sub2api.get("status") == "unavailable" or donehub.get("status") == "unavailable"
        failing = donehub if donehub.get("status") == "unavailable" else sub2api
        transport = donehub_transport if failing is donehub else sub2api_transport
        result = {"group": group, "platform": platform,
                  "status": "configured_unverified" if blocked else "configured",
                  "reason": "public_fingerprint_blocked" if blocked else "platform_type_configuration",
                  "source": failing.get("source") or (normalized + "/api/status" if failing is donehub
                                                         else normalized + "/api/v1/settings/public"),
                  "http_status": failing.get("http_status"), "transport": transport, "origin": normalized}
        if platform == "donehub" and donehub_catalog is not None:
            result["website_catalog"] = donehub_catalog
        return result
    if login_method == "linuxdo":
        return {"group": "linuxdo", "platform": "linuxdo", "status": "configured",
                "reason": "login_method_configuration", "origin": normalized}

    unavailable = sub2api.get("status") == "unavailable" or donehub.get("status") == "unavailable"
    if unavailable:
        failing = donehub if donehub.get("status") == "unavailable" else sub2api
        transport = donehub_transport if failing is donehub else sub2api_transport
        return {"group": "other", "platform": "unverified", "status": "verification_blocked",
                "reason": failing.get("reason"), "source": failing.get("source")
                or (normalized + "/api/status" if failing is donehub else normalized + "/api/v1/settings/public"),
                "http_status": failing.get("http_status"), "transport": transport, "origin": normalized}
    return {"group": "other", "platform": "unidentified", "status": "no_known_fingerprint",
            "reason": "no_sub2api_or_donehub_signature", "origin": normalized}


def credential_model_binding(base_url: str, api_key: str, section: str = "") -> str:
    identity = (section + '\0' if section else '') + base_url + '\0' + api_key
    return hashlib.sha256(identity.encode('utf8')).hexdigest()


def record_directory_failures(path, observations):
    """Merge classified model-directory failures without replacing operator decisions."""
    if not observations:
        return
    with edit_inventory(path) as data:
        _merge_directory_failures(data, observations)


def _merge_directory_failures(data, observations):
    for host, binding, section_name, timestamp, reason in observations:
        observation = {"section": section_name, "fetched_at": timestamp, "http_status": 403,
                       "reason": reason, "operator_confirmed": False}
        if reason not in ("quota", "permission", "unknown") or not checked_on(observation):
            raise InventoryError("无效的 403 目录回执")
        failures = data.setdefault(host, {}).setdefault("site", {}).setdefault("credential_failures", {})
        previous = failures.get(binding, {})
        confirmed = previous.get("operator_confirmed") is True
        latest = previous.get("last_observed", previous)
        if latest.get("fetched_at") and datetime.fromisoformat(latest["fetched_at"]).timestamp() > datetime.fromisoformat(timestamp).timestamp():
            continue
        entry = dict(previous, last_observed=observation) if confirmed else observation
        if entry != previous:
            failures[binding] = entry


def credential_models(inventory, host, base_url, keys, *, record_name="credential_model_lists", section_name=None,
                      require_endpoint_rows=False, record_filter=None):
    """Return the ordered union of complete model directories for selected credentials."""
    only_probe = probe_only(base_url or host)
    if only_probe and record_name != "credential_model_lists":
        return None
    # Inventory records are keyed by the configured site name. Older and
    # operator-created inventories commonly store a hostname without its
    # non-default port, while the credential binding itself deliberately
    # includes the complete base URL. Check both authority forms so a
    # credential bound to https://host:8443/v1 can be found under host without
    # weakening the exact URL + key binding.
    lookup_hosts = []
    for value in (host, base_url):
        normalized = normalize_host(value)
        if normalized and normalized not in lookup_hosts:
            lookup_hosts.append(normalized)
        origin = site_origin(value)
        if origin:
            parts = urllib.parse.urlsplit(origin)
            hostname = (parts.hostname or "").rstrip(".").lower()
            if hostname:
                bare_host = f"[{hostname}]" if ":" in hostname else hostname
                if bare_host not in lookup_hosts:
                    lookup_hosts.append(bare_host)
    records_by_host = []
    for site_host in lookup_hosts:
        meta = inventory.get(site_host, {}).get(SITE_KEY, {})
        records = meta.get(record_name, {})
        if records:
            records_by_host.append(records)
    if not keys or not records_by_host:
        return None
    found = False
    combined = []
    seen = set()
    for key in keys:
        binding = credential_model_binding(base_url, key, section_name or "")
        legacy_binding = credential_model_binding(base_url, key) if section_name else None
        for records in records_by_host:
            record = records.get(binding)
            if record is None and legacy_binding:
                legacy = records.get(legacy_binding)
                if legacy is not None and (
                        (record_name == "browser_model_lists"
                         and legacy.get("section") in (None, "", section_name))
                        or (record_name != "browser_model_lists"
                            and legacy.get("section") == section_name)):
                    record = legacy
            if (record is None or record.get("complete") is not True or not checked_on(record)
                    or (record.get("section") and record["section"] != section_name)
                    or (record_filter is not None and not record_filter(record))):
                continue
            if only_probe and record.get("source") != base_url.rstrip("/") + "/models":
                continue
            names = record["models"]
            if require_endpoint_rows and "endpoint_rows" not in record:
                continue
            if section_name and record_name == "browser_model_lists" and "endpoint_rows" in record:
                from browser_inventory import filter_models
                names = filter_models(names, section_name, record["endpoint_rows"])
            found = True
            for name in names:
                if name not in seen:
                    seen.add(name)
                    combined.append(name)
    return combined if found else None
def _valid_endpoint_rows(record):
    if "endpoint_rows" not in record:
        return True
    rows = record["endpoint_rows"]
    return isinstance(rows, list) and all(
        isinstance(row, dict) and isinstance(row.get("name"), str) and row["name"].strip()
        and isinstance(row.get("endpoint_types"), list)
        and all(isinstance(protocol, str) and protocol.strip() for protocol in row["endpoint_types"])
        and (row.get("available") is None or isinstance(row["available"], bool)) for row in rows)


def observed_endpoint_rows(record: dict[str, Any]) -> list[dict[str, Any]] | None:
    """Return endpoint rows proven to come from the same capture as the names."""
    stamp = record.get("endpoint_rows_fetched_at")
    if (record.get("endpoint_rows_inherited") is True or not stamp
            or stamp != record.get("fetched_at") or not checked_on(record)
            or not _valid_endpoint_rows(record)):
        return None
    return record.get("endpoint_rows")


def load(
    path: str,
    *,
    site_recipes: dict[str, dict[str, Any]] | None = None,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """读清单。返回 (清单, 问题说明)。

    文件不存在：({}, [])。不是合法 JSON、或顶层不是「站点: {...}」：抛 InventoryError ——
    这种情况不能当成「没有清单」悄悄继续，否则被清单收窄的旧型号会不声不响地回到配置里。
    个别站点或段写得不对：跳过那一处，并在问题说明里点名。
    """
    if site_recipes is None:
        recipes_path = Path(path).with_name("browser_sites.json")
        try:
            with open(recipes_path, "r", encoding="utf-8-sig") as handle:
                site_recipes = json.load(handle)
        except (OSError, ValueError, TypeError):
            site_recipes = {}
    if not isinstance(site_recipes, dict):
        site_recipes = {}
    normalized_recipes = {
        normalize_host(raw_host): recipe
        for raw_host, recipe in site_recipes.items()
        if normalize_host(raw_host) and isinstance(recipe, dict)
    }
    if not os.path.isfile(path):
        return {}, []
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            data = json.load(handle)
    except OSError as exc:
        raise InventoryError(f"读不了网站核对清单 {path}：{exc.strerror or exc}") from None
    except ValueError as exc:
        where = ""
        if isinstance(exc, json.JSONDecodeError):
            where = f"（第 {exc.lineno} 行第 {exc.colno} 列）"
        raise InventoryError(f"网站核对清单不是合法的 JSON{where}：{path}") from None
    if not isinstance(data, dict):
        raise InventoryError(f"网站核对清单的顶层应当是「站点: {{…}}」的结构：{path}")
    inventory: dict[str, dict[str, Any]] = {}
    problems: list[str] = []
    for raw_host, body in data.items():
        host = normalize_host(raw_host)
        if not host or not isinstance(body, dict):
            problems.append(f"{raw_host!s}: 这一项不是「站点: {{…}}」的写法，已跳过")
            continue
        if host in inventory:
            problems.append(f"{host}: 这个站点写了两遍（大小写或协议写法不同），后一处已跳过")
            continue
        kept: dict[str, Any] = {}
        for key, item in body.items():
            if key == SITE_KEY:
                if isinstance(item, dict):
                    meta = dict(item)
                    for record_name in ('credential_model_lists', 'browser_model_lists'):
                        if record_name not in meta:
                            continue
                        records = meta[record_name]
                        if not isinstance(records, dict) or not all(
                            re.fullmatch(r'[0-9a-f]{64}', binding) and isinstance(record, dict)
                            and record.get('complete') is True and isinstance(record.get('source'), str)
                            and record['source'].strip() and checked_on(record)
                            and (record_name == 'credential_model_lists' or
                                 (record.get('source_kind') == 'browser_session'
                                  and normalize_host(site_origin(record['source'])) == host))
                            and isinstance(record.get('models'), list)
                            and _valid_endpoint_rows(record)
                            and all(isinstance(name, str) and 0 < len(name) <= 256 and name.isprintable()
                                    and not any(ch.isspace() for ch in name) for name in record['models'])
                            for binding, record in records.items()):
                            raise InventoryError(f'{host}/site/{record_name}: 凭据模型回执无效')
                    for kind in ("public_listing", "authenticated_listing", "operator_listing"):
                        if kind not in meta:
                            continue
                        listing = meta[kind]
                        if not (isinstance(listing, dict)
                                and isinstance(listing.get("source"), str) and listing["source"].strip()
                                and isinstance(listing.get("fetched_at"), str) and checked_on(listing)
                                and (kind == "public_listing" or
                                     (listing.get("source_kind") == {"authenticated_listing": "website_session",
                                                                     "operator_listing": "operator_screenshot"}[kind] and
                                      model_page_host_allowed(
                                          host, listing["source"], normalized_recipes.get(host))))
                                and isinstance(listing.get("models"), list)
                                and _valid_endpoint_rows(listing)
                                and all(isinstance(name, str) and name.strip() for name in listing["models"])):
                            problems.append(f"{host}/site/{kind}: 缺少有效来源、核对日期或模型列表，已跳过")
                            del meta[kind]
                    for kind in ("donehub_catalog", "donehub_catalog_attempt"):
                        if kind not in meta:
                            continue
                        record = meta[kind]
                        valid_record = (
                            isinstance(record, dict)
                            and isinstance(record.get("source"), str)
                            and normalize_host(site_origin(record["source"])) == host
                            and urllib.parse.urlsplit(record["source"]).path.rstrip("/") == "/api/available_model"
                            and bool(checked_on(record))
                            and isinstance(record.get("status"), str)
                            and isinstance(record.get("complete"), bool)
                            and isinstance(record.get("models"), list)
                            and all(isinstance(name, str) and name.strip() for name in record["models"])
                            and type(record.get("model_count")) is int
                            and record["model_count"] == len(record["models"])
                            and (record["complete"] is False or record["status"] == "complete")
                        )
                        if not valid_record:
                            problems.append(f"{host}/site/{kind}: DoneHub目录回执无效，已跳过")
                            del meta[kind]
                    kept[key] = meta
                else:
                    problems.append(f"{host}: site 应当是「键: 值」的结构，已跳过")
                continue
            if not isinstance(item, dict):
                problems.append(f"{host}/{key}: 应当是「键: 值」的结构，已跳过")
                continue
            models = item.get("models")
            if not isinstance(models, list) or not all(isinstance(name, str) and name.strip() for name in models):
                problems.append(f"{host}/{key}: models 应当是型号名的列表，这一段已跳过")
                continue
            if "complete" in item and not isinstance(item["complete"], bool):
                problems.append(f"{host}/{key}: complete 只能写 true 或 false，这一段按 false 处理")
                item = dict(item, complete=False)
            kept[key] = item
        inventory[host] = kept
    return inventory, problems


def saved_website_listing(meta, binding=None):
    """A bound browser session is specific to the selected account; all other views are site-scoped."""
    bound = meta.get("browser_model_lists", {}).get(binding)
    if bound is not None:
        return "所选账号网页", bound
    candidates = [(label, meta[key]) for key, label in (
        ("authenticated_listing", "网站登录会话"), ("operator_listing", "用户截图"),
        ("public_listing", "公开网页")) if key in meta]
    return max(candidates, key=lambda item: item[1]["fetched_at"], default=("", None))


def generation_website_listing(
    inventory,
    host,
    *,
    accepts=None,
    allow_operator=False,
    model_page_hosts=(),
):
    """Select a complete website directory approved for the generation scope."""
    meta = inventory.get(normalize_host(host), {}).get(SITE_KEY, {})
    candidates = [record for kind in ("authenticated_listing", "operator_listing", "public_listing")
                  if isinstance(record := meta.get(kind), dict)
                  and (kind != "operator_listing" or allow_operator)
                  and (kind != "public_listing" or
                       (allow_operator and bool(record.get("temporary_exception"))))
                  and (accepts(record) if accepts is not None else record.get("generation_scope") == "site")
                  and record.get("complete") is True and checked_on(record) and isinstance(record.get("models"), list)
                  and (kind != "authenticated_listing" or
                       (record.get("login_verified") is True
                        and re.fullmatch(r"[0-9a-f]{12}", str(record.get("account_fingerprint") or ""))
                        and re.fullmatch(r"[0-9a-f]{12}", str(record.get("site_user_fingerprint") or ""))
                        and type(record.get("page_count")) is int and record["page_count"] > 0))
                   and model_page_host_allowed(
                       host, record.get("source", ""), {"model_page_hosts": model_page_hosts})]
    return max(candidates, key=lambda record: record["fetched_at"], default=None)


def section(inventory: dict[str, Any], host: str, section_name: str) -> dict[str, Any] | None:
    """这个站这一段的清单。只有标了 complete: true 且型号列表非空才返回，否则 None。"""
    if probe_only(host):
        return None
    body = inventory.get(normalize_host(host)) if isinstance(inventory, dict) else None
    item = body.get(section_name) if isinstance(body, dict) else None
    if section_name == SITE_KEY or not isinstance(item, dict) or item.get("complete") is not True:
        return None
    models = item.get("models")
    if not isinstance(models, list) or not checked_on(item):
        return None
    return item


def site_info(inventory: dict[str, Any], host: str) -> dict[str, Any]:
    """站点分类信息（category / page / note）。没登记时 category 为空串。"""
    body = inventory.get(normalize_host(host)) if isinstance(inventory, dict) else None
    info = body.get(SITE_KEY) if isinstance(body, dict) else None
    info = info if isinstance(info, dict) else {}
    category = str(info.get("category") or "").strip().upper()
    result = {"category": category if category in CATEGORIES else "",
              "page": str(info.get("page") or "").strip(),
              "note": str(info.get("note") or "").strip()}
    if ("public_listing" in info and info["public_listing"].get("complete") is True
            and checked_on(info["public_listing"]) and not probe_only(host)):
        result["public_listing"] = info["public_listing"]
    record = info.get("authenticated_listing")
    if (isinstance(record, dict) and record.get("complete") is True
            and record.get("login_verified") is True and checked_on(record)
            and isinstance(record.get("models"), list)
            and re.fullmatch(r"[0-9a-f]{12}", str(record.get("account_fingerprint") or ""))
            and re.fullmatch(r"[0-9a-f]{12}", str(record.get("site_user_fingerprint") or ""))
            and type(record.get("page_count")) is int and record["page_count"] > 0
            and model_page_host_allowed(host, record.get("source", ""))):
        result["authenticated_listing"] = record
    for name in ("donehub_catalog", "donehub_catalog_attempt"):
        record = info.get(name)
        if (isinstance(record, dict) and isinstance(record.get("source"), str)
                and record.get("source") and checked_on(record)
                and isinstance(record.get("models"), list)):
            result[name] = record
    return result


def checked_on(item: dict[str, Any]) -> str:
    """清单这一段是哪天核对的（YYYY-MM-DD）；没写或看不懂时返回空串。"""
    text = str(item.get("fetched_at") or "").strip()
    found = re.match(r"^(\d{4}-\d{2}-\d{2})", text)
    return found.group(1) if found else ""


def _fetch(url: str, user_agent: str, timeout: int) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": user_agent,
                                                   "Accept": "text/html,application/xhtml+xml"})
    from probe import _NoRedirect, probe_allowed
    if not probe_allowed(url)[0]:
        raise InventoryError("站点禁止读取模型清单")
    with urllib.request.build_opener(_NoRedirect()).open(request, timeout=timeout) as response:
        return response.read(MAX_PAGE_BYTES + 1)


def refresh(path: str, *, allowed: Callable[[str], tuple[bool, str]] | None = None,
            fetch: Callable[[str, str, int], bytes] | None = None,
            now: Callable[[], datetime] | None = None) -> list[str]:
    """按清单里登记的读取配方，重新读各站的公开模型页，写回清单。返回给日志用的逐条说明。

    只处理写了 refresh 配方的段；只读 https 的公开网页，不带任何密钥。
    allowed(主机) 返回 (能不能读, 原因)：站点本身或模型页所在的主机有一个不允许，就不读。
    没读到型号、正则写错、网络不通：保留原来的内容，在说明里写明，不抛异常。
    """
    if not os.path.isfile(path):
        return [f"没有找到网站核对清单：{path}"]
    with open(path, "r", encoding="utf-8-sig") as handle:
        try:
            data = json.load(handle)
        except ValueError:
            raise InventoryError(f"网站核对清单不是合法的 JSON：{path}") from None
    if not isinstance(data, dict):
        raise InventoryError(f"网站核对清单的顶层应当是「站点: {{…}}」的结构：{path}")
    original = deepcopy(data)
    from probe import probe_allowed
    fetch = fetch or _fetch
    now = now or (lambda: datetime.now().astimezone())
    notes: list[str] = []
    changed = False
    recipes = 0
    for raw_host, body in data.items():
        if not isinstance(body, dict):
            continue
        host = normalize_host(raw_host)
        if probe_only(host):
            continue
        for name, item in body.items():
            recipe = item.get(REFRESH_KEY) if isinstance(item, dict) and name != SITE_KEY else None
            if not isinstance(recipe, dict):
                continue
            recipes += 1
            label = f"{host}/{name}"
            url = str(recipe.get("url") or "").strip()
            parts = urllib.parse.urlsplit(url)
            if parts.scheme != "https" or not parts.hostname:
                notes.append(f"{label}: 读取配方里的 url 不是 https 网址，没有读取")
                continue
            if parts.username or parts.password:
                notes.append(f"{label}: 读取配方里的 url 带了用户名或口令，没有读取")
                continue
            denied = ""
            for target in (host, parts.hostname.lower()):
                ok, reason = probe_allowed(target)
                if ok and allowed:
                    ok, reason = allowed(target)
                if not ok:
                    denied = f"{target} 不允许读取（{reason}）"
                    break
            if denied:
                notes.append(f"{label}: {denied}，保留原清单")
                continue
            try:
                pattern = re.compile(str(recipe.get("pattern") or ""))
            except re.error:
                pattern = None
            if pattern is None or pattern.groups < 1:
                notes.append(f"{label}: 读取配方里的 pattern 不是合法的正则，或者没有用括号标出型号名，没有读取")
                continue
            try:
                raw = fetch(url, str(recipe.get("user-agent") or DEFAULT_USER_AGENT), FETCH_TIMEOUT)
            except Exception as exc:  # noqa: BLE001 - 网络错误种类很多，一律保留原清单
                notes.append(f"{label}: 模型页没读到（{type(exc).__name__}），保留原清单")
                continue
            if len(raw) > MAX_PAGE_BYTES:
                notes.append(f"{label}: 模型页超过 {MAX_PAGE_BYTES // (1024 * 1024)} MB，没有采用，保留原清单")
                continue
            page = raw.decode("utf-8", "replace")
            skip = {str(value).strip() for value in recipe.get("exclude") or [] if isinstance(value, str)}
            found: list[str] = []
            for match in pattern.finditer(page):
                model = str(match.group(1) or "").strip()
                if model and _MODEL_NAME.match(model) and model not in skip and model not in found:
                    found.append(model)
            if not found:
                notes.append(f"{label}: 模型页里没有按配方找到任何型号（页面可能改版了），保留原清单")
                continue
            old = [value for value in item.get("models") or [] if isinstance(value, str)]
            added = [model for model in found if model not in old]
            removed = [model for model in old if model not in found]
            item["models"] = found
            item["fetched_at"] = now().isoformat(timespec="seconds")
            item["source"] = url
            changed = True
            if added or removed:
                notes.append(f"{label}: 已按模型页更新，共 {len(found)} 个"
                             + (f"；新增 {'、'.join(added)}" if added else "")
                             + (f"；页面上已没有 {'、'.join(removed)}" if removed else ""))
            else:
                notes.append(f"{label}: 模型页与清单一致（{len(found)} 个），已更新核对时间")
    if not recipes:
        notes.append("清单里没有任何一段登记了读取配方（refresh），没有可刷新的站点")
    if changed:
        commit_inventory_view(path, original, data)
    return notes


def inventory_view(path):
    """Keep the raw snapshot so editing a known field also preserves unknown legacy fields."""
    source = Path(path)
    data = json.loads(source.read_text(encoding="utf-8-sig")) if source.exists() else {}
    if not isinstance(data, dict):
        raise InventoryError("网站核对清单的顶层应当是站点对象")
    return data, deepcopy(data)


def _receipt_time(record):
    try:
        return datetime.fromisoformat(record["fetched_at"]).timestamp()
    except (KeyError, TypeError, ValueError, OSError, OverflowError):
        return None


def resume_verified_inventory(path, prior_paths):
    """Carry dated directory and authenticated website observations into a batch's working inventory."""
    original, working = inventory_view(path)
    changes = 0
    recipes_path = Path(__file__).with_name("browser_sites.json")
    try:
        with recipes_path.open(encoding="utf-8-sig") as handle:
            site_recipes = json.load(handle)
        if not isinstance(site_recipes, dict):
            site_recipes = {}
    except (OSError, ValueError, TypeError):
        site_recipes = {}
    for prior in prior_paths:
        if not Path(prior).is_file():
            raise InventoryError(f"找不到上批核对清单：{prior}")
        data, problems = load(prior, site_recipes=site_recipes)
        if problems:
            raise InventoryError(f"上批清单校验失败：{problems[0]}")
        for host, body in data.items():
            previous = body.get(SITE_KEY, {})
            for kind in ("credential_model_lists", "authenticated_listing", "browser_model_lists"):
                records = previous.get(kind, {})
                pairs = [(None, records)] if kind == "authenticated_listing" else records.items()
                for binding, record in pairs:
                    if record.get("complete") is not True or not checked_on(record):
                        continue
                    source = record.get("source", "")
                    if normalize_host(site_origin(source)) != host or "://" not in source:
                        continue
                    if kind == "credential_model_lists":
                        if not record.get("section") or not urllib.parse.urlsplit(source).path.rstrip("/").endswith("/models"):
                            continue
                    elif (record.get("login_verified") is not True or type(record.get("page_count")) is not int
                          or record["page_count"] < 1 or not all(re.fullmatch(r"[0-9a-f]{12}", str(record.get(k, "")))
                                                               for k in ("account_fingerprint", "site_user_fingerprint"))):
                        continue
                    meta = working.get(host, {}).get(SITE_KEY, {})
                    saved = (meta.get(kind, {}).get(binding) if binding else meta.get(kind)) or {}
                    stamp = _receipt_time(record)
                    if stamp is None:
                        continue
                    if saved:
                        fields = ("section",) if kind == "credential_model_lists" else ("account_fingerprint", "site_user_fingerprint")
                        previous_time = _receipt_time(saved)
                        if (saved.get("source") != source or any(saved.get(k) != record.get(k) for k in fields)
                                or previous_time is None or previous_time >= stamp):
                            continue
                    meta = working.setdefault(host, {}).setdefault(SITE_KEY, {})
                    target = meta.setdefault(kind, {}) if binding else meta
                    updated = deepcopy(record)
                    for field in ("permission_group_verified", "permission_group", "generation_scope"):
                        if field in saved:
                            updated[field] = saved[field]
                    target[binding or kind] = updated
                    changes += 1
    if changes:
        commit_inventory_view(path, original, working)
    return changes


def record_credential_directory(path, host, binding, observation):
    stamp = _receipt_time(observation)
    if stamp is None:
        raise InventoryError("凭据目录回执缺少有效采集时间。")
    with edit_inventory(path) as entries:
        records = entries.setdefault(host, {}).setdefault(SITE_KEY, {}).setdefault("credential_model_lists", {})
        previous = records.get(binding, {})
        previous_time = _receipt_time(previous)
        if previous_time is None or stamp >= previous_time:
            records[binding] = {**previous, **observation}


@contextmanager
def edit_inventory(path):
    # Keep a stable lock file: replacing or deleting its inode would split waiting writers.
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(str(path) + ".lock", "a+b") as lock:
        lock.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        original, data = inventory_view(path)
        yield data
        if data != original:
            _write(path, data)


_ABSENT = object()


def _merge_view(current, before, after):
    for field in before.keys() | after.keys():
        old, new = before.get(field, _ABSENT), after.get(field, _ABSENT)
        present = current.get(field, _ABSENT)
        if old == new or present == new:
            continue
        if present == old:
            if new is _ABSENT:
                del current[field]
            else:
                current[field] = new
        elif isinstance(present, dict) and isinstance(new, dict) and (old is _ABSENT or isinstance(old, dict)):
            _merge_view(present, {} if old is _ABSENT else old, new)
        else:
            raise InventoryError("库存中的同一字段已被其他操作更新，本次冲突的写入未提交。")


def commit_inventory_view(path, original, edited):
    with edit_inventory(path) as current:
        _merge_view(current, original, edited)


def _write(path: str, data: dict[str, Any]) -> None:
    """先写临时文件再替换，避免写到一半留下半个文件。"""
    folder = os.path.dirname(os.path.abspath(path))
    handle = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=folder, prefix=".site-inventory-",
                                         suffix=".tmp", delete=False, newline="\n")
    try:
        with handle:
            json.dump(data, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.replace(handle.name, path)
    except OSError:
        try:
            os.remove(handle.name)
        except OSError:
            pass
        raise
