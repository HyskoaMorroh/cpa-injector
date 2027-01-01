#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Browser-assisted website model inventory.

This is the browser leg of the two-source model check:
  - public model/pricing pages are opened directly;
  - login-required pages use the reference project's verified one-account
    LoginOnly flow or the site-specific saved-password autofill path;
  - the same owned incognito window is scanned after login, including all
    verified table pages;
  - incomplete pages, unverified identities, and failed logins never replace
    a previously complete site_model_inventory.json record.

Examples:
  python browser_inventory.py --site apikey.casa --login --write
  python browser_inventory.py --site agentrouter.org --current-chrome
  python browser_inventory.py --all-public --write
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack, closing, contextmanager
from contextvars import ContextVar
import json
import os
import re
import secrets
import sqlite3
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import hashlib
from pathlib import Path
from typing import Any, Iterable

RESOURCE_DIR = Path(__file__).resolve().parent
HERE = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else RESOURCE_DIR
DEFAULT_PROFILE = HERE / "browser-profile"
DEFAULT_INVENTORY = HERE / "site_model_inventory.json"
DEFAULT_SITES = HERE / "browser_sites.json"
_SCOPE_UNSPECIFIED = object()
if not DEFAULT_SITES.is_file():
    DEFAULT_SITES = RESOURCE_DIR / "browser_sites.json"

MODEL_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    r"(?:(?:claude|gpt|codex|gemini|grok|kimi|deepseek|qwen|glm|mistral|llama)[-/][A-Za-z0-9][A-Za-z0-9._/-]*"
    r"|o[1-9](?:[-.][A-Za-z0-9][A-Za-z0-9._/-]*)?)(?![A-Za-z0-9_.-])",
    re.IGNORECASE,
)
STRUCTURED_MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,119}")
WEBSITE_MODEL_ID = re.compile(r"[^\W_][\w.:/@+\[\]-]{0,255}")


class InventoryError(RuntimeError):
    """A safe, user-facing failure while reading a site's model inventory."""


class InventoryHumanVerification(InventoryError):
    """An interactive verification page ended this site's automatic collection."""


# Keep the failure report independent of arbitrary window text, exception messages, URLs and identities.
_COMPONENT_STAGES = frozenset("""
    account_identity_unverified ambiguous auth_timeout catalog_focus catalog_incomplete catalog_login_gate
    catalog_navigation catalog_read catalog_redirect catalog_total_changed close_binding_invalid
    close_binding_mismatch close_component_error component_exit empty extracted hollow_agreement_unverified
    hollow_consent_required hollow_login_address human_verification_required login_address_changed
    login_binding_args login_focus login_identity_unverified navigate no_catalog_evidence omnibox paginated
    site_identity_unverified unreadable visible window window_closed window_component_error
    window_identification window_identity_changed window_maximize_unverified
""".split())
_COMPONENT_ERRORS = frozenset("""
    ArgumentException ArgumentNullException ArgumentOutOfRangeException COMException ElementNotAvailableException
    ElementNotEnabledException FormatException IOException InvalidCastException InvalidOperationException
    ItemNotFoundException MethodException MethodInvocationException NullReferenceException ParameterBindingException
    ParentContainsErrorRecordException PropertyNotFoundException RuntimeException TimeoutException
    UnauthorizedAccessException Win32Exception
""".split())


def component_diagnostics(evidence: dict) -> dict:
    """Return a small, JSON-safe subset for both batch and standalone failures."""
    result = {}
    for key, choices in (("stage", _COMPONENT_STAGES), ("error_type", _COMPONENT_ERRORS)):
        value = evidence.get(key)
        if isinstance(value, str) and value in choices:
            result[key] = value
    for field in ("component_line", "line"):
        value = evidence.get(field)
        if type(value) is int and 0 < value <= 1_000_000:
            result["component_line"] = value
            break
    code = evidence.get("component_exit_code")
    if type(code) is int and code != 0 and -(2**31) <= code < 2**32:
        result["component_exit_code"] = code
    return result


_AUTH_TIMEOUT_REASONS = {
    "submitted": "已提交本站登录表单，尚未回到模型页。",
    "selected_unconfirmed": "已尝试选择本站账号，未核实填入结果，登录表单尚未提交。",
    "picker_not_open": "已尝试定位表单，未观察到本站原生填充菜单。",
    "picker_no_match": "Chrome 已打开填充菜单，未识别出所选本站账号的匹配行。",
    "fill_unconfirmed": "已尝试定位登录表单，尚未确认所选本站账号的填充。",
    "no_filled_form": "本站登录页未取得可提交的已填充表单。",
    "passkey_waiting": "已进入 GitHub 通行密钥验证，站点尚未返回模型页。",
    "provider_waiting": "已打开 GitHub 授权页，站点尚未返回模型页。",
    "no_redirect": "Chrome 已打开站点，尚未取得登录回跳。",
}

# These known labels are emitted by the login bridge and contain no URL or identity.
_LOGIN_STAGES = {
    "browser_in_use": "本次登录所需浏览器已被占用。",
    "login_page": "仍停留在本站登录页，未核实登录跳转。",
    "github_page": "仍停留在 GitHub 授权页，未核实返回本站。",
    "cleanup_failed": "本次登录窗口未能安全关闭。",
    "login_origin_mismatch": "登录回跳与本站不是同一来源。",
    "login_component_start_failed": "本站登录组件未能启动。",
    "login_component_aborted": "本站登录组件中断。",
    "login_identity_unverified": "未能确认本次登录的站点账号。",
    "window_component_error": "未能读取本次登录窗口。",
    "hollow_consent_required": "Hollow 登录需本次单独同意用户协议及隐私政策。",
    "component_exit": "窗口采集组件非零退出，未记录本次清单。",
}


class _InventoryNotice(InventoryError):
    """An exact project message safe to render after exception handling."""


def inventory_failure_reason(exc: Exception, evidence: dict) -> str:
    """Use fixed labels and validated fields without printing raw exception messages."""
    diagnostic = component_diagnostics(evidence)
    stage = evidence.get("stage")
    auth_reason = evidence.get("auth_timeout_reason")
    if _human_verification_error(exc) or stage == "human_verification_required":
        label = "本站要求人机验证，已暂停采集"
    elif stage == "auth_timeout" and isinstance(auth_reason, str) and auth_reason in _AUTH_TIMEOUT_REASONS:
        label = _AUTH_TIMEOUT_REASONS[auth_reason]
    elif type(exc) is _InventoryNotice:
        label = str(exc)
    elif isinstance(stage, str) and stage in _LOGIN_STAGES:
        label = _LOGIN_STAGES[stage]
    else:
        label = "网页目录采集未完成"
    if diagnostic:
        details = ", ".join(f"{key}={value}" for key, value in diagnostic.items())
        return f"{label}（{details}）"
    return label


def _chrome() -> str:
    env = os.environ.get("CPA_CHROME_PATH")
    if env and Path(env).is_file():
        return env
    for name in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
        location = os.environ.get(name)
        if location:
            path = Path(location) / "Google/Chrome/Application/chrome.exe"
            if path.is_file():
                return str(path)
    for name in ("google-chrome", "google-chrome-stable", "chrome"):
        path = shutil.which(name)
        if path:
            return path
    raise RuntimeError("找不到 Google Chrome；可用 CPA_CHROME_PATH 指定 chrome.exe")


def _load_sites(path: Path) -> dict[str, dict[str, Any]]:
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} 顶层必须是站点映射")
    return {str(k).lower(): v for k, v in data.items() if isinstance(v, dict)}


def _walk_json(value: Any) -> Iterable[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in ("id", "name", "model", "model_id", "modelId") and isinstance(item, str):
                yield item
            else:
                yield from _walk_json(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_json(item)


def _model_list_ids(value: Any) -> Iterable[str]:
    """Read explicit model records from the collection returned by a models API."""
    if isinstance(value, dict):
        value = value.get("data", value)
    if isinstance(value, dict):
        value = value.get("models")
    if isinstance(value, list):
        for row in value:
            if isinstance(row, dict):
                row = row.get("id") or row.get("model_id") or row.get("modelId") or row.get("model")
            if isinstance(row, str) and STRUCTURED_MODEL_ID.fullmatch(row):
                yield row


def _model_payload_is_complete(value: Any) -> bool:
    """Return whether a JSON model envelope proves that it has no continuation page."""
    from probe import _complete_model_rows
    return _complete_model_rows(value) is not None


def _complete_model_ids(payload):
    """Never claim a complete models response after silently skipping a malformed row."""
    from probe import _complete_model_rows
    rows = _complete_model_rows(payload)
    if rows is None:
        return None
    names = list(_model_list_ids(rows))
    return names if len(names) == len(rows) else None


def _read_directory_rows(page, has_positive_evidence):
    """Wait briefly for a delayed table body before accepting a contradictory empty page."""
    rows = _directory_rows(page.evaluate(_DIRECTORY_CELLS))
    if rows == [] and has_positive_evidence:
        for _ in range(3):
            page.wait_for_timeout(350)
            rows = _directory_rows(page.evaluate(_DIRECTORY_CELLS))
            if rows:
                return rows
        raise _InventoryNotice("型号表仅有表头，与非空目录矛盾，已保留原清单。")
    return rows


def _pricing_rows(payload, *, allow_blank_names=False):
    """Read a complete New API pricing response, retaining its declared endpoint types."""
    if not isinstance(payload, dict) or payload.get("success") is not True or not isinstance(payload.get("data"), list):
        return None
    has_group_pricing = isinstance(payload.get("group_ratio"), dict) and isinstance(payload.get("usable_group"), dict)
    if "supported_endpoint" not in payload and not has_group_pricing:
        return None
    if not _model_payload_is_complete(payload):
        return None
    rows = []
    for item in payload["data"]:
        if not isinstance(item, dict):
            return None
        name, protocols = item.get("model_name"), item.get("supported_endpoint_types")
        if allow_blank_names and isinstance(name, str) and not name.strip():
            continue
        name_pattern = WEBSITE_MODEL_ID if allow_blank_names else STRUCTURED_MODEL_ID
        if not isinstance(name, str) or not name_pattern.fullmatch(name) or not isinstance(protocols, list):
            return None
        if not all(isinstance(p, str) and p.strip() for p in protocols):
            return None
        rows.append({"name": name, "endpoint_types": list(dict.fromkeys(p.strip().lower() for p in protocols)),
                     "available": None})
    return rows


EXPLICIT_MODEL_ENDPOINTS = {
    "codex-api-key": frozenset(("openai-responses", "openai-response", "responses")),
    "claude-api-key": frozenset(("anthropic", "anthropic-messages")),
    "gemini-api-key": frozenset(("gemini", "google-gemini")),
    "openai-compatibility": frozenset(("openai-chat-completions", "chat-completions")),
}


def filter_explicit_endpoint_models(models: Iterable[str], section: str, endpoint_rows) -> list[str]:
    """Select website names supported by an explicitly labeled protocol."""
    protocols = EXPLICIT_MODEL_ENDPOINTS.get(section, ())
    supported = {row["name"] for row in endpoint_rows
                 if row.get("available") is not False
                 and any(tag in protocols for tag in row.get("endpoint_types", []))}
    return [name for name in models if name in supported]


def filter_models(models: Iterable[str], section: str, endpoint_rows=None) -> list[str]:
    """Keep only names belonging to one CPA section."""
    kind = section.split("-", 1)[0]
    if kind == "openai":
        from cpa_account_injector import is_allowed_openai_model
        models = [name for name in models if is_allowed_openai_model(name)]
    if kind != "claude":
        models = [name for name in models if not str(name).lower().endswith("-cc-format")]
    if endpoint_rows is not None:
        protocol = {"claude": "anthropic", "codex": "openai"}.get(kind, kind)
        protocols = {protocol, *EXPLICIT_MODEL_ENDPOINTS.get(section, ())}
        supported = {row["name"] for row in endpoint_rows
                     if row.get("available") is not False
                     and any(tag in protocols for tag in row.get("endpoint_types", []))}
        matching = [name for name in models if name in supported]
        return filter_models(matching, section) if kind == "codex" else matching
    out = []
    for raw in models:
        name = str(raw)
        low = name.lower()
        if kind == "claude" and not (low.startswith("claude-") or "-cc-format" in low):
            continue
        if kind == "codex" and not (low.startswith(("gpt-", "codex-")) or re.fullmatch(r"o[1-9](?:[-.].+)?", low)):
            continue
        if kind == "gemini" and not low.startswith("gemini-"):
            continue
        if kind == "openai" and not STRUCTURED_MODEL_ID.fullmatch(name):
            continue
        out.append(name)
    return out


def _models_from_text(text: str) -> list[str]:
    found = []
    for match in MODEL_RE.finditer(text or ""):
        name = match.group(0).strip().strip(".,;:()[]{}\"'")
        if name and name.lower() not in {x.lower() for x in found}:
            found.append(name)
    return found


_DIRECTORY_CELLS = """() => {
    const visible = el => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden';
    const tableSelector = 'table,[role=table],[role=grid]';
    const rowSelector = 'tr,[role=row]';
    const cellSelector = 'th,td,[role=columnheader],[role=gridcell],[role=cell],[role=rowheader]';
    const result = [];
    for (const table of document.querySelectorAll(tableSelector)) {
        if (!visible(table)) continue;
        const rows = [];
        for (const row of table.querySelectorAll(rowSelector)) {
            if (row.closest(tableSelector) !== table || !visible(row)) continue;
            const cells = Array.from(row.querySelectorAll(cellSelector))
                .filter(cell => cell.closest(rowSelector) === row && visible(cell))
                .map(cell => {
                    const tokens = [];
                    const walker = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
                    while (walker.nextNode()) {
                        const node = walker.currentNode;
                        if (visible(node.parentElement) && !node.parentElement.closest('svg,script,style,[aria-hidden=true]'))
                            tokens.push(node.textContent.trim());
                    }
                    return {
                        text: tokens.filter(Boolean).join(' '),
                        labels: [cell, ...cell.querySelectorAll('[aria-label],[title],[alt],[data-icon],svg')].filter(visible)
                            .flatMap(el => ['aria-label','title','alt','data-icon'].map(key => el.getAttribute(key))
                                .concat(el.matches('svg') ? [el.querySelector('title')?.textContent, el.getAttribute('class')] : [])
                                .filter(Boolean))
                    };
                });
            if (cells.length) rows.push(cells);
        }
        if (rows.length) result.push(rows);
    }
    return result;
}"""


_PRICE_BOARD_PAGE = 'https://api.12zx.net/pricing'
_PRICE_BOARD_JSON = 'https://api.12zx.net/api/pricing/models'


def _price_board_rows(payload):
    """12ZX lists prices, not a grant for every supported request type."""
    if (not isinstance(payload, dict) or payload.get('success') is not True
            or not isinstance(payload.get('data'), list) or not payload['data']
            or not _model_payload_is_complete(payload)):
        return None
    rows = []
    seen = set()
    for item in payload['data']:
        if not isinstance(item, dict):
            return None
        name = item.get('model_name')
        types = item.get('supported_endpoint_types', [])
        if (not isinstance(name, str) or len(name) > 120 or not STRUCTURED_MODEL_ID.fullmatch(name)
                or name in seen or not isinstance(types, list)
                or any(not isinstance(value, str) or not value.strip() for value in types)):
            return None
        seen.add(name)
        rows.append({'name': name, 'endpoint_types': list(dict.fromkeys(t.strip().lower() for t in types)),
                     'available': None})
    return rows


def _price_board_matches(rows, tables, body):
    """Require an exact per-row ID and one unfiltered counter. Badges can repeat the ID."""
    if not rows or not isinstance(tables, list):
        return False
    totals = re.findall(r'(?m)^\s*命中数据\s*[:：]\s*([0-9]+)\s*/\s*([0-9]+)\s*$', body)
    if len(totals) != 1 or any(int(value) != len(rows) for value in totals[0]):
        return False
    boards = [table for table in tables if table and table[0]
              and table[0][0].get('text', '').strip() == '模型标识']
    if len(boards) != 1 or len(boards[0]) != len(rows) + 1:
        return False
    actual = set()
    for cells in boards[0][1:]:
        if not cells or len(cells) != len(boards[0][0]):
            return False
        fields = cells[0].get('text', '').split()
        if not fields or fields[0] in actual:
            return False
        actual.add(fields[0])
    return actual == {row['name'] for row in rows}


def _next_catalog_page_visible(page):
    return bool(page.locator(
        ".semi-page-next:visible:not(.semi-page-item-disabled), "
        "[aria-label='Next' i]:visible:not([aria-disabled='true']):not([disabled]), "
        "[aria-label='Next page' i]:visible:not([aria-disabled='true']):not([disabled]), "
        "button:visible:has-text('下一页'):not([disabled])"
    ).count())


def _visible_price_board(page, rows):
    if page.url != _PRICE_BOARD_PAGE or _next_catalog_page_visible(page):
        return False
    tables = page.evaluate(_DIRECTORY_CELLS)
    body = page.locator('body').inner_text(timeout=3000)
    return page.url == _PRICE_BOARD_PAGE and _price_board_matches(rows, tables, body)


def _visible_pricing_cards(page, rows):
    """A JSON catalog alone does not prove that every model is visible."""
    if not rows:
        return False
    expected = {row["name"] for row in rows}
    headings = page.locator("h2:visible, h3:visible, h4:visible, [role=heading]:visible").all_inner_texts()
    seen = {name.strip() for name in headings if name.strip() in expected}
    if not expected or seen != expected:
        return False
    body = page.locator("body").inner_text(timeout=3000)
    totals = re.findall(r"(?im)^\s*(?:all vendors|all providers|全部供应商|所有供应商|全部厂商)\s*[(（]?\s*(\d+)\s*[)）]?\s*$", body)
    if not totals or any(int(n) != len(expected) for n in totals):
        return False
    return not _next_catalog_page_visible(page)


def _directory_rows(tables):
    """Return None for unstructured pages and a (possibly empty) list for a directory table."""
    if not isinstance(tables, list):
        return None
    result = None
    for table in tables:
        columns = {}
        for cells in table:
            labels = [str(cell.get("text", "")).strip().casefold() for cell in cells]
            headers = {}
            for index, title in enumerate(labels):
                if re.fullmatch(r"model(?: name| id)?|模型(?:名称|名稱|名|编号|編號)?", title):
                    headers["name"] = index
                elif re.fullmatch(r"(?:supported )?endpoint types?|(?:支持的?)?(?:端点|端點|接口)(?:类型|類型)?", title):
                    headers["endpoint_types"] = index
                elif re.fullmatch(r"available|availability|status|可用(?:性|状态|狀態)?|状态|狀態", title):
                    headers["available"] = index
            pricing_layout = ("name" in headers and any(v in ("price", "pricing", "价格", "價格") for v in labels)
                              and any(v in ("provider", "vendor", "供应商", "供應商", "厂商", "廠商") for v in labels)
                              and any(v in ("type", "billing type", "类型", "類型", "计费类型") for v in labels))
            if {"name", "endpoint_types"} <= headers.keys() or pricing_layout:
                columns = headers
                if result is None:
                    result = []
                continue
            if not columns or max(columns.values()) >= len(cells):
                continue
            model_cell = cells[columns["name"]]
            name = model_cell.get("text", "").strip()
            if not (STRUCTURED_MODEL_ID.fullmatch(name) or WEBSITE_MODEL_ID.fullmatch(name)):
                names = _models_from_text(name)
                if len(names) != 1:
                    continue
                name = names[0]
            endpoint = cells[columns["endpoint_types"]] if "endpoint_types" in columns else {}
            endpoint_text = endpoint.get("text") or " ".join(endpoint.get("labels", []))
            protocols = []
            tokens = re.findall(r"[a-z0-9][a-z0-9._-]*", endpoint_text.casefold())
            for token in tokens:
                if token == "tag" and len(tokens) > 1:
                    continue
                # Chrome accessibility can flatten adjacent rendered badges into one text node.
                values = re.findall(r"openai|anthropic|gemini", token) if re.fullmatch(
                    r"(?:openai|anthropic|gemini){2,}", token) else [token]
                protocols.extend(value for value in values if value not in protocols)
            status = cells[columns["available"]] if "available" in columns else {}
            status_text = " ".join([status.get("text", ""), *status.get("labels", [])]).strip()
            available = None
            if re.search(r"\bunavailable\b|\bnot available\b|\bdisabled\b|不可用|停用|禁用|[✗✘❌]", status_text, re.I):
                available = False
            elif re.search(r"\b(?:available|enabled|verified|check-circle|circle-check|badge-check|icon-verify)\b|可用|启用|啟用|[✓✔✅]", status_text, re.I):
                available = True
            result.append({"name": name, "endpoint_types": protocols, "available": available})
    return result


def _catalog_location(url):
    from checkin_bridge import _http_origin
    origin = _http_origin(url)
    if origin:
        parts = urllib.parse.urlsplit(url)
        return origin, parts.path or "/", parts.query, parts.fragment
    return None


def _declared_login_scope(config, evidence):
    if evidence.get("source_kind") != "website_session":
        return None
    source = _catalog_location(evidence.get("catalog_url"))
    page = _catalog_location(config.get("page"))
    paths = config.get("site_catalog_paths", [])
    if (source and page and source[0] == page[0] and not source[2] and not source[3]
            and isinstance(paths, list) and source[1] in paths):
        return "site"
    return None


def _complete_previous_catalog(record):
    from site_inventory import _valid_endpoint_rows
    if (not isinstance(record, dict) or record.get("complete") is not True
            or type(record.get("page_count")) is not int or record["page_count"] < 1):
        return False
    names = record.get("models")
    if not isinstance(names, list) or not all(isinstance(name, str) and name for name in names):
        return False
    if "endpoint_rows" not in record:
        return True
    if not _valid_endpoint_rows(record):
        return False
    return set(names) == {row["name"] for row in record["endpoint_rows"] if row.get("available") is not False}


_website_catalogue_observer = ContextVar("website_catalogue_observer", default=None)


@contextmanager
def observe_website_catalogues(observer):
    """Observe newly stored browser receipts before they inherit older metadata."""
    token = _website_catalogue_observer.set(observer)
    try:
        yield
    finally:
        _website_catalogue_observer.reset(token)


def record_browser_listing(inventory, host, page_url, models, sections=(), *, account_binding=None, website_session=False,
                           endpoint_rows=None, complete=False, login_verified=False, account_fingerprint=None,
                           site_user_fingerprint=None, generation_scope=_SCOPE_UNSPECIFIED, page_count=None,
                           visible_directory=False):
    """Refresh browser-owned listings without replacing curated protocol evidence."""
    model_names = list(models)
    if complete is not True:
        raise _InventoryNotice("网页清单未证明完整，已保留原记录。")
    if type(page_count) is not int or page_count < 1:
        raise _InventoryNotice("网页清单缺少完整分页回执，已保留原记录。")
    if website_session and (login_verified is not True
                            or not re.fullmatch(r"[0-9a-f]{12}", str(account_fingerprint or ""))
                            or not re.fullmatch(r"[0-9a-f]{12}", str(site_user_fingerprint or ""))):
        raise _InventoryNotice("登录会话和账号身份尚未验证，已保留原记录。")
    if website_session and not model_names and endpoint_rows is None:
        raise _InventoryNotice("登录后的空清单缺少模型表回执，已保留原记录。")
    if not website_session and account_binding is not None and not re.fullmatch(r"[0-9a-f]{64}", account_binding):
        raise InventoryError("账号清单缺少有效绑定。")
    body = inventory.setdefault(host, {})
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    distinct_names = sorted(set(model_names))
    model_list_bytes = json.dumps(distinct_names, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    details = {"complete": True}
    if endpoint_rows is not None:
        details["endpoint_rows"] = endpoint_rows
        details["endpoint_rows_fetched_at"] = stamp
    if page_count is not None:details["page_count"]=page_count
    if account_fingerprint:details["account_fingerprint"]=account_fingerprint
    if site_user_fingerprint:details["site_user_fingerprint"]=site_user_fingerprint
    if login_verified is True and (website_session or (
            account_binding and isinstance(account_fingerprint, str) and isinstance(site_user_fingerprint, str)
            and re.fullmatch(r"[0-9a-f]{12}", account_fingerprint)
            and re.fullmatch(r"[0-9a-f]{12}", site_user_fingerprint))):
        details["login_verified"] = True
    if generation_scope is not _SCOPE_UNSPECIFIED and generation_scope:
        details["generation_scope"] = generation_scope
    site = body.setdefault("site", {})
    if website_session:
        listings, key = site, "authenticated_listing"
        details["source_kind"] = "website_session"
    elif account_binding is not None:
        listings, key = site.setdefault("browser_model_lists", {}), account_binding
        details["source_kind"] = "browser_session"
    else:
        listings, key = site, "public_listing"
    previous = listings.get(key)
    observed_endpoint_rows = endpoint_rows
    location = _catalog_location(page_url)
    if (_complete_previous_catalog(previous) and location and _catalog_location(previous.get("source")) == location
            and (not website_session or (previous.get("login_verified") is True
                 and previous.get("account_fingerprint") == account_fingerprint
                 and previous.get("site_user_fingerprint") == site_user_fingerprint))):
        if endpoint_rows is None and "endpoint_rows" in previous:
            if set(previous.get("models", [])) != set(model_names):
                raise _InventoryNotice("本次只读到纯文本型号，与已有协议表不同；已保留原协议表。")
            endpoint_rows = previous["endpoint_rows"]
            details["endpoint_rows"] = endpoint_rows
            details["endpoint_rows_inherited"] = True
            if previous.get("endpoint_rows_fetched_at"):
                details["endpoint_rows_fetched_at"] = previous["endpoint_rows_fetched_at"]
        if website_session and generation_scope is _SCOPE_UNSPECIFIED and previous.get("generation_scope") == "site":
            details["generation_scope"] = "site"
    listings[key] = {"source": page_url, "fetched_at": stamp, "models": model_names,
                     "model_count": len(distinct_names), "models_sha256": hashlib.sha256(model_list_bytes).hexdigest(),
                     **details}
    if (observer := _website_catalogue_observer.get()) is not None:
        observer({"host": host, "source": page_url, "observed_at": stamp, "complete": True,
                  "mode": "written_receipt", "status": "captured", "models": list(model_names),
                  "source_kind": details.get("source_kind", "website_public"),
                  "login_verified": details.get("login_verified") is True,
                  "page_count": page_count, "endpoint_rows": observed_endpoint_rows,
                  "visible_directory": visible_directory is True})
    if website_session or account_binding is not None:
        return
    for section in sections:
        existing = body.get(section)
        if existing is not None and (
                not isinstance(existing, dict) or existing.get("inventory_source") != "browser"):
            continue
        names = filter_models(model_names, section, endpoint_rows)
        body[section] = {"source": page_url, "fetched_at": stamp, "complete": True,
                         "models": names, "inventory_source": "browser", **details}


def _current_chrome_models(page_url: str, host: str, *, login: bool = False, pin: str | None = None,
                           visible_only: bool = False, incognito_only: bool = False,
                           native_login_url: str | None = None, reference_directory: str | None = None,
                           login_method: str = "", evidence: dict | None = None, github_account: str = "",
                           site_account: str = "", expected_site_user_fingerprint: str = "", profile_url: str = "",
                           timeout_sec: int = 45, reuse_site_session: bool = False,
                           expected_window_handle: int | None = None, expected_browser_pid: int | None = None, verified_login_binding: bool = False,
                           accept_hollow_terms_once: bool = False) -> list[str]:
    """Use the already-open Chrome window (no new profile) through UIA."""
    helper = Path(__file__).with_name("chrome_current_inventory.ps1")
    if not helper.is_file():
        if visible_only:
            raise _InventoryNotice("缺少读取当前 Chrome 窗口所需的组件。")
        return []
    native = bool(native_login_url)
    if accept_hollow_terms_once and not (
            accept_hollow_terms_once is True and host == "hollowapi.cv" and page_url == _HOLLOW_PAGE
            and native_login_url == _HOLLOW_LOGIN and login_method == "saved_password" and site_account
            and not (login or profile_url or github_account or reuse_site_session or visible_only)):
        raise _InventoryNotice("单次协议确认仅适用于 Hollow 本站登录入口。")
    if host == "hollowapi.cv" and native and not accept_hollow_terms_once:
        raise _InventoryNotice("Hollow 登录需本次单独同意用户协议及隐私政策。")
    if login_method == "site_portal" and (not native or site_account or profile_url or login
            or _PORTAL_PAGES.get(host) != (page_url, native_login_url)):
        raise InventoryError("登录入口与本站模型页未配对。")
    if login_method == "saved_password" and (not native or not site_account):
        raise _InventoryNotice("保存密码采集缺少经过核对的站点账号。")
    if native:
        from checkin_bridge import _http_origin
        if not _http_origin(page_url) or _http_origin(native_login_url) != _http_origin(page_url):
            raise _InventoryNotice("浏览器登录入口与模型页来源不一致。")
        expected_profile = "/console/personal" if host == "ccll.xyz" else "/profile"
        if profile_url and (login_method != "saved_password" or _http_origin(profile_url) != _http_origin(page_url)
                            or urllib.parse.urlsplit(profile_url).path != expected_profile):
            raise _InventoryNotice("个人资料页与本站登录配方不符。")
    options = ["-IncognitoOnly"] if incognito_only or native else []
    if native:
        options.extend(["-OpenIncognito", "-ChromePath", _chrome(), "-LoginUrl", native_login_url])
        if login:
            options.append("-Login")
        if login_method in ("saved_password", "site_portal"):
            options.append("-UseSitePassword")
        if accept_hollow_terms_once:
            options.append("-AcceptHollowTermsOnce")
        if login_method == "site_portal":
            options.append("-SitePortal")
            if expected_site_user_fingerprint:
                options.extend(["-PortalAccountId", expected_site_user_fingerprint])
        if github_account:
            options.extend(["-GithubAccount", github_account])
        if site_account:
            options.extend(["-SiteAccount", site_account])
        if profile_url:
            options.extend(["-ProfileUrl", profile_url])
        if reference_directory:
            options.extend(["-ReferenceDirectory", str(reference_directory)])
    elif reuse_site_session:
        from checkin_bridge import _http_origin
        if (not incognito_only or not _http_origin(page_url) or _http_origin(profile_url) != _http_origin(page_url)
                or urllib.parse.urlsplit(profile_url).path != "/profile"):
            raise _InventoryNotice("已有会话的个人资料页与模型页来源不符。")
        options.extend(["-ReuseSiteSession", "-ProfileUrl", profile_url])
    elif visible_only:
        options.append("-VisibleOnly")
    if expected_site_user_fingerprint and login_method != "site_portal":
        options.extend(["-ExpectedSiteUserFingerprint", expected_site_user_fingerprint])
    if expected_window_handle is not None:
        options.extend(["-ExpectedWindowHandle", str(expected_window_handle)])
    if expected_browser_pid is not None:
        options.extend(["-ExpectedBrowserProcessId", str(expected_browser_pid)])
    if verified_login_binding and expected_window_handle is not None and expected_browser_pid is not None:
        options.append("-VerifiedLoginBinding")
    try:
        command = ["pwsh", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(helper),
                   "-Url", page_url, "-HostName", host, "-TimeoutSec", str(max(10, min(timeout_sec, 240))), *options]
        if native:
            # A Chrome child may outlive the script. Wait for pwsh's exit, independently of pipe EOF.
            with tempfile.TemporaryFile(mode="w+b") as output:
                proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                               timeout=max(60, min(timeout_sec, 240) + 35 + (min(timeout_sec, 45) + min(timeout_sec, 240) if login_method == "site_portal" or accept_hollow_terms_once else 0)))
                output.seek(0)
                text = output.read().decode("utf8", errors="replace")
        else:
            proc = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                  timeout=max(60, min(timeout_sec, 240) + 15))
            text = proc.stdout or ""
        if evidence is not None:
            for field in ("stage", "component_line", "error_type", "component_exit_code", "line", "auth_timeout_reason"):
                evidence.pop(field, None)
            evidence["complete"] = False
            if proc.returncode != 0:
                evidence["component_exit_code"] = proc.returncode
        lines = [line for line in text.splitlines() if line.strip().startswith("{")]
        if not lines:
            if visible_only or login_method in ("saved_password", "site_portal"):
                raise _InventoryNotice("Chrome 窗口读取组件没有返回页面结果。")
            return []
        data = json.loads(lines[-1])
        if not isinstance(data, dict):
            raise _InventoryNotice("Chrome 窗口读取组件返回格式错误。")
        # Trust only the observed process exit. Neither JSON nor a challenge can assert success.
        data.pop("component_exit_code", None)
        diagnostics = component_diagnostics(data)
        if evidence is not None:
            evidence.update(diagnostics)
            evidence.update({key: data[key] for key in (
                "navigation_reason", "navigation_attempts", "incomplete_cards", "githubAccountSelected", "passkeyRequested", "page_count", "catalog_url",
                "expected_model_count", "passwordSubmitted", "passwordFieldFocused", "passwordSuggestionSelected", "account_identity_verified",
                "pickerOpened", "pickerMatches", "hollowTermsChecked", "session_reused", "markerStep", "markerChecks", "emailFormOpened",
                "site_user_fingerprint", "window_handle", "browser_pid", "sameHost", "scheme", "explicitScheme", "identity_from_login_receipt",
            ) if key in data})
            if login_method == "site_portal" and data.get("account_fingerprint"):
                evidence["account_fingerprint"] = data["account_fingerprint"]
        if data.get("stage") == "human_verification_required":
            raise InventoryHumanVerification("本站要求人机验证，本次登录采集已结束（human_verification_required）。")
        if proc.returncode != 0 and data.get("ok") is True:
            if evidence is not None:
                evidence.update(stage="component_exit", complete=False)
            raise _InventoryNotice(f"Chrome 窗口读取组件执行失败（退出码 {proc.returncode}），已保留原清单。")
        if data.get("ok") is True:
            if (expected_site_user_fingerprint
                    and data.get("site_user_fingerprint") != expected_site_user_fingerprint):
                raise _InventoryNotice("当前 Chrome 窗口中的站点账号与登录回执不一致。")
            if expected_window_handle is not None and data.get("window_handle") != expected_window_handle:
                raise _InventoryNotice("模型清单窗口与本次登录窗口不一致。")
            if expected_browser_pid is not None and data.get("browser_pid") != expected_browser_pid:
                raise _InventoryNotice("模型清单浏览器与本次登录进程不一致。")
            if login_method in ("saved_password", "site_portal") and data.get("account_identity_verified") is not True:
                raise _InventoryNotice("登录后未能核验所选站点账号身份，已保留原清单。")
            evidence_complete = data.get("complete") is True
            if evidence is not None:
                evidence["complete"] = evidence_complete
            rows = _directory_rows(data.get("directory_tables"))
            if rows is None and evidence_complete and data.get("expected_model_count") == 0:
                rows = []
            if rows is not None:
                if evidence is not None:
                    evidence["endpoint_rows"] = rows
                if not evidence_complete:
                    raise _InventoryNotice("Chrome 未证明模型表和分页均已读完，已保留原清单。")
                return list(dict.fromkeys(row["name"] for row in rows if row["available"] is not False))
            if not evidence_complete:
                raise _InventoryNotice("Chrome 未证明模型清单完整，已保留原清单。")
            return [str(x) for x in (data.get("models") or [])]
        if reuse_site_session and data.get("stage") not in ("window", "site_identity_unverified"):
            raise _InventoryNotice("已有 Chrome 会话未能完整读取模型页，已保留原清单。")
        if visible_only:
            reason = {"window": "当前 Chrome 没有匹配该站模型页的无痕窗口。",
                      "ambiguous": "多个 Chrome 无痕窗口匹配该站模型页，无法确定当前账号。",
                      "paginated": "该模型表有多页，当前窗口只读操作未采集完整清单。请使用站点采集入口。",
                      "unreadable": "已匹配模型页，但未能读取该窗口的模型清单。",
                      "site_identity_unverified": "当前 Chrome 窗口中的站点账号与登录回执不一致。"}
            raise _InventoryNotice(reason.get(diagnostics.get("stage"), "Chrome 窗口读取失败。"))
        if native and data.get("stage") == "auth_timeout":
            reason = "no_redirect"
            if login_method in ("saved_password", "site_portal"):
                if data.get("passwordSubmitted") is True:
                    reason = "submitted"
                elif data.get("passwordSuggestionSelected") is True:
                    reason = "selected_unconfirmed"
                elif data.get("passwordFieldFocused") is True:
                    matches = data.get("pickerMatches")
                    if data.get("pickerOpened") is False:
                        reason = "picker_not_open"
                    elif data.get("pickerOpened") is True and type(matches) is int and matches == 0:
                        reason = "picker_no_match"
                    else:
                        reason = "fill_unconfirmed"
                else:
                    reason = "no_filled_form"
            elif data.get("passkeyRequested") is True:
                reason = "passkey_waiting"
            elif data.get("providerOpened") is True:
                reason = "provider_waiting"
            if evidence is not None:
                evidence["auth_timeout_reason"] = reason
            raise _InventoryNotice(_AUTH_TIMEOUT_REASONS[reason])
        if login_method in ("saved_password", "site_portal"):
            stage = diagnostics.get("stage", "unknown")
            raise InventoryError(f"本站保存密码采集未完成（{stage}），已保留原清单。")
    except RuntimeError:
        raise
    except Exception as exc:
        if login_method in ("saved_password", "site_portal"):
            raise InventoryError(f"本站保存密码组件执行失败（{type(exc).__name__}）。") from exc
        if visible_only:
            raise _InventoryNotice("当前 Chrome 窗口读取组件执行失败。") from exc
        return []
    return []


def _is_inventory_page(url: str, page_url: str, login_url: str | None) -> bool:
    actual = urllib.parse.urlsplit(url)
    wanted = urllib.parse.urlsplit(page_url)
    if (actual.scheme.lower(), actual.netloc.lower()) != (wanted.scheme.lower(), wanted.netloc.lower()):
        return False
    if login_url:
        login = urllib.parse.urlsplit(login_url)
        if (actual.netloc.lower(), actual.path.rstrip("/")) == (login.netloc.lower(), login.path.rstrip("/")):
            return False
    auth_path = r"(?:^|/)(?:login|sign[-_]?in|oauth|authorize|auth|passkey|password)(?:/|$)"
    route = actual.fragment.removeprefix("!")
    return not (re.search(auth_path, actual.path, re.I) or
                (route.startswith("/") and re.search(auth_path, route.split("?", 1)[0], re.I)))


def _inventory_login_gate(page, page_url, login_url):
    actual, target = map(urllib.parse.urlsplit, (page.url, page_url))
    if (actual.scheme, actual.netloc) != (target.scheme, target.netloc):
        return (actual.scheme == "https" and actual.hostname == "github.com"
                and actual.path in ("/login", "/session", "/login/oauth/authorize"))
    if not _is_inventory_page(page.url, page_url, login_url):
        return True
    # Some pricing pages keep an optional sign-in form next to their public model table.
    if page.locator("table:visible, [role=table]:visible, [role=grid]:visible").count():
        if _directory_rows(page.evaluate(_DIRECTORY_CELLS)):
            return False
    if re.search(r"(?:^|/)(?:models?|pricing|catalog)(?:/|$)", actual.path, re.I):
        tables = page.locator("table:visible, [role=table]:visible, [role=grid]:visible")
        for table in tables.all():
            headings = table.locator("th, [role=columnheader]")
            if (any(re.search(r"(?:\bmodel(?:s| name| id)?\b|模型|型号)", text, re.I)
                    for text in headings.all_inner_texts())
                    and any(_models_from_text(text) for text in table.locator("td, [role=cell], [role=gridcell]").all_inner_texts())):
                return False
    if page.locator("input[type=password]:visible").count():
        return True
    login_action = re.compile(r"^(?:sign\s*in|log\s*in|登录|登入|Continue with GitHub|Sign in with GitHub|使用\s*GitHub\s*登录|GitHub\s*登录)$", re.I)
    form = page.locator("form:visible")
    if form.count() and form.get_by_role("button", name=login_action).or_(form.get_by_role("link", name=login_action)).first.is_visible():
        return True
    required = re.compile(r"^(?:请先登录|(?:请先|请)?登录后(?:才可|才能)?(?:查看|可见)(?:模型(?:列表|清单)?|价格|定价)?|"
                          r"(?:please )?(?:sign|log) in to (?:view|see|access) (?:the )?(?:models?(?: list| catalog)?|pricing))"
                          r"[.!。！ ]*$", re.I)
    return page.get_by_text(required).first.is_visible()


_HOLLOW_PAGE = "https://hollowapi.cv/pricing"
_HOLLOW_LOGIN = "https://hollowapi.cv/sign-in"


def _catalog_goto(page, address, evidence, stage, timeout_ms, *, wait_until="domcontentloaded"):
    """Give navigation failures a stable, non-sensitive stage without recording the URL."""
    from playwright.sync_api import TimeoutError as PageTimeout
    try:
        return page.goto(address, wait_until=wait_until, timeout=timeout_ms)
    except (PageTimeout, TimeoutError):
        reason = stage + "_timeout"
        if evidence is not None:
            evidence.update(stage=reason, complete=False, page_count=0, login_verified=False)
        raise InventoryError(f"网页导航超时（{reason}），未取得本次完整目录。") from None


def _hollow_public_directory(context, page, evidence, timeout_ms, headless):
    """Read every visible card without importing cookies, account data or a rewards flow."""
    receipts = []
    challenge = False

    def limit(route):
        nonlocal challenge
        request = route.request
        parsed = urllib.parse.urlsplit(request.url)
        if re.search(r"challenge|turnstile|captcha", parsed.netloc + parsed.path, re.I):
            challenge = True
            return route.abort()
        if (parsed.scheme != "https" or parsed.netloc != "hollowapi.cv"
                or request.method not in ("GET", "HEAD") or request.resource_type in ("websocket", "eventsource")
                or re.search(r"/(?:check-?in|rewards?|claim|sign-?out|logout|order|purchase|donate|activate|"
                             r"readall|user/token|oauth|callback)(?:/|$)", parsed.path, re.I)):
            return route.abort()
        return route.continue_()

    def observe(response):
        nonlocal challenge
        if response.headers.get("cf-mitigated", "").casefold() == "challenge":
            challenge = True
        if (response.url == "https://hollowapi.cv/api/pricing" and response.request.method == "GET"
                and response.request.resource_type in ("fetch", "xhr")):
            receipts.append(response)

    context.route("**/*", limit)
    page.on("response", observe)
    evidence.update(source_kind="public", complete=False, visible_directory=False, page_count=0)
    response = _catalog_goto(page, _HOLLOW_PAGE, evidence, "public_catalog", timeout_ms, wait_until="commit")
    evidence.update(document_status=response.status if response else None)
    closed = False
    deadline = time.monotonic() + min(90, max(15, timeout_ms / 1000 * 2))
    while time.monotonic() < deadline:
        page.wait_for_timeout(600)
        if (challenge or re.search(r"just a moment|attention required.*cloudflare", page.title(), re.I)
                or page.locator('iframe[src*="challenges.cloudflare.com"], iframe[src*="captcha"]').count()
                or page.get_by_text(re.compile(r"^(?:验证您是真人|人机验证|Verify you are human)$", re.I)).first.is_visible()):
            evidence["stage"] = "human_verification_required"
            raise InventoryHumanVerification("本站要求人机验证，本次网页采集已结束（human_verification_required）。")
        if page.url != _HOLLOW_PAGE or not response or response.status != 200:
            break
        modal = page.locator('[role="dialog"]:visible')
        if modal.count():
            if not closed and modal.count() == 1 and any(
                    line.strip().upper() == "SUPPORT HOLLOW" for line in modal.inner_text().splitlines()):
                close = modal.get_by_role("button", name="Close", exact=True)
                if close.count() == 1 and not close.evaluate(
                        "el => Boolean(el.form || el.closest('a[href], [formaction]'))"):
                    close.click(timeout=2500)
                    closed = True
            continue
        if not receipts or not page.get_by_role("heading", level=3).count():
            continue
        if any(r.status != 200 for r in receipts):
            break
        replies = [_pricing_rows(r.json()) for r in receipts]
        rows = replies[-1]
        if not rows or any(other != rows for other in replies):
            break
        names = list(dict.fromkeys(r["name"] for r in rows))
        if (len(names) != len(rows) or not _visible_pricing_cards(page, rows)
                or not page.get_by_role("button", name=re.compile(r"^(?:所有分组|全部分组|All Groups)$", re.I),
                                        pressed=True).count()
                or not page.get_by_role("button", name=re.compile(
                    r"^(?:所有供应商|全部供应商|All Vendors|All Providers)\s+" + str(len(names)) + "$", re.I),
                    pressed=True).count()):
            continue
        if not headless:
            _ensure_chrome_maximized(page)
        if challenge or page.url != _HOLLOW_PAGE or modal.count() or len(receipts) != len(replies):
            continue
        evidence.update(complete=True, page_count=1, catalog_url=page.url, visible_directory=True,
                        endpoint_rows=rows, model_evidence="pricing_api", catalog_unauthorized=False)
        return names
    evidence["stage"] = "hollow_directory_unverified"
    return []


def _close_popups(page) -> None:
    try:
        for loc in page.locator("button, [role=button]").all():
            try:
                text = (loc.inner_text() or "").strip()
                if text not in {"Close", "Close Notice", "Got it", "I understand",
                                "知道了", "关闭", "关闭公告", "×", "✕"}:
                    continue
                # A close label may also belong to a submit button or a persistent notice action.
                if loc.evaluate("""el => Boolean(el.closest('a[href], [formaction]') ||
                        (el.form && ['submit','reset'].includes(el.type)) ||
                        /mark.?as.?read|never.?show|do.?not.?show|don't.?show|已读|不再|今日关闭|今天不/i.test(
                          [el.title, el.getAttribute('aria-label'), el.getAttribute('data-action')].join(' ')))"""):
                    continue
            except Exception:
                continue
            try:
                loc.click(timeout=2500)
                page.wait_for_timeout(300)
            except Exception:
                pass
    except Exception:
        pass


def _account_profile(directory, origin, binding):
    origin_id = hashlib.sha256(str(origin).encode()).hexdigest()
    return Path(directory).expanduser().resolve() / "cpa-browser-sessions" / origin_id / binding


def _permanent_probe_denied(host: str) -> bool:
    from probe import PROBE_DENY, normalize_host
    h = normalize_host(host)
    return bool(h) and any(h == denied or h.endswith("." + denied) for denied in PROBE_DENY)


def _browser_probe_allowed(origin: str, deny_hosts=(), *, allow_login: bool = False) -> bool:
    from probe import probe_allowed, website_history_only
    if website_history_only(origin):
        return False
    if allow_login and _permanent_probe_denied(origin):
        return True
    return bool(probe_allowed(origin, deny_hosts)[0])


def _ensure_chrome_maximized(page, *, timeout_ms=3000):
    """Verify the window belonging to this page, including after a redirect."""
    session = None
    try:
        session = page.context.new_cdp_session(page)
        target = session.send("Browser.getWindowForTarget")
        window_id = target["windowId"]
        bounds = target["bounds"]
        if bounds.get("windowState") == "maximized":
            return
        end = time.monotonic() + timeout_ms / 1000
        states = ("normal", "maximized") if bounds.get("windowState") in ("minimized", "fullscreen") else ("maximized",)
        for state in states:
            # Chrome may restore its initial placement *after* accepting the first request.
            # One retry on the same window, within the original deadline, is safe.
            retried = False
            retry_at = time.monotonic() + max(0, end - time.monotonic()) / 2
            session.send("Browser.setWindowBounds", {"windowId": window_id, "bounds": {"windowState": state}})
            while time.monotonic() < end:
                current = session.send("Browser.getWindowBounds", {"windowId": window_id})["bounds"]
                if current.get("windowState") == state:
                    break
                if not retried and time.monotonic() >= retry_at:
                    retried = True
                    target = session.send("Browser.getWindowForTarget")
                    if target.get("windowId") != window_id:
                        raise _InventoryNotice("Chrome 采集窗口已变化，已暂停该站采集。")
                    session.send("Browser.setWindowBounds", {"windowId": window_id, "bounds": {"windowState": state}})
                page.wait_for_timeout(80)
            else:
                raise _InventoryNotice("Chrome 窗口最大化未通过核验，已暂停该站采集。")
    except InventoryError:
        raise
    except Exception as exc:
        raise _InventoryNotice("无法核实当前 Chrome 窗口的最大化状态。") from exc
    finally:
        if session is not None:
            try:
                session.detach()
            except Exception:
                # Cleanup cannot supersede the state check or the original navigation failure.
                pass


def capture_site(
    host: str,
    *,
    page_url: str,
    login_url: str | None = None,
    login: bool = False,
    pin: str | None = None,
    auto_login: bool = False,
    current_chrome: bool = False,
    headless: bool = True,
    profile: Path | None = None,
    wait_ms: int = 5000,
    timeout_ms: int = 30000,
    login_first: bool = False,
    login_method: str = "",
    evidence: dict | None = None,
    reference_directory: str | None = None,
    account_binding: str | None = None,
    model_page_hosts=(),
    deny_hosts=(),
    checkin_login=None,
    reuse_project_session=False,
    project_oauth=False,
    check_public_page=False,
) -> list[str]:
    """Open one site and return candidate model IDs.

    login=True may reuse an authorized session. A remaining login gate yields
    an empty result so unattended model selection can continue.
    """
    from site_inventory import model_page_host_allowed, normalize_host, probe_only, site_origin
    from probe import probe_allowed, website_history_only
    from checkin_bridge import _http_origin
    if website_history_only(host, page_url, login_url):
        raise InventoryError("该站仅保留历史，未访问网页或模型接口。")
    page_origin = _http_origin(page_url)
    origin = urllib.parse.urlunsplit((*urllib.parse.urlsplit(page_url)[:2], "", "", ""))
    authority = normalize_host(site_origin(origin))
    if not page_origin or not authority or not model_page_host_allowed(
            host, origin, {"model_page_hosts": model_page_hosts}) or (
            "://" in host and _http_origin(host) != page_origin) or (login_url and _http_origin(login_url) != page_origin):
        raise _InventoryNotice("站点、模型页和登录入口必须属于同一来源。")
    if (not _browser_probe_allowed(origin, deny_hosts, allow_login=login or auto_login)
            or probe_only(origin, allow_network=True, deny_hosts=deny_hosts,
                          for_website_login=login or auto_login or check_public_page)):
        return []
    try:
        from playwright.sync_api import Error as PlaywrightError, sync_playwright
    except ImportError as exc:
        raise RuntimeError("缺少 playwright；请安装 requirements-browser.txt") from exc

    if current_chrome:
        if evidence is not None:
            evidence["source_kind"] = "visible_session"
        return _current_chrome_models(page_url, host, visible_only=True, incognito_only=True, evidence=evidence)

    found: list[str] = []
    seen: set[str] = set()
    endpoint_rows = None
    catalog_complete = False
    catalog_page_count = 0
    catalog_url = page_url

    def add(values: Iterable[str], *, explicit_ids: bool = False) -> None:
        for raw in values:
            name = str(raw or "").strip()
            if not explicit_ids:
                name = name.strip(".,;:()[]{}\"'")
            if not name or len(name) > 120:
                continue
            if not ((STRUCTURED_MODEL_ID.fullmatch(name) or WEBSITE_MODEL_ID.fullmatch(name)) if explicit_ids else MODEL_RE.fullmatch(name)):
                continue
            key = name if explicit_ids else name.lower()
            if key not in seen:
                seen.add(key)
                found.append(name)

    with sync_playwright() as pw, ExitStack() as browsers:
        # A fresh context establishes whether the model page itself is public.
        anonymous = pw.chromium.launch(executable_path=_chrome(), headless=headless, chromium_sandbox=True,
                                       args=["--incognito", "--start-maximized"])
        browsers.callback(anonymous.close)
        if page_url == _HOLLOW_PAGE and not (profile or account_binding or reuse_project_session or checkin_login):
            options = {"viewport": {"width": 1550, "height": 960}} if headless else {"no_viewport": True}
            context = anonymous.new_context(**options, locale="zh-CN", service_workers="block")
            browsers.callback(context.close)
            return _hollow_public_directory(context, context.new_page(), evidence if evidence is not None else {},
                                            timeout_ms, headless)
        context = (anonymous.new_context(viewport={"width": 1440, "height": 1000}) if headless
                   else anonymous.new_context(no_viewport=True))
        with ExitStack() as contexts:
            contexts.callback(context.close)
            page = context.new_page()

            manual_sign_in = False
            reading_project_session = False
            catalog_unauthorized = False
            api_models = []
            pricing_rows = None
            using_pricing_rows = False
            document_status = None

            def on_response(response):
                nonlocal catalog_unauthorized, document_status, pricing_rows
                nonlocal catalog_complete, catalog_page_count, catalog_url
                try:
                    if (not manual_sign_in and response.request.is_navigation_request()
                            and response.frame == page.main_frame
                            and _is_inventory_page(response.url, page_url, login_url)):
                        document_status = response.status
                    if (manual_sign_in or not _is_inventory_page(page.url, page_url, login_url)
                            or not _is_inventory_page(response.url, page_url, login_url)):
                        return
                    if not re.search(r"model|pricing|catalog", urllib.parse.urlsplit(response.url).path, re.I):
                        return
                    if response.status == 401 and re.search(r"(?:^|/)(?:models?|pricing|catalog)/?$",
                                                            urllib.parse.urlsplit(response.url).path, re.I):
                        catalog_unauthorized = True
                    if page_url == _PRICE_BOARD_PAGE:
                        # Never promote an arbitrary /models response or page text to a complete price board.
                        if (response.url == _PRICE_BOARD_JSON and response.request.method == 'GET'
                                and response.frame == page.main_frame and response.request.redirected_from is None):
                            pricing_rows = None
                            if (response.status == 200 and page.url == page_url
                                    and 'json' in response.headers.get('content-type', '').lower()):
                                pricing_rows = _price_board_rows(response.json())
                        return
                    if not response.ok or response.status != 200 or endpoint_rows is not None:
                        return
                    ctype = (response.headers or {}).get("content-type", "")
                    if "json" not in ctype.lower():
                        return
                    payload = response.json()
                    if urllib.parse.urlsplit(response.url).path.rstrip("/") == "/api/pricing":
                        pricing_rows = _pricing_rows(payload)
                        if pricing_rows is not None:
                            catalog_complete = True
                            catalog_page_count = 1
                            catalog_url = response.url
                        return
                    if re.search(r"(?:^|/)models/?$", urllib.parse.urlsplit(response.url).path, re.I):
                        names = _complete_model_ids(payload)
                        if names is None:
                            return
                        api_models.extend(name for name in names if name not in api_models)
                        add(names, explicit_ids=True)
                        catalog_complete = True
                        catalog_page_count = 1
                        catalog_url = response.url
                        return
                    add(_walk_json(payload))
                except Exception:
                    return

            page.on("response", on_response)

            def read_catalog_page():
                nonlocal endpoint_rows, using_pricing_rows
                if page_url == _PRICE_BOARD_PAGE:
                    if catalog_unauthorized or not pricing_rows or not _visible_price_board(page, pricing_rows):
                        return None
                    rows = pricing_rows
                    using_pricing_rows = True
                else:
                    rows = _read_directory_rows(page, bool(pricing_rows or api_models or endpoint_rows))
                if rows is None and pricing_rows is not None and not catalog_unauthorized:
                    rows = pricing_rows
                    using_pricing_rows = True
                if rows is None:
                    if endpoint_rows is not None:
                        raise _InventoryNotice("分页缺少同一型号与协议表，已保留原清单。")
                    add(_models_from_text(page.locator("body").inner_text(timeout=timeout_ms)))
                    return None
                if endpoint_rows is None:
                    endpoint_rows = []
                    found.clear()
                    seen.clear()
                for row in rows:
                    if row not in endpoint_rows:
                        endpoint_rows.append(row)
                add((row["name"] for row in rows if row["available"] is not False), explicit_ids=True)
                if evidence is not None:
                    evidence["endpoint_rows"] = endpoint_rows
                return rows

            def collect_pages() -> None:
                nonlocal catalog_complete, catalog_page_count, catalog_url
                if (not _is_inventory_page(page.url, page_url, login_url)
                        or _inventory_login_gate(page, page_url, login_url)):
                    return
                if not reading_project_session:
                    _close_popups(page)
                if not _is_inventory_page(page.url, page_url, login_url):
                    return
                for _ in range(5):
                    page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
                    page.wait_for_timeout(700)
                if (not _is_inventory_page(page.url, page_url, login_url)
                        or _inventory_login_gate(page, page_url, login_url)):
                    found.clear()
                    seen.clear()
                    return
                if not headless:
                    _ensure_chrome_maximized(page)
                rows = read_catalog_page()
                if page_url == _PRICE_BOARD_PAGE and rows is None:
                    if evidence is not None:
                        evidence.update(visible_directory=False, stage="price_board_unverified")
                    return
                if using_pricing_rows:
                    visible = not catalog_unauthorized and (page_url == _PRICE_BOARD_PAGE or _visible_pricing_cards(page, rows))
                    if evidence is not None:
                        evidence["visible_directory"] = visible
                    catalog_complete = True
                    catalog_page_count = 1
                    catalog_url = page.url
                    return
                visited = set()
                page_count = 1 if rows is not None else 0
                reached_last_page = False
                for _ in range(1000 if rows is not None else 20):
                    nxt = page.locator(
                        ".semi-page-next:not(.semi-page-item-disabled), "
                        "[aria-label='Next' i]:not([aria-disabled='true']):not([disabled]), "
                        "[aria-label='Next page' i]:not([aria-disabled='true']):not([disabled]), "
                        "button:has-text('下一页'):not([disabled])"
                    )
                    if nxt.count() == 0:
                        reached_last_page = True
                        break
                    if rows is not None:
                        signature = json.dumps(rows, sort_keys=True)
                        if signature in visited:
                            raise _InventoryNotice("型号表翻页重复，已保留原清单。")
                        visited.add(signature)
                    confirmed = len(found)
                    try:
                        nxt.first.click(timeout=3000)
                    except Exception:
                        if rows is not None:
                            raise _InventoryNotice("型号表翻页失败，已保留原清单。")
                        break
                    page.wait_for_timeout(900)
                    if (not _is_inventory_page(page.url, page_url, login_url)
                            or _inventory_login_gate(page, page_url, login_url)):
                        if rows is not None:
                            raise InventoryError("型号表翻页离开目录，已保留原清单。")
                        del found[confirmed:]
                        seen.clear()
                        seen.update(model.lower() for model in found)
                        return
                    if rows is not None:
                        deadline = time.monotonic() + timeout_ms / 1000
                        while time.monotonic() < deadline:
                            if (not _is_inventory_page(page.url, page_url, login_url)
                                    or _inventory_login_gate(page, page_url, login_url)):
                                raise InventoryError("型号表翻页离开目录，已保留原清单。")
                            next_rows = _directory_rows(page.evaluate(_DIRECTORY_CELLS))
                            if next_rows is not None and next_rows != rows:
                                break
                            page.wait_for_timeout(200)
                        else:
                            raise _InventoryNotice("型号表未完成翻页，已保留原清单。")
                    if not headless:
                        _ensure_chrome_maximized(page)
                    rows = read_catalog_page()
                    if rows is not None:
                        page_count += 1
                else:
                    if rows is not None:
                        raise _InventoryNotice("型号目录超出分页上限，已保留原清单。")
                if reached_last_page and rows is not None:
                    catalog_complete = True
                    catalog_page_count = page_count
                    catalog_url = page.url
                    if evidence is not None:
                        evidence["visible_directory"] = bool(endpoint_rows and found and not catalog_unauthorized)
            def visit_and_collect(stage="public_catalog") -> None:
                nonlocal catalog_unauthorized, document_status, endpoint_rows, pricing_rows, using_pricing_rows
                nonlocal catalog_complete, catalog_page_count, catalog_url
                catalog_unauthorized = False
                pricing_rows = None
                using_pricing_rows = False
                document_status = None
                endpoint_rows = None
                catalog_complete = False
                catalog_page_count = 0
                if evidence is not None:
                    evidence.pop("visible_directory", None)
                catalog_url = page_url
                found.clear()
                seen.clear()
                api_models.clear()
                if evidence is not None:
                    evidence.pop("endpoint_rows", None)
                try:
                    if not headless:
                        _ensure_chrome_maximized(page)
                    response = _catalog_goto(page, page_url, evidence, stage, timeout_ms)
                    if not headless:
                        _ensure_chrome_maximized(page)
                except PlaywrightError:
                    if document_status != 401:
                        raise
                    catalog_unauthorized = True
                    return
                if response is not None:
                    document_status = response.status
                page_title = page.title()
                if ((response is not None and response.headers.get("cf-mitigated", "").casefold() == "challenge")
                        or page.locator('iframe[src*="challenges.cloudflare.com"]:visible, '
                                        'iframe[src*="/recaptcha/"]:visible, iframe[src*="hcaptcha.com"]:visible').count()
                        or (isinstance(page_title, str) and re.fullmatch(
                            r"(?:Just a moment[.!… ]*|Attention Required!\s*\|\s*Cloudflare)",
                            page_title.strip(), re.I))):
                    if evidence is not None:
                        evidence.update(stage="human_verification_required", complete=False, page_count=0)
                    raise InventoryHumanVerification("本站要求人机验证，本次网页采集已结束（human_verification_required）。")
                if document_status is not None and document_status >= 400:
                    catalog_unauthorized = document_status == 401 and (
                        response is None or _is_inventory_page(response.url, page_url, login_url))
                    return
                page.wait_for_timeout(wait_ms)
                collect_pages()
                if (not _is_inventory_page(page.url, page_url, login_url)
                        or _inventory_login_gate(page, page_url, login_url)):
                    found.clear()
                    seen.clear()
                    return
                if catalog_unauthorized and endpoint_rows is None:
                    found.clear()
                    seen.clear()
                    add(api_models, explicit_ids=True)
                    return
                a_directory = re.search(r"(?:^|/)(?:models?|pricing|catalog)(?:/|$)", urllib.parse.urlsplit(page.url).path, re.I)
                if (page_url != _PRICE_BOARD_PAGE and endpoint_rows is None and (not found or not a_directory)
                        and _is_inventory_page(page.url, page_url, login_url)
                        and not _inventory_login_gate(page, page_url, login_url)):
                    # Logged-in dashboards often put models behind a visible
                    # "模型 / Models / 定价" link, not on the landing page.
                    for loc in page.locator("a, button, [role=button]").all():
                        try:
                            text = (loc.inner_text() or "").strip()
                        except Exception:
                            continue
                        if not re.search(r"模型|\bmodels?\b|定价|\bpricing\b|可用模型", text, re.I):
                            continue
                        if re.search(r"logout|sign\s*out|退出|删除", text, re.I):
                            continue
                        href = loc.get_attribute("href")
                        if isinstance(href, str) and not _is_inventory_page(urllib.parse.urljoin(page.url, href), page_url, login_url):
                            continue
                        try:
                            loc.click(timeout=2500)
                            page.wait_for_timeout(wait_ms)
                            if not _is_inventory_page(page.url, page_url, login_url):
                                return
                            collect_pages()
                            if found or (endpoint_rows is not None and not catalog_unauthorized):
                                break
                        except Exception:
                            continue

            def record_evidence():
                if evidence is not None:
                    denied_empty = catalog_unauthorized and not endpoint_rows and not found
                    if denied_empty:
                        evidence.pop("endpoint_rows", None)
                    evidence.update(document_status=document_status, catalog_unauthorized=catalog_unauthorized,
                                    complete=catalog_complete and not denied_empty,
                                    page_count=0 if denied_empty else catalog_page_count,
                                    catalog_url=catalog_url,
                                    model_evidence=("pricing_api" if using_pricing_rows else
                                                    "directory_table" if endpoint_rows is not None else
                                                    "models_api" if found and set(found) <= set(api_models) else
                                                    "models_api_and_page" if found and api_models else
                                                    "page_candidates" if found else "none"))

            if checkin_login is not None:
                checked = checkin_login(context, page_url)
                if evidence is not None:
                    evidence.update(source_kind="browser_session", account_verified=True, checked_in=checked)
                visit_and_collect("return_catalog")
                record_evidence()
                return found
            visit_and_collect()
            record_evidence()
            login_gate = not found and not endpoint_rows and (catalog_unauthorized or (
                (document_status is None or document_status < 400) and _inventory_login_gate(page, page_url, login_url)))
            if login_gate:
                catalog_complete = False
                catalog_page_count = 0
                if evidence is not None:
                    evidence.pop("endpoint_rows", None)
                    evidence.update(complete=False, page_count=0)
            # Some pricing frontends redirect anonymous users even when their same-origin catalog is public.
            if (login_gate and page_url != _PRICE_BOARD_PAGE and urllib.parse.urlsplit(page_url).path.rstrip("/") == "/pricing"
                    and probe_allowed(origin, deny_hosts)[0] and probe_allowed(host, deny_hosts)[0]):
                catalog_url = urllib.parse.urljoin(origin, "/api/pricing")
                reply = None
                try:
                    reply = context.request.get(catalog_url, headers={"Accept": "application/json"},
                                                max_redirects=0, timeout=min(timeout_ms, 6000))
                    if reply.ok and "application/json" in reply.headers.get("content-type", "").lower():
                        rows = _pricing_rows(reply.json())
                        if rows is not None:
                            endpoint_rows = rows
                            add((row["name"] for row in rows), explicit_ids=True)
                            login_gate = False
                            catalog_complete = True
                            catalog_page_count = 1
                            if evidence is not None:
                                evidence.update(endpoint_rows=rows, model_evidence="pricing_api", catalog_url=catalog_url,
                                                complete=True, page_count=1)
                except (PlaywrightError, ValueError):
                    pass
                finally:
                    if reply is not None:
                        reply.dispose()
            if evidence is not None:
                evidence.update(public_models=len(found), public_page_status=document_status,
                                login_gate=bool(login_gate), opened_login=False, source_kind="public")
            if (login_gate or login) and reuse_project_session and not account_binding:
                if os.name == "nt":
                    visible = {}
                    names = _current_chrome_models(page_url, host, incognito_only=True, evidence=visible)
                    if names or "endpoint_rows" in visible:
                        if evidence is not None:
                            evidence.update(visible, source_kind="website_session", project_session="current_window",
                                            model_evidence="directory_table" if "endpoint_rows" in visible else "page_candidates")
                        return names
                directory = HERE / "browser-profile"
                if directory.resolve() == directory and (directory / "Default").is_dir():
                    reading_project_session = True
                    if evidence is not None:
                        evidence["project_session"] = "unavailable"
                    contexts.close()
                    browsers.close()
                    try:
                        context = pw.chromium.launch_persistent_context(str(directory), executable_path=_chrome(),
                            headless=headless, chromium_sandbox=True, service_workers="block",
                            **({} if headless else {"args": ["--incognito", "--start-maximized"], "no_viewport": True}))
                        contexts.callback(context.close)
                        def read_request(route):
                            request = route.request
                            dest = _http_origin(request.url)
                            hosts = ("connect.linux.do", "linux.do") if login_method == "linuxdo" else ("github.com",)
                            provider = manual_sign_in and dest in {("https", host, 443) for host in hosts}
                            callback = manual_sign_in and dest == page_origin and request.method == "POST" and re.match(
                                r"^/(?:api/)?(?:oauth|auth)/", urllib.parse.urlsplit(request.url).path)
                            refresh = (dest == page_origin and request.method == "POST"
                                       and urllib.parse.urlsplit(request.url).path == "/api/user/auth/refresh")
                            if (request.method not in ("GET", "HEAD", "OPTIONS") and not callback and not refresh) or (
                                    request.is_navigation_request() and dest != page_origin and not provider):
                                route.abort()
                            else:
                                route.continue_()
                        context.route("**/*", read_request)
                        page = context.new_page()
                        page.on("response", on_response)
                        visit_and_collect("return_catalog")
                        login_verified = False
                        if login and login_url and login_method in ("passkey", "linuxdo"):
                            provider_status = {}
                            manual_sign_in = True
                            if evidence is not None:
                                evidence["opened_login"] = True
                            try:
                                if not headless:
                                    _ensure_chrome_maximized(page)
                                _catalog_goto(page, login_url, evidence, "login_entry", timeout_ms)
                                if not headless:
                                    _ensure_chrome_maximized(page)
                                returned = _wait_for_operator_login(
                                    page, page_url, login_url, login_method, timeout_ms=timeout_ms,
                                    provider_status=provider_status)
                            except TimeoutError:
                                returned = None
                                if evidence is not None:
                                    evidence["stage"] = "auth_timeout"
                            finally:
                                manual_sign_in = False
                            if returned is not None and _http_origin(returned.url) == page_origin:
                                if returned is not page:
                                    page = returned
                                    page.on("response", on_response)
                                visit_and_collect("return_catalog")
                                login_verified = bool(catalog_complete and (found or endpoint_rows is not None))
                            elif evidence is not None and provider_status:
                                evidence["project_oauth"] = provider_status.get("project_oauth")
                        record_evidence()
                        if evidence is not None:
                            has_catalog = bool(found) or (endpoint_rows is not None and not catalog_unauthorized)
                            evidence["project_session"] = "catalog" if has_catalog else "no_catalog"
                            if has_catalog:
                                evidence["source_kind"] = "website_session"
                            if login_verified:
                                evidence.update(source_kind="website_session", login_verified=True)
                    except PlaywrightError:
                        found.clear()
                        if evidence is not None:
                            evidence.pop("endpoint_rows", None)
                    return found
            if found or not (login and profile and account_binding and login_gate):
                return found
            contexts.close()
            browsers.close()
            if not re.fullmatch(r"[0-9a-f]{64}", account_binding):
                raise InventoryError("账号清单缺少有效绑定。")
            directory = _account_profile(profile, page_origin, account_binding)
            context = pw.chromium.launch_persistent_context(str(directory), executable_path=_chrome(),
                                                          chromium_sandbox=True,
                                                          headless=headless,
                                                          **({"viewport": {"width":1440,"height":1000}} if headless else
                                                             {"args": ["--incognito", "--start-maximized"], "no_viewport": True}))
            contexts.callback(context.close)
            page = context.pages[0] if context.pages else context.new_page()
            page.on("response", on_response)
            visit_and_collect("return_catalog")
            if (not found and not (endpoint_rows is not None and catalog_complete and not catalog_unauthorized)
                    and login_url and login_method in ("passkey", "linuxdo")
                    and (catalog_unauthorized or _inventory_login_gate(page, page_url, login_url))):
                manual_sign_in = True
                if evidence is not None:
                    evidence["opened_login"] = True
                if not headless:
                    _ensure_chrome_maximized(page)
                _catalog_goto(page, login_url, evidence, "login_entry", timeout_ms)
                if not headless:
                    _ensure_chrome_maximized(page)
                try:
                    returned = _wait_for_operator_login(page, page_url, login_url, login_method,
                                                        timeout_ms=timeout_ms, provider_status=evidence)
                except TimeoutError:
                    returned = None
                    if evidence is not None:
                        evidence["stage"] = "auth_timeout"
                finally:
                    manual_sign_in = False
                if returned is not None and _http_origin(returned.url) == page_origin:
                    if returned is not page:
                        page = returned
                        page.on("response", on_response)
                    visit_and_collect("return_catalog")
            if evidence is not None and found:
                evidence["source_kind"] = "browser_session"
            record_evidence()
            return found


def _wait_for_operator_login(page, page_url, login_url, method, timeout_ms=30000, provider_status=None):
    """Resume when the selected site's page returns, including a same-URL dashboard."""
    finish_by = time.monotonic() + min(timeout_ms / 1000, 120)
    opened_provider = False
    existing_pages = set()
    provider_name = re.compile(r"^(?:github_logo\s+)?(?:Continue with GitHub|Sign in with GitHub|Login with GitHub|GitHub 登录|使用\s*GitHub\s*登录|GitHub)$", re.I)
    if method == "linuxdo":
        provider_name = re.compile(r"^(?:linux\s*do\s*)?(?:(?:continue|sign in|log in) with |使用\s*)?linux\s*do(?:\s*登录)?$", re.I)
    def provider_control_for(tab):
        control = tab.get_by_role("button", name=provider_name).or_(tab.get_by_role("link", name=provider_name))
        visible_label = provider_name if method == "linuxdo" else re.compile(
            r"^(?:github\s*)?(?:continue with github|sign in with github|login with github)$", re.I)
        rendered = tab.locator("button:visible,a:visible,[role=button]:visible").filter(has_text=visible_label)
        return control.or_(rendered).first
    signed_in = re.compile(r"^(?:Log\s*out|Sign\s*out|退出登录|退出账号|登出)$", re.I)
    while time.monotonic() < finish_by:
        candidates = []
        if opened_provider:
            candidates = [tab for tab in page.context.pages if tab not in existing_pages
                          and not tab.is_closed() and tab.opener() is page]
        if not page.is_closed():
            candidates.append(page)
        if not candidates:
            raise RuntimeError("登录窗口已关闭")
        for tab in candidates:
            location = urllib.parse.urlsplit(tab.url)
            if method == "linuxdo" and location.scheme == "https" and location.netloc.lower() in ("connect.linux.do", "linux.do"):
                try:
                    title = tab.title()
                    body = tab.locator("body").inner_text(timeout=1000)
                    challenge_frame = tab.locator(
                        'iframe[src*="challenges.cloudflare.com"], iframe[src*="captcha"], '
                        'iframe[src*="recaptcha"], .cf-turnstile, .g-recaptcha'
                    ).count() > 0
                except Exception:
                    title, body, challenge_frame = "", "", False
                if (challenge_frame or re.search(r"Access Verification|Just a moment|Verify you are human|完成人机验证|请完成(?:以下)?人机验证|captcha|turnstile",
                                                 str(title) + "\n" + str(body), re.I)):
                    if provider_status is not None:
                        provider_status["project_oauth"] = "human_verification_required"
                    raise InventoryHumanVerification("LinuxDo 登录遇到人机验证，已停止本站采集。")
            if provider_status is not None and location.scheme == "https" and method == "linuxdo" and location.netloc.lower() in ("connect.linux.do", "linux.do"):
                if location.path.rstrip("/") in ("/login", "/session", "/signup") or tab.locator('input[type=password]:visible').count():
                    provider_status["project_oauth"] = "linuxdo_verification"
                    return None
                if tab.get_by_role("button", name=re.compile(r"^(?:Allow|Authorize|允许|授权)$", re.I)).first.is_visible():
                    provider_status["project_oauth"] = "linuxdo_consent"
                    return None
                provider_status["project_oauth"] = "linuxdo_authorization_pending"
            if provider_status is not None and method != "linuxdo" and location.scheme == "https" and location.netloc.lower() == "github.com":
                if tab.get_by_role("button", name=re.compile(r"^Authorize |^授权", re.I)).first.is_visible():
                    provider_status["project_oauth"] = "github_consent"
                    return None
                path = location.path.rstrip("/")
                if path == "/login" or re.match(r"^/(?:sessions?|login/(?:passkey|device|two_factor))(?:/|$)", path):
                    provider_status["project_oauth"] = "github_verification"
                    return None
                provider_status["project_oauth"] = "github_authorization_pending"
            if not _is_inventory_page(tab.url, page_url, None) or _inventory_login_gate(tab, page_url, None):
                continue
            # A protected business page can render a login form and then the
            # dashboard at exactly the same address.
            logout = tab.get_by_text(signed_in).first
            current_path = urllib.parse.urlsplit(tab.url).path.rstrip("/")
            known_dashboard = re.match(r"^/(?:dashboard|console|usage-logs)(?:/|$)", current_path, re.I)
            target_path = urllib.parse.urlsplit(page_url).path.rstrip("/")
            returned = _is_inventory_page(tab.url, page_url, login_url) and (
                known_dashboard or (target_path and current_path == target_path))
            provider_control = provider_control_for(tab)
            if not provider_control.is_visible() and (logout.is_visible() or returned):
                if provider_status is not None:
                    provider_status["project_oauth"] = "returned_to_site"
                return tab
        if method in ("passkey", "linuxdo") and not opened_provider and not page.is_closed():
            actual = urllib.parse.urlsplit(page.url)
            expected = urllib.parse.urlsplit(login_url)
            if (actual.scheme, actual.netloc) == (expected.scheme, expected.netloc):
                button = provider_control_for(page)
                if button.is_visible():
                    existing_pages = set(page.context.pages)
                    button.click(timeout=min(timeout_ms, 3000))
                    opened_provider = True
                    if provider_status is not None:
                        provider_status["project_oauth"] = "provider_opened"
        active = next((tab for tab in reversed(candidates) if not tab.is_closed()), None)
        if active is not None:
            active.wait_for_timeout(300)
    if provider_status is not None and not opened_provider:
        provider_status["project_oauth"] = "no_linuxdo_control" if method == "linuxdo" else "no_github_control"
    raise TimeoutError("等待站点登录完成超时")


def _native_models_after_gate(host, page_url, login_url, reference_directory, method, evidence=None, github_accounts=None):
    visible = _current_chrome_models(page_url, host, incognito_only=True, evidence=evidence)
    if visible:
        return visible
    if method == "linuxdo":
        return []
    choice = {}
    if github_accounts and method == "passkey":
        if not isinstance(github_accounts, list) or not all(isinstance(a, str) and re.fullmatch(
                r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", a) for a in github_accounts):
            raise _InventoryNotice("站点配置中的 GitHub 账号名无效。")
        choice["github_account"] = secrets.choice(list(dict.fromkeys(github_accounts)))
    return _current_chrome_models(page_url, host, incognito_only=True, native_login_url=login_url,
                                  reference_directory=reference_directory, login_method=method, evidence=evidence, **choice)


def collect_saved_password_site(host, sites_path, inventory_path, *, reference_directory=None, log=None,
                                require_authenticated=False, evidence=None):
    """Automatic AnyRouter saved-password login + model catalog.

    The generic capture path needs an explicitly selected browser profile and
    account binding; batch generation does not have one.  The reference
    project already knows how to pick the saved-password representative and
    verify the profile, so use that path and write its receipt here.
    """
    from site_inventory import commit_inventory_view, inventory_view
    import checkin_bridge
    cfg = _load_sites(Path(sites_path)).get(host, {})
    page_url = str(cfg.get("page") or "").strip()
    login_url = str(cfg.get("login_url") or "").strip()
    if not page_url or not login_url:
        raise _InventoryNotice("AnyRouter 缺少同源模型页或登录入口。")
    reference = checkin_bridge.catalog_root(reference_directory)
    report = evidence
    evidence = {}
    try:
        models = _read_saved_password_catalog(host, page_url, login_url, reference, evidence)
    except Exception as exc:
        if require_authenticated or isinstance(exc, InventoryHumanVerification):
            if report is not None:
                report.update(component_diagnostics(evidence))
                stage = evidence.get("stage")
                if isinstance(stage, str) and stage in _LOGIN_STAGES:
                    report["stage"] = stage
                reason = evidence.get("auth_timeout_reason")
                if isinstance(reason, str) and reason in _AUTH_TIMEOUT_REASONS:
                    report["auth_timeout_reason"] = reason
            raise
        # The generic current-Chrome path can reuse an already authenticated
        # AnyRouter tab even when the reference account roster is stale.
        return collect_logged_in_site(
            host, sites_path, inventory_path, allow_login=True, current_only=False,
            headless=True, reference_directory=reference, login_log=log, evidence=report,
        )
    complete = evidence.get("complete") is True
    pages = evidence.get("page_count")
    account = evidence.get("account_fingerprint")
    site_user = evidence.get("site_user_fingerprint")
    if not complete or type(pages) is not int or pages < 1:
        raise _InventoryNotice("AnyRouter 登录后缺少完整清单证据，已保留原清单。")
    if inventory_path:
        path = Path(inventory_path)
        original, inventory = inventory_view(path)
        record_browser_listing(inventory, host, page_url, models, website_session=True,
                               complete=True, login_verified=True, account_fingerprint=account,
                               site_user_fingerprint=site_user, page_count=pages,
                               endpoint_rows=evidence.get("endpoint_rows"))
        commit_inventory_view(path, original, inventory)
    return models


def _human_verification_error(exc: Exception) -> bool:
    """Recognize both the typed challenge and the login bridge's stage message."""
    return isinstance(exc, InventoryHumanVerification) or bool(re.search(
        r"人机验证|human_verification_required|\bchallenge\b|captcha|turnstile|linuxdo_verification",
        str(exc), re.IGNORECASE))


def _read_operator_models(inventory_path, host, page_url, *, recipe=None, allow_linuxdo_legacy=False):
    from site_inventory import load, model_page_host_allowed, normalize_host
    recipe = recipe if isinstance(recipe, dict) else {}
    inventory, _ = load(str(inventory_path), site_recipes={host: recipe})
    site = inventory.get(normalize_host(host), {}).get("site", {})
    listing = site.get("operator_listing", {})
    if listing.get("source") == page_url and listing.get("models"):
        return list(listing["models"])
    operator_page_allowed = model_page_host_allowed(host, listing.get("source", ""), recipe)
    model_page_allowed = model_page_host_allowed(host, page_url, recipe)
    if (allow_linuxdo_legacy and isinstance(listing, dict) and listing.get("complete") is True
            and listing.get("source_kind") == "operator_screenshot"
            and listing.get("temporary_exception") and operator_page_allowed
            and model_page_allowed and listing.get("models")):
        return list(listing["models"])
    legacy = site.get("public_listing", {})
    same_site = (model_page_host_allowed(host, legacy.get("source", ""), recipe)
                 and model_page_allowed)
    if (allow_linuxdo_legacy and isinstance(legacy, dict) and legacy.get("complete") is True
            and legacy.get("temporary_exception") and same_site and legacy.get("models")):
        return list(legacy["models"])
    raise _InventoryNotice("未找到此模型页的截图清单。")


def _resolve_reference_login(host, directory, recipe, method, login_url, reference_account_fingerprint=None):
    if reference_account_fingerprint is not None or (method == "auto" and recipe.get("id") == "anyrouter"):
        import checkin_bridge
        if reference_account_fingerprint is None:
            selected = checkin_bridge.reference_account_for_host(host, directory, login_method=method)
        else:
            selected = checkin_bridge.reference_account_for_host(
                host, directory, login_method=method, required_account_fingerprint=reference_account_fingerprint)
        return selected["login_method"], selected["login_url"], {"account": selected["account"]}
    return method, login_url, {}


def _bound_reference_identity(inventory_path, host, page_origin, binding, configured_fingerprint):
    import checkin_bridge
    from site_inventory import checked_on, inventory_view

    _original, data = inventory_view(Path(inventory_path))
    record = data.get(host, {}).get("site", {}).get("browser_model_lists", {}).get(binding, {})
    previous_account = previous_user = None
    if (record.get("login_verified") is True and record.get("complete") is True and checked_on(record)
            and checkin_bridge._http_origin(str(record.get("source") or "")) == page_origin):
        previous_account = record.get("account_fingerprint")
        previous_user = record.get("site_user_fingerprint")
    if configured_fingerprint and previous_account and configured_fingerprint != previous_account:
        raise _InventoryNotice("参考账号指纹与该凭据上次确认的账号不符，已保留原清单。")
    fingerprint = configured_fingerprint or previous_account
    if not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9a-f]{12}", fingerprint):
        raise _InventoryNotice("该凭据缺少已核验的参考账号绑定，已保留原清单。")
    return fingerprint, previous_user


def _ccll_saved_account(reference_directory, account=None):
    import checkin_bridge

    origin = "https://ccll.xyz"
    settings = json.loads((Path(reference_directory) / "config.json").read_text(encoding="utf-8-sig"))
    configured_dir = settings.get("browserUserDataDir")
    if configured_dir:
        user_data = (Path(reference_directory) / configured_dir).resolve()
    else:
        user_data = Path(os.environ["LOCALAPPDATA"]) / "Google" / "Chrome" / "User Data"
    profile = settings.get("browserProfile") or json.loads((user_data / "Local State").read_text(encoding="utf-8"))["profile"]["last_used"]
    if not isinstance(profile, str) or not profile or Path(profile).name != profile or profile in (".", ".."):
        raise _InventoryNotice("Chrome 资料目录无效。")
    names = set()
    for filename in ("Login Data", "Login Data For Account"):
        path = user_data / profile / filename
        if path.is_file():
            with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
                for (name,) in db.execute("SELECT DISTINCT username_value FROM logins WHERE signon_realm IN (?, ?) AND blacklisted_by_user=0", (origin, origin + "/")):
                    if isinstance(name, str) and name.strip() and not any(ord(c) < 32 for c in name):
                        names.add(name.strip())
    excluded = {value.casefold() for value in settings.get("excludedAccounts", []) if isinstance(value, str)}
    names = {name for name in names if name.casefold() not in excluded}
    if not names:
        raise _InventoryNotice("本机 Chrome 当前资料没有该站保存的代表账号。")
    selected = checkin_bridge.select_web_representative(Path(reference_directory), origin, "saved_password", sorted(names), account=account)
    return {"site_id": "ccll", "origin": origin, "profile_url": origin + "/console/personal", "account": selected,
            "account_fingerprint": hashlib.sha256(selected.encode()).hexdigest()[:12]}


def _read_oauth_catalog(host, page_url, reference_directory, evidence, *, account=None, login_host=None, log=None):
    import checkin_bridge

    login_host = login_host or host
    try:
        selected = checkin_bridge.reference_account_for_host(
            login_host, reference_directory, account=account, login_method="passkey")
    except (checkin_bridge.LoginBridgeError, ValueError, OSError) as exc:
        raise InventoryError(str(exc)) from None
    if (checkin_bridge._http_origin(selected["origin"]) != checkin_bridge._http_origin(page_url)
            or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", selected["account"])):
        raise _InventoryNotice("代表账号或站点登录来源未核验。")
    try:
        session = checkin_bridge.login_only_for_host(
            login_host, reference_directory, account=selected["account"],
            log=log or (lambda _: None), catalog_only=True)
    except (checkin_bridge.LoginBridgeError, ValueError, OSError) as exc:
        raise InventoryError(str(exc)) from None
    site_user = str(session.get("site_user_fingerprint") or "") if isinstance(session, dict) else ""
    if (not isinstance(session, dict) or session.get("ok") is not True or session.get("verified") is not True
            or session.get("reused") is True
            or checkin_bridge._http_origin(str(session.get("origin") or ""))
            != checkin_bridge._http_origin(page_url)
            or session.get("account_fingerprint") != selected["account_fingerprint"]
            or not re.fullmatch(r"[0-9a-f]{12}", site_user)):
        stage = session.get("stage", "login_identity_unverified") if isinstance(session, dict) else "login_identity_unverified"
        evidence.update(stage=stage, complete=False)
        if stage == "cleanup_failed" and isinstance(session.get("login_stage"), str) and re.fullmatch(
                r"[a-z][a-z0-9_-]{1,63}", session["login_stage"]):
            evidence["login_stage"] = session["login_stage"]
            stage = session["login_stage"] + " / " + stage
        raise InventoryError("参考项目 login-only 未核验本站代表账号（%s）。" % stage)
    evidence.update(source_kind="website_session", login_verified=True,
                    account_fingerprint=selected["account_fingerprint"], site_user_fingerprint=site_user,
                    identity_source=session.get("identity_source"), window_handle=session.get("window_handle"),
                    browser_pid=session.get("browser_pid"))
    return _collect_verified_and_close_window(
        page_url, host, selected["login_url"], session, evidence, checkin_bridge, log=log,
    )


_PORTAL_PAGES = {
    "api.12zx.net": (_PRICE_BOARD_PAGE, "https://api.12zx.net/login"),
    "ultrarouter.org": ("https://ultrarouter.org/pricing", "https://ultrarouter.org/sign-in"),
}


def _read_12zx_sso_catalog(host, page_url, login_url, reference, evidence, *, required_account=None,
                           deny_hosts=(), log=None):
    import checkin_bridge
    from probe import probe_allowed

    if (host != "api.12zx.net" or (page_url, login_url) != _PORTAL_PAGES.get(host)
            or not probe_allowed("https://www.12zx.net", deny_hosts)[0]
            or not probe_allowed(page_url, deny_hosts)[0]):
        raise _InventoryNotice("12ZX 登录与目录入口不匹配或已禁探。")
    try:
        session = checkin_bridge.login_12zx_catalog(reference, required_fingerprint=required_account,
                                                   deny_hosts=deny_hosts, log=log or (lambda _: None))
    except (checkin_bridge.LoginBridgeError, ValueError, OSError) as exc:
        raise InventoryError(str(exc)) from None
    account = session.get("account_fingerprint") if isinstance(session, dict) else None
    user = session.get("site_user_fingerprint") if isinstance(session, dict) else None
    if (not isinstance(session, dict) or session.get("ok") is not True or session.get("verified") is not True
            or session.get("reused") is True or session.get("origin") != "https://api.12zx.net"
            or session.get("identity_source") != "12zx_sso" or len(_login_window_constraints(session)) != 2
            or not isinstance(account, str) or not re.fullmatch(r"[0-9a-f]{12}", account)
            or (required_account is not None and account != required_account)
            or not isinstance(user, str) or not re.fullmatch(r"[0-9a-f]{12}", user)):
        stage = session.get("stage", "login_identity_unverified") if isinstance(session, dict) else "login_identity_unverified"
        evidence.update(stage=stage, complete=False)
        raise InventoryError("12ZX 登录未核验两个站点的同一代表账号及窗口（%s）。" % stage)
    evidence.update(source_kind="website_session", login_verified=True, account_fingerprint=account,
                    site_user_fingerprint=user, identity_source="12zx_sso")
    models = _collect_verified_and_close_window(page_url, host, login_url, session, evidence, checkin_bridge, log=log)
    # Pricing names alone do not identify which request protocols a model accepts.
    evidence["endpoint_rows"] = [{"name": name, "endpoint_types": [], "available": None} for name in models]
    return models


def _read_site_portal(host, page_url, login_url, reference_directory, evidence, *, pinned=""):
    """Read only the signed-in price board in the same owned browser window."""
    if _PORTAL_PAGES.get(host) != (page_url, login_url) or (pinned and not re.fullmatch(r"[0-9a-f]{12}", pinned)):
        raise InventoryError("登录入口与本站模型页未配对。")
    current = {}
    evidence.update(login_verified=False, complete=False, source_kind="website_session")
    try:
        models = _current_chrome_models(page_url, host, native_login_url=login_url,
                    reference_directory=str(reference_directory), login_method="site_portal",
                    expected_site_user_fingerprint=pinned, timeout_sec=80, evidence=current)
    finally:
        evidence.update(component_diagnostics(current))
        for name in ("navigation_reason", "navigation_attempts", "passwordSubmitted", "passwordSuggestionSelected", "passwordFieldFocused",
                     "pickerOpened", "pickerMatches", "incomplete_cards", "auth_timeout_reason"):
            if name in current:
                evidence[name] = current[name]
    fingerprint = current.get("account_fingerprint") or ""
    count = current.get("expected_model_count")
    if (current.get("account_identity_verified") is not True or current.get("passwordSubmitted") is not True
            or current.get("passwordSuggestionSelected") is not True
            or not isinstance(fingerprint,str) or not re.fullmatch(r"[0-9a-f]{12}",fingerprint)
            or current.get("site_user_fingerprint") != fingerprint or (pinned and pinned != fingerprint)
            or current.get("catalog_url") != page_url or current.get("complete") is not True
            or type(current.get("page_count")) is not int or current["page_count"] != 1
            or type(count) is not int or not models or len(set(models)) != count or len(models) != count
            or any(not STRUCTURED_MODEL_ID.fullmatch(name) for name in models)):
        raise _InventoryNotice("本站未取得完整目录或无法核对登录身份，保留原有清单。")
    # These native layouts do not declare a per-model endpoint. Never copy permissions
    # from an earlier public catalog or infer a protocol from a vendor badge.
    evidence.update(current,source_kind="website_session",login_verified=True)
    evidence["endpoint_rows"] = [{"name":name,"endpoint_types":[],"available":None} for name in models]
    return models


def _read_saved_password_catalog(host, page_url, login_url, reference_directory, evidence, *, account=None,
                                 accept_hollow_terms_once=False):
    import checkin_bridge

    if host == "hollowapi.cv" and not (accept_hollow_terms_once is True and page_url == _HOLLOW_PAGE
                                        and login_url == _HOLLOW_LOGIN):
        evidence.update(stage="hollow_consent_required", login_verified=False, complete=False)
        raise _InventoryNotice("Hollow 登录需本次单独同意用户协议及隐私政策，公开目录单列。")
    if host == "anyrouter.top" and sys.platform == "win32":
        current = {}
        try:
            candidates = _current_chrome_models(
                page_url, host, incognito_only=True, reuse_site_session=True,
                profile_url=urllib.parse.urljoin(page_url, "/profile"), evidence=current)
        except Exception:
            evidence.update(component_diagnostics(current))
            raise
        if current.get("session_reused") is True:
            profile_id = current.get("site_user_fingerprint")
            preferred = checkin_bridge.anyrouter_account_for_profile(host, reference_directory, profile_id)
            if preferred:
                selected = checkin_bridge.reference_account_for_host(
                    host, reference_directory, account=account, login_method="saved_password",
                    preferred_account_fingerprint=preferred)
                if selected["account_fingerprint"] == preferred:
                    checkin_bridge.verify_anyrouter_profile_binding(reference_directory, selected, profile_id)
                    if (current.get("complete") is True and isinstance(current.get("endpoint_rows"), list)
                            and type(current.get("page_count")) is int and current["page_count"] >= 1
                            and _is_inventory_page(current.get("catalog_url") or "", page_url, login_url)):
                        evidence.update(current, source_kind="website_session", account_fingerprint=preferred, login_verified=True)
                        return candidates
            # An unrelated/leftover Chrome window can be visible.  Fall through
            # to the selected saved-password account instead of aborting.
    if host == "ccll.xyz":
        selected_account = _ccll_saved_account(reference_directory, account)
    else:
        selected_account = checkin_bridge.reference_account_for_host(
            host, reference_directory, account=account, login_method="saved_password")
    if checkin_bridge._http_origin(selected_account["origin"]) != checkin_bridge._http_origin(page_url):
        raise _InventoryNotice("保存密码账号与模型页不属于同一站点。")
    evidence.update(source_kind="website_session", account_fingerprint=selected_account["account_fingerprint"])
    anyrouter = selected_account["site_id"].casefold() == "anyrouter"
    if anyrouter:
        # Keep AnyRouter's saved-password flow on the same verified login-only
        # bridge as passkey sites. The native Chrome autofill picker belongs to
        # the interactive check-in flow and can return a different visible account.
        session = checkin_bridge.login_only_for_host(
            host, reference_directory, account=selected_account["account"],
            login_method_override="saved_password", log=lambda _: None, catalog_only=True,
        )
        fingerprint = str(session.get("site_user_fingerprint") or "") if isinstance(session, dict) else ""
        if (not isinstance(session, dict) or session.get("ok") is not True or session.get("verified") is not True
                or session.get("reused") is True
                or checkin_bridge._http_origin(str(session.get("origin") or ""))
                != checkin_bridge._http_origin(page_url)
                or session.get("account_fingerprint") != selected_account["account_fingerprint"]
                or not re.fullmatch(r"[0-9a-f]{12}", fingerprint)):
            stage = session.get("stage", "login_identity_unverified") if isinstance(session, dict) else "login_identity_unverified"
            evidence.update(stage=stage, complete=False)
            raise InventoryError("AnyRouter login-only 未核验所选本站代表账号（%s），已保留原清单。" % stage)
        try:
            checkin_bridge.verify_anyrouter_profile_binding(reference_directory, selected_account, fingerprint)
        except (ValueError, OSError) as exc:
            evidence.update(stage="site_identity_unverified", complete=False)
            raise InventoryError(str(exc)) from None
        evidence.update(source_kind="website_session", login_verified=True,
                        account_fingerprint=selected_account["account_fingerprint"],
                        site_user_fingerprint=fingerprint,
                        window_handle=session.get("window_handle"), browser_pid=session.get("browser_pid"))
        return _collect_verified_and_close_window(
            page_url, host, login_url, session, evidence, checkin_bridge,
        )
    candidates = _current_chrome_models(
        page_url, host, native_login_url=login_url, reference_directory=str(reference_directory),
        login_method="saved_password", site_account=selected_account["account"], timeout_sec=120, evidence=evidence,
        profile_url=selected_account.get("profile_url", ""),
        **({"accept_hollow_terms_once": True} if accept_hollow_terms_once else {}),
    )
    if host == "hollowapi.cv" and not (
            evidence.get("hollowTermsChecked") is True and evidence.get("passwordSubmitted") is True
            and evidence.get("passwordSuggestionSelected") is True and evidence.get("catalog_url") == _HOLLOW_PAGE
            and evidence.get("expected_model_count") == len(set(candidates)) > 0
            and isinstance(evidence.get("endpoint_rows"), list)
            and {r.get("name") for r in evidence["endpoint_rows"]} == set(candidates)):
        raise _InventoryNotice("Hollow 缺少本次登录、全站卡片或协议回执，已保留原清单。")
    if evidence.get("account_identity_verified") is not True:
        raise _InventoryNotice("保存密码登录未核验所选站点账号身份，已保留原清单。")
    if (evidence.get("complete") is not True or type(evidence.get("page_count")) is not int
            or evidence["page_count"] < 1 or not _is_inventory_page(evidence.get("catalog_url") or "", page_url, login_url)
            or "endpoint_rows" not in evidence and not candidates):
        raise _InventoryNotice("保存密码登录已完成，但本次模型页缺少完整清单证据，已保留原清单。")
    fingerprint = evidence.get("site_user_fingerprint")
    if anyrouter:
        if evidence.get("passwordSubmitted") is not True or evidence.get("passwordSuggestionSelected") is not True:
            raise _InventoryNotice("AnyRouter 缺少所选本站账号的登录提交回执。")
        checkin_bridge.verify_anyrouter_profile_binding(reference_directory, selected_account, fingerprint)
    evidence.update(login_verified=True, site_user_fingerprint=fingerprint or selected_account["account_fingerprint"])
    return candidates


WEBSITE_LOGIN_SITES = {"sub.omniai.cc", "newapi.chiangma.com"}


def collect_website_catalog(host, sites_path, inventory_path, *, reference_directory=None, log=None,
                            deny_hosts=(), write=True, evidence=None, passkey_account=None):
    """Read an explicitly selected site's authenticated catalog using one verified account."""
    import checkin_bridge
    from probe import probe_allowed
    from site_inventory import commit_inventory_view, inventory_view, normalize_host

    selected = str(host).strip().casefold()
    host = normalize_host(selected)
    origin = f"https://{host}"
    expected_origin = checkin_bridge._http_origin(origin)
    recipe = _load_sites(Path(sites_path)).get(host, {})
    page_url = recipe.get("page", "")
    login_url = recipe.get("login_url", "")
    if (host not in WEBSITE_LOGIN_SITES or ("://" in selected and checkin_bridge._http_origin(selected) != expected_origin)
            or checkin_bridge._http_origin(page_url) != expected_origin or checkin_bridge._http_origin(login_url) != expected_origin):
        raise _InventoryNotice("该站未登记可用的同源登录采集配方。")
    if not probe_allowed(origin, deny_hosts)[0]:
        raise _InventoryNotice("站点未通过禁探名单检查。")
    reference = checkin_bridge.catalog_root(reference_directory)
    logger = log or (lambda _: None)
    try:
        if host == "sub.omniai.cc":
            options = {"account": passkey_account} if passkey_account else {}
            session = checkin_bridge.login_only_for_host(host, reference, allow_omniai=True, log=logger, keep_windows=False, catalog_only=True, **options)
        else:
            session = checkin_bridge.login_native_passkey_for_host(host, reference, account=passkey_account,
                                                                  log=logger, keep_windows=False)
    except checkin_bridge.LoginBridgeError as exc:
        raise InventoryError(str(exc)) from None
    account = str(session.get("account_fingerprint") or "")
    site_user = str(session.get("site_user_fingerprint") or "")
    if (session.get("ok") is not True or session.get("verified") is not True
            or checkin_bridge._http_origin(str(session.get("origin") or "")) != expected_origin
            or not re.fullmatch(r"[0-9a-f]{12}", account) or not re.fullmatch(r"[0-9a-f]{12}", site_user)):
        stage = session.get("stage")
        stage = stage if isinstance(stage, str) and (stage in _LOGIN_STAGES or stage in _COMPONENT_STAGES) else "login_unverified"
        if evidence is not None:
            evidence.update(stage=stage, complete=False)
        raise InventoryError(f"登录未核验（{stage}），已保留原清单。")

    details = evidence if evidence is not None else {}
    details.update(source_kind="website_session", login_verified=True, account_fingerprint=account,
                   site_user_fingerprint=site_user)
    if host == "sub.omniai.cc":
        models = session.get("catalog_models")
        if (session.get("catalog_complete") is not True or not isinstance(models, list)
                or session.get("catalog_url") != origin + "/api/v1/channels/available"
                or any(not isinstance(name, str) or not STRUCTURED_MODEL_ID.fullmatch(name) for name in models)):
            reason = {"forbidden": "站点拒绝访问渠道清单（403）", "rate_limited": "站点限流（429）",
                      "http_error": "渠道接口返回 HTTP 错误", "read_failed": "渠道接口读取失败"}.get(
                session.get("catalog_stage"), "渠道清单格式或完整性未核验")
            raise InventoryError(f"OmniAi 已登录，{reason}；已保留原清单。")
        details.update(complete=True, page_count=1, catalog_url=session["catalog_url"])
        if not models:
            details["endpoint_rows"] = []
    else:
        pricing = session.get("catalog_pricing")
        rows = _pricing_rows(pricing, allow_blank_names=True)
        catalog_url = session.get("catalog_url")
        pages = session.get("page_count", 1 if catalog_url == origin + "/api/pricing" else None)
        if (rows is None or catalog_url not in (origin + "/api/pricing", origin + "/pricing")
                or type(pages) is not int or not 1 <= pages <= 128):
            raise _InventoryNotice("NewAPI 已登录，模型广场未返回可核验的完整清单。")
        models = [row["name"] for row in rows]
        details.update(complete=True, page_count=pages, catalog_url=catalog_url, endpoint_rows=rows,
                       source_model_count=len(pricing["data"]))
    catalog_url = details.get("catalog_url") or ""
    if (details.get("complete") is not True or type(details.get("page_count")) is not int
            or details["page_count"] < 1
            or (host != "sub.omniai.cc" and not _is_inventory_page(catalog_url, page_url, login_url))
            or (not models and "endpoint_rows" not in details)):
        raise _InventoryNotice("登录已核验，本次模型页没有提供完整清单，已保留原清单。")
    models = list(dict.fromkeys(models))
    if write:
        path = Path(inventory_path)
        original, inventory = inventory_view(path)
        record_browser_listing(inventory, host, catalog_url, models, endpoint_rows=details.get("endpoint_rows"),
                               website_session=True, complete=True, login_verified=True,
                               account_fingerprint=account, site_user_fingerprint=site_user,
                               generation_scope=("site" if host == "newapi.chiangma.com" else None), page_count=details["page_count"])
        commit_inventory_view(path, original, inventory)
        details["inventory_committed"] = _verified_inventory_write(path, host, inventory)
        if details["inventory_committed"] is not True:
            raise _InventoryNotice("网页目录已采集，但落盘回读校验失败，不能报告保存成功。")
    return models


def _verified_inventory_write(path, host, expected, binding=None):
    """Read back only the selected receipt. Other writers may update unrelated sites."""
    from site_inventory import inventory_view

    def listing(data):
        site = data.get(host, {}).get("site", {})
        if binding:
            return site.get("browser_model_lists", {}).get(binding)
        return site.get("authenticated_listing")

    record = listing(expected)
    if not (isinstance(record, dict) and record.get("login_verified") is True
            and record.get("complete") is True and record.get("page_count", 0) >= 1):
        return False
    stored, _ = inventory_view(path)
    return record == listing(stored)


def _login_window_constraints(session):
    options = {}
    for field, argument in (("window_handle", "expected_window_handle"), ("browser_pid", "expected_browser_pid")):
        value = session.get(field)
        if type(value) is int and value > 0:
            options[argument] = value
    return options


def _collect_verified_window_catalog(page_url, host, login_url, session, evidence):
    fingerprint = str(session.get("site_user_fingerprint") or "")
    window_options = _login_window_constraints(session)
    signed_freegg = host == "freegg.app" and session.get("identity_source") == "user_self"
    if signed_freegg and len(window_options) != 2:
        raise _InventoryNotice("FreeGG 登录回执缺少本次浏览器和窗口归属。")
    # The login receipt has already verified this exact account and, when both
    # fields are present, this exact owned browser window.  Pages such as
    # AnyRouter /pricing do not display the account's user id, so re-reading it
    # from the directory page is not a valid identity check there.  The helper
    # still enforces the supplied HWND/PID, incognito mode, same-origin URL and
    # complete pagination.
    rebound = type(session.get("window_handle")) is int and type(session.get("browser_pid")) is int
    read_options = {
        "expected_site_user_fingerprint": "" if signed_freegg else fingerprint,
        **window_options,
    }
    if rebound and fingerprint:
        read_options["verified_login_binding"] = True
    candidates = _current_chrome_models(
        page_url, host, incognito_only=True, evidence=evidence,
        **read_options,
    )
    if not _complete_catalog_receipt(page_url, login_url, evidence, candidates):
        raise _InventoryNotice("登录已验证，但本次模型页缺少完整清单证据，已保留原清单。")
    if signed_freegg:
        evidence.update(site_user_fingerprint=fingerprint, identity_source="user_self")
    return candidates


def _collect_verified_and_close_window(page_url, host, login_url, session, evidence, bridge, *, log=None):
    """Finish reading the verified incognito page, then release only its bound window."""
    try:
        models = _collect_verified_window_catalog(page_url, host, login_url, session, evidence)
    except BaseException:
        bridge.close_owned_catalog_window(session, page_url, log=log or (lambda _: None))
        raise
    if not bridge.close_owned_catalog_window(session, page_url, log=log or (lambda _: None)):
        raise _InventoryNotice("登录目录已读取，但本次无痕窗口未能安全关闭；该清单未提交。")
    return models


def visible_public_directory(host, recipe, source, models, page_count, visible, complete):
    """Use the same public-page test for login selection and before-rules reporting."""
    if (visible is not True or complete is not True or not models or type(page_count) is not int
            or page_count < 1 or recipe.get("platform_type") != "other" or recipe.get("login_host")
            or _permanent_probe_denied(host)):
        return False
    page = _catalog_location(recipe.get("page"))
    actual = _catalog_location(source)
    return bool(page and actual and page[:2] == actual[:2]
                and _is_inventory_page(source, recipe["page"], recipe.get("login_url")))


def _complete_catalog_receipt(page_url, login_url, evidence, candidates):
    catalog_url = str(evidence.get("catalog_url") or "")
    endpoint_rows = evidence.get("endpoint_rows")
    has_catalog = isinstance(endpoint_rows, list) or bool(candidates)
    return (evidence.get("complete") is True and type(evidence.get("page_count")) is int
            and evidence["page_count"] >= 1 and _is_inventory_page(catalog_url, page_url, login_url)
            and has_catalog)


def _single_detection_scope(func):
    from functools import wraps

    @wraps(func)
    def collect(*args, **kwargs):
        from site_inventory import detection_scope
        with detection_scope():
            return func(*args, **kwargs)
    return collect


@_single_detection_scope
def collect_logged_in_site(host, sites_path, inventory_path, *, current_only=True, profile=None, login_url=None, login_method=None,
                           allow_login=False, headless=True, reference_directory=None, login_log=None,
                           account_binding=None, deny_hosts=(), native_incognito=False, evidence=None,
                           login_session=None, reference_account_fingerprint=None, require_authenticated=False,
                           accept_hollow_terms_once=False) -> list[str]:
    """Save the selected site's published model names separately from key-specific inventories."""
    from site_inventory import (commit_inventory_view, inventory_view, model_page_host_allowed, normalize_host,
                                probe_only)
    from probe import probe_allowed
    import checkin_bridge

    selected = str(host).strip().lower()
    host = normalize_host(selected)
    cfg = _load_sites(Path(sites_path)).get(host)
    from probe import website_history_only
    if website_history_only(host, login_url, *((cfg or {}).get(k) for k in ("login_host", "login_url", "page"))):
        raise InventoryError("该站仅保留历史，未访问网页或模型接口。")
    if accept_hollow_terms_once and not (
            accept_hollow_terms_once is True and host == "hollowapi.cv" and allow_login and require_authenticated
            and not (current_only or login_session or profile or account_binding)
            and (cfg or {}).get("page") == _HOLLOW_PAGE
            and (login_url or cfg.get("login_url")) == _HOLLOW_LOGIN
            and (login_method or cfg.get("login_method")) == "saved_password"):
        raise _InventoryNotice("单次协议确认仅用于 Hollow 一次新的本站账号登录。")
    from site_inventory import linuxdo_screenshot_only
    if linuxdo_screenshot_only(cfg):
        # A browser-only API must never return screenshot names as a logged-in catalogue.
        if evidence is not None:
            evidence.update(login_verified=False, inventory_committed=False, reason="linuxdo_screenshot_only")
        return []
    if isinstance(cfg, dict) and str(cfg.get("platform_type") or "").casefold() == "sub2api":
        return []
    page_url = str((cfg or {}).get("page") or "").strip()
    configured_login_host = str((cfg or {}).get("login_host") or "").strip()
    login_host = normalize_host(configured_login_host) if configured_login_host else host
    if configured_login_host and not login_host:
        raise _InventoryNotice("站点登录账号别名无效。")
    from site_inventory import collection_origin, site_origin
    access_origin = site_origin(page_url) if configured_login_host and page_url else ""
    origin = access_origin or collection_origin(selected, {}, cfg)
    login_requested = bool(allow_login or (not current_only and
                                           ((cfg or {}).get("login_url") or login_url)))
    if (not origin or not _browser_probe_allowed(origin, deny_hosts, allow_login=allow_login)
            or probe_only(origin, sites_path, allow_network=True, deny_hosts=deny_hosts,
                          for_website_login=login_requested)):
        return []
    if not cfg:
        raise ValueError(f"browser_sites.json 没有站点 {host}")
    recipe = checkin_bridge.reference_sites(checkin_bridge.catalog_root(reference_directory)).get(login_host, {})
    login_url = str(login_url or cfg.get("login_url") or recipe.get("login_url") or "").strip()
    method = login_method or cfg.get("login_method") or recipe.get("login_method", "")
    site_login_allowed = bool(allow_login)
    if method == "saved_password" and recipe.get("password_login_url"):
        login_url = recipe["password_login_url"]
    page_origin = checkin_bridge._http_origin(page_url)
    if (not page_origin or ("://" in selected and not configured_login_host
                            and checkin_bridge._http_origin(selected) != page_origin)
            or not model_page_host_allowed(host, page_url, cfg)
            or (login_url and checkin_bridge._http_origin(login_url) != page_origin)):
        raise _InventoryNotice("模型页和登录入口必须属于选定站点的同一来源。")
    if account_binding and not re.fullmatch(r"[0-9a-f]{64}", account_binding):
        raise InventoryError("账号清单缺少有效绑定。")
    # NewAPI's Passkey flow is not a generic email/password login.  It must
    # click the terms checkbox, choose the saved site passkey, click Continue,
    # enter the Windows PIN, then open 模型广场 / Pricing.  Reuse the bundled
    # newapi-passkey.ps1 companion and its verified receipt handling.
    if host == "newapi.chiangma.com" and allow_login and not current_only:
        return collect_website_catalog(
            host, sites_path, inventory_path, reference_directory=reference_directory,
            log=login_log, deny_hosts=deny_hosts, evidence=evidence)
    evidence = {} if evidence is None else evidence
    if login_session is not None:
        account_fingerprint = str(login_session.get("account_fingerprint") or "") if isinstance(login_session, dict) else ""
        site_user_fingerprint = str(login_session.get("site_user_fingerprint") or "") if isinstance(login_session, dict) else ""
        if (not isinstance(login_session, dict) or login_session.get("ok") is not True
                or login_session.get("verified") is not True
                or (require_authenticated and login_session.get("reused") is True)
                or checkin_bridge._http_origin(str(login_session.get("origin") or "")) != page_origin
                or not re.fullmatch(r"[0-9a-f]{12}", account_fingerprint)
                or not re.fullmatch(r"[0-9a-f]{12}", site_user_fingerprint)):
            raise _InventoryNotice("登录-only 回执未核验当前站点和账号身份，已保留原清单。")
        evidence.update(source_kind="website_session", login_verified=True,
                        account_fingerprint=account_fingerprint, site_user_fingerprint=site_user_fingerprint)
        candidates = _collect_verified_window_catalog(page_url, host, login_url, login_session, evidence)
    elif current_only:
        candidates = _current_chrome_models(
            page_url, host, incognito_only=True, visible_only=True, evidence=evidence,
        )
    else:
        if (site_login_allowed and require_authenticated and cfg.get("login_required") is True
                and _permanent_probe_denied(origin)):
            # Web-only hosts go directly to the verified login flow. No anonymous API fallback.
            candidates = []
            evidence.update(login_gate=True, complete=False, page_count=0)
        else:
            candidates = capture_site(selected, page_url=page_url, login_url=login_url,
                                  login=bool(site_login_allowed and method == "linuxdo"),
                                  check_public_page=bool(cfg.get("page") and cfg.get("platform_type") == "other"),
                                  project_oauth=False,
                                  login_method=method,
                                  profile=Path(profile) if profile else None,
                                  headless=headless, evidence=evidence, account_binding=account_binding,
                                  reuse_project_session=bool(site_login_allowed and method == "linuxdo"),
                                  model_page_hosts=cfg.get("model_page_hosts", ()),
                                  deny_hosts=deny_hosts)
        public_catalog_complete = (evidence.get("source_kind") == "public"
                                   and _complete_catalog_receipt(page_url, login_url, evidence, candidates))
        direct_listing = (public_catalog_complete and not account_binding and not evidence.get("login_gate")
                          and not evidence.get("catalog_unauthorized") and visible_public_directory(
                              host, cfg, evidence.get("catalog_url"), candidates, evidence.get("page_count"),
                              evidence.get("visible_directory"), evidence.get("complete")))
        evidence["visible_directory"] = bool(direct_listing)
        if require_authenticated and public_catalog_complete:
            path = Path(inventory_path)
            original, inventory = inventory_view(path)
            record_browser_listing(inventory, host, evidence.get("catalog_url", page_url), candidates,
                                   endpoint_rows=evidence.get("endpoint_rows"), complete=True,
                                   visible_directory=direct_listing, page_count=evidence.get("page_count"))
            commit_inventory_view(path, original, inventory)
        # A visible public directory remains valid public evidence. It cannot
        # satisfy a caller that explicitly requires a current representative-account session.
        login_required = (require_authenticated and evidence.get("login_verified") is not True) or (
            not require_authenticated and not candidates and evidence.get("login_gate") and not (
                evidence.get("complete") is True and evidence.get("endpoint_rows") is not None)
                and evidence.get("project_session") not in ("current_window", "catalog"))
        if login_required:
            # The public page is a separate observation. Never lend its page
            # count, endpoint list or completeness to a subsequent login.
            if public_catalog_complete:
                evidence.update(public_models=len(candidates), public_visible_directory=bool(direct_listing),
                                public_catalog_url=evidence.get("catalog_url"),
                                public_page_count=evidence.get("page_count"), public_complete=True)
            for field in ("endpoint_rows", "catalog_url", "model_evidence", "visible_directory",
                          "account_fingerprint", "site_user_fingerprint", "inventory_committed"):
                evidence.pop(field, None)
            evidence.update(login_verified=False, complete=False, page_count=0, source_kind="website_session")
            if not site_login_allowed:
                raise _InventoryNotice("模型页要求登录，但此操作关闭了自动登录。")
            required_account = previous_user = None
            if profile and account_binding:
                if reference_account_fingerprint is None:
                    sessions = _load_sites(Path(sites_path)).get(host, {}).get("account_sessions", [])
                    matching = [item for item in sessions if isinstance(item, dict) and item.get("binding") == account_binding]
                    if len(matching) > 1:
                        raise _InventoryNotice("同一凭据存在多个参考账号映射，已保留原清单。")
                    if matching:
                        reference_account_fingerprint = matching[0].get("reference_account_fingerprint")
                required_account, previous_user = _bound_reference_identity(
                    inventory_path, host, page_origin, account_binding, reference_account_fingerprint)
            reference = checkin_bridge.catalog_root(reference_directory or None)
            if method == "12zx_sso":
                account_options = {}
            elif required_account is None:
                method, login_url, account_options = _resolve_reference_login(
                    login_host, reference, recipe, method, login_url)
            else:
                method, login_url, account_options = _resolve_reference_login(
                    login_host, reference, recipe, method, login_url, required_account)
            if (host == "newapi.chiangma.com" and method == "site_passkey") or host == "sub.omniai.cc":
                options = {"passkey_account": account_options["account"]} if "account" in account_options else {}
                candidates = collect_website_catalog(host, sites_path, inventory_path, reference_directory=reference_directory,
                                                     log=login_log, deny_hosts=deny_hosts, write=False, evidence=evidence,
                                                     **options)
            elif method == "12zx_sso":
                candidates = _read_12zx_sso_catalog(host, page_url, login_url, reference, evidence,
                                                    required_account=required_account, deny_hosts=deny_hosts,
                                                    log=login_log)
            elif method == "site_portal":
                pinned = required_account or ""
                if not pinned:
                    _before, saved = inventory_view(Path(inventory_path))
                    previous = saved.get(host, {}).get("site", {}).get("authenticated_listing") or {}
                    if (previous.get("login_verified") is True and previous.get("complete") is True
                            and previous.get("source") == page_url):
                        pinned = previous.get("account_fingerprint") or ""
                candidates = _read_site_portal(host, page_url, login_url, reference, evidence, pinned=pinned)
            elif method == "saved_password":
                candidates = _read_saved_password_catalog(
                    host, page_url, login_url, reference, evidence, **account_options,
                    **({"accept_hollow_terms_once": True} if accept_hollow_terms_once else {}))
            elif method in {"passkey", "github"}:
                candidates = _read_oauth_catalog(host, page_url, reference, evidence,
                                                 login_host=login_host, log=login_log, **account_options)
            elif method == "linuxdo":
                raise _InventoryNotice("LinuxDo 本轮未核验完整的登录态目录。")
            else:
                login_result = checkin_bridge.login_only_for_host(
                    host, reference, log=login_log or (lambda _: None), catalog_only=True, **account_options)
                if (login_result.get("ok") is not True or login_result.get("verified") is not True
                        or login_result.get("reused") is True
                        or checkin_bridge._http_origin(str(login_result.get("origin") or "")) != page_origin):
                    stage = login_result.get("stage", "login_identity_unverified")
                    evidence.update(stage=stage, complete=False)
                    raise InventoryError(f"参考项目 login-only 未核验同源站点和账号身份（{stage}），已保留原清单。")
                evidence.update(source_kind="website_session", login_verified=True,
                                account_fingerprint=login_result.get("account_fingerprint"),
                                site_user_fingerprint=login_result.get("site_user_fingerprint"))
                candidates = _collect_verified_and_close_window(
                    page_url, host, login_url, login_result, evidence, checkin_bridge, log=login_log)
            if required_account is not None:
                site_user = evidence.get("site_user_fingerprint")
                if (evidence.get("login_verified") is not True or evidence.get("account_fingerprint") != required_account
                        or not isinstance(site_user, str) or not re.fullmatch(r"[0-9a-f]{12}", site_user)
                        or (previous_user is not None and site_user != previous_user)):
                    raise _InventoryNotice("参考登录后的账号身份与凭据绑定不符，已保留原清单。")
                evidence["source_kind"] = "browser_session"
    authenticated_complete = (evidence.get("login_verified") is True
                              and _complete_catalog_receipt(page_url, login_url, evidence, candidates))
    if require_authenticated and not authenticated_complete:
        raise _InventoryNotice("本次未核验完整的登录态模型清单，已保留原清单。")
    names = list(dict.fromkeys(name for name in candidates if isinstance(name, str)
                               and (STRUCTURED_MODEL_ID.fullmatch(name) or WEBSITE_MODEL_ID.fullmatch(name))))
    if (names or evidence.get("endpoint_rows") is not None) and not current_only:
        path = Path(inventory_path)
        original, inventory = inventory_view(path)
        record_browser_listing(inventory, host, evidence.get("catalog_url", page_url), names,
                               endpoint_rows=evidence.get("endpoint_rows"),
                               website_session=evidence.get("source_kind") == "website_session",
                               account_binding=(account_binding if evidence.get("source_kind") == "browser_session" else None),
                               complete=evidence.get("complete") is True,
                               login_verified=evidence.get("login_verified") is True,
                               account_fingerprint=evidence.get("account_fingerprint"),
                               site_user_fingerprint=evidence.get("site_user_fingerprint"),
                               generation_scope=_declared_login_scope(cfg, evidence),
                               visible_directory=evidence.get("visible_directory") is True,
                               page_count=evidence.get("page_count"))
        commit_inventory_view(path, original, inventory)
        if require_authenticated:
            binding = account_binding if evidence.get("source_kind") == "browser_session" else None
            evidence["inventory_committed"] = _verified_inventory_write(path, host, inventory, binding)
            if evidence["inventory_committed"] is not True:
                raise _InventoryNotice("网页登录目录已采集，但落盘回读校验失败，不能报告采集成功。")
    elif require_authenticated and not current_only:
        raise _InventoryNotice("网页登录目录没有可持久化的完整清单，不能报告采集成功。")
    return names


def main(argv: list[str] | None = None) -> int:
    from site_inventory import detection_scope
    with detection_scope():
        return _main(argv)


def _preview_dedicated_screenshots(host: str, *, write: bool) -> bool:
    """Preview only local per-protocol evidence. Never synthesize a login or refresh the inventory."""
    from cpa_account_injector import SECTION_KIND
    from operator_listing import read_dedicated_screenshots

    listings, errors = read_dedicated_screenshots(host, SECTION_KIND)
    for section in SECTION_KIND:
        if section in listings:
            names = listings[section]["models"]
            print(f"[专用截图] {host} {section} 共 {len(names)} 个型号")
            print("  " + ", ".join(names))
        elif section in errors:
            print(f"[缺证] {host} {section} 专用截图读取失败", file=sys.stderr)
        else:
            print(f"[缺证] {host} {section} 缺少可核验的专用截图")
    if write:
        print(f"[未写入] {host} 专用截图仅作本地分类型证据，不写入网页登录或公开目录。", file=sys.stderr)
    return bool(listings) and not errors and not write


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="浏览器模型清单抓取")
    parser.add_argument("--site", action="append", default=[], help="主机名，可重复")
    parser.add_argument("--all-public", action="store_true", help="匿名读取默认批量站点的模型页；需要登录的页跳过")
    parser.add_argument("--accept-hollow-terms-once", action="store_true",
                        help="仅为此次 Hollow 单站登录勾选用户协议及隐私政策，需已有明确同意")
    parser.add_argument("--login", action="store_true", help="受限页调用参考项目的单账号 login-only 流程后读取清单")
    parser.add_argument("--website-catalog", action="store_true", help="为指定的 OmniAi 或 NewAPI 站点登录并读取网页清单")
    parser.add_argument("--passkey-account", help="NewAPI 的 Chrome 通行密钥账号名，有多把通行密钥时可指定")
    parser.add_argument("--pin", help=argparse.SUPPRESS)
    parser.add_argument("--headful", action="store_true", help="即使是公开页也显示浏览器")
    parser.add_argument("--current-chrome", action="store_true", help="直接读取当前已登录的 Chrome 无痕窗口（不新建 profile）")
    parser.add_argument("--profile", help="账号专用 Chrome 资料的根目录")
    parser.add_argument("--checkin-directory", help="签到参考项目目录，默认使用已保存的绑定")
    parser.add_argument("--account-binding", help="单个选定账号的 64 位绑定标识")
    parser.add_argument("--sites", default=str(DEFAULT_SITES), help="站点配方文件（默认位置：%(default)s）")
    parser.add_argument("--site-declarations", help="含 global.probe-deny 的站点声明，默认与主程序一致")
    parser.add_argument("--inventory", default=str(DEFAULT_INVENTORY), help="已存型号清单（默认位置：%(default)s）")
    parser.add_argument("--write", action="store_true", help="把结果写回 site_model_inventory.json")
    parser.add_argument("--wait-ms", type=int, default=5000)
    args = parser.parse_args(argv)

    from cpa_account_injector import read_probe_deny
    deny_hosts, problem = read_probe_deny(args.site_declarations)
    if problem:
        print("[禁探] " + problem, file=sys.stderr)
        return 1
    sites = _load_sites(Path(args.sites))
    requested = [x.lower() for x in args.site]
    if args.all_public:
        requested.extend(h for h, cfg in sites.items() if not cfg.get("interactive_only"))
    if not requested:
        parser.error("用 --site 指定站点，或加 --all-public")
    from site_inventory import collection_origin, normalize_host, probe_only
    targets = {}
    for selector in requested:
        origin = collection_origin(selector, {}, sites.get(normalize_host(selector)))
        targets.setdefault(origin or selector, selector)
    if args.accept_hollow_terms_once and (not args.login or args.all_public or args.current_chrome
            or args.website_catalog or args.profile or args.account_binding or requested != ["hollowapi.cv"]):
        parser.error("--accept-hollow-terms-once 只适用于 --site hollowapi.cv --login")
    if args.account_binding and (not args.profile or args.all_public or len(targets) != 1
                                 or not re.fullmatch(r"[0-9a-f]{64}", args.account_binding)):
        parser.error("--account-binding 需要一个站点、一个 --profile 和有效的账号绑定标识")
    if args.passkey_account and (len(targets) != 1 or args.current_chrome or args.profile or args.account_binding
                                 or not (args.website_catalog or args.login)
                                 or normalize_host(next(iter(targets.values()))) != "newapi.chiangma.com"):
        parser.error("--passkey-account 仅适用于显式读取 NewAPI 网页清单的登录流程")
    from site_inventory import linuxdo_screenshot_only
    if args.website_catalog and (len(targets) != 1 or args.all_public or args.current_chrome
                                 or args.profile or args.account_binding):
        parser.error("--website-catalog 需要单个站点，且使用参考项目的本机 Chrome 会话")
    # Explicit screenshot-only recipes bypass both network detection and the historical inventory.
    screenshot_failed = False
    from probe import website_history_only
    for key, selector in list(targets.items()):
        host = normalize_host(selector)
        recipe = sites.get(host) or {}
        if website_history_only(host, recipe.get("login_host"), recipe.get("login_url"), recipe.get("page")):
            del targets[key]
            print(f"[跳过] {host} 仅保留历史，未访问网页或模型接口。")
            if host in {normalize_host(item) for item in args.site}:
                screenshot_failed = True
            continue
        if not linuxdo_screenshot_only(sites.get(host)):
            continue
        del targets[key]
        if args.all_public:
            print(f"[跳过] {host} 仅支持专用截图，匿名批量不读取本地图片。")
            continue
        if not _preview_dedicated_screenshots(host, write=args.write):
            screenshot_failed = True
    if not targets:
        return int(screenshot_failed)
    from site_inventory import commit_inventory_view, inventory_view
    inv_path = Path(args.inventory)
    if args.website_catalog:
        try:
            selector = next(iter(targets.values()))
            evidence = {}
            models = collect_website_catalog(selector, args.sites, inv_path, reference_directory=args.checkin_directory,
                                             log=lambda line: print(line, file=sys.stderr), deny_hosts=deny_hosts,
                                             write=args.write, passkey_account=args.passkey_account, evidence=evidence)
            if args.write and evidence.get("inventory_committed") is not True:
                raise _InventoryNotice("未能回读本次登录站点的完整目录。")
        except (InventoryError, RuntimeError, ValueError, OSError) as exc:
            message = inventory_failure_reason(exc, evidence)
            print(f"[未写入] {message}", file=sys.stderr)
            return 1
        print(f"[浏览器] {normalize_host(selector)}: {len(models)} 个候选模型")
        print("  " + ", ".join(models[:40]))
        if args.write:
            print(f"[写出] {inv_path}")
        return 0
    original, inventory = inventory_view(inv_path)
    changed = False
    login_written = False
    login_failed = False
    write_attempted = False
    unconfigured_target = False
    for selected in targets.values():
        from probe import probe_allowed
        host = normalize_host(selected)
        origin = collection_origin(selected, {}, sites.get(host))
        allow_login = bool(args.login and not args.all_public)
        if not origin or (not probe_allowed(origin, deny_hosts)[0] and not allow_login):
            print("[禁探] 站点未获联网许可。", file=sys.stderr)
            if len(targets) == 1:
                return 1
            continue
        if probe_only(origin, args.sites, allow_network=True, deny_hosts=deny_hosts,
                      for_website_login=allow_login):
            print(f"[探活] {host}: 跳过网页清单。")
            continue
        cfg = sites.get(host)
        if not cfg:
            print(f"[跳过] {host}: browser_sites.json 没有配置", file=sys.stderr)
            unconfigured_target = True
            continue
        page_url = str(cfg.get("page") or "").strip()
        if not page_url:
            print(f"[跳过] {host}: 没有 page URL", file=sys.stderr)
            unconfigured_target = True
            continue
        if args.write:
            write_attempted = True
        try:
            evidence = {}
            if allow_login:
                # The standalone entry must follow the same authenticated
                # catalogue route as the generator. A configured LinuxDo
                # screenshot for non-exclusive recipes is only an A' fallback after a non-challenge web
                # collection failure. Do not read it before the login attempt.
                import checkin_bridge
                reference = checkin_bridge.catalog_root(args.checkin_directory)
                inventory_target = inv_path
                from contextlib import nullcontext
                from tempfile import TemporaryDirectory
                temporary = nullcontext() if args.write else TemporaryDirectory(
                    prefix="cpa-browser-catalog-")
                with temporary as scratch:
                    if not args.write:
                        inventory_target = Path(scratch) / inv_path.name
                        inventory_target.write_text(
                            inv_path.read_text(encoding="utf-8-sig") if inv_path.is_file() else "{}",
                            encoding="utf-8")
                    try:
                        models = collect_logged_in_site(
                            host, args.sites, inventory_target, current_only=args.current_chrome,
                            profile=args.profile, allow_login=True, headless=not args.headful,
                            reference_directory=reference,
                            login_log=lambda line: print(line, file=sys.stderr),
                            deny_hosts=deny_hosts, account_binding=args.account_binding,
                            require_authenticated=True, evidence=evidence,
                            **({"accept_hollow_terms_once": True} if args.accept_hollow_terms_once else {}))
                    except InventoryError as exc:
                        # Only an explicitly requested, failed LinuxDo site login may use
                        # a matching operator listing. A challenge must end this site.
                        if (args.current_chrome or args.account_binding or args.profile
                                or cfg.get("platform_type") != "linuxdo"
                                or cfg.get("login_method") != "linuxdo"
                                or not (cfg.get("model_source") == "operator_listing"
                                        or cfg.get("allow_operator_listing") is True)
                                or _human_verification_error(exc)):
                            raise
                        try:
                            fallback = _read_operator_models(
                                inv_path, host, page_url, recipe=cfg, allow_linuxdo_legacy=True)
                        except (InventoryError, OSError, ValueError):
                            fallback = []
                        if not fallback:
                            raise
                        print(f"[截图] {host}: 本轮网页登录未完成，沿用同站截图 {len(fallback)} 个型号。"
                              "未生成登录回执，未改写原清单。")
                        print("  " + ", ".join(fallback[:40]))
                        if args.write:
                            login_failed = True
                        continue
                if args.write and evidence.get("inventory_committed") is not True:
                    print(f"[未写入] {host}: 未能回读本次登录站点的完整目录。", file=sys.stderr)
                    login_failed = True
                    continue
                print(f"[网页登录] {host}: 已取得通过账号身份核验的完整目录，共 {len(models)} 个型号。")
                print("  " + ", ".join(models[:40]))
                if args.write and not args.current_chrome:
                    # collect_logged_in_site committed its own verified receipt.
                    # Never replace it with the inventory snapshot from before login.
                    login_written = True
                    print(f"[写出] {inv_path}")
                continue
            reference = None
            login_host = str(cfg.get("login_host") or host).strip().lower()
            recipe = checkin_bridge.reference_sites(reference).get(login_host, {}) if reference else {}
            login_url = str(cfg.get("login_url") or recipe.get("login_url") or "") or None
            method = cfg.get("login_method") or recipe.get("login_method") or ""
            if method == "saved_password" and recipe.get("password_login_url"):
                login_url = recipe["password_login_url"]
            if allow_login and bool(cfg.get("login_required")):
                # 明确要求登录的站点必须直接走项目内置的真实 Chrome 无痕
                # 登录组件。不要先用 Playwright 临时配置开一个普通窗口
                # 充当前置页面读取（用户截图已明确否决这种窗口）。
                models = []
                evidence["login_gate"] = True
            else:
                models = capture_site(
                    selected,
                    page_url=page_url,
                    login_url=login_url,
                    model_page_hosts=cfg.get("model_page_hosts", ()),
                    login=False,
                    reuse_project_session=False,
                    project_oauth=False,
                    login_method=method,
                    current_chrome=bool(args.current_chrome),
                    headless=not args.headful,
                    profile=Path(args.profile) if args.profile else None,
                    account_binding=args.account_binding,
                    deny_hosts=deny_hosts,
                    evidence=evidence,
                    wait_ms=max(500, args.wait_ms),
                )
            login_needed = (not models and evidence.get("endpoint_rows") is None and evidence.get("login_gate")
                            and allow_login and not args.account_binding and not args.current_chrome and login_url)
            if login_needed:
                method, login_url, account_options = _resolve_reference_login(login_host, reference, recipe, method, login_url)
            if login_needed and host == "newapi.chiangma.com" and method == "site_passkey":
                models = collect_website_catalog(host, args.sites, inv_path, reference_directory=reference,
                                                 log=lambda line: print(line, file=sys.stderr), deny_hosts=deny_hosts,
                                                 write=True, evidence=evidence, passkey_account=args.passkey_account)
            elif login_needed and method == "saved_password":
                models = _read_saved_password_catalog(host, page_url, login_url, reference, evidence, **account_options)
            elif login_needed and host in {"agentrouter.org", "freegg.app", "anyrouter.top"} and method in {"passkey", "github"}:
                models = _read_oauth_catalog(host, page_url, reference, evidence, login_host=login_host, **account_options)
            elif login_needed:
                login_result = checkin_bridge.login_only_for_host(
                    login_host, reference, log=lambda line: print(line, file=sys.stderr), catalog_only=True, **account_options,
                )
                if login_result.get("ok") is not True or login_result.get("verified") is not True:
                    evidence.update(stage=login_result.get("stage", "login_identity_unverified"), complete=False)
                    raise InventoryError(f"参考登录未完成（{login_result.get('stage', 'unknown')}），原网页清单已保留。")
                if checkin_bridge._http_origin(str(login_result.get("origin") or "")) != checkin_bridge._http_origin(page_url):
                    raise _InventoryNotice("参考登录回跳与模型页不属于同一站点，原网页清单已保留。")
                evidence.update(login_verified=True,
                                account_fingerprint=login_result.get("account_fingerprint"),
                                site_user_fingerprint=login_result.get("site_user_fingerprint"),
                                source_kind="website_session")
                models = _current_chrome_models(page_url, host, incognito_only=True,
                                               expected_site_user_fingerprint=login_result.get("site_user_fingerprint") or "",
                                               evidence=evidence)
                evidence["source_kind"] = "website_session"
        except Exception as exc:
            print(f"[失败] {host}: {inventory_failure_reason(exc, evidence)}", file=sys.stderr)
            if allow_login:
                login_failed = True
            if not args.all_public and len(targets) == 1:
                return 1
            continue
        if not models:
            if "endpoint_rows" in evidence:
                print(f"[浏览器] {host}: 已读取模型表，本次取得 0 个可选型号。")
            else:
                print(f"[浏览器] {host}: 页面和登录后可见区域都没有明显模型清单；以探活结果或手工声明为准")
        else:
            print(f"[浏览器] {host}: {len(models)} 个候选模型")
        print("  " + ", ".join(models[:40]))
        if args.write and (models or evidence.get("endpoint_rows") is not None) and not args.current_chrome:
            raw_sections = cfg.get("sections")
            if isinstance(raw_sections, dict):
                sections = [str(x) for x in raw_sections]
            elif isinstance(raw_sections, list):
                sections = [str(x) for x in raw_sections]
            else:
                sections = [str(cfg["section"])] if cfg.get("section") else []
            try:
                record_browser_listing(inventory, host, evidence.get("catalog_url", page_url), models, sections,
                                       endpoint_rows=evidence.get("endpoint_rows"),
                                       website_session=evidence.get("source_kind") == "website_session",
                                       account_binding=(args.account_binding if evidence.get("source_kind") == "browser_session" else None),
                                       complete=evidence.get("complete") is True,
                                       login_verified=evidence.get("login_verified") is True,
                                       account_fingerprint=evidence.get("account_fingerprint"),
                                       site_user_fingerprint=evidence.get("site_user_fingerprint"),
                                       generation_scope=_declared_login_scope(cfg, evidence),
                                       page_count=evidence.get("page_count"))
            except InventoryError as exc:
                print(f"[未写入] {host}: {inventory_failure_reason(exc, evidence)}", file=sys.stderr)
                continue
            changed = True
    if args.write and changed:
        commit_inventory_view(inv_path, original, inventory)
        print(f"[写出] {inv_path}")
    if login_failed or screenshot_failed:
        return 1
    if args.write and not (changed or login_written) and (write_attempted or unconfigured_target):
        print("[未写入] 本次没有取得并保存任何站点的完整型号清单。", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
