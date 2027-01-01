#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Read public site recipes and invoke the reference project's login-only entry point."""
from __future__ import annotations

import json
import hashlib
from datetime import date, datetime, timedelta
from functools import lru_cache
import re
import secrets
import shutil
import sqlite3
import subprocess
import time
import os
import sys
import tempfile
from pathlib import Path
from contextlib import closing, contextmanager, nullcontext
from typing import Callable
from urllib.parse import urljoin, urlsplit

# Use environment variable or fallback to relative path from script location
# The login-only implementation lives inside this project.  The historical
# external Desktop/D-drive checkout is never used as a fallback.
DEFAULT_ROOT = Path(os.getenv("CPA_BRIDGE_ROOT", Path(__file__).resolve().parent / "checkin-reference"))
SITES = ("agentrouter", "anyrouter", "facai", "freegg", "chatflowsai", "apikeycasa", "qingxiang", "xingchi")

# Login-only adapters are bundled under checkin-reference. The Cloudflare
# foreground/readback fix matches the 2026-12-15 reference implementation.
LOGIN_ONLY_RELEASE = {
    "agentrouter-checkin.ps1": "51f8828adb6181b86d91ac6579913ef7443f17894f35742e064e08e2ba1c8403",
    "portable-runtime.ps1": "42b884cfcc3f212ccf941e13fbdaf3dcab9c41fbf4ca1317a0869213c961acbf",
    "browser-session.ps1": "b59eef85b01f35eab92ec11b9af0e3fac83857b549afebc96ab94126b98ba0ec",
    "browser-errors.ps1": "f821a9dcbd264932aa0fb5aa55c7f42be7fa8c4ba2b6f4ddf85839bb9116211a",
}
_LOGIN_ONLY_REFRESHED_ENTRY_SHA256 = "9c49ddc7677258fc50fe57141ac801e2ec01dee2578ece9c15ac8573f23fc2b2"
_LOGIN_ONLY_TARGET_GUARD_ENTRY_SHA256 = "ddb3581a30430e346a08dfea3cea6b48534e0bfd975e4967eb11a2cbe20a0764"
_LOGIN_ONLY_CATALOG_CHALLENGE_ENTRY_SHA256 = "2c589a5e4c45522bd317a2c68bad308340b665ce0ecd6113a2d26b436aca964d"
_LOGIN_ONLY_CATALOG_RETURN_ENTRY_SHA256 = "f4bb53d86c4fd2ce56e6ecc43bb08413a4b367f5ff93aa057bed59e9c32b88d4"
_LOGIN_ONLY_CLICK_RESULT_ENTRY_SHA256 = "51f8828adb6181b86d91ac6579913ef7443f17894f35742e064e08e2ba1c8403"
_FREEGG_LOGIN_ADAPTER_SHA256 = {
    "26656d23cfdc98488ba7c93e1ecf05fc2a25d4b335d887983779cd508b99eb53",
    "e20d9761c5dd1eace007a7a3cd4a3103bdad2684e5c436f9f8d2652c67058aad",
    "dd727b67209a56ede80a02b3f228d84b8a53406f4787d6a226ab7b33bd4f2fd8",
    "bdee7a027ff73f16ce28ada9562d7960707cd006993799fa6c1f283e118721b8",
    "9c178d2ebf1d964c658e56af244e893bd1cd1028b8f9348d288f1b4211fc4dd8",
}
_12ZX_MAIN = "https://www.12zx.net"
_12ZX_API = "https://api.12zx.net"
_12ZX_CATALOG_ENTRY_SHA256 = "ce7a50d70f22803a4f4ac88eb8cdc43f982dadcfb9cd24f84f527ce5de124115"
_12ZX_CATALOG_ADAPTER_SHA256 = "44be66921988f5811e3f2c2c233d0597386806af5ca8b56c3bdf2d547ff5034b"
OMNIAI_HOST = "sub.omniai.cc"
OMNIAI_CATALOG_PATH = "/api/v1/channels/available"
NEWAPI_HOST = "newapi.chiangma.com"
NEWAPI_CATALOG_PATH = "/api/pricing"
_NEWAPI_SINGLE_VISIBLE_ACCOUNT = "__cpa_single_visible_passkey__"


class LoginBridgeError(RuntimeError):
    """A login preparation error whose message is safe to show in the UI."""


OMNIAI_COMPANION_RELEASE = {
    "agentrouter-checkin.ps1": "f7f1d5980129ee5ceff76188c0f9821340f58910048ea855d4fbc530c042dbe0",
    "newapi-passkey.ps1": "af13a0b68cf048e543ff7536549be4cc93f58a2a04e16df1ce1445623bade683",
    "newapi-catalog.ps1": "c454960504dbd053311d646deb8963033d5ed54958e0ca660c7db0f4fd3f0b44",
    "chatflowsai-checkin.ps1": "da1d38aed2aabe5d4be93b65b79c3b414774cbb157b0e0e57a653f6112203eef",
    "omniai-checkin.ps1": "667ae9c7fc5247a28243326da534a7c71be2170d386b7ee97ee70ef8d256c263",
}
LOGIN_ONLY_ANYROUTER_RELEASE = {
    "anyrouter-profile.ps1": "b76a5fd8d67c2769c0f0ef492193c962a6db07752992480e21f563ee1d34477c",
    "chatflowsai-checkin.ps1": "53ac323057f89784251ff09d7e882145a09c616badabfe12ae56d20ddf9b6953",
}


def project_directory():
    return Path(sys.executable if getattr(sys, "frozen", False) else __file__).resolve().parent


def _binding_path(name):
    return Path(os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CONFIG_HOME")
                or Path.home() / ".config") / "cpa-injector" / (name + "-directory.txt")


def saved_directory(name):
    try:
        value = _binding_path(name).read_text(encoding="utf-8").strip()
        path = Path(value).expanduser()
        return path if value and path.is_absolute() else None
    except (ValueError, OSError, UnicodeError):
        return None


def remember_directory(name, directory):
    path = _binding_path(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False) as stream:
        tmp = Path(stream.name)
        stream.write(str(Path(directory).resolve()))
    try:
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def converter_directory():
    directory = project_directory()
    candidates = [os.environ.get("CPA2SUB2API_HOME"), saved_directory("converter"),
                  directory / "cpa2sub2api", directory.parent / "cpa2sub2api",
                  directory.parent / "fsdownload" / "cpa2sub2api"]
    for candidate in candidates:
        if candidate and (Path(candidate) / "control_panel.pyw").is_file():
            return Path(candidate).resolve()
    return None


def catalog_root(selected_directory: str | Path | None = None) -> Path:
    """Locate the bundled login resources for GUI and command-line catalog collection."""
    if selected_directory:
        return Path(selected_directory).expanduser().resolve()
    for directory in (project_directory(), Path(__file__).resolve().parent):
        candidate = directory / "checkin-reference"
        if (candidate / "sites.json").is_file():
            return candidate
    return project_directory() / "checkin-reference"


def root(selected_directory: str | Path | None = None) -> Path:
    if selected_directory:
        return Path(selected_directory).expanduser().resolve()
    env = os.environ.get("CPA_CHECKIN_ROOT") or os.environ.get("CPA_BRIDGE_ROOT")
    if env:
        return Path(env).expanduser().resolve()
    return catalog_root()


@lru_cache(maxsize=16)
def _login_contract(shell, source_path, modified_ns, size):
    """Read the reference interface with the PowerShell parser without executing the reference script."""
    program = """
    $ErrorActionPreference = 'Stop'
    $errors = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile(
        $env:CPA_INSPECT_LOGIN_SOURCE, [ref]$null, [ref]$errors)
    if ($errors.Count -or -not $tree.ParamBlock) { exit 1 }
    $result = @{}
    foreach ($p in $tree.ParamBlock.Parameters) {
        $result[$p.Name.VariablePath.UserPath] = $p.StaticType.FullName
    }
    $markers = $tree.FindAll({param($node)
        $node -is [Management.Automation.Language.CommandAst] -and
        $node.GetCommandName() -eq 'Write-Log' -and
        $node.CommandElements.Count -ge 2 -and
        $node.CommandElements[1] -is [Management.Automation.Language.StringConstantExpressionAst] -and
        $node.CommandElements[1].Value -eq 'login_only_done'
    }, $true)
    if (-not $markers) { exit 1 }
    foreach ($marker in $markers) {
        $payload = $marker.CommandElements[2]
        if ($payload -isnot [Management.Automation.Language.HashtableAst]) { exit 1 }
        $fields = @($payload.KeyValuePairs | ForEach-Object { $_.Item1.Value })
        foreach ($field in 'account','ok','verified','siteUser','stage','url') {
            if ($fields -cnotcontains $field) { exit 1 }
        }
    }
    $result | ConvertTo-Json -Compress
    """
    with subprocess.Popen([shell, "-NoProfile", "-NonInteractive", "-Command", program],
                          env={**os.environ, "CPA_INSPECT_LOGIN_SOURCE": str(source_path)},
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as reader:
        try:
            output, _ = reader.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            reader.kill()
            reader.communicate()
            return {}
        return json.loads(output.decode("utf-8-sig")) if not reader.returncode else {}


def _matches_login_release(root_path, *, dual_login=False):
    expected = LOGIN_ONLY_RELEASE | (LOGIN_ONLY_ANYROUTER_RELEASE if dual_login else {})
    try:
        for name, digest in expected.items():
            actual = hashlib.sha256((root_path / name).read_bytes()).hexdigest()
            accepted_entry_hashes = (_LOGIN_ONLY_REFRESHED_ENTRY_SHA256,
                                     _LOGIN_ONLY_TARGET_GUARD_ENTRY_SHA256,
                                     _LOGIN_ONLY_CATALOG_CHALLENGE_ENTRY_SHA256,
                                     _LOGIN_ONLY_CATALOG_RETURN_ENTRY_SHA256,
                                     _LOGIN_ONLY_CLICK_RESULT_ENTRY_SHA256,
                                     _12ZX_CATALOG_ENTRY_SHA256)
            if actual != digest and (name != "agentrouter-checkin.ps1" or actual not in accepted_entry_hashes):
                return False
        return True
    except OSError:
        return False


def _omniai_companion(reference_directory):
    companion = Path(__file__).resolve().parent / "checkin-omniai"
    try:
        if (_matches_login_release(reference_directory)
                and all(hashlib.sha256((companion / name).read_bytes()).hexdigest() == digest
                        for name, digest in OMNIAI_COMPANION_RELEASE.items())):
            return companion / "agentrouter-checkin.ps1"
    except OSError:
        pass
    raise LoginBridgeError("本机只登录组件或参考项目与已核验的版本不符，浏览器尚未启动。")


def _omniai_catalog_receipt(event):
    endpoint = "https://" + OMNIAI_HOST + OMNIAI_CATALOG_PATH
    stage = event.get("catalogStage")
    public_errors = {"forbidden", "http_error", "rate_limited", "read_failed", "unknown_response"}
    names = event.get("catalogModels")
    complete = (event.get("catalogComplete") is True and stage == "complete"
                and event.get("catalogUrl") == OMNIAI_CATALOG_PATH and isinstance(names, list)
                and all(isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/@+-]{0,255}", name)
                        for name in names))
    return {"catalog_complete": complete, "catalog_url": endpoint,
            "catalog_models": list(dict.fromkeys(names)) if complete else [],
            "catalog_stage": "complete" if complete else stage if isinstance(stage, str) and stage in public_errors
            else "unknown_response"}


def _newapi_catalog_receipt(event):
    from probe import _complete_model_rows
    path = event.get("catalogUrl")
    page_count = event.get("pageCount") if path == "/pricing" else 1
    endpoint = "https://" + NEWAPI_HOST + ("/pricing" if path == "/pricing" else NEWAPI_CATALOG_PATH)
    stage = event.get("catalogStage")
    pricing = event.get("catalogPricing")
    if (stage == "complete" and path in ("/pricing", NEWAPI_CATALOG_PATH)
            and type(page_count) is int and 1 <= page_count <= 128 and isinstance(pricing, dict)
            and pricing.get("success") is True and isinstance(pricing.get("data"), list)
            and _complete_model_rows(pricing) is not None):
        rows = []
        token = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._:/@+-]{0,255}")
        for row in pricing["data"]:
            if not isinstance(row, dict):
                break
            name, types = row.get("model_name"), row.get("supported_endpoint_types")
            if (not isinstance(name, str) or (name and not re.fullmatch(r"[^\W_][\w.:/@+\[\]-]{0,255}", name)) or not isinstance(types, list)
                    or not all(isinstance(value, str) and token.fullmatch(value) for value in types)):
                break
            rows.append({"model_name": name, "supported_endpoint_types": types})
        else:
            clean = {"success": True, "data": rows}
            for key in ("supported_endpoint", "group_ratio", "group_groups", "usable_group"):
                if isinstance(pricing.get(key), dict):
                    clean[key] = {}
            return {"catalog_complete": True, "catalog_url": endpoint, "catalog_pricing": clean,
                    "catalog_stage": "complete", "page_count": page_count}
    return {"catalog_complete": False, "catalog_url": endpoint, "catalog_pricing": None,
            "catalog_stage": "forbidden" if stage == "forbidden" else "unknown_response"}


def _supports_login(root_path, *, dual_login=False):
    shell = shutil.which("pwsh") or shutil.which("powershell")
    script = root_path / "agentrouter-checkin.ps1"
    if not shell or not _matches_login_release(root_path, dual_login=dual_login):
        return False
    try:
        stat = script.stat()
        parameters = _login_contract(shell, script, stat.st_mtime_ns, stat.st_size)
    except (OSError, ValueError):
        return False
    needed = {"loginonly": "System.Management.Automation.SwitchParameter",
              "keepwindows": "System.Management.Automation.SwitchParameter",
              "skipenumerate": "System.Management.Automation.SwitchParameter",
              "preserveexistingbrowser": "System.Management.Automation.SwitchParameter",
              "accounts": "System.String[]", "site": "System.String", "accounttimeoutsec": "System.Int32"}
    if dual_login:
        needed["anyrouterlogin"] = "System.String"
    signature = {k.lower(): v for k, v in parameters.items()}
    return all(signature.get(k) == value for k, value in needed.items())


def available(selected_directory: str | Path | None = None) -> bool:
    return _supports_login(root(selected_directory))


def _http_origin(url):
    if not isinstance(url, str) or not url or any(c.isspace() or ord(c) < 32 or c == "\\" for c in url):
        return None
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None or parsed.password is not None:
            return None
        return parsed.scheme, parsed.hostname.casefold(), parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return None


def _normalize_site_return_url(value: str, base_url: str) -> str:
    value = str(value or "").strip()
    if value.startswith("/"):
        return urljoin(base_url, value)
    if value and not re.match(r"^[a-z][a-z0-9+.-]*://", value, re.I):
        return f"{urlsplit(base_url).scheme}://{value.lstrip('/')}"
    return value


# Public login recipes are separate from the signed passkey manifest. Only the
# built-in catalogue can supplement it. An external manifest stays authoritative.
_CATALOG_PASSWORD_SITES = {
    "hollowapi": ("https://hollowapi.cv", "/sign-in"),
    "linkai": ("https://token.cdn01.us", "/login"),
}


def _catalog_sites(directory, sites):
    if Path(directory).resolve() != catalog_root().resolve():
        return sites
    public = Path(__file__).resolve().parent / "checkin-recipes" / "sites.json"
    try:
        extra = json.loads(public.read_text(encoding="utf-8-sig"))["Sites"]
    except (OSError, KeyError, TypeError, ValueError):
        return sites
    if not isinstance(extra, dict):
        return sites
    combined = dict(sites)
    for site_id, (origin, path) in _CATALOG_PASSWORD_SITES.items():
        row = extra.get(site_id)
        if (site_id not in combined and isinstance(row, dict) and row.get("BaseUrl") == origin
                and row.get("LoginUrl") == path and row.get("LoginMethod") == "saved_password"):
            combined[site_id] = {"BaseUrl": origin, "LoginUrl": path, "LoginMethod": "saved_password",
                                 "AccountsFileName": "accounts-" + site_id + ".json"}
    return combined


def reference_sites(directory: str | Path) -> dict:
    """Return ordered public site recipes. All account and credential file references stay unused."""
    try:
        manifest = json.loads((Path(directory) / "sites.json").read_text(encoding="utf-8-sig"))
        sites = manifest["Sites"]
        if not isinstance(sites, dict):
            return {}
    except (OSError, KeyError, TypeError, ValueError):
        return {}
    sites = _catalog_sites(directory, sites)
    order = manifest.get("Order")
    ordered = [s for s in order if isinstance(s, str) and s in sites] if isinstance(order, list) else []
    result, conflicts = {}, set()
    for key in dict.fromkeys([*ordered, *sites]):
        entry = sites[key]
        if not isinstance(entry, dict):
            continue
        base, suffix = entry.get("BaseUrl"), entry.get("LoginUrl")
        origin = _http_origin(base)
        if not origin or not isinstance(suffix, str) or not suffix or suffix.startswith("//"):
            continue
        if any(c.isspace() or ord(c) < 32 or c == "\\" for c in suffix):
            continue
        try:
            login = urljoin(base, suffix)
        except ValueError:
            continue
        if _http_origin(login) != origin:
            continue
        host = urlsplit(base).netloc.casefold()
        method = entry.get("LoginMethod")
        recipe = {"id": key, "base_url": base, "login_url": login,
                  "login_method": method if isinstance(method, str) else ""}
        pages = entry.get("Pages")
        alternate = pages.get("InteractiveLogin") if isinstance(pages, dict) else None
        if isinstance(alternate, str) and alternate.startswith("/") and not alternate.startswith("//"):
            password_url = urljoin(base, alternate)
            if _http_origin(password_url) == origin:
                recipe["password_login_url"] = password_url
        if host in result and result[host]["login_url"] != login:
            conflicts.add(host)
        else:
            result.setdefault(host, recipe)
    return {host: recipe for host, recipe in result.items() if host not in conflicts}


def reference_login_url(directory: str | Path, host: str) -> str | None:
    return reference_sites(directory).get(host.casefold(), {}).get("login_url")


def reference_site_for_id(directory: str | Path, site: str) -> dict | None:
    site = str(site).strip().casefold()
    for host, recipe in reference_sites(directory).items():
        if recipe["id"].casefold() == site:
            return {**recipe, "host": host}
    return None


def _anyrouter_saved_password_accounts(root: Path, *, required: bool = True):
    method_file = root / "saved-password-accounts-anyrouter.json"
    try:
        accounts = json.loads(method_file.read_text(encoding="utf-8-sig"))
    except FileNotFoundError as exc:
        if not required:
            return set()
        raise ValueError("AnyRouter 本站保存密码账号清单缺失或无效。") from exc
    except (OSError, ValueError) as exc:
        raise ValueError("AnyRouter 本站保存密码账号清单缺失或无效。") from exc
    if not isinstance(accounts, list) or not all(isinstance(name, str) and name.strip() for name in accounts):
        raise ValueError("AnyRouter 本站保存密码账号清单格式错误。")
    return {name.strip().casefold() for name in accounts}


def _reference_account_choices(host: str, root: Path, *, login_method: str | None = None):
    recipe = reference_sites(root).get(str(host).strip().casefold())
    if not recipe:
        raise ValueError("参考项目没有唯一的同源账号配方")
    site_manifest = json.loads((root / "sites.json").read_text(encoding="utf-8-sig"))
    config = json.loads((root / "config.json").read_text(encoding="utf-8-sig"))
    site_row = _catalog_sites(root, site_manifest["Sites"]).get(recipe["id"], {})
    account_file_name = site_row.get("AccountsFileName")
    if not isinstance(account_file_name, str) or Path(account_file_name).name != account_file_name:
        raise ValueError("参考站点账号文件配方无效")
    roster = root / account_file_name
    if not roster.exists() and root.resolve() == catalog_root().resolve():
        roster = _binding_path("checkin").parent / "representatives" / account_file_name
    accounts = json.loads(roster.read_text(encoding="utf-8-sig"))
    if not isinstance(accounts, list) or not all(isinstance(value, str) and value.strip() for value in accounts):
        raise ValueError("参考站点没有可用的本地账号")
    if recipe["id"].casefold() == "anyrouter" and login_method == "saved_password":
        allowed = _anyrouter_saved_password_accounts(root)
        accounts = [name for name in accounts if name.strip().casefold() in allowed]
    excluded = {str(value).casefold() for value in config.get("excludedAccounts", []) if isinstance(value, str)}
    choices = list(dict.fromkeys(value.strip() for value in accounts if value.strip().casefold() not in excluded))
    if not choices:
        raise ValueError("参考站点没有可选择的未排除账号")
    return recipe, site_row, choices


def select_web_representative(directory, origin, method, choices, *, account=None, preferred_account_fingerprint=None):
    """Remember the eligible website representative across GUI, CLI and failed attempts."""
    if not choices or (account is not None and account not in choices):
        raise ValueError("指定账号不在参考项目允许列表")
    by_fingerprint = {hashlib.sha256(name.encode()).hexdigest()[:12]: name for name in choices}
    scope = hashlib.sha256(json.dumps([str(Path(directory).resolve()), origin.casefold(), method.casefold()],
                                      ensure_ascii=False).encode()).hexdigest()
    path = _binding_path("checkin").parent / "representatives.sqlite3"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS representatives(scope TEXT PRIMARY KEY, fingerprint TEXT NOT NULL)")
            previous = db.execute("SELECT fingerprint FROM representatives WHERE scope=?", (scope,)).fetchone()
            chosen = account or (by_fingerprint.get(previous[0]) if previous else None)
            chosen = chosen or by_fingerprint.get(preferred_account_fingerprint) or secrets.choice(choices)
            fingerprint = hashlib.sha256(chosen.encode()).hexdigest()[:12]
            if not previous or previous[0] != fingerprint:
                db.execute("INSERT OR REPLACE INTO representatives VALUES (?,?)", (scope, fingerprint))
            return chosen
    except (OSError, sqlite3.Error):
        return account or by_fingerprint.get(preferred_account_fingerprint) or by_fingerprint[min(by_fingerprint)]


def reference_account_for_host(host: str, directory: str | Path, *, account: str | None = None,
                               login_method: str | None = None, preferred_account_fingerprint: str | None = None,
                               required_account_fingerprint: str | None = None) -> dict:
    """Choose one locally configured site account without exposing its identifier in logs."""
    root = Path(directory).resolve()
    recipe, site_row, choices = _reference_account_choices(host, root, login_method=login_method)
    login_method = str(login_method or site_row.get("LoginMethod") or recipe.get("login_method") or "").strip().casefold()
    anyrouter_auto = recipe["id"].casefold() == "anyrouter" and login_method == "auto"
    password_accounts = _anyrouter_saved_password_accounts(root, required=False) if anyrouter_auto else set()
    if required_account_fingerprint is not None:
        matching = [name for name in choices if hashlib.sha256(name.encode()).hexdigest()[:12]
                    == required_account_fingerprint]
        if len(matching) != 1 or (account is not None and account != matching[0]):
            raise LoginBridgeError("凭据绑定的参考账号在当前参考目录中无法唯一核验。")
        account = matching[0]
    account = select_web_representative(root, recipe["base_url"], login_method, choices, account=account,
                                        preferred_account_fingerprint=preferred_account_fingerprint)
    if anyrouter_auto:
        login_method = "saved_password" if account.casefold() in password_accounts else "passkey"
    result = {"account": account, "account_fingerprint": hashlib.sha256(account.encode()).hexdigest()[:12],
            "site_id": recipe["id"], "origin": f"{_http_origin(recipe['base_url'])[0]}://{_http_origin(recipe['base_url'])[1]}",
            "login_url": (recipe.get("password_login_url") or recipe["login_url"]) if login_method == "saved_password" else recipe["login_url"],
            "login_method": login_method}
    if recipe["id"].casefold() == "anyrouter" and login_method == "saved_password":
        pages = site_row.get("Pages")
        if not isinstance(pages, dict) or pages.get("InteractiveProfile") != "/profile":
            raise ValueError("AnyRouter 配方缺少同源个人资料页。")
        result["profile_url"] = urljoin(recipe["base_url"], "/profile")
        ledger = site_row.get("LedgerFileName", "ledger-anyrouter.json")
        if not isinstance(ledger, str) or not re.fullmatch(r"[\w.-]+\.json", ledger):
            raise ValueError("AnyRouter 账号绑定文件配方无效。")
        result["profile_ledger"] = ledger
    return result


def anyrouter_account_for_profile(host: str, directory: str | Path, fingerprint: str) -> str | None:
    """Match an existing window only to a unique permitted representative with a recorded site ID."""
    if not re.fullmatch(r"[0-9a-f]{12}", fingerprint or ""):
        return None
    root = Path(directory)
    recipe, site, choices = _reference_account_choices(host, root, login_method="saved_password")
    ledger_name = site.get("LedgerFileName", "ledger-anyrouter.json")
    if recipe["id"].casefold() != "anyrouter" or not isinstance(ledger_name, str) or not re.fullmatch(r"[\w.-]+\.json", ledger_name):
        return None
    try:
        ledger = json.loads((root / "state" / ledger_name).read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return None
    if not isinstance(ledger, dict):
        return None
    matches = []
    for name in choices:
        row = ledger.get(name)
        numeric_id = str(row.get("profileId", "")) if isinstance(row, dict) else ""
        if re.fullmatch(r"[1-9][0-9]*", numeric_id) and hashlib.sha256(numeric_id.encode()).hexdigest()[:12] == fingerprint:
            matches.append(hashlib.sha256(name.encode()).hexdigest()[:12])
    return matches[0] if len(matches) == 1 else None


def verify_anyrouter_profile_binding(directory: str | Path, selected: dict, fingerprint: str) -> None:
    """Check the site's numeric user ID against existing read-only login bindings."""
    if not re.fullmatch(r"[0-9a-f]{12}", fingerprint or ""):
        raise ValueError("AnyRouter 个人资料页没有返回可核验的站内用户 ID。")
    root = Path(directory)
    path = root / "state" / selected["profile_ledger"]
    try:
        ledger = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return
    if not isinstance(ledger, dict):
        raise ValueError("AnyRouter 账号绑定清单格式错误。")
    account = selected["account"]
    peers = []
    for name, entry in ledger.items():
        if not isinstance(entry, dict):
            raise ValueError("AnyRouter 账号绑定清单格式错误。")
        value = entry.get("profileId")
        if value is None or value == "":
            continue
        profile_id = str(value)
        if not re.fullmatch(r"[1-9][0-9]*", profile_id):
            raise ValueError("AnyRouter 账号绑定清单包含无效的站内用户 ID。")
        matches = hashlib.sha256(profile_id.encode()).hexdigest()[:12] == fingerprint
        if name.casefold() == account.casefold():
            if not matches:
                raise ValueError("AnyRouter 站内用户 ID 与所选账号既有绑定不符。")
        elif matches:
            peers.append(name)
    if peers:
        saved = json.loads((root / "saved-password-accounts-anyrouter.json").read_text(encoding="utf-8-sig"))
        if not (len(peers) == 1 and ledger[peers[0]].get("user") == account
                and isinstance(saved, list) and all(isinstance(name, str) for name in saved)
                and peers[0].casefold() not in {name.casefold().strip() for name in saved}):
            raise ValueError("AnyRouter 站内用户 ID 已绑定其他登录账号。")


def latest_verified_login_for_host(host: str, directory: str | Path, *, account: str | None = None) -> dict | None:
    """Return a prior verified account receipt only when it still matches the site's saved identity map."""
    root = Path(directory).resolve()
    recipe, site_row, choices = _reference_account_choices(host, root)
    users_path = root / "state" / f"site-users-{recipe['id']}.json"
    try:
        users = json.loads(users_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    if not isinstance(users, dict):
        return None
    log_dir = root / "logs"
    if not log_dir.is_dir():
        return None
    events = []
    for path in log_dir.glob("run-*.jsonl"):
        try:
            lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if not isinstance(row, dict) or row.get("event") != "login_only_done":
                continue
            data = row.get("data", row)
            if (not isinstance(data, dict) or data.get("stage") != "login_only"
                    or data.get("ok") is not True or data.get("verified") is not True):
                continue
            account_value, site_user = data.get("account"), data.get("siteUser")
            if account is not None and account_value != account:
                continue
            if not isinstance(account_value, str) or account_value not in choices or not isinstance(site_user, str) or not site_user:
                continue
            if users.get(account_value) != site_user:
                continue
            returned_url = _normalize_site_return_url(str(data.get("url") or ""), recipe["base_url"])
            returned_origin = _http_origin(returned_url)
            if returned_origin != _http_origin(recipe["base_url"]):
                continue
            events.append((str(row.get("ts") or ""), account_value, site_user, returned_origin))
    if not events:
        return None
    stamp, account_value, site_user, returned_origin = max(events, key=lambda item: item[0])
    return {"ok": True, "verified": True, "reused": True,
            "origin": f"{returned_origin[0]}://{returned_origin[1]}",
            "account_fingerprint": hashlib.sha256(account_value.encode()).hexdigest()[:12],
            "site_user_fingerprint": hashlib.sha256(site_user.encode()).hexdigest()[:12],
            "logged_in_at": stamp}


def site_ids(directory: str | Path | None = None) -> tuple[str, ...]:
    recipes = reference_sites(root(directory))
    discovered = tuple(dict.fromkeys(recipe["id"] for recipe in recipes.values()))
    return discovered or SITES


def agentrouter_reward_time(directory, inventory_path, today=None):
    """Read today's site-confirmed reward for the representative in the authenticated catalog."""
    today = today or date.today()
    try:
        inventory = json.loads(Path(inventory_path).read_text(encoding="utf-8-sig"))
        listing = inventory["agentrouter.org"]["site"]["authenticated_listing"]
        if (listing.get("login_verified") is not True or listing.get("source_kind") != "website_session"
                or _http_origin(str(listing.get("source") or "")) != ("https", "agentrouter.org", 443)):
            return None
        identity = (listing["account_fingerprint"], listing["site_user_fingerprint"])
        if any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{12}", value) for value in identity):
            return None
    except (AttributeError, KeyError, TypeError, ValueError, OSError):
        return None

    log_dir = Path(directory) / "logs"
    # A run started before midnight may finish after it. Use each event's local timestamp.
    for day in (today, today - timedelta(days=1)):
        for path in sorted(log_dir.glob("run-%s-*.jsonl" % day.strftime("%Y%m%d")), reverse=True):
            site = None
            rewarded = set()
            try:
                with path.open(encoding="utf-8-sig") as events:
                    for line in events:
                        row = json.loads(line)
                        if not isinstance(row, dict):
                            continue
                        event = row.get("event")
                        if event == "run_start":
                            site = row.get("site")
                            rewarded.clear()
                            continue
                        if site != "agentrouter" or event not in ("crosscheck", "account_result"):
                            continue
                        try:
                            stamp = datetime.fromisoformat(row["ts"])
                            if stamp.tzinfo is not None:
                                stamp = stamp.astimezone()
                        except (KeyError, TypeError, ValueError):
                            continue
                        name = row.get("account")
                        if stamp.date() != today or not isinstance(name, str) or not name:
                            continue
                        if event == "crosscheck":
                            if row.get("strongToast") is True and row.get("verdict") == "rewarded":
                                rewarded.add(name)
                            else:
                                rewarded.discard(name)
                            continue
                        if name not in rewarded:
                            continue
                        rewarded.discard(name)
                        user = row.get("siteUser")
                        returned_url = _normalize_site_return_url(row.get("url") or "", "https://agentrouter.org")
                        if (row.get("ok") is True and row.get("verified") is True and isinstance(user, str) and user
                                and _http_origin(returned_url) == ("https", "agentrouter.org", 443)
                                and isinstance(row.get("toast"), str) and row["toast"].strip()
                                and tuple(hashlib.sha256(v.encode()).hexdigest()[:12] for v in (name, user)) == identity):
                            return stamp.strftime("%H:%M:%S")
            except (OSError, ValueError):
                continue
    return None


def agentrouter_http_login(directory, username, password):
    """Return a single-account login operation using the reference site's HTTP contract."""
    recipe = reference_site_for_id(directory, "agentrouter")
    if not recipe or not username or not password:
        raise ValueError("缺少 AgentRouter 单账号配置")
    origin = _http_origin(recipe["base_url"])
    definition = json.loads((Path(directory) / "sites.json").read_text(encoding="utf-8-sig"))["Sites"][recipe["id"]]
    api = definition.get("Api") or {}
    routes = []
    for field in ("Login", "UserSelf"):
        path = api.get(field)
        if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
            raise ValueError("签到配方缺少同源登录或账号核验地址")
        url = urljoin(recipe["base_url"], path)
        if _http_origin(url) != origin or urlsplit(url).fragment:
            raise ValueError("签到配方地址与站点不符")
        routes.append(url)

    def login(context, page_url):
        if _http_origin(page_url) != origin:
            raise ValueError("登录与模型页来源不一致")
        response = context.request.post(routes[0], data={"username": username, "password": password},
                                        headers={"Referer": recipe["login_url"]}, max_redirects=0, timeout=30000)
        if not response.ok:
            raise ValueError(f"登录接口返回 HTTP {response.status}")
        result = response.json()
        account = result.get("data") if isinstance(result, dict) else None
        if not isinstance(account, dict) or result.get("success") is not True or account.get("require_2fa"):
            raise ValueError("站点未完成账号登录")
        user_id = account.get("id")
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("站点未返回可核验账号")
        check = context.request.get(routes[1], headers={"New-Api-User": str(user_id)},
                                    max_redirects=0, timeout=30000)
        verified = check.json() if check.ok else {}
        identity = verified.get("data") if isinstance(verified, dict) else None
        if (not isinstance(identity, dict) or verified.get("success") is not True
                or type(identity.get("id")) is not int or identity["id"] != user_id):
            raise ValueError("当前会话账号未通过站点核验")
        return account.get("checked_in") is True
    return login


def run_site(
    site: str,
    log: Callable[[str], None] = print,
    timeout: int | None = None,
    directory: str | Path | None = None,
) -> int:
    """Compatibility entry point; zero requires a verified login-only receipt."""
    reference = root(directory)
    recipe = reference_site_for_id(reference, str(site).strip())
    if not recipe:
        raise ValueError("缺少有效的同源站点登录配方")
    host = urlsplit(recipe["base_url"]).hostname
    result = login_only_for_host(host, reference, log=log, timeout=timeout or 240)
    return 0 if result.get("ok") is True and result.get("verified") is True else 1


def run_site_for_host(
    host: str,
    directory: str | Path,
    log: Callable[[str], None] = print,
    timeout: int | None = None,
) -> int:
    """Compatibility entry point for a site hostname."""
    result = login_only_for_host(host, directory, log=log, timeout=timeout or 240)
    return 0 if result.get("ok") is True and result.get("verified") is True else 1


def cleanup_login_windows(directory: str | Path, log: Callable[[str], None] = print) -> int:
    """Close only Chrome incognito windows belonging to login sites.

    This is deliberately restricted by the reference project's
    Cleanup-Leftovers: it closes agentrouter/anyrouter/NewAPI/OmniAI origins,
    never a normal user window.
    """
    root_path = Path(directory).resolve()
    script = root_path / "agentrouter-checkin.ps1"
    shell = shutil.which("pwsh") or shutil.which("powershell")
    if not shell or not script.is_file():
        return 0
    try:
        completed = subprocess.run(
            [shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script),
             "-Site", "anyrouter", "-CleanupLeftovers", "-SkipEnumerate"],
            cwd=str(root_path), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, check=False,
            text=True, encoding="utf-8", errors="replace")
    except (OSError, subprocess.TimeoutExpired):
        return 0
    for line in (completed.stdout or "").splitlines():
        match = re.search(r"清理残留无痕窗口\s+(\d+)\s+个", line)
        if match:
            count = int(match.group(1))
            if count:
                log(f"[清理] 已关闭 {count} 个残留登录无痕窗口。")
            return count
    return 0


def close_owned_catalog_window(session: dict, origin: str, *, log: Callable[[str], None] = print,
                               timeout: int = 15) -> bool:
    """Close only the exact incognito window returned by this verified login receipt."""
    if not isinstance(session, dict):
        return False
    handle, pid = session.get("window_handle"), session.get("browser_pid")
    expected = _http_origin(origin)
    if (type(handle) is not int or handle <= 0 or type(pid) is not int or pid <= 0 or expected is None
            or _http_origin(str(session.get("origin") or "")) != expected):
        return False
    helper = Path(__file__).resolve().parent / "chrome_current_inventory.ps1"
    shell = shutil.which("pwsh") or shutil.which("powershell")
    if not shell or not helper.is_file():
        return False
    authority = f"{expected[0]}://{expected[1]}"
    if expected[2] not in (80, 443):
        authority += f":{expected[2]}"
    command = [shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(helper),
               "-Url", authority + "/", "-CloseOwnedWindow", "-CloseOwnedWindowHandle", str(handle),
               "-CloseOwnedBrowserProcessId", str(pid), "-CloseOwnedWindowOrigin", authority]
    try:
        completed = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, timeout=max(5, min(timeout, 60)), check=False,
                                   text=True, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        log("[浏览器] close_helper_timeout")
        return False
    except OSError:
        log("[浏览器] close_helper_unavailable")
        return False
    rows = [line.strip() for line in (completed.stdout or "").splitlines() if line.strip().startswith("{")]
    try:
        receipt = json.loads(rows[-1]) if rows else None
    except ValueError:
        receipt = None
    closed = (completed.returncode == 0 and isinstance(receipt, dict)
              and receipt.get("ok") is True and receipt.get("closed") is True)
    if not closed:
        stage = receipt.get("stage") if isinstance(receipt, dict) else None
        if stage not in ("close_binding_invalid", "close_binding_mismatch", "close_timeout", "close_component_error"):
            stage = "close_component_error"
        log(f"[浏览器] {stage}")
    if closed:
        log("[浏览器] 已关闭本次登录绑定的无痕窗口。")
    return closed


def _verified_freegg_login_adapter(root: Path) -> bytes:
    try:
        data = (root / "freegg-checkin.ps1").read_bytes()
    except OSError:
        data = b""
    if hashlib.sha256(data).hexdigest() not in _FREEGG_LOGIN_ADAPTER_SHA256:
        raise LoginBridgeError("FreeGG 登录适配组件校验失败，浏览器尚未启动。")
    return data


def _verified_12zx_catalog_component(root: Path) -> bytes:
    try:
        entry = (root / "agentrouter-checkin.ps1").read_bytes()
        adapter = (root / "12zx-checkin.ps1").read_bytes()
    except OSError:
        entry = adapter = b""
    if (hashlib.sha256(entry).hexdigest() != _12ZX_CATALOG_ENTRY_SHA256
            or hashlib.sha256(adapter).hexdigest() != _12ZX_CATALOG_ADAPTER_SHA256):
        raise LoginBridgeError("12ZX 只读登录组件未通过完整性校验，浏览器尚未启动。")
    return adapter


@contextmanager
def _staged_passkey_reference(host: str, recipe: dict, account: str, reference: Path, *, catalog_12zx=False):
    bundles = dict.fromkeys((Path(__file__).resolve().parent / "checkin-reference",
                            project_directory() / "checkin-reference"))
    for bundle in bundles:
        site_file = bundle / "sites.json"
        if not site_file.is_file() or not _matches_login_release(bundle):
            continue
        site_manifest = site_file.read_bytes()
        if (hashlib.sha256(site_manifest).hexdigest() == "e896fb1fa77dd597b6fd0ec785813d0315d5c399571bfa01509fc448841faa21"
                and reference_sites(bundle).get(host) == recipe):
            break
    else:
        raise LoginBridgeError("缺少与本站配方一致的已校验登录组件，浏览器尚未启动。")
    manifest = json.loads(site_manifest)
    account_file = manifest["Sites"][recipe["id"]].get("AccountsFileName")
    if not isinstance(account_file, str) or Path(account_file).name != account_file or Path(account_file).suffix != ".json":
        raise LoginBridgeError("登录组件的单账号清单配方无效，浏览器尚未启动。")
    settings = {}
    for name in ("config.example.json", "config.json"):
        path = reference / name
        if path.is_file():
            settings.update(json.loads(path.read_text(encoding="utf-8-sig")))
    # Keep the configured device credential provider at its original location.
    config = {"excludedAccounts": []}
    for name in ("pinFile", "pinDocx"):
        if isinstance(value := settings.get(name), str) and value.strip():
            config[name] = str((reference / os.path.expandvars(value)).resolve())
    if config.get("pinDocx") and isinstance(pattern := settings.get("pinPattern"), str):
        config["pinPattern"] = pattern
    with tempfile.TemporaryDirectory(prefix="cpa-reference-login-") as temporary:
        runtime = Path(temporary)
        for filename in LOGIN_ONLY_RELEASE:
            shutil.copyfile(bundle / filename, runtime / filename)
        if recipe["id"].casefold() == "freegg":
            (runtime / "freegg-checkin.ps1").write_bytes(_verified_freegg_login_adapter(bundle))
        if catalog_12zx:
            (runtime / "12zx-checkin.ps1").write_bytes(_verified_12zx_catalog_component(bundle))
        (runtime / site_file.name).write_bytes(site_manifest)
        (runtime / "config.json").write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
        with (runtime / account_file).open("x", encoding="utf-8") as selected:
            json.dump([account], selected, ensure_ascii=False)
        identity_map = reference / "state" / f"site-users-{recipe['id']}.json"
        if identity_map.is_file():
            identities = json.loads(identity_map.read_text(encoding="utf-8-sig"))
            if not isinstance(identities, dict):
                raise LoginBridgeError("站内身份映射格式无效，浏览器尚未启动。")
            if account in identities:
                state = runtime / "state"
                state.mkdir()
                (state / identity_map.name).write_text(
                    json.dumps({account: identities[account]}, ensure_ascii=False), encoding="utf-8",
                )
        yield runtime


def login_12zx_catalog(directory: str | Path, *, required_fingerprint: str | None = None,
                      log: Callable[[str], None] = print, timeout: int = 240,
                      deny_hosts=()) -> dict:
    """Run the bundled 12ZX sign-in and verify both accounts before reading pricing."""
    from probe import probe_allowed

    if any(not probe_allowed(url, deny_hosts)[0] for url in (_12ZX_MAIN, _12ZX_API)):
        raise LoginBridgeError("12ZX 主站或 API 站禁探，未启动登录。")
    reference = Path(directory).resolve()
    host = "www.12zx.net"
    recipe, row, choices = _reference_account_choices(host, reference, login_method="passkey")
    if (recipe.get("id") != "12zx" or recipe.get("base_url") != _12ZX_MAIN
            or recipe.get("login_url") != _12ZX_MAIN + "/auth" or recipe.get("login_method") != "passkey"
            or row.get("ApiOrigin") != _12ZX_API or row.get("Api", {}).get("UserSelf") != "/api/auth/user"):
        raise LoginBridgeError("12ZX 登录配方与本站固定身份端点不符，未启动登录。")
    candidates = choices if required_fingerprint is None else [
        name for name in choices if hashlib.sha256(name.encode()).hexdigest()[:12] == required_fingerprint]
    if not candidates or (required_fingerprint is not None and len(candidates) != 1):
        raise LoginBridgeError("12ZX 缺少与凭据绑定一致的代表账号，未启动登录。")
    account = select_web_representative(reference, _12ZX_MAIN, "passkey", candidates)
    with _staged_passkey_reference(host, recipe, account, reference, catalog_12zx=True) as runtime:
        return _run_verified_login(host, runtime, runtime / "agentrouter-checkin.ps1", recipe, account, "passkey",
                                   log=log, timeout=timeout, keep_windows=True, cleanup_leftovers=False,
                                   _newapi_passkey=False, _cpa_12zx=True)


def login_native_passkey_for_host(host: str, directory: str | Path, *, account: str | None = None,
                                 log: Callable[[str], None] = print, timeout: int = 240,
                                 keep_windows: bool = True) -> dict:
    if str(host).strip().casefold() != NEWAPI_HOST:
        raise ValueError("本站原生通行密钥组件仅用于 NewAPI 已核验站点。")
    if account is not None and (not isinstance(account, str) or not account.strip()
                                or any(ord(char) < 32 for char in account)):
        raise ValueError("请输入 Chrome 通行密钥列表里显示的 NewAPI 账号。")
    selected = account.strip() if account is not None else _NEWAPI_SINGLE_VISIBLE_ACCOUNT
    return login_only_for_host(host, directory, account=selected, log=log, timeout=timeout,
                              _newapi_passkey=True, keep_windows=keep_windows, catalog_only=True)


def login_only_for_host(host: str, directory: str | Path, *, account: str | None = None,
                        log: Callable[[str], None] = print, timeout: int = 240,
                        allow_omniai: bool = False, _newapi_passkey: bool = False,
                        login_method_override: str | None = None,
                        keep_windows: bool = True, cleanup_leftovers: bool = False, catalog_only: bool = False) -> dict:
    """Run the reference project's one-account login-only workflow, never its check-in loop."""
    # `catalog_only` is the read-only login-only mode used by website model
    # collection.  It must be available to every site whose recipe passes the
    # verified login contract.  The old host allow-list rejected ordinary
    # passkey/GitHub sites before their login-only script could run, so the
    # injector silently kept a stale inventory for those sites.  Side-effecting
    # saved-password and check-in flows remain rejected below unless a dedicated
    # companion adapter is selected.
    from probe import website_history_only
    if website_history_only(host):
        raise ValueError("该站仅保留历史，登录与接口均禁探。")
    root = Path(directory).resolve()
    script = root / "agentrouter-checkin.ps1"
    if _newapi_passkey:
        recipe = {"id": "newapi", "base_url": "https://" + NEWAPI_HOST,
                  "login_url": "https://" + NEWAPI_HOST + "/sign-in", "login_method": "native_passkey"}
        site_row, choices = {}, [account]
    else:
        recipe, site_row, choices = _reference_account_choices(
            host, root, login_method=login_method_override if login_method_override else None)
    if not script.is_file() or not recipe:
        raise ValueError("缺少有效的参考登录-only入口或同源站点配方")
    site_id = recipe["id"].casefold()
    omni_login = site_id == "omniai"
    if omni_login:
        if not allow_omniai:
            raise ValueError("OmniAi 的网页登录需要选择单独的只读诊断入口。")
        if (_http_origin(recipe["base_url"]) != ("https", OMNIAI_HOST, 443)
                or urlsplit(recipe["login_url"]).path != "/login"
                or site_row.get("LoginMethod") != "saved_password"
                or site_row.get("Api", {}).get("UserSelf") != "/api/v1/auth/me"):
            raise RuntimeError("OmniAi 登录配方和已核验的账号身份接口不一致。")
        script = _omniai_companion(root)
    if _newapi_passkey:
        script = _omniai_companion(root)
    companion_login = omni_login or _newapi_passkey
    dual_login = site_id == "anyrouter"
    login_method = str(login_method_override or site_row.get("LoginMethod") or recipe.get("login_method") or "").strip().casefold()
    supported = _supports_login(root, dual_login=dual_login)
    if not supported and not (site_id in {"agentrouter", "freegg"} and login_method == "passkey"
                              and not _matches_login_release(root)):
        raise LoginBridgeError("参考项目 login-only 版本或接口与 2026-12-05 已核验版本不符，浏览器尚未启动。")
    from probe import probe_allowed
    if website_history_only(recipe.get("login_url"), recipe.get("base_url")):
        raise ValueError("该站仅保留历史，登录与接口均禁探。")
    allowed, _reason = probe_allowed(recipe["login_url"])
    facai_catalog_login = (
        catalog_only and site_id == "facai"
        and _http_origin(recipe["base_url"]) == ("https", "ai.facai.cloudns.org", 443)
        and _http_origin(recipe["login_url"]) == ("https", "ai.facai.cloudns.org", 443)
    )
    if not allowed and not facai_catalog_login:
        raise ValueError("该站点禁探，已跳过")
    if not companion_login:
        if login_method == "saved_password" and not dual_login:
            raise ValueError("该站的参考保存密码处理器包含签到流程，当前不允许用于 login-only 网页采集")
        if login_method not in ("", "passkey", "github", "linuxdo", "saved_password"):
            raise ValueError("参考站点登录方式没有经过 login-only 安全核验")
    previous_login = latest_verified_login_for_host(host, root) if account is None and not companion_login else None
    if not _newapi_passkey:
        account = select_web_representative(root, recipe["base_url"], login_method, choices, account=account,
                                            preferred_account_fingerprint=(previous_login or {}).get("account_fingerprint"))
    if _http_origin(recipe["login_url"]) is None or _http_origin(recipe["base_url"]) != _http_origin(recipe["login_url"]):
        raise ValueError("登录入口与站点地址不同源")
    runtime_context = nullcontext(root) if supported else _staged_passkey_reference(
        str(host).strip().casefold(), recipe, account, root,
    )
    with runtime_context as runtime:
        if runtime != root:
            if not _supports_login(runtime):
                raise LoginBridgeError("暂存的登录组件校验失败，浏览器尚未启动。")
            script = runtime / script.name
            log("[登录] 已校验登录组件和本站单账号清单已就绪。")
        result = _run_verified_login(host, runtime, script, recipe, account, login_method, log=log,
                                     timeout=timeout, keep_windows=keep_windows, cleanup_leftovers=cleanup_leftovers,
                                     _newapi_passkey=_newapi_passkey)
        if (result.get('ok') is True and result.get('verified') is True
                or result.get('stage') not in ('login_identity_unverified', 'login_only_timeout')):
            return result
        # The previous child already released its exact HWND/PID. Never run a
        # global cleanup between two attempts, or resubmit on a catalog timeout.
        if catalog_only:
            return result
        log("[登录] 登录尚未核验，按原有交互模式重试一次。")
        return _run_verified_login(host, runtime, script, recipe, account, login_method, log=log,
                                   timeout=timeout, keep_windows=keep_windows, cleanup_leftovers=cleanup_leftovers,
                                   _newapi_passkey=_newapi_passkey)


def _run_verified_login(host, root, script, recipe, account, login_method, *, log, timeout,
                        keep_windows, cleanup_leftovers, _newapi_passkey, _cpa_12zx=False):
    site_id = recipe["id"].casefold()
    omni_login = site_id == "omniai"
    dual_login = site_id == "anyrouter"
    companion_login = omni_login or _newapi_passkey
    shell = shutil.which("pwsh") or shutil.which("powershell")
    if not shell:
        raise LoginBridgeError("缺少参考项目需要的 PowerShell，浏览器尚未启动。")
    log_dir = root / "logs"
    before = {}
    if log_dir.is_dir():
        for path in log_dir.glob("run-*.jsonl"):
            try:
                stat = path.stat()
                before[path.name] = (stat.st_size, stat.st_mtime_ns)
            except OSError:
                continue
    command = [shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script),
               "-Site", recipe["id"], "-Accounts", account, "-SkipEnumerate", "-LoginOnly",
               "-AccountTimeoutSec", str(max(30, min(timeout, 600)))]
    if cleanup_leftovers:
        command.append("-CleanupLeftovers")
    else:
        command.append("-PreserveExistingBrowser")
    if keep_windows:
        command.append("-KeepWindows")
    if dual_login:
        # AnyRouter has two reference login adapters.  Saved-password must be
        # selected explicitly; forcing github here silently bypasses Chrome's
        # saved-password picker and produces site_identity_unverified.
        command.extend(["-AnyRouterLogin", "saved_password" if login_method == "saved_password" else "github"])
    if companion_login:
        if script != _omniai_companion(root):
            raise LoginBridgeError("网站登录组件在校验后发生变更，浏览器尚未启动。")
        command.extend(["-ReferenceDirectory", str(root)])
    if not _matches_login_release(root, dual_login=dual_login):
        raise LoginBridgeError("参考项目 login-only 源文件在校验后发生变更，浏览器尚未启动。")
    if site_id == "freegg":
        _verified_freegg_login_adapter(root)
    if _cpa_12zx:
        if site_id != "12zx" or recipe["base_url"] != _12ZX_MAIN or login_method != "passkey":
            raise LoginBridgeError("12ZX 登录仅允许本站通行密钥配方，浏览器尚未启动。")
        _verified_12zx_catalog_component(root)
        command.append("-Cpa12zxCatalog")
    try:
        completed = subprocess.run(command, cwd=str(root), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=max(60, timeout + 30), check=False)
    except subprocess.TimeoutExpired:
        raise LoginBridgeError("等待登录回执超时，已保留原网页清单。") from None
    except OSError:
        raise LoginBridgeError("无法启动本机登录组件，浏览器尚未启动。") from None
    events, failures = [], []
    component_line = None
    current_run_started = False
    current_attempt_activity = False
    run_abort_errors = []
    owned_window_receipts = []
    if log_dir.is_dir():
        for path in log_dir.glob("run-*.jsonl"):
            try:
                raw = path.read_bytes()
                stat = path.stat()
            except OSError:
                continue
            previous = before.get(path.name)
            if previous is None:
                offset = 0
            elif stat.st_size > previous[0]:
                offset = previous[0]
            elif stat.st_size != previous[0] or stat.st_mtime_ns > previous[1]:
                offset = 0
            else:
                continue
            matching_run = False
            for line in raw[offset:].decode("utf-8-sig", errors="replace").splitlines():
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(row, dict) or not isinstance(data := row.get("data", row), dict):
                    continue
                if row.get("event") == "run_start":
                    matching_run = data.get("site") == recipe["id"] and data.get("accounts") == [account]
                    current_run_started |= matching_run
                    current_attempt_activity |= matching_run
                elif row.get("event") == "run_abort" and not current_run_started:
                    # The component writes this before it logs run_start when
                    # another browser batch owns the shared Chrome lock.
                    message = data.get("error")
                    if isinstance(message, str) and message.strip():
                        run_abort_errors.append(message.strip())
                elif row.get("event") == "login_only_done" and data.get("account") == account:
                    current_attempt_activity = True
                    if not matching_run:
                        continue
                    # Remember the exact window this child opened.  login-only
                    # is run with -PreserveExistingBrowser (so a user's normal
                    # Chrome window is never touched), which also suppresses
                    # the child's blanket Cleanup-Leftovers.  The owned
                    # incognito window must still be released whether this
                    # attempt succeeds or fails, otherwise the next site sees
                    # an incognito window and reports browser_in_use.
                    if (type(data.get("windowHandle")) is int and data["windowHandle"] > 0
                            and type(data.get("browserPid")) is int and data["browserPid"] > 0):
                        receipt = {"window_handle": data["windowHandle"], "browser_pid": data["browserPid"],
                                   "url": data.get("url", "")}
                        if receipt not in owned_window_receipts:
                            owned_window_receipts.append(receipt)
                    # AnyRouter's saved-password adapter can legitimately finish
                    # with stage=already_checked_in while still returning a
                    # verified login receipt.  Accept any verified receipt; the
                    # final success filter below still requires ok/verified/siteUser.
                    if data.get("ok") is True and data.get("verified") is True:
                        events.append(data)
                    elif (data.get("ok") is False and data.get("verified") is False
                          and isinstance(stage := data.get("stage"), str)
                          and re.fullmatch(r"[a-z][a-z0-9_-]{1,63}", stage) and stage != "login_only"):
                        failures.append((str(row.get("ts") or ""), stage))
                elif matching_run and row.get("event") == "login_only_account_result":
                    current_attempt_activity = True
                    stage = data.get("stage")
                    if (data.get("ok") is False and data.get("verified") is False and isinstance(stage, str)
                            and re.fullmatch(r"[a-z][a-z0-9_-]{1,63}", stage) and stage != "login_only"):
                        failures.append((str(row.get("ts") or ""), stage))
                elif matching_run and row.get("event") == "account_exception" and data.get("account") == account:
                    if type(line := data.get("line")) is int and line > 0:
                        component_line = line
    def _close_owned_windows():
        # Only close exact HWND/PID pairs emitted by this run's login_only_done.
        # Drain the list: a failed identity check may retry the same login in
        # this call, and the already-closed first window must not be closed
        # again.
        all_closed = True
        while owned_window_receipts:
            receipt = owned_window_receipts.pop(0)
            try:
                # A failed GitHub/passkey attempt can leave the owned window on
                # the provider origin.  Bind the helper to the URL emitted by
                # that exact receipt instead of forcing the site origin.  The
                # helper still checks HWND, PID and incognito state before it
                # closes anything.
                raw_url = _normalize_site_return_url(str(receipt.get("url") or ""), recipe["base_url"])
                cleanup_url = raw_url if _http_origin(raw_url) else recipe["base_url"]
                cleanup_origin = _http_origin(cleanup_url)
                if cleanup_origin is None:
                    all_closed = False
                    log("[浏览器] 本轮登录窗口回执缺少可验证来源，未执行关闭。")
                    continue
                bound = {**receipt, "origin": cleanup_url}
                closed = False
                for attempt in range(1, 4):
                    # The helper itself can wait five seconds after startup and UIA binding.
                    closed = close_owned_catalog_window(bound, cleanup_url, log=log, timeout=15)
                    if closed:
                        if attempt > 1:
                            log("[浏览器] 本轮登录窗口在第 %s 次精确回收后已关闭。" % attempt)
                        break
                    if attempt < 3:
                        time.sleep(0.25)
                if not closed:
                    all_closed = False
                    log("[浏览器] 本轮登录窗口未能关闭（HWND=%s，PID=%s，来源=%s）。" %
                        (receipt.get("window_handle"), receipt.get("browser_pid"), cleanup_origin[1]))
            except Exception:
                all_closed = False
                log("[浏览器] 本轮登录窗口关闭时发生异常，已保留失败证据。")
        return all_closed

    # A terminal failure in this selected account's run outranks a transient
    # successful page event. In particular, never retry through a challenge.
    challenge = any(stage in {"challenge", "human_verification_required", "captcha", "turnstile"}
                    for _, stage in failures)
    if completed.returncode != 0 or failures:
        events = []
    success = next((item for item in reversed(events)
                    if item.get("ok") is True and item.get("verified") is True
                    and isinstance(item.get("siteUser"), str) and item["siteUser"].strip()
                    and (not companion_login or re.fullmatch(r"[1-9][0-9]*", item["siteUser"]))), None)
    if not success:
        if challenge:
            # Retain a single stop reason even when the provider navigates away.
            closed = _close_owned_windows()
            return {"ok": False, "verified": False, "stage": "human_verification_required",
                    "window_released": closed, "account_fingerprint": hashlib.sha256(account.encode()).hexdigest()[:12]}
        if not _close_owned_windows():
            log("[登录] 失败窗口未能安全回收，停止把结果交给后续站点。")
            failed = {"ok": False, "verified": False, "stage": "cleanup_failed",
                      "account_fingerprint": hashlib.sha256(account.encode()).hexdigest()[:12]}
            if failures:
                failed["login_stage"] = max(failures)[1]
            return failed
        if failures:
            stage = max(failures)[1]
            suffix = f" 组件行 {component_line}" if stage == "exception" and component_line else ""
            log(f"[登录] 参考登录-only未完成（{stage}）{suffix}")
            return {"ok": False, "verified": False, "stage": stage,
                    "account_fingerprint": hashlib.sha256(account.encode()).hexdigest()[:12]}
        if run_abort_errors and not current_run_started:
            # Do not collapse a browser ownership conflict into a component
            # startup failure.  The caller can distinguish a busy Chrome and
            # retry after the other batch releases its lock.
            message = run_abort_errors[-1]
            busy = any(marker in message.lower() or marker in message for marker in (
                "已有浏览器签到批次正在运行", "浏览器签到批次", "browser batch", "browser_in_use", "另一个浏览器"))
            stage = "browser_in_use" if busy else "login_component_aborted"
            log(f"[登录] 参考登录-only未完成（{stage}）")
            return {"ok": False, "verified": False, "stage": stage,
                    "message": message,
                    "account_fingerprint": hashlib.sha256(account.encode()).hexdigest()[:12]}
        if not _close_owned_windows():
            log("[登录] 失败窗口未能安全回收，停止把结果交给后续站点。")
            return {"ok": False, "verified": False, "stage": "cleanup_failed",
                    "account_fingerprint": hashlib.sha256(account.encode()).hexdigest()[:12]}
        # A non-zero exit with no current-run start (or only an abort record)
        # is a component start/ownership failure; a run that did start and
        # emitted an unverified/failed outcome is an identity result even if
        # the child later returned non-zero.  Never convert that into success.
        stage = ("login_component_start_failed"
                 if completed.returncode and not current_run_started and not current_attempt_activity
                 else "login_identity_unverified")
        log(f"[登录] 参考登录-only未完成（{stage}）")
        return {"ok": False, "verified": False, "stage": stage,
                "account_fingerprint": hashlib.sha256(account.encode()).hexdigest()[:12]}
    returned_url = _normalize_site_return_url(str(success.get("url", "")), recipe["base_url"])
    returned_origin = _http_origin(returned_url)
    expected_origin = _http_origin(_12ZX_API if _cpa_12zx else recipe["base_url"])
    if returned_origin != expected_origin:
        if not _close_owned_windows():
            log("[登录] 失败窗口未能安全回收，停止把结果交给后续站点。")
            return {"ok": False, "verified": False, "stage": "cleanup_failed",
                    "account_fingerprint": hashlib.sha256(account.encode()).hexdigest()[:12]}
        log("[登录] 回跳来源与站点不同；未写入网页清单。")
        return {"ok": False, "stage": "login_origin_mismatch", "account_fingerprint": hashlib.sha256(account.encode()).hexdigest()[:12]}
    result = {"ok": True, "verified": True, "stage": "login_only", "origin": f"{returned_origin[0]}://{returned_origin[1]}",
              "account_fingerprint": hashlib.sha256(account.encode()).hexdigest()[:12],
              "site_user_fingerprint": hashlib.sha256(success["siteUser"].encode()).hexdigest()[:12],
              "logged_in_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    if type(window_handle := success.get("windowHandle")) is int and window_handle > 0:
        result["window_handle"] = window_handle
    if type(browser_pid := success.get("browserPid")) is int and browser_pid > 0:
        result["browser_pid"] = browser_pid
    if _cpa_12zx:
        if (success.get("identitySource") != "12zx_sso" or success.get("mainVerified") is not True
                or success.get("apiVerified") is not True or not result.get("window_handle")
                or not result.get("browser_pid")):
            closed = _close_owned_windows()
            return {"ok": False, "verified": False,
                    "stage": "login_identity_unverified" if closed else "cleanup_failed",
                    "account_fingerprint": result["account_fingerprint"]}
        result["identity_source"] = "12zx_sso"
    if site_id == "freegg" and success.get("identitySource") == "user_self":
        if not result.get("window_handle") or not result.get("browser_pid"):
            _close_owned_windows()
            return {"ok": False, "verified": False, "stage": "login_window_unverified"}
        result["identity_source"] = "user_self"
    if omni_login:
        result.update(_omniai_catalog_receipt(success))
    if _newapi_passkey:
        selected_fingerprint = success.get("selectedAccountFingerprint")
        if (not isinstance(selected_fingerprint, str) or not re.fullmatch(r"[0-9a-f]{12}", selected_fingerprint)
                or (account != _NEWAPI_SINGLE_VISIBLE_ACCOUNT
                    and selected_fingerprint != result["account_fingerprint"])):
            return {"ok": False, "verified": False, "stage": "login_identity_unverified"}
        result["account_fingerprint"] = selected_fingerprint
        result.update(_newapi_catalog_receipt(success))
    # The raw login receipt is returned for catalog reading by callers that
    # ask to keep the window (keep_windows=True).  When the bridge is the
    # owner (the normal generation path), release it after the receipt has been
    # parsed.  Catalog callers that need the page use keep_windows=True and
    # close it themselves after verifying the full listing.
    if not keep_windows and not _close_owned_windows():
        log("[登录] 登录成功但本轮窗口未能安全回收，拒绝返回可复用成功结果。")
        return {"ok": False, "verified": False, "stage": "cleanup_failed",
                "account_fingerprint": hashlib.sha256(account.encode()).hexdigest()[:12]}
    destination = "已核验的 12ZX API 站" if _cpa_12zx else "同源站点"
    log(f"[登录] 参考项目 login-only 已回到{destination}，账号指纹 {result['account_fingerprint']}。")
    return result
