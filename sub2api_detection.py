"""Identify a configured Sub2API origin from its anonymous public settings."""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import math
import os
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

import probe


_MAX_BODY = 1024 * 1024
_TTL = 7 * 86400
_PUBLIC_SETTINGS_RESULTS = {}


def _origin(value: str) -> str:
    if not isinstance(value, str) or any(ord(c) <= 32 or c in "\\?#" for c in value):
        return ""
    try:
        parsed = urlsplit(value)
        if (parsed.scheme not in ("http", "https") or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.path not in ("", "/")):
            return ""
        host = probe.normalize_host(value)
        if not host or parsed.netloc.endswith(":") or parsed.port == 0:
            return ""
        if parsed.scheme == "http" and host != "localhost" and not ipaddress.ip_address(host).is_loopback:
            return ""
        authority = f"[{host}]" if ":" in host else host
        default = 443 if parsed.scheme == "https" else 80
        port = f":{parsed.port}" if parsed.port not in (None, default) else ""
        return f"{parsed.scheme}://{authority}{port}"
    except (ValueError, UnicodeError):
        return ""


def _cache_file(origin, directory):
    if directory is None:
        directory = Path(os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CACHE_HOME")
                         or Path.home() / ".cache") / "cpa-injector" / "sub2api-detection"
    digest = hashlib.sha256(origin.encode("ascii")).hexdigest()
    return Path(directory) / (digest + ".json")


def _cached(path, origin):
    try:
        with path.open("rb") as stream:
            record = json.loads(stream.read(513))
        return (isinstance(record, dict) and record.get("origin") == origin
                and type(record.get("confirmed_at")) is int
                and 0 <= time.time() - record["confirmed_at"] < _TTL)
    except (OSError, ValueError, UnicodeError, RecursionError, OverflowError):
        return False


def public_settings_matches(obj):
    if (not isinstance(obj, dict) or type(obj.get("code")) is not int or obj["code"] != 0
            or not isinstance(obj.get("message"), str) or not isinstance(obj.get("data"), dict)):
        return False
    data = obj["data"]
    return (all(type(data.get(k)) is bool for k in ("backend_mode_enabled", "hide_ccs_import_button",
                                                    "purchase_subscription_enabled", "registration_enabled"))
            and all(isinstance(data.get(k), str) for k in ("site_name", "purchase_subscription_url")))


def _record(path, origin):
    tmp = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="w", encoding="ascii") as stream:
            tmp = Path(stream.name)
            json.dump({"origin": origin, "confirmed_at": int(time.time())}, stream)
        os.replace(tmp, path)
    except OSError:
        pass
    finally:
        if tmp is not None:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass


def _public_settings_result(origin, timeout):
    address = urlsplit(origin)
    connection_type = http.client.HTTPSConnection if address.scheme == "https" else http.client.HTTPConnection
    connection = connection_type(address.hostname, address.port, timeout=timeout)
    try:
        connection.request("GET", "/api/v1/settings/public", headers={"Accept": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            return {"detected": False, "status": "not_detected" if response.status == 404 else "unavailable",
                    "http_status": response.status, "reason": "route_not_found" if response.status == 404 else "http_error"}
        if response.getheader("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            return {"detected": False, "status": "unrecognized", "http_status": response.status,
                    "reason": "unexpected_content_type"}
        body = response.read(_MAX_BODY + 1)
        if len(body) > _MAX_BODY:
            return {"detected": False, "status": "unrecognized", "http_status": response.status,
                    "reason": "response_too_large"}
        try:
            obj = json.loads(body)
        except (ValueError, UnicodeError, RecursionError):
            return {"detected": False, "status": "unrecognized", "http_status": response.status,
                    "reason": "invalid_json"}
        if (not isinstance(obj, dict) or type(obj.get("code")) is not int or obj["code"] != 0
                or not isinstance(obj.get("message"), str) or not isinstance(obj.get("data"), dict)):
            return {"detected": False, "status": "unrecognized", "http_status": response.status,
                    "reason": "unexpected_envelope"}
        detected = public_settings_matches(obj)
        return {"detected": detected, "status": "confirmed" if detected else "unrecognized",
                "http_status": response.status,
                "reason": "public_settings_signature" if detected else "signature_mismatch"}
    finally:
        connection.close()


def _public_settings(origin, timeout):
    result = _public_settings_result(origin, timeout)
    _PUBLIC_SETTINGS_RESULTS[origin] = result
    return result["detected"]


def detect_sub2api(origin: str, *, enabled: bool = False, allow_network: bool = False,
                   deny_hosts=(), cache_dir=None, timeout: float = 5.0) -> bool:
    """True for verified public settings or a fresh positive cache. False means unknown."""
    if enabled is not True:
        return False
    origin = _origin(origin)
    if not origin or not probe.probe_allowed(origin, deny_hosts)[0]:
        return False
    path = _cache_file(origin, cache_dir)
    if _cached(path, origin):
        _PUBLIC_SETTINGS_RESULTS[origin] = {"detected": True, "status": "confirmed", "http_status": 200,
                                            "reason": "positive_cache"}
        return True
    if (allow_network is not True or urlsplit(origin).hostname.endswith(".invalid")
            or type(timeout) not in (float, int)
            or not 0 < timeout <= 60 or not math.isfinite(timeout)):
        return False
    try:
        _PUBLIC_SETTINGS_RESULTS.pop(origin, None)
        confirmed = _public_settings(origin, timeout)
    except (OSError, ValueError, UnicodeError, http.client.HTTPException, RecursionError):
        _PUBLIC_SETTINGS_RESULTS[origin] = {"detected": False, "status": "unavailable", "http_status": None,
                                            "reason": "transport_error"}
        return False
    if origin not in _PUBLIC_SETTINGS_RESULTS:
        _PUBLIC_SETTINGS_RESULTS[origin] = {"detected": confirmed,
                                            "status": "confirmed" if confirmed else "unrecognized",
                                            "http_status": None, "reason": "signature_result"}
    if confirmed:
        _record(path, origin)
    return confirmed


def inspect_sub2api(origin: str, *, enabled: bool = False, allow_network: bool = False,
                    deny_hosts=(), cache_dir=None, timeout: float = 5.0) -> dict:
    """Return bounded platform-identification evidence for the public settings endpoint."""
    normalized = _origin(origin)
    if enabled is not True:
        return {"detected": False, "status": "not_checked", "reason": "disabled"}
    if not normalized:
        return {"detected": False, "status": "not_checked", "reason": "invalid_origin"}
    allowed, _ = probe.probe_allowed(normalized, deny_hosts)
    if not allowed:
        return {"detected": False, "status": "not_checked", "reason": "probe_denied"}
    if type(timeout) not in (int, float) or not 0 < timeout <= 60 or not math.isfinite(timeout):
        return {"detected": False, "status": "not_checked", "reason": "invalid_timeout"}
    if allow_network is not True and not _cached(_cache_file(normalized, cache_dir), normalized):
        return {"detected": False, "status": "not_checked", "reason": "network_not_allowed"}
    _PUBLIC_SETTINGS_RESULTS.pop(normalized, None)
    detected = detect_sub2api(normalized, enabled=enabled, allow_network=allow_network,
                              deny_hosts=deny_hosts, cache_dir=cache_dir, timeout=timeout)
    result = dict(_PUBLIC_SETTINGS_RESULTS.get(normalized, {}))
    if not result:
        result = {"detected": False, "status": "not_checked",
                  "reason": "network_not_allowed" if not allow_network else "result_unavailable"}
    result["detected"] = detected
    result["origin"] = normalized
    result["source"] = normalized + "/api/v1/settings/public"
    return result


def remember_confirmed_sub2api(origin: str, *, cache_dir=None, deny_hosts=()) -> bool:
    """Cache a signature already confirmed through an approved alternate transport."""
    normalized = _origin(origin)
    if not normalized or not probe.probe_allowed(normalized, deny_hosts)[0]:
        return False
    _record(_cache_file(normalized, cache_dir), normalized)
    _PUBLIC_SETTINGS_RESULTS[normalized] = {"detected": True, "status": "confirmed", "http_status": 200,
                                            "reason": "confirmed_alternate_transport"}
    return True
