#!/usr/bin/env python3
"""Read-only live model audit for cpa-injector config entries.

Why this exists: a declaration in config.yaml/custom_models.yaml is not proof
that an upstream still serves those model names.  This tool queries each
configured upstream's own /v1/models endpoint and highlights names that are
declared locally but absent upstream.  It never prints API keys and never
writes config.yaml.

Usage:
  python model_audit.py --config config.yaml --out out/model-audit.json
  python model_audit.py --config config.yaml --fail-on-missing

Hosts whose keys are known to be banned/expired are skipped by default:
  jianzhile.vip, facai.cloudns.org
"""
from __future__ import annotations

import argparse
import json
import sys
from urllib.parse import urlsplit
from pathlib import Path

import yaml

import probe

SKIP_HOSTS = tuple(sorted(probe.PROBE_DENY))
SECTIONS = ("codex-api-key", "claude-api-key", "gemini-api-key", "openai-compatibility")
PLACEHOLDERS = {"cpa-disabled-placeholder"}


def _key(entry: dict) -> str | None:
    for candidate in entry.get("api-key-entries") or [entry]:
        if isinstance(candidate, dict) and candidate.get("api-key"):
            return str(candidate["api-key"])
    return None


def _url(base: str, section: str) -> str:
    base = base.rstrip("/")
    if section == "gemini-api-key":
        return base + "/v1beta/models"
    if section == "claude-api-key":
        return base + "/v1/models"
    return base + "/models"


class DirectoryUnavailable(Exception):
    pass


def _fetch(url: str, key: str, timeout: float, *, headers=None, proxy_url="", section="") -> list[str]:
    suffix = "/v1beta/models" if section == "gemini-api-key" else "/v1/models"
    if not url.endswith(suffix):
        raise DirectoryUnavailable("unexpected_directory_url")
    origin = url[:-len(suffix)]
    if probe.catalog_request_url(origin, section) != url:
        raise DirectoryUnavailable("unexpected_directory_url")
    result = probe.probe_catalog_once(
        probe.normalize_host(origin), section, origin, key, tuple((headers or {}).items()),
        proxy_url, enabled=True, timeout=timeout)
    if not result.attempted:
        raise DirectoryUnavailable("catalogue_not_sent")
    if result.http_status != 200 or result.models_source != url:
        if result.http_status == 403 and result.directory_403_reason == "quota":
            raise DirectoryUnavailable("HTTP 403 quota")
        raise DirectoryUnavailable("incomplete_directory" if result.http_status == 200 else
                                   f"HTTP {result.http_status}" if result.http_status else "transport_unavailable")
    return _wire_names(section, result.models)


def _wire_names(section, names):
    return [n.removeprefix("models/") for n in names] if section == "gemini-api-key" else list(names)


def seed_catalog_cache(targets, observations, normalize):
    """Reuse an exact successful request only within the current batch."""
    cache = {}
    for route, obs in zip(targets, observations):
        section, origin, key = (route.get(f) for f in ("section", "origin", "api_key"))
        if (section not in SECTIONS or not key or not origin or not obs.attempted
                or obs.http_status != 200 or not obs.models_source
                or (obs.section, obs.origin, obs.api_key) != (section, origin, key)):
            continue
        base = normalize(origin, section)
        if obs.models_source != _url(base, section) or obs.models_source != probe.catalog_request_url(origin, section):
            continue
        headers = tuple(sorted((str(k).lower(), str(v)) for k, v in route.get("headers", ())))
        signature = (section, base, key, headers, route.get("proxy_url", ""))
        cache[signature] = (set(_wire_names(section, obs.models)), None)
    return cache


def audit_document(document: dict, timeout: float, include_skipped=False, *, deny_extra=(),
                   normalize=None, credential_id=None, accepted_website=None, cache=None,
                   concurrency: int = 8) -> dict:
    if normalize is None or credential_id is None:
        import cpa_account_injector as core
        normalize = normalize or core.normalize_base_url
        credential_id = credential_id or core.credential_id
    accepted_website = accepted_website if accepted_website is not None else {}
    cache = {} if cache is None else cache
    rows = []
    pending = []
    for section in SECTIONS:
        for entry_index, entry in enumerate(document.get(section) or ()):
            if not isinstance(entry, dict):
                continue
            try:
                base = normalize(str(entry.get("base-url") or ""), section)
                host = urlsplit(base).hostname
            except (RuntimeError, TypeError, ValueError):
                base, host = "", ""
            declared = {model["name"] for model in entry.get("models") or ()
                        if isinstance(model, dict) and isinstance(model.get("name"), str)}
            real_names = declared - PLACEHOLDERS
            for key_index, credentials in enumerate(entry.get("api-key-entries", [entry]) or [entry]):
                if not isinstance(credentials, dict):
                    continue
                key = str(credentials.get("api-key") or "")
                row = {"host": host, "section": section, "base_url": base,
                       "credential": credential_id(key) if key else None,
                       "entry_index": entry_index, "key_index": key_index,
                       "declared_count": len(declared), "live_count": None,
                       "missing": [], "status": "skipped", "error": None}
                rows.append(row)
                if not base or not key:
                    row["error"] = "invalid_scope" if key else "no_api_key"
                    continue
                if not probe.probe_allowed(base, deny_extra)[0]:
                    row["error"] = "probe_denied"
                    continue
                if not real_names:
                    row["error"] = "no_active_model"
                    continue
                is_disabled = any(source.get("disabled") is True
                                  or source.get("weight") in (0, "0", False)
                                  or isinstance(source.get("weight"), (int, float)) and source["weight"] < 0
                                  or "*" in (source.get("excluded-models") or ())
                                  for source in (entry, credentials))
                if not include_skipped and is_disabled:
                    row["error"] = "disabled_credential"
                    continue
                headers = {str(k).lower(): str(v) for fields in (entry, credentials)
                           for k, v in (fields.get("headers") or {}).items()}
                proxy_url = next((str(source["proxy-url"]) for source in (credentials, entry, document)
                                  if source.get("proxy-url")), "")
                signature = (section, base, key, tuple(sorted(headers.items())), proxy_url)
                pending.append((row, real_names, signature,
                                accepted_website.get((section, base, key), ()),
                                host or "", section, headers, key, proxy_url))
    unique = {}
    for item in pending:
        if item[2] not in cache:
            unique.setdefault(item[2], item)
    if unique:
        import threading
        from concurrent.futures import ThreadPoolExecutor
        host_locks, host_guard = {}, threading.Lock()

        def fetch(item):
            _row, _names, signature, _accepted, host, section, headers, key, proxy_url = item
            with host_guard:
                semaphore = host_locks.setdefault(host or "-", threading.BoundedSemaphore(1))
            with semaphore:
                try:
                    return signature, (set(_fetch(_url(signature[1], section), key, timeout,
                                                  headers=headers, proxy_url=proxy_url,
                                                  section=section)), None)
                except DirectoryUnavailable as exc:
                    return signature, (None, str(exc))
                except (OSError, ValueError, TypeError) as exc:
                    return signature, (None, type(exc).__name__)
                except StopIteration:
                    return signature, (None, "transport_unavailable")

        workers = min(8, max(1, int(concurrency)), len(unique))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for signature, result in pool.map(fetch, unique.values()):
                cache[signature] = result
    for row, real_names, signature, accepted, _host, _section, _headers, _key, _proxy in pending:
        live, error = cache.get(signature, (None, "transport_unavailable"))
        if live is None:
            row["error"] = error
            continue
        row["live_count"] = len(live)
        row["missing"] = sorted(real_names - live - set(accepted))
        row["status"] = "mismatch" if row["missing"] else "ok"
    return {"rows": rows, "summary": {
        "checked": sum(row["status"] != "skipped" for row in rows),
        "ok": sum(row["status"] == "ok" for row in rows),
        "mismatch": sum(row["status"] == "mismatch" for row in rows),
        "unchecked": sum(row["status"] == "skipped" for row in rows),
    }}


def audit(config: Path, timeout: float, include_skipped: bool, *, deny_extra=()) -> dict:
    document = yaml.safe_load(config.read_text(encoding="utf-8-sig")) or {}
    report = audit_document(document, timeout, include_skipped, deny_extra=deny_extra)
    return {"config": str(config), **report}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit declared models against live /v1/models")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--out", default="out/model-audit.json")
    parser.add_argument("--timeout", type=float, default=12.0)
    parser.add_argument("--include-skipped", action="store_true",
                        help="include disabled credentials; builtin and custom probe bans still apply")
    parser.add_argument("--sites", help="custom model declarations, defaults to custom_models.yaml beside the config")
    parser.add_argument("--fail-on-missing", action="store_true")
    args = parser.parse_args(argv)
    import cpa_account_injector as core
    config = Path(args.config)
    sites = Path(args.sites) if args.sites else config.resolve().with_name("custom_models.yaml")
    if not args.sites and not sites.is_file():
        sites = Path(__file__).resolve().with_name("custom_models.yaml")
    deny, problem = core.read_probe_deny(str(sites)) if sites.is_file() or args.sites else ((), "")
    if problem:
        parser.error(problem)
    report = audit(config, args.timeout, args.include_skipped, deny_extra=deny)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for row in report["rows"]:
        if row["status"] == "mismatch":
            print("[MISMATCH] %s %s 声明 %d / 实际 %d 不存在: %s"
                  % (row["host"], row["section"], row["declared_count"],
                     row["live_count"], ", ".join(row["missing"])))
        elif row["status"] == "skipped":
            print("[UNCHECKED] %s %s %s" % (row["host"], row["section"], row["error"]))
    print(json.dumps(report["summary"], ensure_ascii=False))
    if args.fail_on_missing and report["summary"]["mismatch"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
