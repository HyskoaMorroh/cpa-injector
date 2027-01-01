#!/usr/bin/env python
"""Verify that the deployment config has one source and did not drift.

canonical  : the only file that may be uploaded to /opt/deploy/config.yaml
mirror     : cpa-injector's working copy, must stay byte-identical to canonical
candidate  : generator output; reviewed but never assumed to be deployed
remote-sha : sha from config-sync-status.json (optional but recommended)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_remote_sha(args) -> str:
    if args.remote_sha:
        value = args.remote_sha.strip()
    elif args.remote_status:
        status = json.loads(Path(args.remote_status).read_text(encoding="utf-8"))
        value = str(status.get("sha") or "").strip()
    else:
        return ""
    if len(value) != 64 or any(c not in "0123456789abcdefABCDEF" for c in value):
        raise ValueError("remote sha is not a 64-character SHA-256")
    return value.lower()


def main() -> int:
    parser = argparse.ArgumentParser(description="检查 config.yaml 唯一来源与线上漂移")
    parser.add_argument("--remote-sha", default="", help="config-sync-status.json 中的 sha")
    parser.add_argument("--remote-status", default="", help="config-sync-status.json 文件路径")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    args = parser.parse_args()

    manifest = json.loads((ROOT / "config-manifest.json").read_text(encoding="utf-8"))
    canonical = (ROOT / manifest["canonical"]).resolve()
    mirror_entries = manifest.get("mirrors") or [manifest["mirror"]]
    mirrors = [(ROOT / entry).resolve() for entry in mirror_entries]
    candidate = (ROOT / manifest["generated_candidate"]).resolve()
    result = {"ok": True, "canonical": str(canonical), "mirrors": [str(p) for p in mirrors],
              "candidate": str(candidate), "problems": []}

    for label, path in [("canonical", canonical)] + [("mirror", path) for path in mirrors]:
        if not path.is_file():
            result["ok"] = False
            result["problems"].append(f"{label} missing: {path}")
    if canonical.is_file():
        result["canonical_sha256"] = sha256(canonical)
        result["mirror_sha256"] = {}
        for mirror in mirrors:
            if mirror.is_file():
                digest = sha256(mirror)
                result["mirror_sha256"][str(mirror)] = digest
                if digest != result["canonical_sha256"]:
                    result["ok"] = False
                    result["problems"].append(f"mirror differs from canonical: {mirror}")
    if candidate.is_file():
        result["candidate_sha256"] = sha256(candidate)
        if result.get("canonical_sha256") and result["candidate_sha256"] != result["canonical_sha256"]:
            result["candidate_note"] = "generated candidate differs from canonical (expected for a candidate; audit before upload)"

    try:
        remote_sha = read_remote_sha(args)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        result["ok"] = False
        result["problems"].append(str(exc))
        remote_sha = ""
    if remote_sha and result.get("canonical_sha256"):
        result["remote_sha256"] = remote_sha
        if remote_sha != result["canonical_sha256"]:
            result["ok"] = False
            result["problems"].append("deployed config sha differs from canonical")
        else:
            result["remote_matches"] = True

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"canonical: {canonical}")
        for mirror in mirrors:
            print(f"mirror:    {mirror}")
        print(f"sha256:    {result.get('canonical_sha256', '-')}")
        if result.get("remote_sha256"):
            print(f"remote:    {result['remote_sha256']}")
        for problem in result["problems"]:
            print("ERROR:", problem)
        print("OK" if result["ok"] else "DRIFT DETECTED")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
