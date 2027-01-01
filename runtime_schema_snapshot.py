"""Extract the CPA server schema from the checkout used to build a runtime.

This is a build-time operation over source text. It executes no fetched code,
uses no Desktop reference checkout, and makes no network requests.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess

import contracts
from runtime_contracts import validate_server_schema


REQUIRED_KEYS = (
    "config_structs", "section_fields", "section_field_types",
    "model_entry_fields", "openai_key_entry_fields",
    "credential_weight_max", "proxy_schemes",
)
OPTIONAL_KEYS = ("fingerprint_profiles", "cloak_modes", "rse_actions")
SOURCE_ALIASES = ("model_registry", "credential_weight", "proxyutil",
                  "fingerprint", "cloaking", "rse")
_GO_PLATFORMS = set((
    "aix android darwin dragonfly freebsd hurd illumos ios js linux nacl netbsd openbsd plan9 solaris wasip1 windows "
    "386 amd64 amd64p32 arm arm64 arm64be loong64 mips mipsle mips64 mips64le mips64p32 mips64p32le "
    "ppc ppc64 ppc64le riscv riscv64 s390 s390x sparc sparc64 wasm"
).split())


def _go_selected_files(root: Path, go_path: str) -> set[Path]:
    packages = {"internal/config", *(str(Path(contracts.CPA_FILES[key]).parent).replace("\\", "/")
                                      for key in SOURCE_ALIASES)}
    expected = {(root / package).resolve() for package in packages}
    try:
        result = subprocess.run([str(go_path), "list", "-mod=readonly", "-json",
                                 *("./" + package for package in sorted(packages))],
                                cwd=root, capture_output=True, text=True, encoding="utf-8",
                                errors="strict", timeout=120, check=False)
        if result.returncode != 0:
            raise ValueError
        remaining, selected, seen = result.stdout.lstrip(), set(), set()
        decoder = json.JSONDecoder()
        while remaining:
            record, end = decoder.raw_decode(remaining)
            remaining = remaining[end:].lstrip()
            directory = Path(record["Dir"]).resolve(strict=True)
            if directory not in expected or directory in seen or record.get("Error") or record.get("CgoFiles"):
                raise ValueError
            seen.add(directory)
            names = record["GoFiles"]
            if not isinstance(names, list) or not names:
                raise ValueError
            for name in names:
                if (not isinstance(name, str) or Path(name).name != name or "\\" in name
                        or not name.endswith(".go") or name.endswith("_test.go")):
                    raise ValueError
                path = (directory / name).resolve(strict=True)
                if not path.is_file() or not path.is_relative_to(root):
                    raise ValueError
                selected.add(path)
        if seen != expected:
            raise ValueError
        return selected
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, subprocess.SubprocessError):
        raise ValueError("Cannot verify the Go-selected source files for the runtime build") from None


def _read_source(path: Path, root: Path, selected: set[Path] | None) -> str:
    resolved = path.resolve(strict=True)
    if not resolved.is_relative_to(root):
        raise ValueError("CPA schema source escapes the runtime checkout")
    text = resolved.read_text(encoding="utf-8")
    if selected is None:
        suffixes = path.stem.split("_")[1:]
        if (any(suffix in _GO_PLATFORMS for suffix in suffixes[-2:])
                or re.search(r"^\s*//\s*(?:go:build\b|\+build\b)", text, re.M)):
            raise ValueError("Conditional CPA schema sources require the runtime Go file selection")
    elif resolved not in selected:
        raise ValueError("A required CPA schema source is excluded from the runtime build")
    return text


def extract_server_schema(source_root: str | Path, *, go_path: str | None = None) -> dict:
    """Return a complete source-derived snapshot or fail without a fallback."""
    root = Path(source_root).resolve(strict=True)
    selected = _go_selected_files(root, go_path) if go_path is not None else None
    config_dir = root / "internal" / "config"
    config_files = sorted(path for path in config_dir.glob("*.go")
                          if not path.name.endswith("_test.go")
                          and (selected is None or path.resolve() in selected))
    if not config_files:
        raise ValueError("CPA server configuration sources are missing")
    files = {"config_types": "\n".join(_read_source(path, root, selected)
                                       for path in config_files)}
    for key in SOURCE_ALIASES:
        path = root / contracts.CPA_FILES[key]
        if path.is_file():
            files[key] = _read_source(path, root, selected)
    parsed = contracts.parse_contracts(files)
    if parsed.get("schema_compatible") is not True:
        raise ValueError("CPA server provider schema is unsupported")
    missing = [key for key in REQUIRED_KEYS if key not in parsed]
    if missing:
        raise ValueError("CPA server schema is incomplete: " + ", ".join(missing))
    snapshot = {key: parsed[key] for key in (*REQUIRED_KEYS, *OPTIONAL_KEYS) if key in parsed}
    # Reject incomplete roots or unknown reachable Go types at extraction time,
    # before the build pipeline can publish a descriptor for this source tree.
    return json.loads(validate_server_schema(snapshot))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--go-path", help="Same Go executable and build environment as the runtime build")
    args = parser.parse_args()
    schema = extract_server_schema(args.source_root, go_path=args.go_path)
    args.output.write_text(json.dumps(schema, ensure_ascii=False, sort_keys=True,
                                      separators=(",", ":")) + "\n", encoding="utf-8")
    print("CPA server schema extracted from the runtime build checkout")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
