"""Manual operator-listing evidence for LinuxDo-assisted sites.

The browser cannot complete LinuxDo/Cloudflare login in some environments.  The
operator prepares a screenshot, records the visible model names in a sidecar
file, and drops both under:

    <OPERATOR_LISTING_DIR>/<host>/<section>/

This module validates the image and reads the sidecar.  OCR is intentionally
optional: when ``OPERATOR_LISTING_OCR=1`` and pytesseract is installed the
image may be used directly; otherwise a ``.txt``/``.json`` sidecar is required
so a screenshot can never silently invent model names.
"""
from __future__ import annotations

import json
import hashlib
import os
import shutil
from pathlib import Path

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp"}
SIDECAR_EXTS = {".txt", ".json"}
MAX_IMAGE_BYTES = 12 * 1024 * 1024
MIN_IMAGE_SIDE = 600
MAX_IMAGE_SIDE = 12000


class OperatorListingError(ValueError):
    pass


def _base_dir() -> Path:
    raw = os.environ.get("OPERATOR_LISTING_DIR", "").strip()
    if raw:
        return Path(raw)
    return Path(__file__).with_name("operator-listings")


def _host_dir(host: str, section: str, base: Path | None = None) -> Path:
    return (base or _base_dir()) / host.strip().lower() / section


def _validate_image(path: Path) -> None:
    if path.suffix.lower() not in IMAGE_EXTS:
        raise OperatorListingError(f"unsupported image type: {path.suffix}")
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise OperatorListingError(f"cannot stat image: {exc}") from None
    if size <= 0 or size > MAX_IMAGE_BYTES:
        raise OperatorListingError("image must be 1 byte..12 MiB")
    try:
        from PIL import Image
    except ImportError:
        return
    try:
        with Image.open(path) as image:
            width, height = image.size
    except Exception as exc:
        raise OperatorListingError(f"invalid image: {exc}") from None
    if min(width, height) < MIN_IMAGE_SIDE or max(width, height) > MAX_IMAGE_SIDE:
        raise OperatorListingError(
            f"image dimensions {width}x{height}; require min side >= {MIN_IMAGE_SIDE}, max side <= {MAX_IMAGE_SIDE}")
    if width * height > 24_000_000:
        raise OperatorListingError("image pixel count must be <= 24,000,000")


def _read_sidecar(path: Path) -> list[str]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise OperatorListingError(f"cannot read sidecar: {exc}") from None
    if path.suffix.lower() == ".json":
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise OperatorListingError(f"invalid JSON sidecar: {exc}") from None
        rows = data.get("models") if isinstance(data, dict) else data
        if not isinstance(rows, list):
            raise OperatorListingError("JSON sidecar must contain a models list")
        return [str(item).strip() for item in rows if str(item).strip()]
    return [line.strip() for line in raw.splitlines() if line.strip() and not line.lstrip().startswith("#")]


MODEL_TOKEN_RE = __import__("re").compile(
    r"(?i)\b(?:gpt-[0-9][\w.-]*|claude-[\w.-]+|gemini-[\w.-]+|deepseek-[\w.-]+|kimi-[\w.-]+|grok-[\w.-]+)\b")


def _extract_model_names(lines: list[str]) -> list[str]:
    found = []
    for line in lines:
        found.extend(MODEL_TOKEN_RE.findall(line.replace("_", "-")))
    found = [name.rstrip(".,;:") for name in found]
    # Display names often repeat the model stem (gpt-5.6-terra GPT-5.6 Terra).
    # Drop a token when a longer token on the same screenshot starts with it.
    seen = []
    for name in found:
        low = name.lower()
        if any(other.lower() != low and other.lower().startswith(low) for other in found):
            continue
        if low not in {x.lower() for x in seen}:
            seen.append(name)
    return seen


def tesseract_candidates() -> list[Path]:
    here = Path(__file__).resolve().parent
    exe_dir = Path(os.path.abspath(__file__)).parent
    if getattr(__import__("sys"), "frozen", False):
        exe_dir = Path(__import__("sys").executable).resolve().parent
    candidates = [
        here / "tools" / "tesseract" / "tesseract.exe",
        exe_dir / "tools" / "tesseract" / "tesseract.exe",
    ]
    for variable in ("ProgramFiles", "ProgramFiles(x86)"):
        root = os.environ.get(variable, "").strip()
        if root:
            candidates.append(Path(root) / "Tesseract-OCR" / "tesseract.exe")
    path_executable = shutil.which("tesseract.exe") or shutil.which("tesseract")
    if path_executable:
        candidates.append(Path(path_executable))
    return candidates


def find_tesseract() -> Path | None:
    for candidate in tesseract_candidates():
        if candidate.is_file():
            return candidate
    return None


def ensure_tesseract(*, auto_install: bool = True) -> Path:
    found = find_tesseract()
    if found:
        return found
    if auto_install and os.name == "nt":
        try:
            import subprocess
            subprocess.run(["winget", "install", "--id", "UB-Mannheim.TesseractOCR",
                            "--source", "winget", "--accept-source-agreements",
                            "--accept-package-agreements", "--silent"],
                           check=False, timeout=300, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            pass
        found = find_tesseract()
        if found:
            return found
    raise OperatorListingError(
        "Tesseract OCR 未安装：请把 Tesseract 放到 tools/tesseract，"
        "或运行 winget install --id UB-Mannheim.TesseractOCR --source winget")


def _configure_tesseract(pytesseract) -> None:
    if os.name != "nt":
        return
    found = ensure_tesseract(auto_install=False)
    pytesseract.pytesseract.tesseract_cmd = str(found)
    bundled = Path(__file__).resolve().parent / "tools" / "tesseract" / "tessdata"
    if bundled.is_dir():
        os.environ["TESSDATA_PREFIX"] = str(bundled)


def load_operator_listing_evidence(host: str, section: str, base: Path | None = None, *, auto_install=True) -> dict:
    """Return models plus per-image provenance for one host/section."""
    directory = _host_dir(host, section, base)
    if not directory.is_dir():
        return {"models": [], "files": []}
    combined: list[str] = []
    seen: set[str] = set()
    files: list[dict] = []
    for image in sorted(directory.iterdir()):
        if image.suffix.lower() not in IMAGE_EXTS:
            continue
        _validate_image(image)
        sidecar = image.with_suffix(".txt")
        if not sidecar.exists():
            sidecar = image.with_suffix(".json")
        if sidecar.exists():
            names = _read_sidecar(sidecar)
            method = "sidecar"
        else:
            try:
                import pytesseract  # type: ignore
                from PIL import Image
            except ImportError:
                raise OperatorListingError(
                    f"{image.name}: missing .txt/.json sidecar; install pytesseract for direct OCR")
            _configure_tesseract(pytesseract)
            if not find_tesseract():
                if not auto_install:
                    raise OperatorListingError("未找到 Tesseract，且图片缺少同名 .txt/.json 清单")
                ensure_tesseract(auto_install=True)
                _configure_tesseract(pytesseract)
            with Image.open(image) as opened:
                raw_lines = [line.strip() for line in pytesseract.image_to_string(
                    opened, lang="eng+chi_sim").splitlines() if line.strip()]
                names = _extract_model_names(raw_lines)
            method = "tesseract_ocr"
        try:
            digest = hashlib.sha256(image.read_bytes()).hexdigest()
        except OSError as exc:
            raise OperatorListingError(f"cannot hash image: {exc}") from None
        files.append({"image": image.name, "image_sha256": digest,
                      "method": method, "sidecar": sidecar.name if sidecar.exists() else "",
                      "models": list(names)})
        for name in names:
            key = name.casefold()
            if key not in seen:
                seen.add(key)
                combined.append(name)
    return {"models": combined, "files": files}


def read_dedicated_screenshots(host: str, sections) -> tuple[dict, dict]:
    """Read only explicitly supplied local images and retain per-section provenance."""
    listings, errors = {}, {}
    for section in sections:
        try:
            result = load_operator_listing_evidence(host, section, auto_install=False)
        except (OSError, ValueError) as exc:
            errors[section] = str(exc)
            continue
        if result["models"]:
            listings[section] = result
    return listings, errors


def load_operator_listing(host: str, section: str, base: Path | None = None) -> list[str]:
    """Return validated model evidence for one host/section, or []."""
    return load_operator_listing_evidence(host, section, base).get("models", [])
