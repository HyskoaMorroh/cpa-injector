#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Read Chrome's saved-password store (local, same Windows user).

Chrome has used AES-GCM (v10/v11) since v80.  The AES key is stored encrypted
with Windows DPAPI in Local State.  We copy Login Data to a temp file so the
browser's SQLite lock does not block us; passwords never leave this machine.
"""
from __future__ import annotations

import base64
import json
import os
import random
import shutil
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

try:
    import win32crypt
except Exception:  # pragma: no cover - only on Windows
    win32crypt = None

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception:  # pragma: no cover
    AESGCM = None


def chrome_user_data() -> Path:
    return Path(os.environ.get("LOCALAPPDATA", "")) / "Google" / "Chrome" / "User Data"


def _dpapi(data: bytes) -> bytes:
    if win32crypt is None:
        raise RuntimeError("缺少 pywin32，无法读取 Chrome 保存密码")
    return win32crypt.CryptUnprotectData(data, None, None, None, 0)[1]


def _master_key(profile: Path) -> bytes:
    state = json.loads((profile / "Local State").read_text(encoding="utf-8"))
    encoded = state["os_crypt"]["encrypted_key"]
    raw = base64.b64decode(encoded)
    if raw[:5] == b"DPAPI":
        raw = raw[5:]
    return _dpapi(raw)


def _decrypt(value: bytes, key: bytes) -> str:
    if not value:
        return ""
    if value[:3] in (b"v10", b"v11"):
        if AESGCM is None:
            raise RuntimeError("缺少 cryptography，无法解密 Chrome 密码")
        nonce = value[3:15]
        payload = value[15:]
        if len(payload) < 16:
            return ""
        plain = AESGCM(key).decrypt(nonce, payload, None)
        return plain.decode("utf-8", "replace")
    try:
        return _dpapi(value).decode("utf-8", "replace")
    except Exception:
        return ""


def read_logins(profile: Path | None = None) -> list[dict[str, str]]:
    """Return [{origin, username, password}] from Chrome's Login Data."""
    profile = profile or chrome_user_data()
    login_db = profile / "Default" / "Login Data"
    if not login_db.is_file():
        return []
    with tempfile.TemporaryDirectory(prefix="cpa-login-") as tmp:
        copy = Path(tmp) / "Login Data"
        shutil.copy2(login_db, copy)
        con = sqlite3.connect(str(copy))
        try:
            rows = con.execute(
                "SELECT origin_url, username_value, password_value FROM logins"
            ).fetchall()
        finally:
            con.close()
    try:
        key = _master_key(profile)
    except Exception:
        key = b""
    out = []
    for origin, username, encrypted in rows:
        if not username or not encrypted:
            continue
        try:
            password = _decrypt(bytes(encrypted), key)
        except Exception:
            continue
        if password:
            out.append({"origin": str(origin), "username": str(username), "password": password})
    return out


def for_host(host: str, profile: Path | None = None) -> list[dict[str, str]]:
    host = host.lower().split(":", 1)[0]
    rows = []
    for row in read_logins(profile):
        try:
            origin = row["origin"].lower()
        except Exception:
            continue
        if host in origin:
            rows.append(row)
    return rows


def random_for_host(host: str, profile: Path | None = None) -> dict[str, str] | None:
    rows = for_host(host, profile)
    return random.choice(rows) if rows else None
