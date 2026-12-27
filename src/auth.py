from __future__ import annotations

import hashlib
import json
import os
import secrets
from typing import Any, Optional

try:
    from PySide6.QtWidgets import QInputDialog, QLineEdit, QMessageBox, QWidget
except Exception:
    from PyQt6.QtWidgets import QInputDialog, QLineEdit, QMessageBox, QWidget


AUTH_FILENAME = "app_auth.json"
AUTH_ITERATIONS = 240_000


def _auth_path(base_dir: str) -> str:
    return os.path.join(base_dir, "data", AUTH_FILENAME)


def _read_auth_payload(base_dir: str) -> dict[str, Any]:
    path = _auth_path(base_dir)
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        return payload if isinstance(payload, dict) else {}
    except Exception:
        return {}


def _write_auth_payload(base_dir: str, payload: dict[str, Any]) -> None:
    path = _auth_path(base_dir)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)


def _hash_password(password: str, salt_hex: str, iterations: int) -> str:
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        iterations,
    )
    return digest.hex()


def _password_prompt(
    parent: Optional[QWidget],
    title: str,
    label: str,
) -> tuple[str, bool]:
    return QInputDialog.getText(
        parent,
        title,
        label,
        QLineEdit.EchoMode.Password if hasattr(QLineEdit, "EchoMode") else QLineEdit.Password,
    )


def _create_password(parent: Optional[QWidget], base_dir: str) -> bool:
    QMessageBox.information(
        parent,
        "Create App Password",
        "Set a startup password for this app. You will need it every time the app opens.",
    )
    while True:
        password, ok = _password_prompt(parent, "Create App Password", "Enter a new password:")
        if not ok:
            return False
        password = password.strip()
        if len(password) < 4:
            QMessageBox.warning(parent, "Weak Password", "Use a password with at least 4 characters.")
            continue

        confirm, ok = _password_prompt(parent, "Create App Password", "Confirm the new password:")
        if not ok:
            return False
        if password != confirm:
            QMessageBox.warning(parent, "Password Mismatch", "The passwords did not match. Try again.")
            continue

        salt_hex = secrets.token_hex(16)
        payload = {
            "version": 1,
            "iterations": AUTH_ITERATIONS,
            "salt": salt_hex,
            "password_hash": _hash_password(password, salt_hex, AUTH_ITERATIONS),
        }
        _write_auth_payload(base_dir, payload)
        QMessageBox.information(parent, "Password Saved", "Startup password protection is now enabled.")
        return True


def request_app_access(parent: Optional[QWidget], base_dir: str) -> bool:
    payload = _read_auth_payload(base_dir)
    if not payload:
        return _create_password(parent, base_dir)

    salt_hex = str(payload.get("salt") or "").strip()
    stored_hash = str(payload.get("password_hash") or "").strip()
    iterations = int(payload.get("iterations") or AUTH_ITERATIONS)
    if not salt_hex or not stored_hash:
        QMessageBox.warning(
            parent,
            "Password Setup Invalid",
            "The saved password configuration is invalid. Set a new password to continue.",
        )
        return _create_password(parent, base_dir)

    for attempts_left in range(3, 0, -1):
        password, ok = _password_prompt(parent, "App Locked", "Enter app password:")
        if not ok:
            return False
        candidate = _hash_password(password, salt_hex, iterations)
        if secrets.compare_digest(candidate, stored_hash):
            return True
        if attempts_left > 1:
            QMessageBox.warning(
                parent,
                "Incorrect Password",
                f"Password incorrect. {attempts_left - 1} attempt(s) remaining.",
            )

    QMessageBox.critical(parent, "Access Denied", "Too many incorrect password attempts.")
    return False
