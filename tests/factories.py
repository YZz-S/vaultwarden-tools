"""Test helpers for building fake vault exports and encrypted fixtures."""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import json
import os
import uuid
from pathlib import Path
from typing import Any, Iterable

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand


def login_item(
    name: str,
    username: str = "",
    password: str = "",
    uris: Iterable[str] = (),
    **overrides: Any,
) -> dict:
    item = {
        "id": overrides.pop("id", str(uuid.uuid4())),
        "type": 1,
        "name": name,
        "favorite": overrides.pop("favorite", False),
        "reprompt": overrides.pop("reprompt", 0),
        "login": {
            "uris": [{"match": None, "uri": uri} for uri in uris],
            "username": username,
            "password": password,
            "totp": overrides.pop("totp", None),
        },
        "revisionDate": overrides.pop("revision", "2024-01-01T00:00:00.000Z"),
        "creationDate": overrides.pop("created", "2024-01-01T00:00:00.000Z"),
    }
    folder_id = overrides.pop("folder_id", None)
    if folder_id:
        item["folderId"] = folder_id
    notes = overrides.pop("notes", None)
    if notes is not None:
        item["notes"] = notes
    deleted = overrides.pop("deleted", None)
    if deleted:
        item["deletedDate"] = deleted
    fields = overrides.pop("fields", None)
    if fields:
        item["fields"] = fields
    item.update(overrides)
    return item


def note_item(name: str, notes: str = "", **overrides: Any) -> dict:
    item = {
        "id": overrides.pop("id", str(uuid.uuid4())),
        "type": 2,
        "name": name,
        "notes": notes,
        "favorite": False,
        "reprompt": 0,
        "secureNote": {"type": 0},
        "revisionDate": overrides.pop("revision", "2024-01-01T00:00:00.000Z"),
        "creationDate": overrides.pop("created", "2024-01-01T00:00:00.000Z"),
    }
    item.update(overrides)
    return item


def card_item(name: str, number: str = "4111111111111111", **overrides: Any) -> dict:
    item = {
        "id": overrides.pop("id", str(uuid.uuid4())),
        "type": 3,
        "name": name,
        "favorite": False,
        "reprompt": 0,
        "card": {
            "cardholderName": "Demo User",
            "brand": "Visa",
            "number": number,
            "expMonth": "12",
            "expYear": "2030",
            "code": "123",
        },
        "revisionDate": overrides.pop("revision", "2024-01-01T00:00:00.000Z"),
        "creationDate": overrides.pop("created", "2024-01-01T00:00:00.000Z"),
    }
    item.update(overrides)
    return item


def export_payload(items: list[dict], folders: list[dict] | None = None) -> dict:
    return {"encrypted": False, "folders": folders or [], "items": items}


def write_export(path: Path, items: list[dict], folders: list[dict] | None = None) -> Path:
    path.write_text(
        json.dumps(export_payload(items, folders), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return path


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _hkdf_expand(key: bytes, info: bytes) -> bytes:
    return HKDFExpand(algorithm=hashes.SHA256(), length=32, info=info).derive(key)


def _encrypt_string(plaintext: bytes, enc_key: bytes, mac_key: bytes) -> str:
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    mac = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
    return f"2.{_b64(iv)}|{_b64(ciphertext)}|{_b64(mac)}"


def make_encrypted_export(
    payload: dict,
    password: str,
    *,
    iterations: int = 1000,
    kdf: str = "pbkdf2",
    memory_mb: int = 8,
    parallelism: int = 1,
    password_protected: bool = True,
) -> dict:
    """Build a Bitwarden-compatible password-protected export.

    Test-only: mirrors the documented EncString v2 layout with deliberately
    cheap KDF parameters so the suite stays fast. The salt is used as the
    UTF-8 bytes of its Base64 string, exactly like Bitwarden exports.
    """
    salt_text = _b64(os.urandom(16))
    salt = salt_text.encode("utf-8")
    if kdf == "pbkdf2":
        master = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations, 32)
        kdf_type = 0
        kdf_memory = None
        kdf_parallelism = None
    elif kdf == "argon2":
        from argon2.low_level import Type, hash_secret_raw

        master = hash_secret_raw(
            secret=password.encode(),
            salt=hashlib.sha256(salt).digest(),
            time_cost=iterations,
            memory_cost=memory_mb * 1024,
            parallelism=parallelism,
            hash_len=32,
            type=Type.ID,
            version=19,
        )
        kdf_type = 1
        kdf_memory = memory_mb
        kdf_parallelism = parallelism
    else:  # pragma: no cover - defensive
        raise ValueError(kdf)

    enc_key = _hkdf_expand(master, b"enc")
    mac_key = _hkdf_expand(master, b"mac")
    return {
        "encrypted": True,
        "passwordProtected": password_protected,
        "salt": salt_text,
        "kdfType": kdf_type,
        "kdfIterations": iterations,
        "kdfMemory": kdf_memory,
        "kdfParallelism": kdf_parallelism,
        "encKeyValidation_DO_NOT_EDIT": _encrypt_string(
            str(uuid.uuid4()).encode("utf-8"), enc_key, mac_key
        ),
        "data": _encrypt_string(json.dumps(payload).encode("utf-8"), enc_key, mac_key),
    }


def write_csv(path: Path, rows: list[dict]) -> Path:
    headers = [
        "folder",
        "favorite",
        "type",
        "name",
        "notes",
        "fields",
        "reprompt",
        "login_uri",
        "login_username",
        "login_password",
        "login_totp",
    ]
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=headers, lineterminator="\r\n")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    path.write_text(output.getvalue(), encoding="utf-8")
    return path
