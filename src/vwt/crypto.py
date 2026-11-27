"""Decryption of Bitwarden/Vaultwarden password-protected JSON exports.

Bitwarden derives a 32-byte master key from the export password (PBKDF2-SHA256
or Argon2id), expands it with HKDF-Expand into an encryption key and a MAC key,
and encrypts the export payload with AES-256-CBC + HMAC-SHA256 (EncString
type 2).

Two details differ from a naive reading of the format and are easy to get
wrong:

* the KDF salt is the **UTF-8 bytes of the salt string as written in the
  JSON**, not its Base64 decoding;
* key stretching is HKDF-Expand only (no HKDF-Extract), because the KDF output
  is already a 32-byte PRK; Argon2id additionally hashes the salt string with
  SHA-256 before use.

Only password-protected exports can be decrypted offline. Exports bound to the
account encryption key (``passwordProtected: false``) are rejected.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from typing import Any, Optional

from .errors import (
    DecryptError,
    MissingDependency,
    PasswordRequired,
    UnsupportedEncryption,
)

_CRYPTO_HINT = "需要安装 cryptography：pip install cryptography"

# Upper bounds only guard against attacker-controlled parameters causing a
# memory/CPU denial of service. Low values are still accepted so that old
# exports remain readable.
_MAX_PBKDF2_ITERATIONS = 10_000_000
_MAX_ARGON2_ITERATIONS = 100
_MAX_ARGON2_MEMORY_MB = 1024
_MAX_ARGON2_PARALLELISM = 32


def decrypt_export(obj: dict, password: Optional[str]) -> dict:
    """Return the plaintext export payload behind a password-protected export."""
    if not isinstance(obj, dict):
        raise DecryptError("加密导出格式无效")
    if not obj.get("encrypted"):
        return obj
    if not obj.get("passwordProtected"):
        raise UnsupportedEncryption(
            "该文件使用账户密钥加密（非密码保护），无法离线解密；"
            "请在 Bitwarden/Vaultwarden 中重新导出为「密码保护的 JSON」或未加密 JSON/CSV"
        )
    if password is None:
        raise PasswordRequired("导出文件已加密，请通过 --password/--password-file 提供密码")

    data = obj.get("data")
    if not isinstance(data, str) or not data:
        raise UnsupportedEncryption("加密导出缺少 data 字段")

    salt_text = obj.get("salt")
    if not isinstance(salt_text, str) or not salt_text:
        raise DecryptError("加密导出缺少有效的 salt")
    # Bitwarden uses the salt string itself as KDF input; it is never
    # Base64-decoded (see module docstring).
    salt = salt_text.encode("utf-8")
    kdf_type = _as_int(obj.get("kdfType"), 0)
    master_key = _derive_master_key(password, salt, kdf_type, obj)
    enc_key = _hkdf_expand(master_key, b"enc")
    mac_key = _hkdf_expand(master_key, b"mac")

    validation = obj.get("encKeyValidation_DO_NOT_EDIT")
    if isinstance(validation, str) and validation:
        try:
            _decrypt_enc_string(validation, enc_key, mac_key)
        except DecryptError as exc:
            raise DecryptError("密码错误或导出文件损坏（密钥校验失败）") from exc

    plaintext = _decrypt_enc_string(data, enc_key, mac_key)
    try:
        parsed = json.loads(plaintext)
    except json.JSONDecodeError as exc:
        raise DecryptError(f"解密后的内容不是 JSON：{exc}") from exc
    if not isinstance(parsed, dict):
        raise DecryptError("解密后的内容不是有效的导出对象")
    return parsed


def _as_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _decode_b64(value: Any, label: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise DecryptError(f"加密导出缺少有效的 {label}")
    padded = value + "=" * (-len(value) % 4)
    try:
        return base64.b64decode(padded, validate=False)
    except (binascii.Error, ValueError) as exc:
        raise DecryptError(f"{label} 不是有效的 Base64") from exc


def _derive_master_key(password: str, salt: bytes, kdf_type: int, obj: dict) -> bytes:
    secret = password.encode("utf-8")
    if kdf_type == 0:
        iterations = _as_int(obj.get("kdfIterations"), 600000)
        if iterations <= 0 or iterations > _MAX_PBKDF2_ITERATIONS:
            raise UnsupportedEncryption(
                f"kdfIterations 超出支持范围（1–{_MAX_PBKDF2_ITERATIONS}）"
            )
        return hashlib.pbkdf2_hmac("sha256", secret, salt, iterations, dklen=32)
    if kdf_type == 1:
        try:
            from argon2.low_level import Type, hash_secret_raw
        except ImportError as exc:
            raise MissingDependency(
                "该导出使用 Argon2id KDF，需要安装 argon2-cffi："
                "pip install 'vaultwarden-tools[argon2]'"
            ) from exc
        memory_mb = _as_int(obj.get("kdfMemory"), 64)
        iterations = _as_int(obj.get("kdfIterations"), 3)
        parallelism = _as_int(obj.get("kdfParallelism"), 4)
        if memory_mb <= 0 or iterations <= 0 or parallelism <= 0:
            raise DecryptError("Argon2 参数无效")
        if (
            memory_mb > _MAX_ARGON2_MEMORY_MB
            or iterations > _MAX_ARGON2_ITERATIONS
            or parallelism > _MAX_ARGON2_PARALLELISM
        ):
            raise UnsupportedEncryption(
                "Argon2 参数超出支持范围"
                f"（内存 ≤ {_MAX_ARGON2_MEMORY_MB} MiB、迭代 ≤ {_MAX_ARGON2_ITERATIONS}、"
                f"并行度 ≤ {_MAX_ARGON2_PARALLELISM}）"
            )
        salt_hash = hashlib.sha256(salt).digest()
        return hash_secret_raw(
            secret=secret,
            salt=salt_hash,
            time_cost=iterations,
            memory_cost=memory_mb * 1024,
            parallelism=parallelism,
            hash_len=32,
            type=Type.ID,
            version=19,
        )
    raise UnsupportedEncryption(f"不支持的 KDF 类型：{kdf_type}")


def _hkdf_expand(key: bytes, info: bytes) -> bytes:
    """HKDF-Expand only; Bitwarden treats the KDF output as the PRK."""
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
    except ImportError as exc:
        raise MissingDependency(_CRYPTO_HINT) from exc
    return HKDFExpand(algorithm=hashes.SHA256(), length=32, info=info).derive(key)


def _split_enc_string(value: str) -> tuple[int, bytes, bytes, Optional[bytes]]:
    if not isinstance(value, str) or "." not in value:
        raise DecryptError("加密字符串格式无效")
    type_text, _, body = value.partition(".")
    try:
        enc_type = int(type_text)
    except ValueError as exc:
        raise DecryptError("加密字符串类型无效") from exc
    parts = body.split("|")
    if len(parts) not in (2, 3):
        raise DecryptError("加密字符串分段数量无效")
    iv = _decode_b64(parts[0], "iv")
    ciphertext = _decode_b64(parts[1], "ciphertext")
    mac = _decode_b64(parts[2], "mac") if len(parts) == 3 else None
    return enc_type, iv, ciphertext, mac


def _decrypt_enc_string(value: str, enc_key: bytes, mac_key: bytes) -> str:
    enc_type, iv, ciphertext, mac = _split_enc_string(value)
    if enc_type == 2:
        expected = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
        if mac is None or not hmac.compare_digest(expected, mac):
            raise DecryptError("HMAC 校验失败：密码错误或数据被篡改")
        key = enc_key
    elif enc_type == 0:
        key = enc_key
    else:
        raise UnsupportedEncryption(f"不支持的加密字符串类型：{enc_type}")

    try:
        from cryptography.hazmat.primitives import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as exc:
        raise MissingDependency(_CRYPTO_HINT) from exc

    if len(iv) != 16 or len(key) != 32:
        raise DecryptError("加密参数长度无效")
    # AES-256-CBC is not a choice made here: EncString type 2 in the Bitwarden
    # export format is defined as AES-256-CBC with a separate HMAC-SHA256 over
    # iv||ciphertext (verified above). Changing the mode would break
    # interoperability, so this is format compatibility rather than design.
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    try:
        raw = unpadder.update(padded) + unpadder.finalize()
    except ValueError as exc:
        raise DecryptError("解密失败：填充无效，密码可能错误") from exc
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DecryptError("解密结果不是 UTF-8 文本") from exc
