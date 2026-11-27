from __future__ import annotations

import hashlib
import hmac

import pytest

from vwt.crypto import _hkdf_expand, decrypt_export
from vwt.errors import DecryptError, PasswordRequired, UnsupportedEncryption

from .factories import export_payload, login_item, make_encrypted_export


def test_hkdf_expand_is_expand_only():
    """Bitwarden uses HKDF-Expand directly; an Extract step would break keys."""
    key = bytes(range(32))
    expected = hmac.new(key, b"enc" + b"\x01", hashlib.sha256).digest()
    assert _hkdf_expand(key, b"enc") == expected


def test_pbkdf2_salt_is_the_string_as_written():
    from vwt.crypto import _derive_master_key

    salt_text = "Oy0xcgVRzxQ+9NpB5GLehw=="
    params = {"kdfIterations": 1000}  # cheap on purpose: this is a unit test
    expected = hashlib.pbkdf2_hmac(
        "sha256", b"pw", salt_text.encode("utf-8"), 1000, 32
    )
    assert _derive_master_key("pw", salt_text.encode("utf-8"), 0, params) == expected


def test_argon2_hashes_the_salt_string_first():
    pytest.importorskip("argon2")
    from argon2.low_level import Type, hash_secret_raw

    from vwt.crypto import _derive_master_key

    salt_text = "Oy0xcgVRzxQ+9NpB5GLehw=="
    params = {"kdfIterations": 1, "kdfMemory": 8, "kdfParallelism": 1}
    expected = hash_secret_raw(
        secret=b"pw",
        salt=hashlib.sha256(salt_text.encode("utf-8")).digest(),
        time_cost=1,
        memory_cost=8 * 1024,
        parallelism=1,
        hash_len=32,
        type=Type.ID,
        version=19,
    )
    assert _derive_master_key("pw", salt_text.encode("utf-8"), 1, params) == expected


def _payload() -> dict:
    return export_payload(
        [login_item("GitHub", "me@example.com", "secret", ["https://github.com"])]
    )


def test_pbkdf2_export_round_trip():
    payload = _payload()
    encrypted = make_encrypted_export(payload, "correct horse", iterations=1000)
    assert decrypt_export(encrypted, "correct horse") == payload


def test_wrong_password_is_rejected():
    encrypted = make_encrypted_export(_payload(), "correct horse", iterations=1000)
    with pytest.raises(DecryptError, match="密码错误"):
        decrypt_export(encrypted, "wrong horse")


def test_missing_password_raises_password_required():
    encrypted = make_encrypted_export(_payload(), "correct horse", iterations=1000)
    with pytest.raises(PasswordRequired):
        decrypt_export(encrypted, None)


def test_account_key_encrypted_export_is_rejected():
    encrypted = make_encrypted_export(
        _payload(), "pw", iterations=1000, password_protected=False
    )
    with pytest.raises(UnsupportedEncryption, match="账户密钥"):
        decrypt_export(encrypted, "pw")


def test_tampered_ciphertext_fails_hmac():
    encrypted = make_encrypted_export(_payload(), "pw", iterations=1000)
    prefix, _, body = encrypted["data"].partition(".")
    iv, ciphertext, mac = body.split("|")
    replacement = "A" if ciphertext[0] != "A" else "B"
    encrypted["data"] = f"{prefix}.{iv}|{replacement + ciphertext[1:]}|{mac}"
    with pytest.raises(DecryptError):
        decrypt_export(encrypted, "pw")


def test_unsupported_kdf_type():
    encrypted = make_encrypted_export(_payload(), "pw", iterations=1000)
    encrypted["kdfType"] = 9
    with pytest.raises(UnsupportedEncryption, match="KDF"):
        decrypt_export(encrypted, "pw")


def test_argon2id_export_round_trip():
    pytest.importorskip("argon2")
    payload = _payload()
    encrypted = make_encrypted_export(
        payload,
        "pw",
        kdf="argon2",
        iterations=1,
        memory_mb=8,
        parallelism=1,
    )
    assert decrypt_export(encrypted, "pw") == payload


def test_plaintext_export_passes_through():
    payload = _payload()
    assert decrypt_export(payload, None) == payload


def test_absurd_pbkdf2_iterations_are_rejected_before_deriving():
    encrypted = make_encrypted_export(_payload(), "pw", iterations=1000)
    encrypted["kdfIterations"] = 10**12
    with pytest.raises(UnsupportedEncryption, match="kdfIterations"):
        decrypt_export(encrypted, "pw")


def test_absurd_argon2_memory_is_rejected_before_allocating():
    encrypted = make_encrypted_export(_payload(), "pw", iterations=1000)
    encrypted["kdfType"] = 1
    encrypted["kdfMemory"] = 10**7
    encrypted["kdfParallelism"] = 1
    with pytest.raises(UnsupportedEncryption, match="Argon2"):
        decrypt_export(encrypted, "pw")
