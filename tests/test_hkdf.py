"""HKDF tests including RFC 5869 Appendix A SHA256 vectors."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from hkdf_suite import expand, extract, hkdf


def test_extract_matches_hmac_sha256() -> None:
    salt = bytes(range(32))
    ikm = bytes(range(32, 64))
    expected = hmac_sha256(salt, ikm)
    assert extract(salt, ikm, hash_name="sha256") == expected


def test_expand_bounds() -> None:
    prk = b"\x01" * 32
    with pytest.raises(ValueError):
        expand(prk, b"", 0)


def test_rfc5869_sha256_case1() -> None:
    """Appendix A.1 SHA256."""
    ikm = bytes.fromhex(
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"
    )
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    length = 42
    okm = hkdf(salt, ikm, info=info, length=length, hash_name="sha256")
    expected = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )
    assert okm == expected


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def test_full_roundtrip_deterministic() -> None:
    okm1 = hkdf(b"salt", b"ikm-long-enough-for-demo------------", info=b"app-v1", length=48)
    okm2 = hkdf(b"salt", b"ikm-long-enough-for-demo------------", info=b"app-v1", length=48)
    assert okm1 == okm2


def test_extract_without_salt_matches_zero_salt() -> None:
    ikm = b"ikm"
    assert extract(None, ikm, hash_name="sha256") == extract(b"\x00" * 32, ikm, hash_name="sha256")
