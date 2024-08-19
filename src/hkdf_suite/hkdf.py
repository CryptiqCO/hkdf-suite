"""RFC 5869 HKDF implementation using the standard library."""

from __future__ import annotations

import hashlib
import hmac
from typing import Optional


def _hash_digest_size(hash_name: str) -> int:
    return hashlib.new(hash_name).digest_size


def extract(salt: Optional[bytes], ikm: bytes, *, hash_name: str = "sha256") -> bytes:
    """HKDF-Extract using HMAC."""
    if salt is None:
        salt = b"\x00" * _hash_digest_size(hash_name)
    return hmac.new(salt, ikm, hash_name).digest()


def expand(prk: bytes, info: bytes, length: int, *, hash_name: str = "sha256") -> bytes:
    """HKDF-Expand (counter mode)."""
    hash_len = _hash_digest_size(hash_name)
    if length <= 0:
        raise ValueError("length must be positive")
    if length > 255 * hash_len:
        raise ValueError("length exceeds HKDF bound for chosen hash")

    blocks_needed = (length + hash_len - 1) // hash_len
    okm = bytearray()
    prev = b""
    for counter in range(1, blocks_needed + 1):
        prev = hmac.new(prk, prev + info + bytes([counter]), hash_name).digest()
        okm.extend(prev)
    return bytes(okm[:length])


def hkdf(
    salt: Optional[bytes],
    ikm: bytes,
    *,
    info: bytes = b"",
    length: int,
    hash_name: str = "sha256",
) -> bytes:
    """Full HKDF (Extract then Expand)."""
    prk = extract(salt, ikm, hash_name=hash_name)
    return expand(prk, info, length, hash_name=hash_name)

