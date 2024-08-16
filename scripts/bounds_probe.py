"""Tiny sanity helper used while iterating on HKDF bounds."""

from hkdf_suite.hkdf import expand


def max_okm_len(hash_name: str = "sha256") -> int:
    """Return HKDF maximum OKM length for hash_name."""
    import hashlib

    hlen = hashlib.new(hash_name).digest_size
    return 255 * hlen
