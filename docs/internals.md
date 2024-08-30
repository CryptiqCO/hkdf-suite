# Internals

HKDF here mirrors RFC 5869 with counter-mode expansion built from repeated HMAC calls. Default hash is SHA-256; callers should pick hash agility deliberately when integrating with protocols that mandate SHA-384 or SHA-512.

Future work could expose SHA-384 or SHA-512 variants explicitly once downstream protocols pin those hashes.

