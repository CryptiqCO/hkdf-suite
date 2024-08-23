# hkdf-suite

RFC 5869 HKDF (`extract` / `expand`) implemented in pure Python for tooling around **key derivation**, **wallet encryption**, and **agent secret stretching**.

## Usage

```python
from hkdf_suite import hkdf

okm = hkdf(b"salt-demo", b"input-key-material----------------", info=b"v1", length=48)
```

Use cryptographically random salts in production; the snippet shows shape only.

## Docs

See `docs/internals.md` for rationale on hash agility / SHA-256 defaults.

## Tests

```bash
pip install -e ".[dev]"
pytest -q
```

## Safety

HKDF does not authenticate peers; pair it with authenticated channels when coordinating agents.
