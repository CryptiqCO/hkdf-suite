# Examples

```python
from hkdf_suite import extract, expand

prk = extract(b"salt", b"ikm-material-long-enough------------")
sk = expand(prk, b"app-context", length=32)
```
