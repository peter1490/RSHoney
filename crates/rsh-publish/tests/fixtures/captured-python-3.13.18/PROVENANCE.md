# How Python writes the bytes of a gzip body

`written-gzip.jsonl` was written by Python itself, so that the tests of the opsec filter read
escapes as a real writer produces them and not as the tests spell them.

- **Reference**: image `python:3.13-slim-trixie`, digest
  `python@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f`,
  Python 3.13.18.
- **Date**: 2026-12-24 (UTC).
- **Command**: `docker run --rm --network none -v <dir>:/gen:ro python:3.13-slim-trixie
  python -I /gen/written.py`, with the script below.

One line per body: `body` (the text that was compressed with `gzip.compress(mtime=0)`), and what
each writer made of the compressed bytes:

| Field | Writer |
|---|---|
| `repr` | `repr(bytes)` |
| `json_ascii` | `json.dumps` of the bytes read as Latin-1 |
| `json_unicode` | the same with `ensure_ascii=False` |
| `quote_plus` | `urllib.parse.quote_plus(bytes)` |
| `quote` | `urllib.parse.quote(bytes)` |

```python
import gzip, json, random, sys, urllib.parse

NAME = "edge-fw-01"
WORDS = ("GET POST login admin status error the host user session token query page index "
         "html json value name from to at ok failed server port 443 8080 path root config").split()

random.seed(20261224)
for i in range(24):
    words = [random.choice(WORDS) + str(random.randrange(999)) for _ in range(2 + i * 2)]
    words.insert(random.randrange(len(words)), NAME)
    body = " ".join(words).encode()
    packed = gzip.compress(body, mtime=0)
    text = packed.decode("latin-1")
    print(json.dumps({
        "body": body.decode(),
        "repr": repr(packed),
        "json_ascii": json.dumps(text),
        "json_unicode": json.dumps(text, ensure_ascii=False),
        "quote_plus": urllib.parse.quote_plus(packed),
        "quote": urllib.parse.quote(packed),
    }))
```
