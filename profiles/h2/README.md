# HTTP/2 personas

One directory per product and version, compiled from what a reference server did. The files,
the tool and what a `check.json` means are described in `crates/rsh-http2/README.md`,
"Captured personas and the observation tool".

| File | Holds |
|---|---|
| `source.yaml` | the reference, its image digest, when it was observed |
| `observation.json` | every probe: the script the tool sent and what the server did |
| `persona.yaml` | the `H2Persona` compiled from the observation |
| `provenance.json` | for each persona value, the probes it was read from, or `assumed: ...` |
| `check.json` | the persona served by the engine and observed by the same tool: what differs |

`persona.yaml` and `provenance.json` are generated (`h2observe compile`); a test fails if
they are edited by hand.

A farm uses a persona through `catalog.h2_personas` (name to path) and
`catalog.h2_by_profile` (profile to name). `h2_personas_dir` cannot address these
directories: a persona name with a `/` is not looked up in a directory.

```yaml
catalog:
  h2_personas:
    nginx-1.30.9: /path/to/profiles/h2/nginx/1.30.9/persona.yaml
    nginx-1.28.3: /path/to/profiles/h2/nginx/1.28.3/persona.yaml
  h2_by_profile:
    "nginx-1.30.9@1.30.9": nginx-1.30.9
    "nginx-1.28.3@1.28.3": nginx-1.28.3
```

**Do not put this into service yet: HTTP/2 requests are answered 404.** A farm with this
configuration passes `--check`, offers `h2` and serves the connection as the persona says,
but the routes of the compiled nginx bundles list HTTP/1.0 and HTTP/1.1 forms only, and
`rsh-profile` matches the request version. Observed with a farm and the nginx 1.30.9 bundle:
`curl --http1.1` of `/` gets 200, `curl --http2` gets 404. It needs a change in
`rsh-profile` or `rsh-farm` (an HTTP/2 request matching the HTTP/1.1 form of a route) or
bundles rebuilt with HTTP/2 forms. Until then a TLS persona that offers `http/1.1` only
serves the content, at the price of an ALPN answer the reference would not give.
