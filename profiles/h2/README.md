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

**HTTP/2 requests are answered with the HTTP/1.1 answers of the bundle.** The routes of the
compiled bundles were captured over HTTP/1.0 and HTTP/1.1; a farm answers an HTTP/2 request as
the HTTP/1.1 keep-alive form of the same request, without the headers HTTP/2 forbids. A test of
`crates/rsh-farm` compares both for five requests to the nginx 1.28.3 and Apache bundles. That
the references answer HTTP/2 the same way was not measured: no bundle was captured over HTTP/2.
See "The `http` service" in [`SERVICES.md`](../../crates/rsh-farm/SERVICES.md) for what else differs.
