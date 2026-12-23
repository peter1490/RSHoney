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
