# Provenance: recorded client hellos, KEXINITs, SYNs and HTTP heads

`vectors.json` was compiled by `capture/vectors.py` from the pcaps that
`crates/rsh-attrib/capture/capture.sh` recorded on 2026-12-24 (UTC). The tools, their
versions and the rig are listed in
`crates/rsh-attrib/tests/fixtures/captured-tools/PROVENANCE.md`. The server side of the TLS
connections is socat (`alpine/socat:1.8.1.3`), of the SSH ones the OpenSSH lab reference
(`lab/refs/openssh-10.0p1`, banner `SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4`), of the HTTP
ones nginx 1.30.9.

Where the expected values come from, none of them from `rsh-fingerprint`:

| entries | expected values |
|---|---|
| `tls` | `ja3`, `ja4`, `ja4_r`, `ja3s`: tshark 4.2.2 |
| `ssh` | `hassh`, `hassh_server`: tshark 4.2.2 |
| `tcp` | window, option kinds, MSS, window scale, TTL: tshark's TCP dissector |
| `http_client`, `http_server` | names split and SHA-256 digests computed in Python |
| `mtu` | SYNs recorded by `capture/measure-mtu.sh` (see `data/PROVENANCE.md`) |

Two places where tshark 4.2.2 departs from `JA4.md`, both seen in these captures:

* it keeps GREASE values among the signature algorithms. Chromium 156 sends one, chosen at
  random per connection, so tshark's `ja4` of one browser changes from hello to hello;
* for a hello without extensions it writes the SHA-256 of the empty string as `JA4_c`,
  where the text says `000000000000`.

`rsh-fingerprint` follows the text. The FoxIO Wireshark plugin's source also appends every
signature algorithm, so values from FoxIO-based tools may differ for such browsers.
