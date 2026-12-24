# Provenance: recorded traffic of client tools

One file per capture run of `capture/capture.sh`, one JSON record per line, as
`capture/extract.py` wrote it (no value edited). `capture/fixtures.py` takes a sample of
each run: distinct request layouts for the rig's own paths, distinct TLS and SSH
fingerprints and command lines. No word list, plugin list or payload database of a tool is
copied. Captured 2026-12-24 (UTC).

## Rig

`capture/up.sh`: an internal Docker network (no egress) with nginx 1.30.9, the OpenSSH
10.0p1 and vsftpd 3.0.5 lab references and a socat TLS terminator. The bridge was recorded
with tcpdump. `ja4` and `hassh` are the values tshark 4.2.2 computed from the same packets.

## Tools

| runs | tool and version | where it ran |
|---|---|---|
| curl-a, curl-spoof, curl-h1, ftp-a | curl 8.5.0 (Ubuntu 24.04) | host |
| curl-b, curl-h2 | curl 8.14.1 (Debian trixie) | tool container |
| requests-a, requests-spoof | python-requests 2.34.2 | host |
| requests-b, requests-h1 | python-requests 2.32.3, Python 3.13.5 | tool container |
| urllib-h1, pyftp-h1 | urllib and ftplib of Python 3.13.5 | tool container |
| go-a, go-b, go-h1 | `capture/clients/goclient.go`, net/http of go1.27.5 | host |
| zgrab2-* | ZGrab2 v1.0.0 built with go1.27.5 | host |
| nmap-a, nmap-h1 | Nmap 7.94SVN | host |
| nmap-b | Nmap 7.98 (`instrumentisto/nmap`, digest in capture.sh) | container |
| masscan-* | masscan 1.3.2 | tool container |
| nuclei-* | nuclei 3.11.1, nuclei-templates v10.5.4 | container |
| whatweb-* | WhatWeb 0.6.4 | container |
| wpscan-* | WPScan 4.2.1 (`wpscanteam/wpscan`, digest in capture.sh) | container |
| hydra-a | Hydra 9.5, libssh 0.10.6 | host |
| hydra-b, hydra-h1 | Hydra 9.5, libssh 0.11.5 | tool container |
| ffuf-a, ffuf-spoof | ffuf 2.1.0 | host |
| ffuf-b, ffuf-h1 | ffuf 2.1.0 | tool container |
| sqlmap-a, sqlmap-spoof | sqlmap 1.8.4 | host |
| sqlmap-b, sqlmap-h1 | sqlmap 1.9.6 | tool container |
| nikto-a, nikto-h1 | Nikto 2.1.5 (Ubuntu) | host |
| nikto-b | Nikto 2.5.0 | tool container |
| chromium-*, chromeua-h1 | Chromium 156.0.8078.159, headless (`capture/browsers`) | container |
| firefox-* | Firefox 153.9.0esr, headless | container |
| wget-a | GNU Wget 1.21.4 | host |
| wget-b, wget-h1 | GNU Wget 1.25.0 | tool container |
| openssh-* | OpenSSH client 9.6p1 | host |

The tool container is `capture/tools-image` (base `debian:trixie-20261123-slim`).

The requests of ffuf and nuclei runs include paths of `capture/paths.txt` and of
nuclei-templates (MIT, Copyright ProjectDiscovery, Inc.).

## Two groups

* `-a`, `-b`, `-spoof` and `chromium-ua`, `firefox-a`: `rules/tools.yaml` was written from
  these.
* `-h1`, `-h2` (`capture/capture.sh held-out`): recorded after `rules/tools.yaml` was
  written (SHA-256 `addb367e116ba474f0aa47b45112562da0d75a3d05ed7e69bef816adc4a6763c` then
  and at evaluation), with other options, paths and modules of the same tool versions.
