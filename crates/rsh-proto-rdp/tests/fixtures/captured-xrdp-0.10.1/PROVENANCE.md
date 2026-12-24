# Provenance: captured xrdp 0.10.1 personas

Everything here was read from the Golden Lab reference `xrdp-0.10.1`, not written from memory.
This file says where each persona value was observed and which values no client observed.

## Reference

| | |
|---|---|
| Lab reference | `xrdp-0.10.1`, instance A (`lab/refs/xrdp-0.10.1/`) |
| Product | xrdp 0.10.1, Debian 13 package `xrdp=0.10.1-3.1+deb13u2` (`ssl-cert=1.1.3`, `libssl3t64 3.5.9-1~deb13u1`) |
| Base image | `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`, packages from snapshot.debian.org `20261123T000000Z` |
| Image | `rshlab/xrdp:0.10.1-3.1-deb13u2`, local build, id `sha256:90fbbd4d62fee2ffb927b42502c1bb77d74a046bf7d44a88573d4a888b426860`, amd64, created 2026-12-23T21:26:38Z |
| Configuration | the package's `xrdp.ini` (`security_layer=negotiate`, `crypt_level=high`), changed per variant as below |
| Clients | a scripted client written for this capture (`capture/rdp.py`, `capture/capture.py`), FreeRDP `3.15.0+dfsg-2.1+deb13u3`, rdesktop `1.9.0-2+b2`, nmap `7.95+dfsg-3`, on the lab network; client image id `sha256:701ead3821e079334a58de54498bf15b766099d53c15a12eafdb7bd3515a2458` |
| Captured | 2026-12-24, 05:26 to 05:55 UTC |

Variants of the one image, and the persona compiled from each:

| Capture target | Difference from stock | Persona |
|---|---|---|
| `xrdp` | none (runs as root, so the TLS key is readable, as under systemd) | `persona.yaml` |
| `xrdp-tls` | `security_layer=tls` | `persona-tls.yaml` |
| `xrdp-tls-nokey` | `security_layer=tls`, TLS key unreadable | `persona-tls-nokey.yaml` |
| `xrdp-rdp` | `security_layer=rdp` | `persona-rdp.yaml` |
| `xrdp-sysv` | started by the init script: user `xrdp`, which cannot read the TLS key | `persona-rdp.yaml` (same bytes) |

## Commands

```sh
lab/up.sh xrdp-0.10.1                                    # builds the image
lab/refs/xrdp-0.10.1/capture/run.sh $OUT                 # all groups, then gateway.json
python3 make_fixtures.py $OUT                            # writes this directory
```

The committed files were written from one full run of `run.sh` (all groups and
`gateway.json`) and one `--only full` run over the same images and the same RSA key, made
for the conversation without a negotiation request (`full-rdp-no-neg-request`):
`make_fixtures.py` takes both directories and keeps the first copy of a scenario id.

## Files

| File | What |
|---|---|
| `persona*.yaml` | the engine personas, written by `make_fixtures.py` |
| `transcripts.json` | 468 scripted conversations: client and server bytes (the plaintext inside TLS), closes and TLS starts; for a refused TLS handshake, the raw ClientHello, alert and what follows it. Server output after the finalisation graphics marker is not kept, except the Disconnect Provider Ultimatum, Shutdown Denied, a repeated finalisation, a channel's data, a fast-path synchronize and, under standard security, the headers and length of Shutdown Denied |
| `clients.json` | what FreeRDP, rdesktop and nmap said (nmap's service name column is dropped where no version was probed: it follows the port number); for FreeRDP and rdesktop through the gateway, the server's records up to the update synchronize and the channel data after it. Each was run on port 3389 and, `target: gateway`, through the lab gateway on another port. Also how long idle connections stayed open |
| `make_fixtures.py` | the generator |

## Persona fields and where they were observed

Scenario ids are those of `transcripts.json`. Every one of them except `tls-1.0-only` and
`tls-1.1-only` is replayed byte for byte by `tests/replay_xrdp.rs` (466 conversations).

| Persona field | Observed in |
|---|---|
| `framing: first_byte, 32768` | `bad-tpkt-*`, `bad-http-get`, `bad-crlf`, `bad-zeros`, `bad-ff` |
| `x224.confirm_*` | `neg-*`, `bad-x224-refs`, `bad-x224-class` |
| `x224.request_scan` | `neg-cookie*`, `neg-unknown-bytes*`, `neg-neg-*`, `neg-flags-*`, `neg-req-0x80000001`, `neg-req-0xffffffff`, `neg-correlation-*`, `bad-x224-*`; which values are compared how also from the source of 0.10.1 (`xrdp_iso.c`) |
| `negotiation` (rules, flags 1 and 0) | `neg-req-*`, `neg-xrdp-*` |
| `negotiation.after_failure`, `bare_confirm_on_failure_without_request` | `neg-xrdp-tls-*` |
| `mcs` domain parameters, result, BER and PER lengths, block order, GCC node id, tag, key | `mcs-*-default`, `full-*` |
| `mcs.core`, `security`, `network` | `mcs-*`, `full-rdp` (security data with the certificate) |
| `mcs.core.echo_only_if_negotiated` | `full-rdp-no-neg-request` (a server core block of 8 octets); also the source (`xrdp_mcs.c`) |
| `mcs.reading.skip_domain_parameters`, `max_user_data_len: 16384` | `mcs-tls-read-params-*`, `-selectors-*`, `-upward-*`, `-userdata-15k` (served), `-userdata-18k` (refused), `-ber-length-*`; the bound itself from the source (`xrdp_mcs.c`) |
| `mcs.reading.opaque_erect_domain`, `option_octets_set_user_id` | `dom-*-erect-*`: any four octets after `04` are served (rdesktop's `04 00 01 00 01` among them, whatever lengths and values they spell), more or fewer are refused (`-three-octets`, `-trailing`, `-two-octet-values`); with option bit 2 two more octets follow and become the user id of the Attach User Confirm (`-option-bit`) |
| `mcs.reading.ignore_x224_eot`, `ignore_send_data_length` | `dom-tls-erect-eot-zero`, `odd-tls-*-eot-zero`, `logon-send-data-wrong-length`, `odd-tls-*-send-data-wrong-length` |
| `mcs.client_data.by_offset` (block lengths, last colour depth, repeated `CS_NET`) | `mcs-*-read-net-*`, `-core-short`, `-security-*`, `-cluster-empty`, `caps-tls-core-*-bytes`, `caps-tls-high-color-0`, `caps-tls-bpp32-high-color-24`, `caps-tls-size-*`; the lengths from the source (`xrdp_sec.c`) |
| `mcs.client_data.by_offset.monitors` | `mcs-*-read-monitor-*` (refusals: flags, count 16 and more, an encompassing size outside 200 to 32766, the extension block's size and count) and `caps-tls-monitor*`, `caps-rdp-monitor-layout` (the desktop taken from the layout); the ranges also from the source |
| `mcs.client_data` (what is refused and what is not) | `mcs-*`; the 23-byte skip also from the source (`xrdp_sec.c`) |
| `mcs.client_data.min_length_after_domain: 87` | `short-*` (the refusal and where it happens); the number from the source (`xrdp_sec_in_mcs_data`) |
| `mcs.client_data.refuse_excess_channels`, 31 | `mcs-*-channels-30/31/32` |
| `mcs.indications_from_user_channel`, `user_channel*`, `server_initiator` | `caps-*`, `caps-tls-many-channels`, `dom-tls-no-channels` |
| `mcs.domain_sequence`, `join_unknown_channel_result` | `dom-*` |
| `client_info` (required flags 0x33, fields under 512 bytes) | `logon-flags-*`, `logon-long-*`, `logon-no-info-flag`, `logon-truncated`, `logon-header-only`, `logon-empty`, `logon-basic` |
| `client_info.strings`, `extended` | `logon-*-info-*`: the extended part is read only with `INFO_ENABLEWINDOWSKEY` (0x100) and is then required; a wrong string terminator or a text over 512 bytes of UTF-8 is refused |
| `client_disconnect_reply: 3` | `act-client-dpum-*`, `dom-*-dpum` |
| `licensing` | `full-*` |
| `violations` | `bad-*`, `mcs-*-bad-*`, `dom-*`, `sec-*`, `tls-plaintext-mcs`, `tls-zeros`, `tls-hello-after-rdp` |
| `standard_security` method and level | `sec-full-*`, `mcs-rdp-methods-*` |
| `standard_security.tolerate_unencrypted_client`, `announce_without_common_method`, `license_encryption` | `sec-info-unencrypted`, `sec-no-exchange`, `mcs-rdp-methods-0`, `sec-exchange-license-encrypt` |
| `standard_security.client_mac_unsalted` | `freerdp-rdp-wrong` (FreeRDP salts its MACs and is disconnected); the scripted client, which does not, is served |
| `standard_security.server_certificate` | `sec-full-128` (the Connect Response), equal to `rsakeys.ini` |
| `standard_security.private_key` | the reference's `/etc/xrdp/rsakeys.ini` |
| `activation.capability_sets` | `caps-tls-1024x768x16`; the two sets for RemoteApp from `caps-tls-rail` |
| `activation` patches | the other `caps-*`; the tile cache ceiling (`tile_limit`, `beyond_value`) from `caps-tls-size-*` and the source |
| `activation.monitor_layout` | `caps-*-monitor-layout`, `caps-tls-monitor*`, `caps-tls-monitors-*` (sent only to a client that declares `RNS_UD_CS_SUPPORT_MONITOR_LAYOUT_PDU` and monitors) |
| `activation.source_is_user_channel`, `compressed_length_is_total`, `session_id`, `pad2_octets` | `caps-*`, `act-*` |
| `activation.finalisation`, `font_list_flags: 2` | `act-*` |
| `activation.deny_shutdown_requests` | `act-shutdown-*` |
| `activation.finalisation` `static_channel` `drdynvc` | `act-*-drdynvc*`, `act-*-compression-drdynvc`, `caps-tls-dynvc-gfx`, `freerdp-*` and `rdesktop-tls-wrong` records: once, whatever the case of the name, after the update synchronize |
| `activation.fast_path_compression_flag` | `act-*-compression*` (`00800783000000`) |
| `activation.reading.*` | `odd-{tls,rdp}-{before,after}-*`: which odd PDUs are ignored, which end the connection (under standard security the server only falls silent), several Share PDUs in one packet, Font List flags 2 and 3 |
| `limits.max_typed_credentials` | the honeypot's bound, not observed |
| `endings` (nothing), `hold` | `act-idle-90s`, `logon-*` |

## Not observed

- `credssp` and `early_user_authorization`: xrdp 0.10.1 has no CredSSP; no rule selects it.
- `timeouts`: the reference closed nothing within 330 s at any of nine stages
  (`clients.json`). The 600 s and 900 s here are the honeypot's bounds.
- `limits.max_mcs_pdus`, `activation.max_client_pdus`, `activation.hold.*`: the honeypot's
  bounds.
- `activation.capture_typed_credentials`: telemetry, not behaviour.
- The TLS layer (versions, cipher suites, certificate, alerts) is not part of this crate. The
  reference accepted TLS 1.2 and 1.3 (default `TLS_AES_256_GCM_SHA384`) and refused 1.0 and
  1.1 with `protocol_version` (`tls-*`). After the alert it also sends a Disconnect Provider
  Ultimatum in clear (`15030200020246` then `0300000902f0802180` for TLS 1.1); this engine
  cannot, because `TlsUpgrader` does not give the stream back when a handshake fails. The two
  conversations are not replayed.
- What is in the data a client sends on a virtual channel: the reference's answer to it
  (the `drdynvc` capability response) was not provoked.
- The login window: the reference draws it after the finalisation and checks what is typed
  there or sent with `INFO_AUTOLOGON` through PAM. The engine draws nothing.

## The RSA key

`private_key` and `server_certificate` are the pair the package's `postinst` generated when the
lab image was built. It protects nothing but lab traffic. It is in the repository, so a honeypot
that deploys these personas unchanged can be recognised by it: give each deployment its own
pair.
