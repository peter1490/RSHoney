#!/usr/bin/env python3
"""Writes this directory from captures of the lab reference xrdp-0.10.1.

    python3 make_fixtures.py CAPTURE_DIR [CAPTURE_DIR ...]

Each CAPTURE_DIR is the output directory of lab/refs/xrdp-0.10.1/capture/run.sh
(transcripts.json, rsakeys.ini and, after a full run, gateway.json). The persona files take their certificate and
key from rsakeys.ini, the certificate bytes and the capability sets from the
captured PDUs named below; every other value is the constant written here, and
PROVENANCE.md says which scenario showed it. The replay test
tests/replay_xrdp.rs holds the persona to the captured bytes.
"""

import json
import pathlib
import re
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent

# Groups replayed against the engine. The rest (timeouts, freerdp, nmap) are summarised in
# clients.json.
REPLAYED = ("negotiation", "malformed", "tls", "full", "mcs", "domain", "security", "logon",
            "demand", "activation", "short")

# A server PDU of this shape tells the client that graphics follow. What the server draws
# after it (the login window) is not kept.
FAST_PATH_SYNC = {"008006030000", "00800783000000"}
DPUM = "0300000902f0802180"


def load(directories):
    scenarios, seen = [], set()
    for d in directories:
        for s in json.loads((pathlib.Path(d) / "transcripts.json").read_text())["scenarios"]:
            if s["id"] not in seen:
                seen.add(s["id"])
                scenarios.append(s)
    return scenarios


def is_update_sync(h, tls_seen):
    if h in FAST_PATH_SYNC:
        return True
    # A client without fast-path output: an Update PDU whose updateType is Synchronize.
    if len(h) == 72 and h[14:16] == "68" and h[56:58] == "02" and h.endswith("03000000"):
        return True
    # Standard security: an encrypted fast-path PDU of 14 bytes, 15 with the compression
    # octet.
    return (h.startswith("80800e") and len(h) == 28) or (h.startswith("80800f") and len(h) == 30)


def is_static_channel_data(h):
    # TPKT, X.224 data, Send Data Indication on another channel than the I/O channel.
    return h.startswith("03") and h[14:16] == "68" and h[20:24] != "03eb"


def is_shutdown_denied(h):
    # TPKT, X.224 data, Send Data Indication, Share Data with pduType2 0x25 (inside TLS).
    return len(h) == 64 and h[56:58] == "25"


def is_finalisation(h):
    # The same shape with Synchronize (0x1f), Control (0x14) or Font Map (0x28): the server
    # sends them again when the client asks again, after it has begun to draw.
    return (len(h), h[56:58]) in ((72, "1f"), (80, "14"), (80, "28"))


def is_license_error(h):
    # The licensing PDU on the I/O channel, sent in clear (flags 0x0280).
    return len(h) == 68 and h[14:16] == "68" and h[20:24] == "03eb" and h[28:32] == "8002"


def is_encrypted_shutdown_denied(h):
    # The same PDU under standard security: 44 bytes, SEC_ENCRYPT. The key stream has moved on
    # by the graphics that are not kept, so only its length and headers can be compared.
    return len(h) == 88 and h.startswith("0300002c") and h[28:32] == "0800"


def trim(log):
    """The log without what is not compared: timings, decrypted copies, graphics.

    Standard RDP Security encrypts with one key stream, which the graphics that are not kept
    move on: what the server encrypts after them can only be compared by its headers and
    length (`s_head`). A licensing PDU after the graphics is the answer to a further Client
    Info PDU: it and the Demand Active PDU that follows it are kept."""
    out, graphics, demand_next, moved = [], False, False, False
    sizes = []
    standard = not any("tls" in e for e in log)
    for e in log:
        if "s" in e:
            h = e["s"]
            if graphics and is_encrypted_shutdown_denied(h):
                out.append({"s_head": h[:32], "length": len(h) // 2})
                continue
            demand, demand_next = demand_next, graphics and is_license_error(h)
            drawing = not (h == DPUM or h in FAST_PATH_SYNC or is_shutdown_denied(h)
                           or is_finalisation(h) or is_static_channel_data(h)
                           or is_license_error(h) or demand)
            if graphics and drawing:
                moved = True
                if out and "graphics" not in out[-1]:
                    out.append({"graphics": True})
                continue
            encrypted = h != DPUM and not is_license_error(h)
            if moved and standard and encrypted:
                out.append({"s_head": h[:32], "length": len(h) // 2})
                continue
            out.append({"s": h})
            # Under Standard RDP Security the slow-path Synchronize Update is known by its
            # place only: it has 48 bytes and follows the two Control PDUs and the Font Map.
            if is_update_sync(h, True) or (standard and len(h) == 96 and sizes[-2:] == [104, 104]):
                graphics = True
            sizes.append(len(h))
        elif "c" in e:
            out.append({"c": e["c"]})
        elif "eof" in e:
            out.append({"eof": True})
        elif "tls" in e:
            out.append({"tls": True})
        elif "tls_error" in e:
            out.append({"tls_error": True})
        elif graphics and ("more_pdus" in e) and out and "graphics" not in out[-1]:
            out.append({"graphics": True})
    return out


def transcripts(scenarios):
    kept = []
    for s in scenarios:
        if s["group"] in REPLAYED:
            kept.append({"id": s["id"], "group": s["group"], "target": s["target"],
                         "log": trim(s["log"])})
    return kept


def verdict(facts):
    """What a real client or scanner said, without time stamps, addresses and ports."""
    if "freerdp" in facts:
        run = facts["freerdp"]
        keep = [line.split("]: ", 1)[-1] for line in run.get("output", [])
                if any(w in line for w in ("ERRINFO", "ERRCONNECT", "Authentication only",
                                           "disconnect", "Negotiation"))]
        return {"args": run.get("args"), "exit": run.get("exit"), "lines": sorted(set(keep))}
    if "rdesktop" in facts:
        run = facts["rdesktop"]
        keep = [line for line in run.get("output", [])
                if re.search(r"(?i)connection established|disconnect|\berror\b|failed|unable", line)]
        return {"args": run.get("args"), "exit": run.get("exit"), "lines": sorted(set(keep))}
    report = [re.sub(r"^\d+/tcp ", "PORT/tcp ", line) for line in facts.get("output", [])
              if re.match(r"\d+/tcp|\||Service Info", line)]
    if "-sV" not in facts.get("command", []):
        # Without version detection the service column is nmap's name for the port number.
        report = [re.sub(r"^(PORT/tcp \S+) .*", r"\1", line) for line in report]
    return {"lines": report}


def split_records(stream):
    """The TPKT and fast-path records of a server's byte stream."""
    out = []
    while len(stream) >= 4:
        if stream[0] == 3:
            n = struct.unpack(">H", stream[2:4])[0]
        else:
            n = stream[1] if stream[1] < 0x80 else (stream[1] & 0x7F) << 8 | stream[2]
        if n < 2 or n > len(stream):
            break
        out.append(stream[:n])
        stream = stream[n:]
    return out


def channel_body(h):
    """The data behind the CHANNEL_PDU_HEADER of a static channel record sent inside TLS."""
    at = 30 if int(h[26:28], 16) & 0x80 else 28
    return bytes.fromhex(h[at:])[8:]


def activation_shape(log):
    """What the server sent to a real client up to the update synchronize and what it sends on
    static channels after it, per connection: the records inside TLS, else their lengths
    (Standard RDP Security ciphertext differs with every server random). Drawing is left out,
    and so is what goes over the dynamic graphics channel, which the engine does not do. The
    interoperability test tests/interop_xrdp.rs computes the same from the engine's
    conversations."""
    out = []
    for number in sorted({e["conn"] for e in log if "conn" in e}):
        mine = [e for e in log if e.get("conn") == number]
        tls = any(e.get("tls") for e in mine)
        synced = False
        graphics_ids = set()
        records = []
        for r in split_records(bytes.fromhex("".join(e["s"] for e in mine if "s" in e))):
            h = r.hex()
            if synced:
                if not is_static_channel_data(h):
                    continue
                if tls:
                    body = channel_body(h)
                    if len(body) > 2 and body[0] >> 4 == 1 and body.endswith(b"::Graphics\x00"):
                        graphics_ids.add(body[1])
                    elif len(body) > 1 and body[0] >> 4 in (2, 3) and body[1] in graphics_ids:
                        continue
            records.append(h if tls else len(r))
            synced = synced or is_update_sync(h, tls)
        out.append(records)
    return out


def clients(scenarios, directories):
    """The real clients on port 3389 inside the lab, and through the gateway on another."""
    out = []
    for s in scenarios:
        if s["group"] in ("freerdp", "nmap", "rdesktop"):
            out.append({"id": s["id"], "target": s["target"], **verdict(s.get("facts") or {})})
        elif s["group"] == "timeouts":
            waited = [e for e in s["log"] if "waited_ms" in e]
            out.append({"id": s["id"], "target": s["target"], "waited": waited})
    seen = set()
    for d in directories:
        path = pathlib.Path(d) / "gateway.json"
        if path.exists():
            for s in json.loads(path.read_text())["scenarios"]:
                ident = s["id"].replace("-127.0.0.1", "")
                if ident in seen:
                    continue
                seen.add(ident)
                entry = {"id": ident, "target": "gateway", **verdict(s.get("facts") or {})}
                if s["group"] in ("freerdp", "rdesktop"):
                    entry["server"] = activation_shape(s["log"])
                out.append(entry)
    return out


def le_hex_list(text):
    return bytes(int(x, 16) for x in text.strip().split(","))


def keys(directory):
    values = {}
    for line in (pathlib.Path(directory) / "rsakeys.ini").read_text().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            values[k] = le_hex_list(v)
    big = lambda b: b[::-1].lstrip(b"\x00").hex()
    return big(values["pub_mod"]), big(values["pri_exp"])


def certificate(scenarios):
    """serverCertificate of SC_SECURITY in a captured Connect Response."""
    for s in scenarios:
        if not s["id"].startswith("sec-full-128"):
            continue
        for e in s["log"]:
            h = e.get("s", "")
            at = h.find("020cac01")
            if at >= 0:
                block = bytes.fromhex(h[at:])
                method, level, random_len, cert_len = struct.unpack_from("<IIII", block, 4)
                assert (method, level, random_len) == (2, 3, 32)
                return block[20 + random_len:20 + random_len + cert_len].hex()
    raise SystemExit("no captured server certificate")


def demand_active(scenarios, scenario_id):
    """(pad2Octets of the PDU, capability sets) of the Demand Active PDU."""
    s = next(s for s in scenarios if s["id"] == scenario_id)
    for e in s["log"]:
        h = e.get("s", "")
        if len(h) > 700 and h[14:16] == "68":
            data = bytes.fromhex(h)
            # TPKT 4, X.224 3, Send Data Indication 6, then a one or two byte length.
            at = 13
            at += 2 if data[at] & 0x80 else 1
            pdu = data[at:]
            source_len = struct.unpack_from("<H", pdu, 10)[0]
            at = 14 + source_len
            count, pad = struct.unpack_from("<HH", pdu, at)
            at += 4
            sets = []
            for _ in range(count):
                kind, length = struct.unpack_from("<HH", pdu, at)
                sets.append((kind, pdu[at + 4:at + length]))
                at += length
            return pad, sets
    raise SystemExit("no Demand Active in " + scenario_id)


PATCHES = {
    # Share capability set: the channel id of the user.
    0x0009: [(0, "{ from: user_channel }")],
    # Bitmap: preferredBitsPerPixel, desktopWidth, desktopHeight.
    0x0002: [(0, "{ from: color_depth, max: 32 }"), (8, "{ from: desktop_width }"),
             (10, "{ from: desktop_height }")],
    # Multifragment update: MaxRequestSize.
    0x001A: [(0, "{ from: tiled_screen_bytes, tile: 64, bytes_per_tile: 16384, "
                 "extra_bytes: 16384, tile_limit: 262142, beyond_value: 1207975936 }")],
}
INFO_RAIL = 0x8000


def capability_yaml(plain, rail):
    lines = []
    plain_types = [k for k, _ in plain]
    for kind, data in rail:
        lines.append(f"    - capability_type: {kind}")
        lines.append(f"      data: \"{data.hex()}\"")
        if kind not in plain_types:
            lines.append(f"      client_info_flags: 0x{INFO_RAIL:04x}")
        if kind in PATCHES:
            lines.append("      patches:")
            for offset, value in PATCHES[kind]:
                lines.append(f"        - {{ offset: {offset}, value: {value} }}")
    return "\n".join(lines)


HEADER = """# Captured from the lab reference xrdp-0.10.1 (Debian 13 package xrdp 0.10.1-3.1+deb13u2).
# See PROVENANCE.md; written by make_fixtures.py. {what}
# The RSA key is the lab reference's own, generated when its image was built. Never deploy it.
descriptor: captured-xrdp-0.10.1-3.1+deb13u2{suffix}
"""

SSL_RULE = """  rules:
    - when: {{ all_of: [ssl] }}
      then: {{ action: select, protocol: ssl }}
  otherwise: {otherwise}
  without_negotiation_request: {without}"""

VARIANTS = {
    "persona.yaml": {
        "suffix": "",
        "what": "security_layer=negotiate with a readable TLS key.",
        "negotiation": SSL_RULE.format(otherwise="{ action: select, protocol: rdp }",
                                       without="{ action: select, protocol: rdp }"),
    },
    "persona-tls.yaml": {
        "suffix": "-tls",
        "what": "security_layer=tls with a readable TLS key.",
        "negotiation": SSL_RULE.format(otherwise="{ action: fail, code: 1 }",
                                       without="{ action: fail, code: 1 }"),
    },
    "persona-tls-nokey.yaml": {
        "suffix": "-tls-nokey",
        "what": "security_layer=tls whose TLS key cannot be read.",
        "negotiation": """  rules: []
  otherwise: { action: fail, code: 3 }
  without_negotiation_request: { action: fail, code: 3 }""",
    },
    "persona-rdp.yaml": {
        "suffix": "-rdp",
        "what": "security_layer=rdp, or negotiate without a readable TLS key.",
        "negotiation": """  rules: []
  otherwise: { action: select, protocol: rdp }
  without_negotiation_request: { action: select, protocol: rdp }""",
    },
}

BODY = """
framing: {{ mode: first_byte, max_length: 32768, silent_once_active: true }}

x224:
  confirm_dst_ref: {{ mode: fixed, value: 0 }}
  confirm_src_ref: 0x1234
  confirm_class_option: 0
  request_scan:
    negotiation_flags: [0, 1, 8]
    max_requested_protocols: 11

negotiation:
  response_flags: 0x01
  failure_flags: 0
{negotiation}
  after_failure: 3
  bare_confirm_on_failure_without_request: true

# xrdp has no CredSSP and no RDSTLS: no rule selects them, so this section and the next are
# never used.
credssp:
  server_version: 6
  reply_version: server
  min_client_version: 2
  accept_raw_ntlm: true
  accept_spnego: true
  error_code_client_versions: []
  encoding: {{ length_form: minimal, error_code: signed }}
  on_unsupported_version: {{ error_code: null }}
  on_unsupported_mechanism: {{ error_code: null }}
  on_rejected_account: {{ error_code: null }}
  on_token_failure: {{ error_code: null }}
  on_binding_failure: {{ error_code: null }}
  on_bad_credentials: {{ error_code: null }}

early_user_authorization:
  accepted_result: 0

mcs:
  result: 0
  called_connect_id: 0
  domain_parameters:
    max_channel_ids: 22
    max_user_ids: 3
    max_token_ids: 0
    num_priorities: 1
    min_throughput: 0
    max_height: 1
    max_mcs_pdu_size: 65528
    protocol_version: 2
  ber_length_form: short_or_long2
  gcc:
    node_id: 31219
    tag: 1
    result: 0
    h221_key: McDn
    connect_pdu_length: 42
    two_octet_user_data_length: true
  block_order: [core, network, security]
  core:
    version: 0x00080004
    echo_requested_protocols: true
    echo_only_if_negotiated: true
    early_capability_flags: null
  security: {{ encryption_method: 0, encryption_level: 0 }}
  network:
    io_channel_id: 1003
    pad_odd_channel_count: true
    max_static_channels: 31
  message_channel: false
  multitransport_flags: null
  user_channel: {{ mode: after_channels }}
  user_channel_without_client_network: 1002
  server_initiator: 1002
  indications_from_user_channel: true
  attach_user_result: 0
  join_unknown_channel_result: 0
  reading:
    ignore_x224_eot: true
    ignore_send_data_length: true
    opaque_erect_domain: true
    option_octets_set_user_id: true
    skip_domain_parameters: true
    max_user_data_len: 16384
  share:
    share_id: 0x000103ea
    pdu_source: 1002
    pad1: 0
    stream_id: 1
    uncompressed_length: {{ mode: total_length }}
  client_data:
    require_h221_key: false
    require_core: false
    check_selected_protocol: false
    lenient_connect_initial: true
    gcc_header_skip: {{ bytes: 23, min_length: 23 }}
    min_length_after_domain: 87
    require_terminated_channel_names: true
    refuse_excess_channels: true
    by_offset:
      core_min_length: 128
      security_min_length: 4
      last_color_depth_wins: true
      monitors: {{ count_limit: 16, min_desktop: 200, max_desktop: 32766, attribute_size: 20 }}
  domain_sequence:
    ordered: true
    refuse_trailing_bytes: true
    exact_joins: true
    confirm_assigned_initiator: true
    exact_join_length: true

# Before the Client Info PDU the reference runs its general receive loop.
before_client_info:
  ignored_exchange_lengths: [72, 264]
  ignore_encrypt_flag: true

client_info:
  required_flags: 0x33
  max_field_bytes: 512
  strings: {{ max_utf8_bytes: 512, check_terminators: true }}
  extended:
    flag: 0x0100
    max_client_address_len: 80
    max_client_dir_len: 512
    fixed_len: 180

client_disconnect_reply: 3

licensing:
  mode: error_alert
  security_flags: 0x0280
  security_flags_hi: 0
  preamble_flags: 3
  error_code: 7
  state_transition: 2
  blob_type: 4

# The login window stays up: the server says nothing more (activation.hold).
endings:
  accepted: {{ error_info: null, disconnect_reason: null }}
  rejected: {{ error_info: null, disconnect_reason: null }}

# The reference had not closed an idle connection after 330 s at any stage (clients.json).
# These bounds are longer; they are the honeypot's, not observed values.
timeouts:
  connection_request_ms: 600000
  tls_handshake_ms: 600000
  credssp_message_ms: 600000
  mcs_message_ms: 600000
  session_total_ms: 900000
  hang_ms: 600000
  shutdown_ms: 2000

limits:
  max_credssp_message_len: 65536
  max_credssp_rounds: 8
  max_mcs_pdus: 64

violations:
  not_tpkt: {{ action: mcs_disconnect, reason: 3 }}
  bad_tpkt_length: {{ action: mcs_disconnect, reason: 3 }}
  bad_connection_request: {{ action: mcs_disconnect, reason: 3 }}
  bad_negotiation_request: {{ action: mcs_disconnect, reason: 3 }}
  unexpected_tpdu: {{ action: mcs_disconnect, reason: 3 }}
  bad_credssp_message: {{ action: close }}
  bad_mcs_connect_initial: {{ action: mcs_disconnect, reason: 3 }}
  selected_protocol_mismatch: {{ action: close }}
  bad_mcs_domain_pdu: {{ action: mcs_disconnect, reason: 3 }}
  unexpected_mcs_pdu: {{ action: mcs_disconnect, reason: 3 }}
  bad_client_info: {{ action: mcs_disconnect, reason: 3 }}
  limit_exceeded: {{ action: mcs_disconnect, reason: 3 }}
  no_common_encryption_method: {{ action: close }}
  bad_security_exchange: {{ action: mcs_disconnect, reason: 3 }}
  bad_encrypted_pdu: {{ action: mcs_disconnect, reason: 3 }}
  bad_activation_pdu: {{ action: mcs_disconnect, reason: 3 }}
  not_tls_handshake: {{ action: mcs_disconnect, reason: 3 }}

standard_security:
  method_preference: [2]
  encryption_level: 3
  announce_without_common_method: true
  client_mac_unsalted: true
  tolerate_unencrypted_client: true
  secure_checksum: false
  low_level_server_header: null
  license_encryption: never
  server_certificate: "{certificate}"
  private_key:
    modulus: "{modulus}"
    private_exponent: "{exponent}"

activation:
  only_when_accepted: false
  share_id: 0x000103ea
  pdu_source: 1002
  source_descriptor: "52445000"
  pad2_octets: {pad}
  source_is_user_channel: true
  compressed_length_is_total: true
  deny_shutdown_requests: true
  font_list_flags: 0x0002
  capture_typed_credentials: true
  session_id: 0
  monitor_layout: {{ client_early_capability_flag: 0x0040, pdu_type2: 0x37, pdu_source: 0 }}
  fast_path_compression_flag: 0x0080
  reading:
    ignore_unknown_channels: true
    several_share_pdus: true
    ignore_bad_pdus: true
    font_list_values: [2, 3]
    any_first_octet_is_fast_path: true
    zero_events_min_len: 8
    assume_fast_path_output: true
    fast_path_min_len_before_activation: 4
    deaf_after_bad_pdu_before_activation: true
    channel_zero_is_io: true
    # The minimum data lengths are those of the packaged source (libxrdp/xrdp_caps.c); the
    # captured probes show that a set below its minimum ends the reading.
    capability_reading:
      minimum_data:
{minimums}
  capability_sets:
{capabilities}
  finalisation:
    - after: control_request_control
      send: {{ pdu: synchronize, message_type: 1, target_user: {{ mode: server_initiator }} }}
    - after: control_request_control
      send: {{ pdu: control, action: 4, grant_id: {{ mode: fixed, value: 0 }}, control_id: {{ mode: server_initiator }} }}
    - after: control_request_control
      send: {{ pdu: control, action: 2, grant_id: {{ mode: fixed, value: 0 }}, control_id: {{ mode: server_initiator }} }}
    - after: font_list
      send: {{ pdu: font_map, number_entries: 0, total_num_entries: 0, map_flags: 3, entry_size: 4 }}
    - after: font_list
      send: {{ pdu: update_synchronize }}
    - after: font_list
      send: {{ pdu: static_channel, channel: drdynvc, flags: 3, data: "500002000000000000000000", once: true }}
  dynamic_channels:
    static_channel: drdynvc
    capability_versions: [2, 3]
    channels:
      - {{ name: "Microsoft::Windows::RDS::Graphics", client_early_capability_flag: 0x0100, min_color_depth: 32 }}
      - {{ name: "Microsoft::Windows::RDS::DisplayControl", data_on_open: "0500000014000000100000000010000000080000" }}
  repeated_client_info: {{ end_after_font_list: 3 }}
  complete_after: font_list
  max_client_pdus: 64
  hold:
    idle_ms: 600000
    max_client_pdus: 100000
    # Escape is Cancel at the login window.
    end_key: {{ scancode: 1, disconnect_reason: 3, inert_with_info_flags: 0x0008, inert_after_enter: true }}
"""

# (capabilitySetType, fewest bytes of data) that libxrdp/xrdp_caps.c of the package reads.
CAPABILITY_MINIMUMS = [(1, 12), (2, 16), (3, 84), (4, 36), (6, 1), (8, 6), (13, 2), (15, 4), (16, 48),
                       (17, 8), (19, 16), (23, 4), (24, 7), (26, 4), (27, 2), (28, 8), (29, 1), (30, 4)]


def write(path, text):
    path.write_text(text)
    print(f"wrote {path.name} ({len(text)} bytes)")


def main(directories):
    if not directories:
        raise SystemExit(__doc__)
    scenarios = load(directories)
    modulus, exponent = keys(directories[0])
    pad, plain = demand_active(scenarios, "caps-tls-1024x768x16")
    _, rail = demand_active(scenarios, "caps-tls-rail")
    values = {"certificate": certificate(scenarios), "modulus": modulus, "exponent": exponent,
              "pad": pad, "capabilities": capability_yaml(plain, rail),
              "minimums": "\n".join(f"        - {{ capability_type: {k}, length: {n} }}"
                                    for k, n in CAPABILITY_MINIMUMS)}
    for name, variant in VARIANTS.items():
        head = HEADER.format(what=variant["what"], suffix=variant["suffix"])
        write(HERE / name, head + BODY.format(negotiation=variant["negotiation"], **values))
    lines = ",\n".join(json.dumps(s, separators=(",", ":")) for s in transcripts(scenarios))
    write(HERE / "transcripts.json", '{"scenarios":[\n' + lines + "\n]}\n")
    write(HERE / "clients.json", json.dumps(clients(scenarios, directories), indent=1) + "\n")


if __name__ == "__main__":
    main(sys.argv[1:])
