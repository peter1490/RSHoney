//! The `rshoney.*` namespace: what ECS has no field for.
//!
//! [`Rshoney`] holds the common block present on every event (decoy, session, actor, response,
//! attribution, novelty, capture) and one optional section per dataset.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::event::Extra;
use crate::event::credential::CredentialDetail;
use crate::macros::{closed_enum, section};
use crate::vocab::{AttackStage, ExposureClass, Fidelity, ResponseSource, Severity, SourceClass};

section! {
    /// The `rshoney` object: common block plus per-dataset sections.
    pub struct Rshoney {
        /// Decoy that received the traffic.
        decoy: DecoyBlock,
        /// Sensor that owns the decoy address.
        sensor: SensorBlock,
        /// Session.
        session: SessionBlock,
        /// Transaction inside the session.
        transaction: TransactionBlock,
        /// Actor the session is attributed to.
        actor: ActorBlock,
        /// Which component answered and how exactly.
        response: ResponseBlock,
        /// Vulnerability, stage, technique and tool attribution.
        attribution: Attribution,
        /// Novelty score in [0, 1] (docs/06 §5).
        novelty: f64,
        /// References to captured material.
        capture: Capture,
        /// Dataset `rshoney.connection`.
        connection: ConnectionDetail,
        /// Dataset `rshoney.tls`: what ECS `tls` lacks.
        tls: TlsDetail,
        /// Dataset `rshoney.http`: what ECS `http` lacks.
        http: HttpDetail,
        /// Dataset `rshoney.line`.
        line: LineDetail,
        /// Dataset `rshoney.ssh`.
        ssh: SshDetail,
        /// Dataset `rshoney.rdp`.
        rdp: RdpDetail,
        /// Dataset `rshoney.smb`.
        smb: SmbDetail,
        /// Dataset `rshoney.ike`.
        ike: IkeDetail,
        /// Dataset `rshoney.snmp`.
        snmp: SnmpDetail,
        /// Dataset `rshoney.ldap`.
        ldap: LdapDetail,
        /// Dataset `rshoney.db`.
        db: DatabaseDetail,
        /// Dataset `rshoney.credential`.
        credential: CredentialDetail,
        /// Dataset `rshoney.command`.
        command: CommandDetail,
        /// Dataset `rshoney.file`.
        artifact: ArtifactDetail,
        /// Dataset `rshoney.outbound`.
        outbound: OutboundDetail,
        /// Dataset `rshoney.honeytoken`.
        honeytoken: HoneytokenDetail,
        /// Dataset `rshoney.twin`.
        twin: TwinDetail,
        /// Dataset `rshoney.alert`.
        alert: AlertDetail,
        /// Dataset `rshoney.anomaly`.
        anomaly: AnomalyDetail,
        /// Dataset `rshoney.tunnel`.
        tunnel: TunnelDetail,
    }
}

// -------------------------------------------------------------------------------------------
// Common block
// -------------------------------------------------------------------------------------------

section! {
    /// `rshoney.decoy`.
    pub struct DecoyBlock {
        /// Decoy identifier (`dcy_…`).
        id: String,
        /// Persona name (the persona's slug, not its `prs_` identifier).
        persona: String,
        /// Profile as `name@version`.
        profile: String,
        /// Exposure class of the decoy.
        exposure: ExposureClass,
    }
}

section! {
    /// `rshoney.sensor`.
    pub struct SensorBlock {
        /// Sensor identifier (`sns_…`).
        id: String,
    }
}

section! {
    /// `rshoney.session`.
    pub struct SessionBlock {
        /// Session identifier (`ses_…`).
        id: String,
    }
}

section! {
    /// `rshoney.transaction`.
    pub struct TransactionBlock {
        /// Transaction identifier (`txn_…`).
        id: String,
        /// Position of the transaction in its session, from 0.
        sequence: u64,
    }
}

section! {
    /// `rshoney.actor`.
    pub struct ActorBlock {
        /// Actor identifier (`act_…`).
        id: String,
        /// Confidence of the attribution to this actor, in [0, 1].
        confidence: f64,
    }
}

section! {
    /// `rshoney.response`.
    pub struct ResponseBlock {
        /// Component that produced the response.
        source: ResponseSource,
        /// Exactness of the response.
        fidelity: Fidelity,
        /// Profile route (or class rule) that matched.
        route: String,
    }
}

section! {
    /// `rshoney.capture`.
    pub struct Capture {
        /// Packet capture of the session (object-store URI).
        pcap: String,
        /// SHA-256 of the request body.
        request_body_sha256: String,
        /// SHA-256 of the response body.
        response_body_sha256: String,
        /// TLS key log for the capture (object-store URI).
        keylog: String,
    }
}

/// `rshoney.attribution`.
///
/// The scalar fields are tri-state: an absent key means *not evaluated*, `null` means
/// *evaluated, nothing found*, a value is the finding. In Rust: `None`, `Some(None)`,
/// `Some(Some(v))`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Attribution {
    /// Vulnerabilities (CVE identifiers) the request targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vuln: Option<Vec<String>>,
    /// Furthest exploit stage reached by this transaction.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "tri::serialize",
        deserialize_with = "tri::deserialize"
    )]
    #[schemars(with = "Option<AttackStage>")]
    pub stage: Option<Option<AttackStage>>,
    /// MITRE ATT&CK technique identifiers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub technique: Option<Vec<String>>,
    /// Tool identified (scanner, exploit framework…).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "tri::serialize",
        deserialize_with = "tri::deserialize"
    )]
    #[schemars(with = "Option<String>")]
    pub tool: Option<Option<String>>,
    /// Class of the source.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "tri::serialize",
        deserialize_with = "tri::deserialize"
    )]
    #[schemars(with = "Option<SourceClass>")]
    pub source_class: Option<Option<SourceClass>>,
    /// Confidence of the attribution, in [0, 1].
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "tri::serialize",
        deserialize_with = "tri::deserialize"
    )]
    #[schemars(with = "Option<f64>")]
    pub confidence: Option<Option<f64>>,
    /// Keys this version does not know, kept verbatim.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Serde helpers for tri-state (`absent` / `null` / value) fields.
mod tri {
    use super::*;

    pub fn serialize<S: Serializer, T: Serialize>(
        v: &Option<Option<T>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match v {
            Some(Some(x)) => x.serialize(s),
            _ => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
        d: D,
    ) -> Result<Option<Option<T>>, D::Error> {
        Option::<T>::deserialize(d).map(Some)
    }
}

// -------------------------------------------------------------------------------------------
// Shared building blocks
// -------------------------------------------------------------------------------------------

section! {
    /// A reference to bytes kept in the object store.
    pub struct ObjectRef {
        /// SHA-256 of the bytes (the object-store key).
        sha256: String,
        /// Size in bytes.
        size: u64,
        /// Object-store URI, when the object is not addressed by hash alone.
        uri: String,
        /// True when the stored bytes were cut at a size limit.
        truncated: bool,
    }
}

section! {
    /// A header as sent: original casing, original order.
    pub struct HeaderField {
        /// Name, case preserved.
        name: String,
        /// Value (non-UTF-8 bytes replaced; exact bytes are in the capture).
        value: String,
    }
}

// -------------------------------------------------------------------------------------------
// Per-dataset sections
// -------------------------------------------------------------------------------------------

closed_enum! {
    /// Phase of a connection event.
    pub enum ConnectionPhase {
        /// The connection was accepted.
        Open => "open",
        /// The connection ended.
        Close => "close",
    }
}

section! {
    /// `rshoney.connection`.
    pub struct ConnectionDetail {
        /// Open or close.
        phase: ConnectionPhase,
        /// Why the connection closed: `client_fin`, `client_reset`, `idle_timeout`,
        /// `limit_exceeded`, `engine_error`, `kill_switch`…
        close_reason: String,
        /// Whether the connection was upgraded to TLS in band.
        tls_upgraded: bool,
        /// Engine that served it (`rsh-http`, `rsh-proto-ssh`…).
        engine: String,
        /// Farm node that served it.
        farm_node: String,
        /// The client's SYN as the decoy's network stack received it (open phase): raw
        /// headers and parsed options, the raw material of passive TCP fingerprints.
        client_syn: ClientSynDetail,
    }
}

section! {
    /// `rshoney.connection.client_syn`: a client SYN, verbatim and decoded. Every value is as
    /// received (attacker-controlled data). The field names and JSON shapes are those of the
    /// network stack's own `ClientSyn` serialisation, so its serde output deserialises here
    /// unchanged; keys this version does not name are kept in `extra`.
    pub struct ClientSynDetail {
        /// IP and TCP headers verbatim, lower-case hexadecimal (see [`ClientSynDetail::header_bytes`]).
        headers: String,
        /// Sender, `ip:port`.
        peer: String,
        /// Decoy address and port the SYN hit, `ip:port`.
        local: String,
        /// State of the port the SYN hit: `open`, `closed` or `filtered`.
        port_state: String,
        /// IP-level fields.
        ip: SynIpDetail,
        /// TCP window field.
        window: u16,
        /// Sequence number.
        seq: u32,
        /// Acknowledgment number (non-zero in a SYN is a quirk).
        ack: u32,
        /// Flags as letters, `C E U A P R S F` order (`S` for a plain SYN).
        flags: String,
        /// Reserved bits (with NS), as received.
        x2: u8,
        /// Urgent pointer.
        urgent: u16,
        /// TCP options in wire order, lossless.
        options: Vec<SynTcpOption>,
        /// Compact option layout: `M` MSS, `W` window scale, `S` SACK-permitted, `K` SACK,
        /// `T` timestamp, `N` NOP, `E` EOL, `?n` other kind; comma-separated, wire order.
        layout: String,
        /// MSS offered.
        mss: u16,
        /// Window-scale shift offered (not clamped).
        window_scale: u8,
        /// SACK-permitted offered.
        sack_permitted: bool,
        /// Timestamp option: TSval and TSecr.
        timestamp: (u32, u32),
        /// The options area was malformed.
        options_malformed: bool,
        /// Non-zero bytes followed an EOL option.
        data_after_eol: bool,
        /// ECE and CWR both set (ECN setup).
        ecn_setup: bool,
        /// Payload bytes carried by the SYN.
        payload_len: u64,
    }
}

impl ClientSynDetail {
    /// The verbatim IP and TCP headers, decoded from [`headers`](Self::headers). `None` when
    /// absent or not valid hexadecimal.
    pub fn header_bytes(&self) -> Option<Vec<u8>> {
        let hex = self.headers.as_deref()?;
        if !hex.len().is_multiple_of(2) {
            return None;
        }
        hex.as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let hi = char::from(*pair.first()?).to_digit(16)?;
                let lo = char::from(*pair.get(1)?).to_digit(16)?;
                u8::try_from((hi << 4) | lo).ok()
            })
            .collect()
    }

    /// Sets [`headers`](Self::headers) from raw bytes (lower-case hexadecimal).
    pub fn set_header_bytes(&mut self, bytes: &[u8]) {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len().saturating_mul(2));
        for b in bytes {
            s.push(char::from(DIGITS[usize::from(b >> 4)]));
            s.push(char::from(DIGITS[usize::from(b & 0x0f)]));
        }
        self.headers = Some(s);
    }
}

section! {
    /// `rshoney.connection.client_syn.ip`: IP-level fields of a client SYN.
    pub struct SynIpDetail {
        /// IP version (4 or 6).
        version: u8,
        /// TTL (IPv4) or hop limit (IPv6).
        ttl: u8,
        /// TOS (IPv4) or traffic class (IPv6).
        tos: u8,
        /// Don't-fragment bit.
        df: bool,
        /// IP identification (0 for IPv6).
        id: u16,
        /// Total length.
        total_length: u16,
        /// IPv4 options or IPv6 extension headers, verbatim, lower-case hexadecimal.
        options: String,
        /// IPv6 flow label (0 for IPv4).
        flow_label: u32,
    }
}

section! {
    /// One TCP option of a client SYN, as found on the wire.
    pub struct SynTcpOption {
        /// Option kind.
        kind: u8,
        /// Length byte as received (absent for EOL and NOP, which have none).
        len: u8,
        /// Option data, without the kind and length bytes.
        data: Vec<u8>,
    }
}

section! {
    /// `rshoney.tls`: handshake material ECS has no field for.
    pub struct TlsDetail {
        /// The raw client hello, in the object store.
        client_hello: ObjectRef,
        /// JA3 pre-hash string.
        ja3_string: String,
        /// JA4 raw (unhashed) form.
        ja4_r: String,
        /// JA4S fingerprint of the server hello we sent.
        ja4s: String,
        /// Versions the client offered, in order.
        offered_versions: Vec<String>,
        /// ALPN values the client offered, in order.
        offered_alpn: Vec<String>,
        /// Groups the client offered, in order.
        offered_groups: Vec<String>,
        /// Alert we sent, if the handshake failed (`handshake_failure`…).
        alert_sent: String,
        /// Persona certificate served (certificate id in the persona).
        certificate: String,
    }
}

section! {
    /// `rshoney.http`: what ECS `http` lacks.
    pub struct HttpDetail {
        /// Request headers in order, case preserved.
        request_headers: Vec<HeaderField>,
        /// Response headers in order, as served.
        response_headers: Vec<HeaderField>,
        /// Header names in order, joined by `,` (fingerprint input).
        header_order: String,
        /// JA4H fingerprint.
        ja4h: String,
        /// `Host` header as sent.
        host: String,
        /// Request target exactly as sent, before any normalisation.
        raw_target: String,
    }
}

section! {
    /// `rshoney.line`: one command of a line protocol (SMTP, FTP, POP3, IMAP, Telnet…).
    pub struct LineDetail {
        /// Protocol: `smtp`, `ftp`, `pop3`, `imap`, `telnet`…
        protocol: String,
        /// Command verb as sent (case preserved).
        verb: String,
        /// Argument, as sent.
        argument: String,
        /// IMAP tag.
        tag: String,
        /// Whole line as received (non-UTF-8 replaced; exact bytes in the capture).
        raw: String,
        /// Reply code sent (`250`, `530`…).
        reply_code: u16,
        /// Reply text sent (first line).
        reply_text: String,
        /// Protocol state when the command arrived (`greeting`, `authenticated`…).
        state: String,
        /// Command position in the session, from 0.
        sequence: u64,
    }
}

section! {
    /// `rshoney.ssh`.
    pub struct SshDetail {
        /// Client identification string, as sent (without CR LF).
        client_version: String,
        /// Server identification string we sent.
        server_version: String,
        /// HASSH of the client key-exchange proposal.
        hassh: String,
        /// HASSH pre-hash string.
        hassh_string: String,
        /// HASSH of the server proposal we sent.
        hassh_server: String,
        /// The client's key-exchange proposal.
        kex: SshKexInit,
        /// Algorithms negotiated.
        negotiated: SshNegotiated,
        /// Authentication step (secrets go to `rshoney.credential`).
        auth: SshAuth,
        /// Channel open or request.
        channel: SshChannel,
        /// `exec` request.
        exec: SshExec,
    }
}

section! {
    /// `rshoney.ssh.kex`: the client's `SSH_MSG_KEXINIT` name-lists, in order.
    pub struct SshKexInit {
        /// Key-exchange algorithms.
        kex_algorithms: Vec<String>,
        /// Host-key algorithms.
        server_host_key_algorithms: Vec<String>,
        /// Ciphers, client to server.
        encryption_client_to_server: Vec<String>,
        /// Ciphers, server to client.
        encryption_server_to_client: Vec<String>,
        /// MACs, client to server.
        mac_client_to_server: Vec<String>,
        /// MACs, server to client.
        mac_server_to_client: Vec<String>,
        /// Compression, client to server.
        compression_client_to_server: Vec<String>,
        /// Compression, server to client.
        compression_server_to_client: Vec<String>,
        /// `first_kex_packet_follows`.
        first_kex_follows: bool,
        /// The raw message, in the object store.
        raw: ObjectRef,
    }
}

section! {
    /// `rshoney.ssh.negotiated`.
    pub struct SshNegotiated {
        /// Key exchange.
        kex: String,
        /// Host-key algorithm.
        host_key: String,
        /// Cipher, client to server.
        cipher_client_to_server: String,
        /// Cipher, server to client.
        cipher_server_to_client: String,
        /// MAC, client to server.
        mac_client_to_server: String,
        /// MAC, server to client.
        mac_server_to_client: String,
    }
}

section! {
    /// `rshoney.ssh.auth`.
    pub struct SshAuth {
        /// Method: `none`, `password`, `publickey`, `keyboard-interactive`…
        method: String,
        /// User name.
        username: String,
        /// Attempt number in the connection, from 1.
        attempt: u32,
        /// Whether `partial success` was signalled.
        partial_success: bool,
    }
}

section! {
    /// `rshoney.ssh.channel`.
    pub struct SshChannel {
        /// Our channel number.
        id: u32,
        /// Channel type: `session`, `direct-tcpip`, `forwarded-tcpip`…
        channel_type: String,
        /// Request type: `pty-req`, `shell`, `exec`, `subsystem`, `env`…
        request: String,
        /// Terminal type from `pty-req`.
        term: String,
        /// Subsystem name (`sftp`…).
        subsystem: String,
        /// Environment variable name from `env`.
        env_name: String,
        /// Environment variable value from `env`.
        env_value: String,
        /// Forwarding target host (`direct-tcpip`).
        target_host: String,
        /// Forwarding target port (`direct-tcpip`).
        target_port: u16,
    }
}

section! {
    /// `rshoney.ssh.exec`.
    pub struct SshExec {
        /// Command sent in the `exec` request.
        command: String,
    }
}

section! {
    /// `rshoney.rdp`.
    pub struct RdpDetail {
        /// Routing cookie (`Cookie: mstshash=…`), as sent.
        cookie: String,
        /// Protocols requested in the negotiation request (`ssl`, `hybrid`, `hybrid_ex`…).
        requested_protocols: Vec<String>,
        /// Protocol selected in our response.
        selected_protocol: String,
        /// Negotiation failure code we sent, if any.
        failure_code: String,
        /// Client name from the core data block.
        client_name: String,
        /// Client build number.
        client_build: u32,
        /// Client version.
        client_version: String,
        /// Keyboard layout identifier.
        keyboard_layout: u32,
        /// Client digital product identifier.
        client_dig_product_id: String,
        /// Requested desktop width.
        desktop_width: u16,
        /// Requested desktop height.
        desktop_height: u16,
        /// CredSSP / NLA stage reached.
        credssp_stage: String,
    }
}

section! {
    /// `rshoney.smb`.
    pub struct SmbDetail {
        /// Dialects offered by the client, in order.
        dialects_offered: Vec<String>,
        /// Dialect selected.
        dialect: String,
        /// Command (`NEGOTIATE`, `SESSION_SETUP`, `TREE_CONNECT`, `CREATE`, `READ`…).
        command: String,
        /// NT status returned (`STATUS_SUCCESS`, `STATUS_ACCESS_DENIED`…).
        status: String,
        /// Share (`\\host\share` or share name).
        share: String,
        /// Path inside the share.
        path: String,
        /// Named pipe, for IPC$ traffic.
        pipe: String,
        /// File action: `open`, `read`, `write`, `delete`, `rename`, `list`.
        file_action: String,
        /// Client GUID.
        client_guid: String,
        /// Whether the client required signing.
        signing_required: bool,
        /// SMB1 native OS string.
        native_os: String,
        /// SMB1 native LAN manager string.
        native_lanman: String,
    }
}

section! {
    /// `rshoney.ike`.
    pub struct IkeDetail {
        /// IKE major version (1 or 2).
        version: u8,
        /// Exchange type (`main`, `aggressive`, `ike_sa_init`, `ike_auth`…).
        exchange: String,
        /// Initiator SPI, hexadecimal.
        initiator_spi: String,
        /// Responder SPI, hexadecimal.
        responder_spi: String,
        /// Message identifier.
        message_id: u32,
        /// Vendor IDs sent by the initiator, hexadecimal, in order.
        vendor_ids: Vec<String>,
        /// Proposals offered, one transform set per entry, in order.
        proposals: Vec<String>,
        /// Identification type.
        id_type: String,
        /// Identification value.
        id_value: String,
        /// Notify types present.
        notifications: Vec<String>,
        /// Retransmission count observed for this message.
        retransmission: u32,
        /// Whether NAT was detected.
        nat_detected: bool,
    }
}

section! {
    /// `rshoney.snmp` (the community string is a credential: see `rshoney.credential`).
    pub struct SnmpDetail {
        /// `1`, `2c` or `3`.
        version: String,
        /// PDU type: `get`, `getnext`, `getbulk`, `set`, `trap`, `inform`, `report`…
        pdu: String,
        /// Request identifier.
        request_id: i64,
        /// Object identifiers in the variable bindings, in order.
        oids: Vec<String>,
        /// GetBulk non-repeaters.
        non_repeaters: i64,
        /// GetBulk max-repetitions.
        max_repetitions: i64,
        /// Error status returned.
        error_status: String,
        /// Error index returned.
        error_index: i64,
        /// SNMPv3 user name.
        user: String,
        /// SNMPv3 engine identifier, hexadecimal.
        engine_id: String,
        /// SNMPv3 security level.
        security_level: String,
    }
}

section! {
    /// `rshoney.ldap`.
    pub struct LdapDetail {
        /// Operation: `bind`, `search`, `modify`, `add`, `delete`, `modrdn`, `compare`,
        /// `extended`, `unbind`, `abandon`.
        operation: String,
        /// Message identifier.
        message_id: i64,
        /// Base DN of a search, or target DN.
        base_dn: String,
        /// Search scope: `base`, `one`, `sub`.
        scope: String,
        /// Search filter, string form.
        filter: String,
        /// Attributes requested.
        attributes: Vec<String>,
        /// Size limit requested.
        size_limit: i64,
        /// Entries returned.
        entries_returned: u64,
        /// Result code returned.
        result_code: i64,
        /// Diagnostic message returned.
        diagnostic_message: String,
        /// Extended operation OID.
        extended_oid: String,
    }
}

section! {
    /// `rshoney.db`: database protocols (MySQL, PostgreSQL, TDS, Redis…).
    pub struct DatabaseDetail {
        /// `mysql`, `postgresql`, `mssql`, `redis`, `mongodb`…
        system: String,
        /// Client version string or capability summary.
        client_version: String,
        /// Client application name.
        application_name: String,
        /// Database selected.
        database: String,
        /// Protocol command (`COM_QUERY`, `Query`, `SQLBatch`, `GET`…).
        command: String,
        /// Statement text, as sent.
        statement: String,
        /// True when `statement` was cut at a size limit.
        statement_truncated: bool,
        /// Error code returned.
        error_code: String,
        /// Error message returned.
        error_message: String,
        /// Rows returned or affected.
        rows: u64,
    }
}

section! {
    /// `rshoney.command`: a command typed into a shell, CLI or webshell.
    pub struct CommandDetail {
        /// `shell`, `cli`, `webshell`, `sql`, `powershell`…
        interface: String,
        /// Command position in the session, from 0.
        sequence: u64,
        /// Output, in the object store.
        output: ObjectRef,
        /// True when the output was generated without a reference (`synthetic`).
        synthetic: bool,
    }
}

closed_enum! {
    /// How an artifact reached us.
    pub enum ArtifactOrigin {
        /// Uploaded by the attacker.
        Upload => "upload",
        /// Retrieved by the fetch proxy on a twin's behalf.
        Fetch => "fetch",
        /// Written inside a twin or emulated filesystem by a command.
        Dropped => "dropped",
    }
}

section! {
    /// `rshoney.artifact` (dataset `rshoney.file`).
    pub struct ArtifactDetail {
        /// Artifact identifier (`art_…`).
        id: String,
        /// How it reached us.
        origin: ArtifactOrigin,
        /// Every name it was seen under.
        names: Vec<String>,
        /// Source URL, for fetched artifacts.
        source_url: String,
        /// Protocol it came through (`http`, `smb`, `ftp`, `scp`…).
        via: String,
        /// The bytes, in the object store.
        object: ObjectRef,
    }
}

closed_enum! {
    /// What the egress policy did with an outbound attempt.
    pub enum OutboundVerdict {
        /// Let through (controlled callback).
        Allowed => "allowed",
        /// Dropped.
        Denied => "denied",
        /// Answered by the fake internet.
        Sinkholed => "sinkholed",
        /// Retrieved by the fetch proxy.
        Fetched => "fetched",
        /// Success simulated by the fake internet.
        Simulated => "simulated",
        /// Dropped by a rate limit.
        RateLimited => "rate_limited",
    }
}

section! {
    /// `rshoney.outbound`: a twin tried to reach out (ECS `destination` is the target).
    pub struct OutboundDetail {
        /// Verdict of the egress policy.
        verdict: OutboundVerdict,
        /// Policy rule that decided.
        policy_rule: String,
        /// Twin instance.
        twin_id: String,
        /// URL, for HTTP fetches.
        url: String,
        /// Bytes the twin sent.
        bytes_out: u64,
        /// Bytes returned to the twin.
        bytes_in: u64,
    }
}

closed_enum! {
    /// Kind of honeytoken (docs/05 §2.8).
    pub enum HoneytokenKind {
        /// User name and password.
        Credential => "credential",
        /// API key.
        ApiKey => "api_key",
        /// URL.
        Url => "url",
        /// DNS name.
        DnsName => "dns_name",
        /// Document.
        Document => "document",
        /// Secret in a configuration file.
        ConfigSecret => "config_secret",
        /// Session cookie.
        SessionCookie => "session_cookie",
    }
}

closed_enum! {
    /// Honeytoken event type.
    pub enum HoneytokenAction {
        /// Handed to a source.
        Emitted => "emitted",
        /// Used somewhere.
        Tripped => "tripped",
    }
}

section! {
    /// `rshoney.honeytoken`.
    pub struct HoneytokenDetail {
        /// Token identifier (`tok_…`).
        id: String,
        /// Kind of token.
        kind: HoneytokenKind,
        /// Emitted or tripped.
        action: HoneytokenAction,
        /// Keyed hash of the token value (never the value itself).
        value_hash: String,
        /// Decoy where it was planted (`dcy_…`).
        planted_decoy: String,
        /// Session it was handed to (`ses_…`).
        planted_session: String,
        /// Location inside the decoy (`/etc/config`, a response route…).
        planted_in: String,
        /// Where it was used: `decoy` or `production`.
        observed_on: String,
        /// System where it was used (decoy id or production system name).
        observed_system: String,
        /// Source of the trip report (`decoy`, `siem`…).
        trip_source: String,
    }
}

closed_enum! {
    /// Twin instance state.
    pub enum TwinState {
        /// A session qualified and asked for a twin.
        Requested => "requested",
        /// A warm VM was assigned.
        Assigned => "assigned",
        /// The session is attached and relayed.
        Attached => "attached",
        /// The session detached.
        Detached => "detached",
        /// The VM was reverted to its snapshot.
        Reverted => "reverted",
        /// The VM was destroyed.
        Destroyed => "destroyed",
        /// The request could not be served.
        Unavailable => "unavailable",
        /// The VM failed.
        Failed => "failed",
        /// The pool was frozen (containment).
        Frozen => "frozen",
    }
}

section! {
    /// `rshoney.twin`: twin lifecycle.
    pub struct TwinDetail {
        /// Twin instance identifier.
        id: String,
        /// Pool name.
        pool: String,
        /// Image reference.
        image: String,
        /// True for a dressed twin.
        dressed: bool,
        /// New state.
        state: TwinState,
        /// Why the state changed.
        reason: String,
        /// Time spent in the previous state, milliseconds.
        duration_ms: u64,
    }
}

section! {
    /// `rshoney.alert`.
    pub struct AlertDetail {
        /// Alert identifier (`alr_…`).
        id: String,
        /// Severity.
        severity: Severity,
        /// Title.
        title: String,
        /// Deduplication key.
        dedup_key: String,
        /// Case the alert belongs to (`cas_…`).
        case_id: String,
        /// Sessions behind the alert (`ses_…`).
        sessions: Vec<String>,
        /// Actors behind the alert (`act_…`).
        actors: Vec<String>,
        /// Why it was raised, one line per reason.
        reasons: Vec<String>,
    }
}

section! {
    /// `rshoney.anomaly`: a protocol anomaly reported by an engine.
    pub struct AnomalyDetail {
        /// Protocol.
        protocol: String,
        /// Stable anomaly code (`header_line_too_long`, `bad_length_field`…).
        code: String,
        /// Human-readable detail.
        detail: String,
        /// Byte offset in the stream where it was detected.
        offset: u64,
    }
}

closed_enum! {
    /// What happened on a sensor tunnel or a decoy address (dataset `rshoney.tunnel`).
    pub enum TunnelAction {
        /// A sensor key was authorised on the hub.
        SensorAuthorised => "sensor_authorised",
        /// A sensor could not be authorised (bad key, revoked key, too many sensors).
        SensorRefused => "sensor_refused",
        /// A sensor completed a handshake.
        SensorUp => "sensor_up",
        /// A sensor sent nothing within the hub's liveness timeout.
        SensorDown => "sensor_down",
        /// A sensor's outer address changed.
        SensorRoamed => "sensor_roamed",
        /// A sensor was cut (removed or retired in the desired state, or its key changed).
        SensorRevoked => "sensor_revoked",
        /// A sensor's heartbeat.
        Heartbeat => "heartbeat",
        /// Two sensors claim one decoy address.
        AddressConflict => "address_conflict",
        /// A sensor delivered packets for an address it does not carry.
        AddressNotOwned => "address_not_owned",
        /// A decoy address's network stack started.
        HostStarted => "host_started",
        /// A decoy address's network stack stopped.
        HostStopped => "host_stopped",
        /// The tunnel hub was restarted in place (its sensor set rebuilt); every sensor has to
        /// handshake again. `reason` says why.
        HubRestarted => "hub_restarted",
    }
}

impl TunnelAction {
    /// ECS `event.type` for this action.
    pub fn event_types(self) -> Vec<crate::event::EventType> {
        use crate::event::EventType as T;
        match self {
            TunnelAction::SensorAuthorised => vec![T::Allowed],
            TunnelAction::SensorRefused => vec![T::Denied],
            TunnelAction::SensorUp | TunnelAction::HostStarted => vec![T::Start],
            TunnelAction::SensorDown | TunnelAction::HostStopped => vec![T::End],
            TunnelAction::SensorRoamed => vec![T::Change],
            TunnelAction::SensorRevoked => vec![T::End, T::Denied],
            TunnelAction::Heartbeat => vec![T::Info],
            TunnelAction::AddressConflict | TunnelAction::AddressNotOwned => vec![T::Error],
            TunnelAction::HubRestarted => vec![T::End, T::Start],
        }
    }

    /// ECS `event.action` spelling (kebab case: `sensor-up`).
    pub fn ecs_action(self) -> String {
        self.as_str().replace('_', "-")
    }
}

section! {
    /// `rshoney.tunnel.heartbeat`: what a sensor reported in a heartbeat. Sensor-reported
    /// values are data, never instructions.
    pub struct SensorHeartbeat {
        /// Heartbeat format version.
        version: u8,
        /// Sequence number of the heartbeat.
        sequence: u64,
        /// Sensor wall clock, milliseconds since the Unix epoch.
        clock_unix_ms: u64,
        /// Sensor process uptime, milliseconds.
        uptime_ms: u64,
        /// State of the tunnel the heartbeat travelled in, as the sensor names it.
        tunnel_state: String,
        /// IP packets captured.
        captured: u64,
        /// Packets forwarded into tunnels.
        forwarded: u64,
        /// Replies injected.
        injected: u64,
        /// Drops by reason (non-zero counters only).
        drops: std::collections::BTreeMap<String, u64>,
        /// Packets waiting in pending queues.
        queue_depth: u64,
    }
}

section! {
    /// `rshoney.tunnel`: a sensor tunnel or decoy address event. The sensor's identifier is in
    /// `rshoney.sensor.id`; the decoy address concerned, if any, in `address`.
    pub struct TunnelDetail {
        /// What happened.
        action: TunnelAction,
        /// Where the sensor's authorisation came from: `desired_state` or `config`.
        origin: String,
        /// Why (refusal, revocation or stop reason).
        reason: String,
        /// The sensor's outer address, `ip:port`.
        endpoint: String,
        /// The sensor's previous outer address, `ip:port` (`sensor_roamed`).
        previous_endpoint: String,
        /// Number of decoy addresses the sensor carries.
        addresses: u64,
        /// The decoy address concerned.
        address: std::net::IpAddr,
        /// Sensors claiming the address (`address_conflict`).
        sensors: Vec<String>,
        /// Network-stack persona of a started decoy address.
        persona: String,
        /// Open TCP ports of a started decoy address.
        tcp_ports: Vec<u16>,
        /// Open UDP ports of a started decoy address.
        udp_ports: Vec<u16>,
        /// Heartbeat content (`heartbeat`).
        heartbeat: SensorHeartbeat,
        /// Farm node that observed the event.
        farm_node: String,
    }
}
