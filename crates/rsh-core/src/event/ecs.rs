//! Elastic Common Schema sections used by RSHoney events.
//!
//! Only the ECS fields RSHoney fills are typed; anything else present in a document is kept in
//! each section's `extra` map. Field names follow ECS exactly.

use std::net::IpAddr;

use crate::macros::{open_enum, section};
use crate::timestamp::Timestamp;

open_enum! {
    /// ECS `event.kind`.
    pub enum EventKind {
        /// An alert (`rshoney.alert`, honeytoken trips).
        Alert => "alert",
        /// Asset information.
        Asset => "asset",
        /// Enrichment information.
        Enrichment => "enrichment",
        /// An ordinary event.
        Event => "event",
        /// A metric.
        Metric => "metric",
        /// A state snapshot.
        State => "state",
        /// An error in the pipeline itself.
        PipelineError => "pipeline_error",
        /// A detection signal.
        Signal => "signal",
    }
}

open_enum! {
    /// ECS `event.category`.
    pub enum EventCategory {
        /// API activity.
        Api => "api",
        /// Authentication.
        Authentication => "authentication",
        /// Configuration.
        Configuration => "configuration",
        /// Database.
        Database => "database",
        /// Driver.
        Driver => "driver",
        /// E-mail.
        Email => "email",
        /// File.
        File => "file",
        /// Host.
        Host => "host",
        /// Identity and access management.
        Iam => "iam",
        /// Intrusion detection.
        IntrusionDetection => "intrusion_detection",
        /// Library.
        Library => "library",
        /// Malware.
        Malware => "malware",
        /// Network.
        Network => "network",
        /// Package.
        Package => "package",
        /// Process.
        Process => "process",
        /// Registry.
        Registry => "registry",
        /// Session.
        Session => "session",
        /// Threat.
        Threat => "threat",
        /// Vulnerability.
        Vulnerability => "vulnerability",
        /// Web.
        Web => "web",
    }
}

open_enum! {
    /// ECS `event.type`.
    pub enum EventType {
        /// Access.
        Access => "access",
        /// Administrative action.
        Admin => "admin",
        /// Allowed.
        Allowed => "allowed",
        /// Change.
        Change => "change",
        /// Connection.
        Connection => "connection",
        /// Creation.
        Creation => "creation",
        /// Deletion.
        Deletion => "deletion",
        /// Denied.
        Denied => "denied",
        /// End.
        End => "end",
        /// Error.
        Error => "error",
        /// Group.
        Group => "group",
        /// Indicator.
        Indicator => "indicator",
        /// Information.
        Info => "info",
        /// Installation.
        Installation => "installation",
        /// Protocol.
        Protocol => "protocol",
        /// Start.
        Start => "start",
        /// User.
        User => "user",
    }
}

open_enum! {
    /// ECS `event.outcome`.
    pub enum EventOutcome {
        /// Failure.
        Failure => "failure",
        /// Success.
        Success => "success",
        /// Unknown.
        Unknown => "unknown",
    }
}

section! {
    /// ECS `as`: autonomous system.
    pub struct AutonomousSystem {
        /// Autonomous system number.
        number: u32,
        /// Organisation that holds the number.
        organization: Organization,
    }
}

section! {
    /// ECS `as.organization`.
    pub struct Organization {
        /// Organisation name.
        name: String,
    }
}

section! {
    /// ECS `geo`.
    pub struct Geo {
        /// ISO 3166-1 alpha-2 country code.
        country_iso_code: String,
        /// Country name.
        country_name: String,
        /// ISO 3166-2 region code.
        region_iso_code: String,
        /// City name.
        city_name: String,
        /// Continent code.
        continent_code: String,
        /// Latitude and longitude.
        location: GeoPoint,
    }
}

section! {
    /// ECS `geo.location`.
    pub struct GeoPoint {
        /// Latitude.
        lat: f64,
        /// Longitude.
        lon: f64,
    }
}

section! {
    /// ECS `source` and `destination`.
    pub struct Endpoint {
        /// IP address.
        ip: IpAddr,
        /// Port.
        port: u16,
        /// Raw address as observed (IP, domain or socket path).
        address: String,
        /// Domain name.
        domain: String,
        /// Bytes sent by this endpoint.
        bytes: u64,
        /// Packets sent by this endpoint.
        packets: u64,
        /// Autonomous system (enrichment).
        #[serde(rename = "as")]
        autonomous_system: AutonomousSystem,
        /// Geography (enrichment).
        geo: Geo,
    }
}

section! {
    /// ECS `network`.
    pub struct Network {
        /// Transport: `tcp`, `udp`, `icmp`…
        transport: String,
        /// Application protocol, lower case: `http`, `ssh`, `smb`…
        protocol: String,
        /// `ipv4` or `ipv6`.
        #[serde(rename = "type")]
        network_type: String,
        /// Direction relative to the decoy: `inbound`, `outbound`…
        direction: String,
        /// Total bytes in both directions.
        bytes: u64,
        /// Total packets in both directions.
        packets: u64,
        /// Community ID flow hash.
        community_id: String,
        /// IANA protocol number.
        iana_number: String,
    }
}

section! {
    /// ECS `related`: values to pivot on.
    pub struct Related {
        /// Every IP address in the event.
        ip: Vec<String>,
        /// Every user name in the event.
        user: Vec<String>,
        /// Every hash in the event.
        hash: Vec<String>,
        /// Every host name in the event.
        hosts: Vec<String>,
    }
}

section! {
    /// ECS `hash`.
    pub struct Hashes {
        /// MD5, hexadecimal.
        md5: String,
        /// SHA-1, hexadecimal.
        sha1: String,
        /// SHA-256, hexadecimal.
        sha256: String,
        /// SHA-512, hexadecimal.
        sha512: String,
        /// ssdeep fuzzy hash.
        ssdeep: String,
        /// TLSH fuzzy hash.
        tlsh: String,
    }
}

section! {
    /// ECS `tls`.
    pub struct Tls {
        /// Numeric part of the version, for example `1.2`.
        version: String,
        /// Protocol family: `tls` or `ssl`.
        version_protocol: String,
        /// Negotiated cipher suite (IANA name).
        cipher: String,
        /// Negotiated elliptic curve or group.
        curve: String,
        /// Whether the handshake completed.
        established: bool,
        /// Whether the session was resumed.
        resumed: bool,
        /// Negotiated ALPN protocol.
        next_protocol: String,
        /// Client side.
        client: TlsClient,
        /// Server side.
        server: TlsServer,
    }
}

section! {
    /// ECS `tls.client`.
    pub struct TlsClient {
        /// JA3 hash of the client hello.
        ja3: String,
        /// JA4 fingerprint of the client hello.
        ja4: String,
        /// Server name indication.
        server_name: String,
        /// Cipher suites offered, in order.
        supported_ciphers: Vec<String>,
        /// Hashes of the client certificate, if one was presented.
        hash: Hashes,
    }
}

section! {
    /// ECS `tls.server`.
    pub struct TlsServer {
        /// JA3S hash of the server hello.
        ja3s: String,
        /// Hashes of the certificate served.
        hash: Hashes,
        /// Certificate subject.
        subject: String,
        /// Certificate issuer.
        issuer: String,
        /// Certificate validity start.
        not_before: Timestamp,
        /// Certificate validity end.
        not_after: Timestamp,
    }
}

section! {
    /// ECS `http`.
    pub struct Http {
        /// HTTP version, for example `1.1`.
        version: String,
        /// Request.
        request: HttpRequest,
        /// Response.
        response: HttpResponse,
    }
}

section! {
    /// ECS `http.request`.
    pub struct HttpRequest {
        /// Method, as sent (case preserved).
        method: String,
        /// Request identifier.
        id: String,
        /// `Referer` header.
        referrer: String,
        /// MIME type of the body, as sniffed.
        mime_type: String,
        /// Total size in bytes.
        bytes: u64,
        /// Body.
        body: HttpBody,
    }
}

section! {
    /// ECS `http.response`.
    pub struct HttpResponse {
        /// Status code.
        status_code: u16,
        /// MIME type of the body.
        mime_type: String,
        /// Total size in bytes.
        bytes: u64,
        /// Body.
        body: HttpBody,
    }
}

section! {
    /// ECS `http.*.body`.
    pub struct HttpBody {
        /// Body size in bytes.
        bytes: u64,
    }
}

section! {
    /// ECS `url`.
    pub struct Url {
        /// The URL as sent (request target).
        original: String,
        /// Reconstructed absolute URL.
        full: String,
        /// Scheme, without `://`.
        scheme: String,
        /// Host part.
        domain: String,
        /// Port.
        port: u16,
        /// Path.
        path: String,
        /// Query string, without `?`.
        query: String,
        /// Fragment, without `#`.
        fragment: String,
        /// File extension of the path.
        extension: String,
    }
}

section! {
    /// ECS `user_agent`.
    pub struct UserAgent {
        /// The header value as sent.
        original: String,
        /// Parsed name.
        name: String,
        /// Parsed version.
        version: String,
    }
}

section! {
    /// ECS `user`.
    pub struct User {
        /// User name as presented.
        name: String,
        /// Domain, realm or database.
        domain: String,
        /// Identifier.
        id: String,
        /// Full name.
        full_name: String,
        /// E-mail address.
        email: String,
    }
}

section! {
    /// ECS `dns`.
    pub struct Dns {
        /// Transaction identifier.
        id: String,
        /// Operation code (`QUERY`…).
        op_code: String,
        /// `query` or `answer`.
        #[serde(rename = "type")]
        dns_type: String,
        /// Header flags set (`RD`, `AA`…).
        header_flags: Vec<String>,
        /// Response code (`NOERROR`, `NXDOMAIN`…).
        response_code: String,
        /// The question.
        question: DnsQuestion,
        /// Answers served.
        answers: Vec<DnsAnswer>,
        /// IP addresses in the answers.
        resolved_ip: Vec<IpAddr>,
    }
}

section! {
    /// ECS `dns.question`.
    pub struct DnsQuestion {
        /// Name queried, as sent.
        name: String,
        /// Record type (`A`, `TXT`…).
        #[serde(rename = "type")]
        record_type: String,
        /// Class (`IN`…).
        class: String,
        /// Registered domain of the name.
        registered_domain: String,
        /// Subdomain part.
        subdomain: String,
        /// Top-level domain.
        top_level_domain: String,
    }
}

section! {
    /// ECS `dns.answers[]`.
    pub struct DnsAnswer {
        /// Owner name.
        name: String,
        /// Record type.
        #[serde(rename = "type")]
        record_type: String,
        /// Class.
        class: String,
        /// Time to live, seconds.
        ttl: u32,
        /// Record data, presentation format.
        data: String,
    }
}

section! {
    /// ECS `process`: a command run (emulated, or real on a twin).
    pub struct Process {
        /// Full command line as typed or sent.
        command_line: String,
        /// Arguments, split.
        args: Vec<String>,
        /// Program name.
        name: String,
        /// Absolute path of the program.
        executable: String,
        /// Working directory.
        working_directory: String,
        /// Exit code.
        exit_code: i64,
        /// Process identifier (twins only).
        pid: u32,
    }
}

section! {
    /// ECS `file`.
    pub struct File {
        /// File name (last path component).
        name: String,
        /// Full path, as the attacker named it.
        path: String,
        /// Directory.
        directory: String,
        /// Extension.
        extension: String,
        /// Size in bytes.
        size: u64,
        /// MIME type, as sniffed.
        mime_type: String,
        /// Hashes.
        hash: Hashes,
    }
}

section! {
    /// ECS `email` (message submitted over SMTP).
    pub struct Email {
        /// Envelope and header senders.
        from: EmailAddresses,
        /// Recipients.
        to: EmailAddresses,
        /// Subject.
        subject: String,
        /// `Message-ID`.
        message_id: String,
        /// `X-Mailer` or `User-Agent`.
        x_mailer: String,
        /// Content type.
        content_type: String,
    }
}

section! {
    /// ECS `email.from` / `email.to`.
    pub struct EmailAddresses {
        /// Addresses.
        address: Vec<String>,
    }
}

section! {
    /// ECS `rule`: the rule behind an alert.
    pub struct Rule {
        /// Rule identifier.
        id: String,
        /// Rule name.
        name: String,
        /// Rule version.
        version: String,
        /// Rule set.
        ruleset: String,
        /// Description.
        description: String,
    }
}
