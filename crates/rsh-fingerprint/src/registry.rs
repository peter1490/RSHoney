//! Registry: "every fingerprint computable from this material".

use serde::{Deserialize, Serialize};

use crate::fingerprint::{Fingerprint, FingerprintKind};
use crate::http2::Http2ClientPreface;
use crate::jarm::JarmAnswer;
use crate::tls::{ClientHello, HelloFlavor, Ja4Transport, ServerHello, TlsLimits};
use crate::trace::TimedPacket;
use crate::{FingerprintError, http, http2, jarm, ssh, tcp, tls, x509};

/// Raw material captured by an engine or a lab rig.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Material {
    /// Bytes from the client starting a TLS connection: a record stream or a bare handshake
    /// message containing the ClientHello.
    TlsClientHello {
        /// The bytes.
        bytes: Vec<u8>,
        /// TLS (TCP or QUIC CRYPTO data) or DTLS.
        #[serde(default)]
        flavor: HelloFlavor,
        /// Transport letter for JA4 (`t`, `q`, `d`).
        #[serde(default)]
        transport: Ja4Transport,
    },
    /// Bytes from the server: a record stream or a bare handshake message with the
    /// ServerHello.
    TlsServerHello {
        /// The bytes.
        bytes: Vec<u8>,
        /// TLS or DTLS.
        #[serde(default)]
        flavor: HelloFlavor,
        /// Transport letter for JA4S.
        #[serde(default)]
        transport: Ja4Transport,
    },
    /// The ten recorded JARM probe answers, in probe order.
    JarmAnswers {
        /// The answers.
        answers: Vec<JarmAnswer>,
    },
    /// A DER certificate.
    Certificate {
        /// DER bytes.
        der: Vec<u8>,
    },
    /// The start of the client-to-server direction of an SSH connection (identification
    /// string then binary packets), or a bare KEXINIT payload/packet.
    SshClient {
        /// The bytes.
        bytes: Vec<u8>,
    },
    /// The start of the server-to-client direction of an SSH connection, or a bare KEXINIT.
    SshServer {
        /// The bytes.
        bytes: Vec<u8>,
    },
    /// An HTTP/1.x request head.
    HttpRequest {
        /// The bytes (anything after the head is ignored).
        bytes: Vec<u8>,
    },
    /// An HTTP/1.x response head.
    HttpResponse {
        /// The bytes (anything after the head is ignored).
        bytes: Vec<u8>,
    },
    /// A favicon response body.
    Favicon {
        /// The bytes.
        bytes: Vec<u8>,
    },
    /// The parsed opening of an HTTP/2 client connection.
    Http2Client {
        /// The parsed frames.
        preface: Http2ClientPreface,
    },
    /// The raw bytes of the client's side of an HTTP/2 connection (after TLS), from the
    /// client magic (or the first frame) to at least the end of the first header block.
    Http2ClientBytes {
        /// The bytes.
        bytes: Vec<u8>,
    },
    /// The raw bytes of the server's side of an HTTP/2 connection (after TLS), from its
    /// first frame to at least the end of its first response.
    Http2ServerBytes {
        /// The bytes.
        bytes: Vec<u8>,
    },
    /// A raw IPv4/IPv6 packet carrying a TCP SYN or SYN-ACK.
    TcpPacket {
        /// The packet, starting at the IP header.
        bytes: Vec<u8>,
    },
    /// The packets of one connection, both directions, in capture order, with capture
    /// times (JA4SSH, JA4L, JA4LS).
    PacketTrace {
        /// The packets.
        packets: Vec<TimedPacket>,
        /// The server's port, when the trace does not start with the handshake.
        #[serde(default)]
        server_port: Option<u16>,
    },
    /// A DHCPv4 message (UDP payload).
    Dhcp {
        /// The bytes.
        bytes: Vec<u8>,
    },
    /// An NTP message (UDP payload) and the capture time of the connection's first packet.
    Ntp {
        /// The bytes.
        payload: Vec<u8>,
        /// Whole seconds since the Unix epoch.
        first_packet_unix_secs: i64,
    },
}

/// One fingerprint method.
pub trait FingerprintComputer: Send + Sync {
    /// The kind it produces.
    fn kind(&self) -> FingerprintKind;
    /// `None` if this method does not apply to the material; `Some(Err)` if it applies but
    /// the material could not be parsed.
    fn compute(&self, material: &Material) -> Option<Result<Fingerprint, FingerprintError>>;
}

type ComputeFn = fn(&Material) -> Option<Result<Fingerprint, FingerprintError>>;

struct FnComputer {
    kind: FingerprintKind,
    f: ComputeFn,
}

impl FingerprintComputer for FnComputer {
    fn kind(&self) -> FingerprintKind {
        self.kind
    }

    fn compute(&self, material: &Material) -> Option<Result<Fingerprint, FingerprintError>> {
        (self.f)(material)
    }
}

fn client_hello(m: &Material) -> Option<(Result<ClientHello, FingerprintError>, Ja4Transport)> {
    match m {
        Material::TlsClientHello {
            bytes,
            flavor,
            transport,
        } => Some((
            ClientHello::parse_with(bytes, *flavor, &TlsLimits::default()),
            *transport,
        )),
        _ => None,
    }
}

fn server_hello(m: &Material) -> Option<(Result<ServerHello, FingerprintError>, Ja4Transport)> {
    match m {
        Material::TlsServerHello {
            bytes,
            flavor,
            transport,
        } => Some((
            ServerHello::parse_with(bytes, *flavor, &TlsLimits::default()),
            *transport,
        )),
        _ => None,
    }
}

fn certificate(m: &Material) -> Option<Result<x509::ParsedCertificate, FingerprintError>> {
    match m {
        Material::Certificate { der } => Some(x509::parse_certificate(der)),
        _ => None,
    }
}

fn kexinit(bytes: &[u8]) -> Result<(ssh::KexInit, Option<String>), FingerprintError> {
    match bytes.first() {
        Some(&ssh::MSG_KEXINIT) => Ok((ssh::KexInit::parse_payload(bytes)?, None)),
        // Printable first byte: identification text (a binary packet starts with a length
        // whose first byte is 0 for any packet below 16 MiB).
        Some(b) if *b >= 0x20 => {
            let s = ssh::parse_stream_start(bytes, &ssh::SshLimits::default())?;
            let k = s
                .kexinit
                .ok_or(FingerprintError::NotFound("KEXINIT after identification"))?;
            Ok((k, Some(s.identification)))
        }
        _ => Ok((
            ssh::KexInit::parse_packet(bytes, &ssh::SshLimits::default())?,
            None,
        )),
    }
}

fn http_head(bytes: &[u8]) -> Result<http::HttpHead, FingerprintError> {
    http::parse_head(bytes, &http::HttpLimits::default())
}

fn builtin() -> Vec<FnComputer> {
    let mut v: Vec<FnComputer> = vec![
        FnComputer {
            kind: FingerprintKind::Ja3,
            f: |m| client_hello(m).map(|(r, _)| r.map(|ch| tls::ja3_fingerprint(&ch))),
        },
        FnComputer {
            kind: FingerprintKind::Ja4,
            f: |m| client_hello(m).map(|(r, t)| r.map(|ch| tls::ja4_fingerprint(&ch, t))),
        },
        FnComputer {
            kind: FingerprintKind::Ja3s,
            f: |m| server_hello(m).map(|(r, _)| r.map(|sh| tls::ja3s_fingerprint(&sh))),
        },
        FnComputer {
            kind: FingerprintKind::Jarm,
            f: |m| match m {
                Material::JarmAnswers { answers } => Some(Ok(jarm::jarm_fingerprint(answers))),
                _ => None,
            },
        },
        FnComputer {
            kind: FingerprintKind::X509Shape,
            f: |m| certificate(m).map(|r| r.map(|c| x509::x509_shape_fingerprint(&c))),
        },
        FnComputer {
            kind: FingerprintKind::Hassh,
            f: |m| match m {
                Material::SshClient { bytes } => {
                    Some(kexinit(bytes).map(|(k, id)| ssh::hassh_fingerprint(&k, id.as_deref())))
                }
                _ => None,
            },
        },
        FnComputer {
            kind: FingerprintKind::HasshServer,
            f: |m| match m {
                Material::SshServer { bytes } => Some(
                    kexinit(bytes).map(|(k, id)| ssh::hassh_server_fingerprint(&k, id.as_deref())),
                ),
                _ => None,
            },
        },
        FnComputer {
            kind: FingerprintKind::HttpClientHeaders,
            f: |m| match m {
                Material::HttpRequest { bytes } => {
                    Some(http_head(bytes).map(|h| http::http_client_fingerprint(&h)))
                }
                _ => None,
            },
        },
        FnComputer {
            kind: FingerprintKind::HttpServerHeaders,
            f: |m| match m {
                Material::HttpResponse { bytes } => {
                    Some(http_head(bytes).map(|h| http::http_server_fingerprint(&h)))
                }
                _ => None,
            },
        },
        FnComputer {
            kind: FingerprintKind::FaviconMmh3,
            f: |m| match m {
                Material::Favicon { bytes } => Some(Ok(http::favicon_fingerprint(bytes))),
                _ => None,
            },
        },
        FnComputer {
            kind: FingerprintKind::Http2Akamai,
            f: |m| match m {
                Material::Http2Client { preface } => Some(Ok(http2::http2_fingerprint(preface))),
                Material::Http2ClientBytes { bytes } => Some(http2::http2_fingerprint_from_bytes(
                    bytes,
                    &http2::Http2Limits::default(),
                )),
                _ => None,
            },
        },
        FnComputer {
            kind: FingerprintKind::Http2Server,
            f: |m| match m {
                Material::Http2ServerBytes { bytes } => Some(http2::http2_server_fingerprint(
                    bytes,
                    &http2::Http2Limits::default(),
                )),
                _ => None,
            },
        },
        FnComputer {
            // Produces TcpSyn or TcpSynAck depending on the packet.
            kind: FingerprintKind::TcpSyn,
            f: |m| match m {
                Material::TcpPacket { bytes } => Some(tcp::tcp_fingerprint(bytes)),
                _ => None,
            },
        },
    ];
    #[cfg(feature = "ja4plus")]
    v.extend([
        FnComputer {
            kind: FingerprintKind::Ja4s,
            f: |m| server_hello(m).map(|(r, t)| r.map(|sh| tls::ja4s_fingerprint(&sh, t))),
        },
        FnComputer {
            kind: FingerprintKind::Ja4x,
            f: |m| certificate(m).map(|r| r.map(|c| x509::ja4x_fingerprint(&c))),
        },
        FnComputer {
            kind: FingerprintKind::Ja4h,
            f: |m| match m {
                Material::HttpRequest { bytes } => Some(http_head(bytes).and_then(|h| {
                    http::ja4h_from_head(&h)
                        .map(|j| http::ja4h_fingerprint(&j))
                        .ok_or(FingerprintError::NotFound("HTTP request line"))
                })),
                _ => None,
            },
        },
        FnComputer {
            // Produces Ja4t or Ja4ts depending on the packet.
            kind: FingerprintKind::Ja4t,
            f: |m| match m {
                Material::TcpPacket { bytes } => Some(tcp::ja4t_fingerprint(bytes)),
                _ => None,
            },
        },
        FnComputer {
            kind: FingerprintKind::Ja4ssh,
            f: |m| match m {
                Material::PacketTrace {
                    packets,
                    server_port,
                } => Some(crate::ja4plus::ja4ssh_fingerprint(packets, *server_port)),
                _ => None,
            },
        },
        FnComputer {
            kind: FingerprintKind::Ja4l,
            f: |m| match m {
                Material::PacketTrace { packets, .. } => {
                    Some(crate::ja4plus::ja4l_fingerprint(packets, true))
                }
                _ => None,
            },
        },
        FnComputer {
            kind: FingerprintKind::Ja4ls,
            f: |m| match m {
                Material::PacketTrace { packets, .. } => {
                    Some(crate::ja4plus::ja4l_fingerprint(packets, false))
                }
                _ => None,
            },
        },
        FnComputer {
            kind: FingerprintKind::Ja4d,
            f: |m| match m {
                Material::Dhcp { bytes } => Some(crate::ja4plus::ja4d_fingerprint(bytes)),
                _ => None,
            },
        },
        FnComputer {
            kind: FingerprintKind::Ja4n,
            f: |m| match m {
                Material::Ntp {
                    payload,
                    first_packet_unix_secs,
                } => Some(crate::ja4plus::ja4n_fingerprint(
                    payload,
                    *first_packet_unix_secs,
                )),
                _ => None,
            },
        },
    ]);
    v.shrink_to_fit();
    v
}

/// A set of fingerprint methods.
pub struct Registry {
    computers: Vec<Box<dyn FingerprintComputer>>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("kinds", &self.kinds())
            .finish()
    }
}

impl Default for Registry {
    /// Every built-in method enabled by the compiled features.
    fn default() -> Self {
        let mut r = Self::empty();
        for c in builtin() {
            r.register(Box::new(c));
        }
        r
    }
}

impl Registry {
    /// A registry with no methods.
    pub fn empty() -> Self {
        Self {
            computers: Vec::new(),
        }
    }

    /// Adds a method.
    pub fn register(&mut self, c: Box<dyn FingerprintComputer>) {
        self.computers.push(c);
    }

    /// Kinds of the registered methods, in registration order.
    pub fn kinds(&self) -> Vec<FingerprintKind> {
        self.computers.iter().map(|c| c.kind()).collect()
    }

    /// Every fingerprint computable from `material`; parse failures are returned alongside
    /// the successes, tagged with the method's kind.
    pub fn compute_all(
        &self,
        material: &Material,
    ) -> Vec<(FingerprintKind, Result<Fingerprint, FingerprintError>)> {
        self.computers
            .iter()
            .filter_map(|c| c.compute(material).map(|r| (c.kind(), r)))
            .collect()
    }

    /// Every fingerprint computable from `material`, failures dropped.
    pub fn fingerprints(&self, material: &Material) -> Vec<Fingerprint> {
        self.compute_all(material)
            .into_iter()
            .filter_map(|(_, r)| r.ok())
            .collect()
    }
}
