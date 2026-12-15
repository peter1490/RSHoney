//! TLS: per-session handshake capture and the TLS event with client fingerprints.

use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::ConnInfo;
use rsh_core::event::{ObjectRef, Payload, Tls, TlsClient, TlsDetail, TlsHandshake};
use rsh_fingerprint::{FingerprintKind, Material, Registry};
use rsh_tls::{HandshakeInfo, TlsError, TlsObserver};

/// What a handshake produced.
#[derive(Clone, Debug)]
pub enum Captured {
    /// Completed.
    Completed(Box<HandshakeInfo>),
    /// Failed.
    Failed {
        /// Error text.
        error: String,
        /// The ClientHello handshake message, when one was read.
        client_hello_raw: Option<Vec<u8>>,
        /// Alert sent, as text.
        alert: Option<String>,
    },
}

/// Observer capturing the single handshake of a session.
#[derive(Debug, Default)]
pub struct HandshakeCapture {
    slot: Mutex<Option<Captured>>,
}

impl HandshakeCapture {
    /// A fresh capture.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Takes what was captured.
    pub fn take(&self) -> Option<Captured> {
        self.slot.lock().take()
    }
}

impl TlsObserver for HandshakeCapture {
    fn handshake_completed(&self, _conn: &ConnInfo, info: &HandshakeInfo) {
        *self.slot.lock() = Some(Captured::Completed(Box::new(info.clone())));
    }

    fn handshake_failed(&self, _conn: &ConnInfo, error: &TlsError) {
        *self.slot.lock() = Some(Captured::Failed {
            error: error.to_string(),
            client_hello_raw: error.client_hello_raw.clone(),
            alert: error.alert_sent.map(|(_, d)| format!("{d:?}")),
        });
    }
}

/// Client fingerprints of a ClientHello handshake message: (JA3 string, JA3 hash, JA4).
pub fn client_hello_fingerprints(raw: &[u8]) -> (Option<String>, Option<String>, Option<String>) {
    let fps = Registry::default().fingerprints(&Material::TlsClientHello {
        bytes: raw.to_vec(),
        flavor: Default::default(),
        transport: Default::default(),
    });
    let mut ja3_string = None;
    let mut ja3 = None;
    let mut ja4 = None;
    for f in fps {
        match f.kind {
            FingerprintKind::Ja3 => {
                ja3 = Some(f.value);
                ja3_string = f.raw_string;
            }
            FingerprintKind::Ja4 => ja4 = Some(f.value),
            _ => {}
        }
    }
    (ja3_string, ja3, ja4)
}

/// The TLS event payload for a captured handshake. `client_hello_ref` is the stored
/// ClientHello (artifact digest and size), when the recorder kept it.
pub fn tls_payload(captured: &Captured, client_hello_ref: Option<ObjectRef>) -> Payload {
    let mut tls = Tls::default();
    let mut detail = TlsDetail {
        client_hello: client_hello_ref,
        ..TlsDetail::default()
    };
    let raw = match captured {
        Captured::Completed(info) => {
            let (family, version) = split_version(&info.summary.version);
            tls.version_protocol = Some(family);
            tls.version = Some(version);
            if !info.summary.cipher_suite.is_empty() {
                tls.cipher = Some(info.summary.cipher_suite.clone());
            }
            tls.next_protocol = info.alpn.clone();
            tls.established = Some(true);
            Some(info.client_hello_raw.as_slice())
        }
        Captured::Failed {
            client_hello_raw,
            alert,
            ..
        } => {
            tls.established = Some(false);
            detail.alert_sent = alert.clone();
            client_hello_raw.as_deref()
        }
    };
    if let Some(raw) = raw {
        let (ja3_string, ja3, ja4) = client_hello_fingerprints(raw);
        detail.ja3_string = ja3_string;
        let client = tls.client.get_or_insert_with(TlsClient::default);
        client.ja3 = ja3;
        client.ja4 = ja4;
    }
    if let Captured::Completed(info) = captured
        && let Some(sni) = &info.sni
    {
        tls.client
            .get_or_insert_with(TlsClient::default)
            .server_name = Some(sni.clone());
    }
    Payload::Tls(TlsHandshake {
        tls,
        detail: Some(detail),
    })
}

fn split_version(v: &str) -> (String, String) {
    // rsh-base writes "TLSv1.3"-style versions.
    let lower = v.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("tlsv")
        .or_else(|| lower.strip_prefix("tls "))
        .or_else(|| lower.strip_prefix("tls"))
        .unwrap_or(&lower);
    ("tls".to_owned(), rest.trim().to_owned())
}
