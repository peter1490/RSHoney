//! Permissive TLS client (accepts any certificate) and a tap that records raw wire bytes.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::Env;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, ProtocolVersion, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::capture::model::{ChunkEvent, Dir, TlsClientProfile};
use crate::error::LabError;

/// Accepts every server certificate: the lab records what the reference presents, it does not
/// judge it.
#[derive(Debug)]
struct AcceptAny {
    schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// Builds the permissive client configuration for a TLS client profile.
pub fn client_config(profile: &TlsClientProfile) -> Result<Arc<ClientConfig>, LabError> {
    // The ring provider lacks post-quantum key exchange; acceptable for a lab client, and it
    // avoids the C toolchain needed by aws-lc-rs.
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    if !profile.cipher_suites.is_empty() {
        provider.cipher_suites.retain(|cs| {
            let name = format!("{:?}", cs.suite());
            profile.cipher_suites.contains(&name)
        });
        if provider.cipher_suites.is_empty() {
            return Err(LabError::Invalid(
                "TLS profile: none of the cipher suites is supported".into(),
            ));
        }
    }
    let mut versions: Vec<&'static rustls::SupportedProtocolVersion> = Vec::new();
    if profile.versions.is_empty() {
        versions.push(&rustls::version::TLS13);
        versions.push(&rustls::version::TLS12);
    }
    for v in &profile.versions {
        match v.as_str() {
            "1.3" | "TLSv1.3" => versions.push(&rustls::version::TLS13),
            "1.2" | "TLSv1.2" => versions.push(&rustls::version::TLS12),
            other => {
                return Err(LabError::Invalid(format!(
                    "TLS profile: unsupported version {other:?} (rustls supports 1.2 and 1.3)"
                )));
            }
        }
    }
    let schemes = provider
        .signature_verification_algorithms
        .supported_schemes();
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&versions)
        .map_err(|e| LabError::Invalid(format!("TLS profile: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny { schemes }))
        .with_no_client_auth();
    config.alpn_protocols = profile.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    config.enable_sni = !profile.no_sni;
    Ok(Arc::new(config))
}

/// Server name for the handshake: a DNS name sends SNI, an IP address does not.
pub fn server_name(sni: Option<&str>, addr: std::net::IpAddr) -> ServerName<'static> {
    if let Some(name) = sni
        && let Ok(sn) = ServerName::try_from(name.to_owned())
    {
        return sn;
    }
    ServerName::IpAddress(addr.into())
}

/// Human name of a protocol version.
pub fn version_name(v: Option<ProtocolVersion>) -> String {
    match v {
        Some(ProtocolVersion::TLSv1_3) => "TLSv1.3".into(),
        Some(ProtocolVersion::TLSv1_2) => "TLSv1.2".into(),
        Some(other) => format!("{other:?}"),
        None => "unknown".into(),
    }
}

/// Raw bytes seen by a [`TapIo`].
#[derive(Debug, Default)]
pub struct WireLog {
    pub tx: Vec<u8>,
    pub rx: Vec<u8>,
    pub events: Vec<ChunkEvent>,
    /// Bytes beyond this cap (per direction) are not stored, only counted in events.
    pub cap: usize,
}

impl WireLog {
    fn record(&mut self, t_us: u64, dir: Dir, data: &[u8]) {
        let stream = match dir {
            Dir::Tx => &mut self.tx,
            Dir::Rx => &mut self.rx,
        };
        let off = u64::try_from(stream.len()).unwrap_or(u64::MAX);
        let room = self.cap.saturating_sub(stream.len());
        let keep = data.get(..data.len().min(room)).unwrap_or(&[]);
        stream.extend_from_slice(keep);
        self.events.push(ChunkEvent {
            t_us,
            dir,
            off,
            len: u64::try_from(keep.len()).unwrap_or(u64::MAX),
        });
    }
}

/// Wraps a stream and records every byte read and written, with timestamps from `env`.
pub struct TapIo<T> {
    inner: T,
    log: Arc<Mutex<WireLog>>,
    env: Arc<dyn Env>,
    origin: Duration,
}

impl<T> TapIo<T> {
    /// `origin` is the monotonic time of the start of the run.
    pub fn new(inner: T, log: Arc<Mutex<WireLog>>, env: Arc<dyn Env>, origin: Duration) -> Self {
        Self {
            inner,
            log,
            env,
            origin,
        }
    }

    /// The wrapped stream.
    pub fn get_ref(&self) -> &T {
        &self.inner
    }

    fn now_us(&self) -> u64 {
        let d = self.env.monotonic().saturating_sub(self.origin);
        u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for TapIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r {
            let t = this.now_us();
            if let Some(new) = buf.filled().get(before..)
                && !new.is_empty()
            {
                this.log.lock().record(t, Dir::Rx, new);
            }
        }
        r
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TapIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = &r {
            let t = this.now_us();
            if let Some(written) = data.get(..*n)
                && !written.is_empty()
            {
                this.log.lock().record(t, Dir::Tx, written);
            }
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_profiles() {
        assert!(client_config(&TlsClientProfile::default()).is_ok());
        let p = TlsClientProfile {
            versions: vec!["1.2".into()],
            cipher_suites: vec!["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into()],
            alpn: vec!["http/1.1".into()],
            sni: None,
            no_sni: true,
        };
        let c = client_config(&p).unwrap();
        assert!(!c.enable_sni);
        assert_eq!(c.alpn_protocols, vec![b"http/1.1".to_vec()]);
        let bad = TlsClientProfile {
            cipher_suites: vec!["NOPE".into()],
            ..TlsClientProfile::default()
        };
        assert!(client_config(&bad).is_err());
        let bad = TlsClientProfile {
            versions: vec!["1.0".into()],
            ..TlsClientProfile::default()
        };
        assert!(client_config(&bad).is_err());
    }

    #[test]
    fn wire_log_caps() {
        let mut l = WireLog {
            cap: 4,
            ..WireLog::default()
        };
        l.record(1, Dir::Rx, b"abc");
        l.record(2, Dir::Rx, b"def");
        assert_eq!(l.rx, b"abcd");
        assert_eq!(l.events.len(), 2);
        assert_eq!(l.events[1].len, 1);
    }
}
