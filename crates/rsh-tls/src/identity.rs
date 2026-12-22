//! The server's certificates and keys, selected by SNI and by the negotiated algorithm.

use crate::keys::{KeyKind, PrivateKey};

/// One certificate chain and its private key.
#[derive(Clone, Debug)]
pub struct CertifiedKey {
    /// DER certificates, leaf first, in the order they are sent.
    pub chain: Vec<Vec<u8>>,
    /// Private key of the leaf certificate.
    pub key: PrivateKey,
    /// DER `OCSPResponse` to staple when the client asks and the persona lists
    /// `status_request`.
    pub ocsp_response: Option<Vec<u8>>,
    /// RFC 6962 `SignedCertificateTimestampList` (TLS encoding: a two-byte length, then each
    /// SCT behind its own two-byte length) to send in the `signed_certificate_timestamp`
    /// extension when the client asks and the persona lists it. See
    /// [`crate::cert::sct_list`].
    pub sct_list: Option<Vec<u8>>,
}

impl CertifiedKey {
    /// A chain and its key, without OCSP response or SCT list.
    pub fn new(chain: Vec<Vec<u8>>, key: PrivateKey) -> Self {
        Self {
            chain,
            key,
            ocsp_response: None,
            sct_list: None,
        }
    }

    /// The same key with an OCSP response to staple.
    pub fn with_ocsp_response(mut self, der: Vec<u8>) -> Self {
        self.ocsp_response = Some(der);
        self
    }

    /// The same key with a TLS-encoded `SignedCertificateTimestampList`.
    pub fn with_sct_list(mut self, list: Vec<u8>) -> Self {
        self.sct_list = Some(list);
        self
    }
}

/// Certificates served for a set of host names.
#[derive(Clone, Debug)]
pub struct IdentityEntry {
    /// Host names this entry answers for (exact, or `*.example.com` wildcards). Matching is
    /// ASCII case-insensitive.
    pub names: Vec<String>,
    /// Alternative keys (for example one RSA and one ECDSA); the cipher suite picks one.
    pub keys: Vec<CertifiedKey>,
}

/// Everything the server proves its identity with.
#[derive(Clone, Debug)]
pub struct ServerIdentity {
    /// Identity entries, matched by SNI in order.
    pub entries: Vec<IdentityEntry>,
    /// Index of the entry used without SNI or for an unknown name.
    pub default_entry: usize,
}

impl ServerIdentity {
    /// One chain served for every name.
    pub fn single(chain: Vec<Vec<u8>>, key: PrivateKey) -> Self {
        Self {
            entries: vec![IdentityEntry {
                names: Vec::new(),
                keys: vec![CertifiedKey::new(chain, key)],
            }],
            default_entry: 0,
        }
    }

    /// Several alternative keys (for example RSA and ECDSA) served for every name.
    pub fn multi(keys: Vec<CertifiedKey>) -> Self {
        Self {
            entries: vec![IdentityEntry {
                names: Vec::new(),
                keys,
            }],
            default_entry: 0,
        }
    }

    /// A new session ticket of `len` random bytes, the first `name_len` of which are this
    /// server's ticket key name: one value for all its tickets, derived from the default
    /// entry's first key.
    pub(crate) fn new_ticket(&self, len: u16, name_len: u8, env: &dyn rsh_base::Env) -> Vec<u8> {
        let mut ticket = vec![0u8; usize::from(len)];
        env.fill_random(&mut ticket);
        if name_len > 0
            && let Some(key) = self
                .entries
                .get(self.default_entry)
                .and_then(|e| e.keys.first())
        {
            let name = key.key.derived(b"rsh-tls ticket key name");
            for (to, from) in ticket
                .iter_mut()
                .zip(name.iter().take(usize::from(name_len)))
            {
                *to = *from;
            }
        }
        ticket
    }

    /// Finds the entry for `sni`. Returns the entry and whether the name matched.
    pub(crate) fn select(&self, sni: Option<&str>) -> Option<(&IdentityEntry, bool)> {
        if let Some(name) = sni {
            for e in &self.entries {
                if e.names.iter().any(|n| name_matches(n, name)) {
                    return Some((e, true));
                }
            }
        }
        self.entries.get(self.default_entry).map(|e| (e, false))
    }
}

impl IdentityEntry {
    pub(crate) fn key_of(&self, kind_rsa: bool) -> Option<&CertifiedKey> {
        self.keys.iter().find(|k| k.key.is_rsa() == kind_rsa)
    }

    pub(crate) fn has_kind(&self, kind: KeyKind) -> bool {
        self.keys.iter().any(|k| k.key.kind() == kind)
    }
}

fn name_matches(pattern: &str, name: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        match name.split_once('.') {
            Some((label, rest)) => !label.is_empty() && rest.eq_ignore_ascii_case(suffix),
            None => false,
        }
    } else {
        pattern.eq_ignore_ascii_case(name)
    }
}

#[cfg(test)]
mod tests {
    use super::name_matches;

    #[test]
    fn wildcards_match_one_label() {
        assert!(name_matches("*.example.com", "www.EXAMPLE.com"));
        assert!(!name_matches("*.example.com", "a.b.example.com"));
        assert!(!name_matches("*.example.com", "example.com"));
        assert!(name_matches("host.example.com", "HOST.example.com"));
    }
}
