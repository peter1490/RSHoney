//! CredSSP (network-level authentication) server side ([MS-CSSP] 3.1.5).
//!
//! The SPNEGO / NTLM tokens are shuttled through [`rsh_base::TokenExchange`] without being
//! parsed. When the exchange accepts a honey account and yields a session key, the public-key
//! binding is checked and answered (legacy or nonce-hash variant by version) and the
//! `TSCredentials` are decrypted to capture the clear-text password.

use std::sync::Arc;

use rsh_base::{
    AuthDecision, CapturedCredential, CapturedSecret, Mechanism, TokenExchange, TokenStep,
};
use sha2::{Digest, Sha256};

use crate::codec::credssp::{
    self, CRED_TYPE_PASSWORD, CRED_TYPE_REMOTE_GUARD, CRED_TYPE_SMARTCARD, TsRequest,
};
use crate::codec::reader::{utf16le_lossy, utf16le_strict};
use crate::engine::{Flow, Session, Stop};
use crate::events::{BindingScheme, CredentialSource, DisconnectReason, RdpEvent, Stage};
use crate::persona::{CredSspFailure, ViolationKind};
use crate::sealing::SessionSecurity;

const CLIENT_TO_SERVER_MAGIC: &[u8] = b"CredSSP Client-To-Server Binding Hash\0";
const SERVER_TO_CLIENT_MAGIC: &[u8] = b"CredSSP Server-To-Client Binding Hash\0";

/// SHA-256 over `magic || nonce || public_key`.
pub fn binding_hash(magic: &[u8], nonce: &[u8], public_key: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(magic);
    h.update(nonce);
    h.update(public_key);
    h.finalize().into()
}

/// The value a client puts (encrypted) in `pubKeyAuth`, and the server's expected answer, for
/// `effective_version`. Exposed for client doubles in tests.
pub fn client_binding(effective_version: u32, nonce: &[u8], public_key: &[u8]) -> Vec<u8> {
    if effective_version >= 5 {
        binding_hash(CLIENT_TO_SERVER_MAGIC, nonce, public_key).to_vec()
    } else {
        public_key.to_vec()
    }
}

/// The server's `pubKeyAuth` plaintext for `effective_version`.
pub fn server_binding(effective_version: u32, nonce: &[u8], public_key: &[u8]) -> Vec<u8> {
    if effective_version >= 5 {
        binding_hash(SERVER_TO_CLIENT_MAGIC, nonce, public_key).to_vec()
    } else {
        let mut v = public_key.to_vec();
        if let Some(first) = v.first_mut() {
            *first = first.wrapping_add(1);
        }
        v
    }
}

/// Identifies the security mechanism from the first bytes of the first token.
pub fn classify_token(token: &[u8]) -> Option<Mechanism> {
    if token.starts_with(b"NTLMSSP\0") {
        Some(Mechanism::Ntlm)
    } else if matches!(token.first(), Some(0x60 | 0xA0 | 0xA1)) {
        Some(Mechanism::Spnego)
    } else {
        None
    }
}

impl Session {
    async fn read_ts_request(&mut self, rounds: &mut u32) -> Flow<(Vec<u8>, TsRequest)> {
        let persona = Arc::clone(&self.persona);
        *rounds = rounds.saturating_add(1);
        if *rounds > persona.limits.max_credssp_rounds {
            return Err(self
                .violation(
                    ViolationKind::LimitExceeded,
                    "too many CredSSP messages",
                    &[],
                )
                .await);
        }
        let t = persona.timeouts.credssp_message_ms;
        let mut head = [0u8; 2];
        self.read_exact(&mut head, t).await?;
        let bad = ViolationKind::BadCredsspMessage;
        if head[0] != 0x30 {
            return Err(self
                .violation(bad, "TSRequest is not a SEQUENCE", &head)
                .await);
        }
        let mut raw = head.to_vec();
        let len = if head[1] & 0x80 == 0 {
            usize::from(head[1])
        } else {
            let n = usize::from(head[1] & 0x7F);
            if n == 0 || n > 4 {
                return Err(self.violation(bad, "unsupported DER length", &head).await);
            }
            let mut len_bytes = vec![0u8; n];
            self.read_exact(&mut len_bytes, t).await?;
            raw.extend_from_slice(&len_bytes);
            len_bytes.iter().fold(0usize, |acc, &b| {
                acc.saturating_mul(256).saturating_add(usize::from(b))
            })
        };
        let max = usize::try_from(persona.limits.max_credssp_message_len).unwrap_or(usize::MAX);
        if len > max {
            let detail = format!("TSRequest of {len} bytes");
            return Err(self
                .violation(ViolationKind::LimitExceeded, detail, &raw)
                .await);
        }
        let start = raw.len();
        raw.resize(start.saturating_add(len), 0);
        if let Some(body) = raw.get_mut(start..) {
            self.read_exact(body, t).await?;
        }
        match credssp::decode_ts_request(&raw) {
            Ok(req) => {
                if !req.unknown_fields.is_empty() {
                    let detail = format!("unknown TSRequest fields {:02x?}", req.unknown_fields);
                    self.anomaly("credssp_unknown_field", detail, &[]);
                }
                Ok((raw, req))
            }
            Err(e) => Err(self.violation(bad, e.to_string(), &raw).await),
        }
    }

    async fn send_ts_request(&mut self, req: &TsRequest) -> Flow<()> {
        let encoding = self.persona.credssp.encoding;
        let der = credssp::encode_ts_request(req, &encoding).map_err(|e| {
            Stop(DisconnectReason::Io {
                error: e.to_string(),
            })
        })?;
        self.write(&der).await
    }

    /// Reports a failure as the persona specifies and returns the stop reason.
    async fn credssp_fail(
        &mut self,
        failure: CredSspFailure,
        client_version: u32,
        reason: DisconnectReason,
    ) -> Stop {
        let persona = Arc::clone(&self.persona);
        let c = &persona.credssp;
        if let Some(code) = failure.error_code
            && c.error_code_client_versions.contains(&client_version)
        {
            let req = TsRequest {
                version: c.advertised_version(client_version),
                error_code: Some(code),
                ..TsRequest::default()
            };
            let _ = self.send_ts_request(&req).await;
        }
        Stop(reason)
    }

    /// Runs CredSSP; returns the accepted principal.
    pub(crate) async fn credssp(&mut self) -> Flow<String> {
        self.stage = Stage::Credssp;
        let persona = Arc::clone(&self.persona);
        let c = &persona.credssp;
        let Some(factory) = self.tokens.clone() else {
            return Err(Stop(DisconnectReason::AuthenticationFailed));
        };
        let mut rounds = 0u32;
        let mut exchange: Option<(Box<dyn TokenExchange>, Mechanism)> = None;
        loop {
            let (raw, req) = self.read_ts_request(&mut rounds).await?;
            let client_version = req.version;
            if self.summary.credssp_client_version.is_none() {
                self.summary.credssp_client_version = Some(client_version);
            }
            if let Some(code) = req.error_code {
                return Err(Stop(DisconnectReason::ClientAborted { code }));
            }
            if client_version < c.min_client_version {
                return Err(self
                    .credssp_fail(
                        c.on_unsupported_version,
                        client_version,
                        DisconnectReason::AuthenticationFailed,
                    )
                    .await);
            }
            let Some(token) = req.nego_tokens.first().cloned() else {
                return Err(self
                    .violation(
                        ViolationKind::BadCredsspMessage,
                        "TSRequest without negoTokens during authentication",
                        &raw,
                    )
                    .await);
            };
            if exchange.is_none() {
                let mechanism = classify_token(&token);
                let allowed = match &mechanism {
                    Some(Mechanism::Ntlm) => c.accept_raw_ntlm,
                    Some(Mechanism::Spnego) => c.accept_spnego,
                    _ => false,
                };
                let Some(mechanism) = mechanism.filter(|_| allowed) else {
                    self.anomaly("credssp_mechanism", "unsupported first token", &token);
                    return Err(self
                        .credssp_fail(
                            c.on_unsupported_mechanism,
                            client_version,
                            DisconnectReason::AuthenticationFailed,
                        )
                        .await);
                };
                self.emit(RdpEvent::CredsspStart {
                    client_version,
                    mechanism: mechanism.clone(),
                    token: token.clone(),
                    raw: raw.clone(),
                });
                let ex = factory.start(mechanism.clone(), crate::SERVICE, &self.conn);
                exchange = Some((ex, mechanism));
            }
            let Some((ex, mechanism)) = exchange.as_mut() else {
                return Err(Stop(DisconnectReason::AuthenticationFailed));
            };
            let mechanism = mechanism.clone();
            match ex.step(&token) {
                TokenStep::Continue(out) => {
                    let reply = TsRequest {
                        version: c.advertised_version(client_version),
                        nego_tokens: vec![out],
                        ..TsRequest::default()
                    };
                    self.send_ts_request(&reply).await?;
                }
                TokenStep::Failed { reason, .. } => {
                    self.anomaly("credssp_token_failure", reason, &token);
                    return Err(self
                        .credssp_fail(
                            c.on_token_failure,
                            client_version,
                            DisconnectReason::AuthenticationFailed,
                        )
                        .await);
                }
                TokenStep::Complete {
                    output,
                    credential,
                    decision,
                    session_key,
                } => {
                    self.emit(RdpEvent::Credential {
                        source: CredentialSource::NlaTokenExchange,
                        credential,
                        decision: Some(decision.clone()),
                    });
                    let AuthDecision::Accept { principal } = decision else {
                        return Err(self
                            .credssp_fail(
                                c.on_rejected_account,
                                client_version,
                                DisconnectReason::AuthenticationFailed,
                            )
                            .await);
                    };
                    return self
                        .credssp_bind_and_collect(
                            &req,
                            &mechanism,
                            session_key,
                            output,
                            principal,
                            &mut rounds,
                        )
                        .await;
                }
            }
        }
    }

    async fn credssp_bind_and_collect(
        &mut self,
        req: &TsRequest,
        mechanism: &Mechanism,
        session_key: Option<Vec<u8>>,
        output: Option<Vec<u8>>,
        principal: String,
        rounds: &mut u32,
    ) -> Flow<String> {
        let persona = Arc::clone(&self.persona);
        let c = &persona.credssp;
        let client_version = req.version;
        let security = session_key
            .as_deref()
            .and_then(|k| self.handler.session_security(mechanism, k));
        let Some(mut security) = security else {
            self.anomaly(
                "credssp_no_session_security",
                "accepted account without usable session key",
                &[],
            );
            return Err(self
                .credssp_fail(
                    c.on_binding_failure,
                    client_version,
                    DisconnectReason::AuthenticationFailed,
                )
                .await);
        };
        let answer = match self.check_binding(req, security.as_mut()) {
            Ok(answer) => answer,
            Err(detail) => {
                self.anomaly("credssp_binding", detail, &[]);
                return Err(self
                    .credssp_fail(
                        c.on_binding_failure,
                        client_version,
                        DisconnectReason::AuthenticationFailed,
                    )
                    .await);
            }
        };
        let reply = TsRequest {
            version: c.advertised_version(client_version),
            nego_tokens: output.into_iter().collect(),
            pub_key_auth: Some(security.wrap(&answer)),
            ..TsRequest::default()
        };
        self.send_ts_request(&reply).await?;

        let (raw, creds) = self.read_ts_request(rounds).await?;
        if let Some(code) = creds.error_code {
            return Err(Stop(DisconnectReason::ClientAborted { code }));
        }
        let Some(auth_info) = creds.auth_info else {
            return Err(self
                .violation(ViolationKind::BadCredsspMessage, "authInfo missing", &raw)
                .await);
        };
        let captured = security
            .unwrap(&auth_info)
            .map_err(|e| e.to_string())
            .and_then(|plain| self.ts_credentials(&plain));
        match captured {
            Ok(credential) => {
                self.summary.authenticated_principal = Some(principal.clone());
                self.emit(RdpEvent::Credential {
                    source: CredentialSource::CredsspTsCredentials,
                    credential,
                    decision: Some(AuthDecision::Accept {
                        principal: principal.clone(),
                    }),
                });
                Ok(principal)
            }
            Err(detail) => {
                self.anomaly("credssp_credentials", detail, &[]);
                Err(self
                    .credssp_fail(
                        c.on_bad_credentials,
                        client_version,
                        DisconnectReason::AuthenticationFailed,
                    )
                    .await)
            }
        }
    }

    /// Verifies the client's `pubKeyAuth` and returns the server's answer (plaintext).
    fn check_binding(
        &mut self,
        req: &TsRequest,
        security: &mut dyn SessionSecurity,
    ) -> Result<Vec<u8>, String> {
        let persona = Arc::clone(&self.persona);
        let effective = persona.credssp.effective_version(req.version);
        let Some(sealed) = req.pub_key_auth.as_deref() else {
            return Err("pubKeyAuth missing with the last token".to_owned());
        };
        let client_value = security.unwrap(sealed).map_err(|e| e.to_string())?;
        let server_key = self.handler.server_public_key(&self.conn);
        if effective >= 5 {
            let Some(nonce) = req.client_nonce.as_deref() else {
                return Err("clientNonce missing".to_owned());
            };
            if nonce.len() != 32 {
                self.anomaly(
                    "credssp_nonce",
                    format!("nonce of {} bytes", nonce.len()),
                    nonce,
                );
            }
            let Some(key) = server_key else {
                return Err("server public key unknown: cannot answer the binding hash".to_owned());
            };
            let verified = client_binding(effective, nonce, &key) == client_value;
            self.emit(RdpEvent::PublicKeyBinding {
                scheme: BindingScheme::NonceHash,
                effective_version: effective,
                verified: Some(verified),
            });
            if !verified {
                return Err("binding hash mismatch (interception or wrong key)".to_owned());
            }
            Ok(server_binding(effective, nonce, &key))
        } else {
            let verified = server_key.as_ref().map(|k| *k == client_value);
            self.emit(RdpEvent::PublicKeyBinding {
                scheme: BindingScheme::LegacyPublicKey,
                effective_version: effective,
                verified,
            });
            if verified == Some(false) {
                return Err("public key mismatch (interception or wrong key)".to_owned());
            }
            if client_value.is_empty() {
                return Err("empty public key".to_owned());
            }
            // Without a known key, answer with the key the client saw.
            let key = server_key.unwrap_or(client_value);
            Ok(server_binding(effective, &[], &key))
        }
    }

    /// Decodes decrypted `TSCredentials` into a captured credential.
    fn ts_credentials(&mut self, plain: &[u8]) -> Result<CapturedCredential, String> {
        let creds = credssp::decode_ts_credentials(plain).map_err(|e| e.to_string())?;
        let text = |b: &[u8]| -> Option<String> {
            let s = utf16le_lossy(b);
            (!s.is_empty()).then_some(s)
        };
        let secret_of = |b: &[u8]| match utf16le_strict(b) {
            Some(password) => CapturedSecret::Plaintext { password },
            None => CapturedSecret::PlaintextBytes {
                password: b.to_vec(),
            },
        };
        match creds.cred_type {
            CRED_TYPE_PASSWORD => {
                let pw = credssp::decode_password_creds(&creds.credentials)
                    .map_err(|e| e.to_string())?;
                Ok(CapturedCredential {
                    mechanism: "credssp".to_owned(),
                    username: text(&pw.user_name),
                    domain: text(&pw.domain_name),
                    workstation: None,
                    secret: secret_of(&pw.password),
                })
            }
            CRED_TYPE_SMARTCARD => {
                let sc = credssp::decode_smartcard_creds(&creds.credentials)
                    .map_err(|e| e.to_string())?;
                Ok(CapturedCredential {
                    mechanism: "credssp-smartcard".to_owned(),
                    username: sc.user_hint.as_deref().and_then(text),
                    domain: sc.domain_hint.as_deref().and_then(text),
                    workstation: None,
                    secret: secret_of(&sc.pin),
                })
            }
            CRED_TYPE_REMOTE_GUARD => {
                let rg = credssp::decode_remote_guard_creds(&creds.credentials)
                    .map_err(|e| e.to_string())?;
                Ok(CapturedCredential {
                    mechanism: "credssp-remote-guard".to_owned(),
                    username: None,
                    domain: None,
                    workstation: None,
                    secret: CapturedSecret::Hash {
                        scheme: format!("remote-guard:{}", utf16le_lossy(&rg.package_name)),
                        value: hex::encode(&rg.cred_buffer),
                    },
                })
            }
            other => {
                self.anomaly("credssp_cred_type", format!("credType {other}"), &[]);
                Ok(CapturedCredential {
                    mechanism: format!("credssp-type-{other}"),
                    username: None,
                    domain: None,
                    workstation: None,
                    secret: CapturedSecret::PlaintextBytes {
                        password: creds.credentials,
                    },
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bindings() {
        let key = [0x30, 0x82, 0x01];
        assert_eq!(client_binding(2, &[], &key), key);
        assert_eq!(server_binding(4, &[], &key), [0x31, 0x82, 0x01]);
        let nonce = [7u8; 32];
        let c = client_binding(6, &nonce, &key);
        let s = server_binding(6, &nonce, &key);
        assert_eq!(c.len(), 32);
        assert_ne!(c, s);
        let mut manual = Sha256::new();
        manual.update(b"CredSSP Client-To-Server Binding Hash\0");
        manual.update(nonce);
        manual.update(key);
        assert_eq!(c, manual.finalize().to_vec());
    }

    #[test]
    fn token_classification() {
        assert_eq!(classify_token(b"NTLMSSP\0\x01"), Some(Mechanism::Ntlm));
        assert_eq!(classify_token(&[0x60, 0x48]), Some(Mechanism::Spnego));
        assert_eq!(classify_token(&[0xa1, 0x20]), Some(Mechanism::Spnego));
        assert_eq!(classify_token(b"\x05\x05"), None);
        assert_eq!(classify_token(b""), None);
    }
}
