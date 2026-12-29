//! The SSH client that logs in to a twin.
//!
//! The guest sees a client connection from its gateway, so the client is made to look like an
//! ordinary one: the identification line and the algorithm lists of a captured OpenSSH
//! client (or those the descriptor gives), no agent, no forwarding, no environment but what
//! the intruder's own client sent.

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;

use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey, PublicKeyOrCertificate};
use russh::{Channel, Preferred, SshId, cipher, compression, kex, mac};
use serde::Deserialize;
use tokio::net::TcpStream;

/// The client's first words and offers, as a document: the descriptor's `twin_shell.client`,
/// and the captured default.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClientProfile {
    /// Identification line, without its end (`SSH-2.0-…`).
    pub identification: String,
    /// Key exchange names, extensions included, most preferred first.
    pub kex: Vec<String>,
    /// Host key algorithm names, certificate ones included.
    pub host_key: Vec<String>,
    /// Ciphers.
    pub cipher: Vec<String>,
    /// MACs.
    pub mac: Vec<String>,
    /// Compression.
    pub compression: Vec<String>,
}

/// The captured client (see `tests/fixtures/twin/PROVENANCE.md`).
const CAPTURED: &str = include_str!("openssh-client.json");

/// Longest identification line (RFC 4253 §4.2, less its end).
const MAX_IDENTIFICATION: usize = 253;
/// Most names of one list.
const MAX_NAMES: usize = 64;

impl ClientProfile {
    /// The captured OpenSSH client.
    pub fn captured() -> Result<Self, String> {
        serde_json::from_str(CAPTURED).map_err(|e| format!("captured ssh client profile: {e}"))
    }
}

/// How the twin is to be spoken to.
#[derive(Clone, Debug)]
pub(super) struct Profile {
    config: Arc<client::Config>,
    /// Names of the profile russh cannot speak, which are therefore not offered.
    pub not_offered: Vec<String>,
}

/// The names of `list` that `parse` knows, the others noted.
fn known<T>(
    list: &[String],
    parse: impl Fn(&str) -> Option<T>,
    unknown: &mut Vec<String>,
) -> Result<Vec<T>, String> {
    if list.len() > MAX_NAMES {
        return Err(format!("more than {MAX_NAMES} algorithm names in one list"));
    }
    let mut out = Vec::with_capacity(list.len());
    for name in list {
        match parse(name) {
            Some(v) => out.push(v),
            None => unknown.push(name.clone()),
        }
    }
    Ok(out)
}

/// The extension names russh takes as key exchange ones.
fn kex_name(name: &str) -> Option<kex::Name> {
    [
        kex::EXTENSION_SUPPORT_AS_CLIENT,
        kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    ]
    .into_iter()
    .find(|k| k.as_ref() == name)
    .or_else(|| kex::Name::try_from(name).ok())
}

impl Profile {
    pub fn new(doc: &ClientProfile) -> Result<Self, String> {
        let id = &doc.identification;
        if !id.starts_with("SSH-2.0-")
            || id.len() > MAX_IDENTIFICATION
            || id.bytes().any(|b| !(0x20..0x7f).contains(&b))
        {
            return Err(format!("identification {id:?} is not an SSH-2.0 line"));
        }
        let mut not_offered = Vec::new();
        let kex = known(&doc.kex, kex_name, &mut not_offered)?;
        let certificate = "-cert-v01@openssh.com";
        let (certificates, plain): (Vec<String>, Vec<String>) = doc
            .host_key
            .iter()
            .cloned()
            .partition(|n| n.ends_with(certificate));
        let key = known(&plain, |n| Algorithm::new(n).ok(), &mut not_offered)?;
        let host_key_certificates = known(
            &certificates,
            |n| Algorithm::new_certificate(n).ok(),
            &mut not_offered,
        )?;
        let cipher = known(
            &doc.cipher,
            |n| cipher::Name::try_from(n).ok(),
            &mut not_offered,
        )?;
        let mac = known(&doc.mac, |n| mac::Name::try_from(n).ok(), &mut not_offered)?;
        let compression = known(
            &doc.compression,
            |n| compression::Name::try_from(n).ok(),
            &mut not_offered,
        )?;
        for (what, empty) in [
            ("key exchange", kex.is_empty()),
            ("host key", key.is_empty()),
            ("cipher", cipher.is_empty()),
            ("MAC", mac.is_empty()),
            ("compression", compression.is_empty()),
        ] {
            if empty {
                return Err(format!("no {what} algorithm of the profile can be offered"));
            }
        }
        let config = client::Config {
            client_id: SshId::Standard(Cow::Owned(id.clone())),
            preferred: Preferred {
                kex: Cow::Owned(kex),
                key: Cow::Owned(key),
                host_key_certificates: Cow::Owned(host_key_certificates),
                cipher: Cow::Owned(cipher),
                mac: Cow::Owned(mac),
                compression: Cow::Owned(compression),
            },
            // A slow reader holds the machine back after this many messages of a channel.
            channel_buffer_size: 32,
            nodelay: true,
            ..client::Config::default()
        };
        Ok(Self {
            config: Arc::new(config),
            not_offered,
        })
    }
}

/// A public host key from an `ssh-hostkey` document: a public key line, or the private key.
pub(super) fn host_public_key(text: &str) -> Result<PublicKey, String> {
    if text.contains("PRIVATE KEY") {
        PrivateKey::from_openssh(text)
            .map(|k| k.public_key().clone())
            .map_err(|e| e.to_string())
    } else {
        PublicKey::from_openssh(text.trim()).map_err(|e| e.to_string())
    }
}

struct Client {
    expected: Arc<Vec<PublicKey>>,
    /// The fingerprint of what the twin presented.
    seen: Arc<OnceLock<String>>,
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        presented: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let data = match presented {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.key_data(),
            PublicKeyOrCertificate::Certificate(certificate) => certificate.public_key(),
        };
        let fingerprint = PublicKey::from(data.clone()).fingerprint(HashAlg::Sha256);
        let _ = self.seen.set(fingerprint.to_string());
        Ok(self.expected.is_empty() || self.expected.iter().any(|k| k.key_data() == data))
    }
}

/// Why a login to a twin failed. Never holds what was sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum LoginError {
    TimedOut,
    /// The key the twin presented is not one of the descriptor's.
    HostKey(String),
    /// The twin refused the account and password.
    Refused,
    /// The connection failed or did not speak SSH.
    Protocol(String),
}

impl std::fmt::Display for LoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoginError::TimedOut => f.write_str("the twin did not finish the login in time"),
            LoginError::HostKey(k) => write!(f, "the twin's host key {k} is not an expected one"),
            LoginError::Refused => f.write_str("the twin refused the login"),
            LoginError::Protocol(e) => write!(f, "ssh with the twin failed: {e}"),
        }
    }
}

/// A logged-in connection to a twin. Its channels are those of one client of the decoy.
pub(super) struct Link {
    handle: client::Handle<Client>,
    /// Fingerprint of the twin's host key.
    pub host_key: String,
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Link")
            .field("host_key", &self.host_key)
            .finish_non_exhaustive()
    }
}

/// Keyboard-interactive rounds answered before giving up.
const MAX_ROUNDS: usize = 4;

impl Link {
    /// Speaks SSH over `stream` and logs in as `user` with `password`, within `within`.
    pub async fn open(
        profile: &Profile,
        stream: TcpStream,
        expected: Arc<Vec<PublicKey>>,
        user: &str,
        password: &str,
        within: Duration,
    ) -> Result<Self, LoginError> {
        let seen = Arc::new(OnceLock::new());
        let handler = Client {
            expected,
            seen: Arc::clone(&seen),
        };
        let config = Arc::clone(&profile.config);
        let login = async move {
            let protocol = |e: russh::Error| LoginError::Protocol(e.to_string());
            let mut handle = client::connect_stream(config, stream, handler)
                .await
                .map_err(|e| match e {
                    russh::Error::UnknownKey => LoginError::HostKey(String::new()),
                    other => protocol(other),
                })?;
            match handle
                .authenticate_password(user, password)
                .await
                .map_err(protocol)?
            {
                AuthResult::Success => Ok(handle),
                AuthResult::Failure { .. } => {
                    // A server that asks for the password through PAM instead.
                    let mut answer = handle
                        .authenticate_keyboard_interactive_start(user, None)
                        .await
                        .map_err(protocol)?;
                    for _ in 0..MAX_ROUNDS {
                        answer = match answer {
                            KeyboardInteractiveAuthResponse::Success => return Ok(handle),
                            KeyboardInteractiveAuthResponse::Failure { .. } => break,
                            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                                if prompts.len() > MAX_ROUNDS {
                                    break;
                                }
                                let answers = prompts
                                    .iter()
                                    .map(|p| {
                                        if p.echo {
                                            String::new()
                                        } else {
                                            password.to_owned()
                                        }
                                    })
                                    .collect();
                                handle
                                    .authenticate_keyboard_interactive_respond(answers)
                                    .await
                                    .map_err(protocol)?
                            }
                        };
                    }
                    Err(LoginError::Refused)
                }
            }
        };
        let handle = tokio::time::timeout(within, login)
            .await
            .map_err(|_| LoginError::TimedOut)?
            .map_err(|e| match e {
                LoginError::HostKey(_) => {
                    LoginError::HostKey(seen.get().cloned().unwrap_or_default())
                }
                other => other,
            })?;
        Ok(Self {
            handle,
            host_key: seen.get().cloned().unwrap_or_default(),
        })
    }

    /// A new session channel, or `None` when the twin gives none in time.
    pub async fn session(&self, within: Duration) -> Option<Channel<client::Msg>> {
        tokio::time::timeout(within, self.handle.channel_open_session())
            .await
            .ok()?
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_captured_client_is_offered_but_for_what_russh_cannot_speak() {
        let doc = ClientProfile::captured().unwrap();
        assert_eq!(
            doc.identification,
            "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4"
        );
        let profile = Profile::new(&doc).unwrap();
        assert!(
            profile.not_offered.iter().all(|n| n.starts_with("umac-")),
            "{:?}",
            profile.not_offered
        );
        let offered = &profile.config.preferred;
        let names: Vec<&str> = offered.kex.iter().map(AsRef::as_ref).collect();
        assert_eq!(names, doc.kex, "the key exchange list is offered whole");
    }

    #[test]
    fn a_profile_that_cannot_be_offered_is_refused() {
        let captured = ClientProfile::captured().unwrap();
        for bad in [
            ClientProfile {
                identification: "SSH-1.5-old".into(),
                ..captured.clone()
            },
            ClientProfile {
                identification: "SSH-2.0-a\r\nb".into(),
                ..captured.clone()
            },
            ClientProfile {
                cipher: vec!["rot13".into()],
                ..captured.clone()
            },
        ] {
            assert!(Profile::new(&bad).is_err(), "{bad:?}");
        }
    }
}
