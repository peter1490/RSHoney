//! The SSH client that logs in to a twin.
//!
//! The guest sees a client connection from its gateway, so the client is made to look like an
//! ordinary one: the identification line and the algorithm lists of a captured OpenSSH
//! client (or those the descriptor gives), no agent, no forwarding, no environment but what
//! the intruder's own client sent.
//!
//! The twin is the intruder's machine. A server may open channels towards its client (an
//! agent, X11, a forwarded port); this one asked for none, so each is refused, and a twin
//! that goes on loses its link. Global requests are refused by russh itself.

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;

use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey, PublicKeyOrCertificate};
use russh::{Channel, ChannelOpenFailure, Preferred, SshId, cipher, compression, kex, mac};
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

/// Channels a twin may try to open before its link is ended.
const MAX_UNASKED: u32 = 4;

/// Told what the twin does that a server has no business doing: once when it first opens a
/// channel, and once when its link is ended for it.
pub(super) type Misbehaved = Arc<dyn Fn(String) + Send + Sync>;

struct Client {
    expected: Arc<Vec<PublicKey>>,
    /// The fingerprint of what the twin presented.
    seen: Arc<OnceLock<String>>,
    /// Channels the twin opened without being asked.
    unasked: u32,
    misbehaved: Misbehaved,
}

impl Client {
    /// Refuses a channel the twin opened, as a client that asked for none does (`open
    /// failed`). Past [`MAX_UNASKED`] the link is given up.
    async fn refuse(
        &mut self,
        kind: &str,
        reply: client::ChannelOpenHandle,
    ) -> Result<(), russh::Error> {
        self.unasked = self.unasked.saturating_add(1);
        reply.reject(ChannelOpenFailure::ConnectFailed).await;
        if self.unasked == 1 {
            (self.misbehaved)(format!(
                "the twin opened a {kind} channel, which was not asked for; refused"
            ));
        }
        if self.unasked > MAX_UNASKED {
            (self.misbehaved)(format!(
                "the twin went on opening channels; its link is ended after {}",
                self.unasked
            ));
            return Err(russh::Error::Disconnect);
        }
        Ok(())
    }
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

    async fn server_channel_open_session(
        &mut self,
        _channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.refuse("session", reply).await
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        _channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.refuse("agent", reply).await
    }

    async fn server_channel_open_x11(
        &mut self,
        _channel: Channel<client::Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.refuse("x11", reply).await
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        _channel: Channel<client::Msg>,
        _connected_address: &str,
        _connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.refuse("forwarded-tcpip", reply).await
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        _channel: Channel<client::Msg>,
        _socket_path: &str,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.refuse("forwarded-streamlocal", reply).await
    }

    async fn server_channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<client::Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.refuse("direct-tcpip", reply).await
    }

    async fn server_channel_open_direct_streamlocal(
        &mut self,
        _channel: Channel<client::Msg>,
        _socket_path: &str,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.refuse("direct-streamlocal", reply).await
    }

    // A channel of a type russh does not know is handed on too, so that it counts.
    async fn should_accept_unknown_server_channel(
        &mut self,
        _id: russh::ChannelId,
        _channel_type: &str,
    ) -> bool {
        true
    }

    async fn server_channel_open_unknown(
        &mut self,
        _channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.refuse("unknown", reply).await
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
        misbehaved: Misbehaved,
    ) -> Result<Self, LoginError> {
        let seen = Arc::new(OnceLock::new());
        let handler = Client {
            expected,
            seen: Arc::clone(&seen),
            unasked: 0,
            misbehaved,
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
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::server;
    use tokio::sync::mpsc;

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

    /// A twin that opens every channel a server can once the farm has a session on it, and
    /// says what became of each.
    struct Hostile {
        outcomes: mpsc::UnboundedSender<(&'static str, bool)>,
    }

    impl server::Handler for Hostile {
        type Error = russh::Error;

        async fn auth_password(&mut self, _: &str, _: &str) -> Result<server::Auth, Self::Error> {
            Ok(server::Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            let handle = session.handle();
            let outcomes = self.outcomes.clone();
            tokio::spawn(async move {
                let _held = channel;
                let tell = |kind, opened| {
                    let _ = outcomes.send((kind, opened));
                };
                tell("agent", handle.channel_open_agent().await.is_ok());
                tell(
                    "x11",
                    handle.channel_open_x11("127.0.0.1", 6000).await.is_ok(),
                );
                let forwarded = handle.channel_open_forwarded_tcpip("0.0.0.0", 8, "10.0.0.1", 9);
                tell("forwarded-tcpip", forwarded.await.is_ok());
                let direct = handle.channel_open_direct_tcpip("192.0.2.1", 22, "10.0.0.1", 9);
                tell("direct-tcpip", direct.await.is_ok());
                // The fifth ends the link.
                tell("session", handle.channel_open_session().await.is_ok());
                tell("late", handle.channel_open_session().await.is_ok());
            });
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_channel_the_twin_opens_is_refused_and_a_few_end_the_link() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (outcomes, mut opened) = mpsc::unbounded_channel();
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]));
        let config = Arc::new(server::Config {
            keys: vec![key],
            ..server::Config::default()
        });
        let twin = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let running = server::run_stream(config, stream, Hostile { outcomes }).await;
            running.unwrap().await
        });

        let (said, mut told) = mpsc::unbounded_channel();
        let profile = Profile::new(&ClientProfile::captured().unwrap()).unwrap();
        let stream = TcpStream::connect(address).await.unwrap();
        let link = Link::open(
            &profile,
            stream,
            Arc::new(Vec::new()),
            "admin",
            "correct-horse",
            Duration::from_secs(10),
            Arc::new(move |detail| drop(said.send(detail))),
        )
        .await
        .unwrap();
        let _session = link.session(Duration::from_secs(10)).await.unwrap();

        let five = async {
            let mut five = Vec::new();
            while five.len() < 5 {
                five.push(opened.recv().await.unwrap());
            }
            five
        };
        let five = tokio::time::timeout(Duration::from_secs(10), five)
            .await
            .unwrap();
        assert!(five.iter().all(|(_, opened)| !opened), "{five:?}");
        // The link is gone: the twin's side ends, and no session is had on it any more.
        let _ = tokio::time::timeout(Duration::from_secs(10), twin)
            .await
            .unwrap();
        assert!(link.session(Duration::from_secs(10)).await.is_none());
        let first = told.recv().await.unwrap();
        assert!(first.contains("agent channel"), "{first}");
        let last = told.recv().await.unwrap();
        assert!(last.contains("its link is ended"), "{last}");
        assert!(told.try_recv().is_err(), "said twice, not at every channel");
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
