//! `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com` user authentication.
//!
//! There is no authenticator on a test machine, so the signatures are made here, as PROTOCOL.u2f
//! describes them, with software keys. That this is what OpenSSH takes for such a signature is
//! checked with `ssh-keygen -Y verify`; the same construction then authenticates against the
//! engine, sent by russh. Skips the OpenSSH check when `ssh-keygen` is missing.

mod common;

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{HONEY_USER, TestHandler, TestServer};
use ed25519_dalek::Signer as _;
use rsh_proto_ssh::userkey::SignatureCheck;
use rsh_proto_ssh::{AuthAttempt, SshEvent};
use russh::client::{self, AuthResult};
use russh::keys::{PublicKey, PublicKeyOrCertificate};
use sha2::{Digest, Sha256, Sha512};

const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;

fn string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&u32::try_from(s.len()).expect("short").to_be_bytes());
    out.extend_from_slice(s);
}

enum Key {
    Ed25519(ed25519_dalek::SigningKey),
    P256(p256::ecdsa::SigningKey),
}

/// A security key in software.
struct Token {
    key: Key,
    application: &'static str,
    flags: u8,
    counter: u32,
}

impl Token {
    fn algorithm(&self) -> &'static str {
        match self.key {
            Key::Ed25519(_) => "sk-ssh-ed25519@openssh.com",
            Key::P256(_) => "sk-ecdsa-sha2-nistp256@openssh.com",
        }
    }

    /// The public key blob.
    fn blob(&self) -> Vec<u8> {
        let mut out = Vec::new();
        string(&mut out, self.algorithm().as_bytes());
        match &self.key {
            Key::Ed25519(k) => string(&mut out, k.verifying_key().as_bytes()),
            Key::P256(k) => {
                string(&mut out, b"nistp256");
                let point = k.verifying_key().to_sec1_point(false);
                string(&mut out, point.as_bytes());
            }
        }
        string(&mut out, self.application.as_bytes());
        out
    }

    fn public_line(&self) -> String {
        format!("{} {}", self.algorithm(), STANDARD.encode(self.blob()))
    }

    /// The SSH signature blob over `message`.
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let mut signed = Sha256::digest(self.application).to_vec();
        signed.push(self.flags);
        signed.extend_from_slice(&self.counter.to_be_bytes());
        signed.extend_from_slice(&Sha256::digest(message));
        let signature = match &self.key {
            Key::Ed25519(k) => k.sign(&signed).to_bytes().to_vec(),
            Key::P256(k) => {
                let signature: p256::ecdsa::Signature = k.sign(&signed);
                let (r, s) = signature.split_bytes();
                let mut out = Vec::new();
                for half in [r, s] {
                    // As an mpint: no leading zeros but the one that keeps it positive.
                    let digits: Vec<u8> = half.iter().copied().skip_while(|b| *b == 0).collect();
                    let pad = digits.first().is_some_and(|b| b & 0x80 != 0);
                    let number = [if pad { vec![0] } else { Vec::new() }, digits].concat();
                    string(&mut out, &number);
                }
                out
            }
        };
        let mut out = Vec::new();
        string(&mut out, self.algorithm().as_bytes());
        string(&mut out, &signature);
        out.push(self.flags);
        out.extend_from_slice(&self.counter.to_be_bytes());
        out
    }
}

fn tokens(flags: u8) -> [Token; 2] {
    let ed25519 = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let p256 = p256::ecdsa::SigningKey::from_slice(&[9; 32]).expect("scalar");
    [Key::Ed25519(ed25519), Key::P256(p256)].map(|key| Token {
        key,
        application: "ssh:",
        flags,
        counter: 41,
    })
}

/// OpenSSH's own verification of a signature made by `token`, in the `SSHSIG` envelope.
fn openssh_accepts(token: &Token, message: &[u8], signed_message: &[u8]) -> bool {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut data = b"SSHSIG".to_vec();
    for field in [
        &b"file"[..],
        b"",
        b"sha512",
        &Sha512::digest(signed_message),
    ] {
        string(&mut data, field);
    }
    let mut envelope = b"SSHSIG".to_vec();
    envelope.extend_from_slice(&1u32.to_be_bytes());
    let signature = token.sign(&data);
    for field in [&token.blob()[..], b"file", b"", b"sha512", &signature] {
        string(&mut envelope, field);
    }
    let text = STANDARD.encode(envelope);
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(70)
        .map(|c| std::str::from_utf8(c).expect("base64"))
        .collect();
    let armored = format!(
        "-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n",
        lines.join("\n")
    );
    let signature_file = dir.path().join("message.sig");
    let allowed = dir.path().join("allowed_signers");
    std::fs::write(&signature_file, armored).expect("write");
    std::fs::write(&allowed, format!("tester {}\n", token.public_line())).expect("write");
    let mut child = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-n", "file", "-I", "tester", "-f"])
        .arg(&allowed)
        .arg("-s")
        .arg(&signature_file)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("ssh-keygen");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(message)
        .expect("write");
    child.wait().expect("wait").success()
}

#[test]
fn openssh_accepts_these_signatures() {
    if Command::new("ssh-keygen")
        .arg("-?")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_err()
    {
        eprintln!("skipping: ssh-keygen not found");
        return;
    }
    for token in tokens(USER_PRESENT) {
        let name = token.algorithm();
        assert!(
            openssh_accepts(&token, b"a message", b"a message"),
            "{name}"
        );
        // The check can fail: the same signature does not cover another message.
        assert!(!openssh_accepts(&token, b"another", b"a message"), "{name}");
    }
}

// ---------------------------------------------------------------------------------------------
// Against the engine
// ---------------------------------------------------------------------------------------------

struct AnyHostKey;

impl client::Handler for AnyHostKey {
    type Error = russh::Error;
    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

#[derive(Debug)]
struct Gone;

impl From<russh::SendError> for Gone {
    fn from(_: russh::SendError) -> Self {
        Gone
    }
}

/// Answers russh's request for a signature with the token's, altered if `tamper`.
struct TokenSigner<'a> {
    token: &'a Token,
    tamper: bool,
}

impl russh::Signer for TokenSigner<'_> {
    type Error = Gone;

    fn auth_sign(
        &mut self,
        _: &russh::keys::agent::AgentIdentity,
        _: Option<russh::keys::HashAlg>,
        to_sign: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, Gone>> + Send {
        let mut signature = self.token.sign(&to_sign);
        if self.tamper {
            // The counter is signed: changing it must break the signature.
            if let Some(last) = signature.last_mut() {
                *last ^= 1;
            }
        }
        let mut out = to_sign;
        string(&mut out, &signature);
        async move { Ok(out) }
    }
}

/// One login with `token`; the result on the wire and what the engine recorded of it.
async fn login(
    token: &Token,
    tamper: bool,
    presence: bool,
    verification: bool,
) -> (bool, AuthAttempt) {
    let mut persona = common::fixture("illustrative-modern.yaml");
    persona.auth.publickey.accepted_algorithms = vec![token.algorithm().to_owned()];
    persona.auth.publickey.security_keys.require_user_presence = presence;
    persona
        .auth
        .publickey
        .security_keys
        .require_user_verification = verification;
    let handler = TestHandler::new(common::host_keys());
    handler
        .policy
        .keys
        .lock()
        .expect("keys")
        .push(rsh_proto_ssh::hostkey::fingerprint_sha256(&token.blob()));
    let server = TestServer::start(persona, handler.clone()).await;
    let config = Arc::new(client::Config::default());
    let mut session = client::connect(config, ("127.0.0.1", server.port), AnyHostKey)
        .await
        .expect("key exchange");
    let public = PublicKey::from_openssh(&token.public_line()).expect("public key");
    let result = session
        .authenticate_publickey_with(HONEY_USER, public, None, &mut TokenSigner { token, tamper })
        .await
        .expect("authentication exchange");
    let success = matches!(result, AuthResult::Success);
    let attempt = handler
        .events()
        .into_iter()
        .rev()
        .find_map(|e| match e {
            SshEvent::Auth(a) if a.with_signature == Some(true) => Some(*a),
            _ => None,
        })
        .expect("a signed attempt");
    assert_eq!(attempt.accepted, success);
    (success, attempt)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_security_key_logs_in_and_its_report_is_recorded() {
    for token in tokens(USER_PRESENT) {
        let name = token.algorithm();
        let (ok, a) = login(&token, false, true, false).await;
        assert!(ok, "{name}: {a:?}");
        assert_eq!(a.signature, Some(SignatureCheck::Valid));
        let sk = a.security_key.expect("security key");
        assert_eq!(
            (sk.application.as_str(), sk.flags, sk.counter),
            ("ssh:", USER_PRESENT, 41)
        );
        assert!(sk.user_presence && !sk.user_verification);

        let (ok, a) = login(&token, true, false, false).await;
        assert!(!ok, "{name}: an altered signature");
        assert_eq!(a.signature, Some(SignatureCheck::Invalid));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_persona_decides_which_flags_are_needed() {
    for (flags, presence, verification, accepted) in [
        (0, false, false, true),
        (0, true, false, false),
        (USER_PRESENT, false, true, false),
        (USER_PRESENT | USER_VERIFIED, true, true, true),
    ] {
        for token in tokens(flags) {
            let (ok, a) = login(&token, false, presence, verification).await;
            // The signature is good either way: the refusal is the persona's.
            assert_eq!(a.signature, Some(SignatureCheck::Valid));
            assert_eq!(ok, accepted, "{} flags {flags}", token.algorithm());
        }
    }
}
