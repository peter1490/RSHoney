//! Algorithm registry, KEXINIT encoding and negotiation (RFC 4253 §7.1).
//!
//! The registry lists what the engine can *run*. A persona may advertise anything; what it
//! advertises is sent byte-exact. Negotiation follows the RFC: for each category, the first
//! algorithm in the client's list that the server also lists.

use serde::{Deserialize, Serialize};

use crate::persona::KexInitProposal;
use crate::wire::{Reader, WireError, Writer};

/// Marker names that appear in `kex_algorithms` but are not key-exchange methods.
pub const KEX_MARKERS: &[&str] = &[
    "ext-info-c",
    "ext-info-s",
    "kex-strict-c-v00@openssh.com",
    "kex-strict-s-v00@openssh.com",
];

/// Client marker for RFC 8308.
pub const EXT_INFO_C: &str = "ext-info-c";
/// Server marker for RFC 8308.
pub const EXT_INFO_S: &str = "ext-info-s";
/// Client marker for strict key exchange.
pub const STRICT_C: &str = "kex-strict-c-v00@openssh.com";
/// Server marker for strict key exchange.
pub const STRICT_S: &str = "kex-strict-s-v00@openssh.com";

/// Key-exchange methods the engine runs.
pub const KEX_IMPLEMENTED: &[&str] = &[
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group15-sha512",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group17-sha512",
    "diffie-hellman-group18-sha512",
];

/// Host-key signature algorithms the engine can sign with.
pub const HOST_KEY_IMPLEMENTED: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
    "ssh-rsa",
];

/// Ciphers the engine runs.
pub const CIPHER_IMPLEMENTED: &[&str] = &[
    "chacha20-poly1305@openssh.com",
    "aes128-gcm@openssh.com",
    "aes256-gcm@openssh.com",
    "aes128-ctr",
    "aes192-ctr",
    "aes256-ctr",
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
    "rijndael-cbc@lysator.liu.se",
    "3des-cbc",
];

/// MACs the engine runs.
pub const MAC_IMPLEMENTED: &[&str] = &[
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha1-etm@openssh.com",
    "hmac-sha1-96-etm@openssh.com",
    "hmac-md5-etm@openssh.com",
    "hmac-md5-96-etm@openssh.com",
    "umac-64-etm@openssh.com",
    "umac-128-etm@openssh.com",
    "hmac-sha2-256",
    "hmac-sha2-512",
    "hmac-sha1",
    "hmac-sha1-96",
    "hmac-md5",
    "hmac-md5-96",
    "umac-64@openssh.com",
    "umac-128@openssh.com",
];

/// Compression methods the engine runs.
pub const COMPRESSION_IMPLEMENTED: &[&str] = &["none", "zlib@openssh.com", "zlib"];

/// Whether `name` is a key-exchange marker rather than a method.
pub fn is_kex_marker(name: &str) -> bool {
    KEX_MARKERS.contains(&name)
}

/// Whether the engine runs this key exchange (or it is a marker).
pub fn kex_supported_or_marker(name: &str) -> bool {
    is_kex_marker(name) || KEX_IMPLEMENTED.contains(&name)
}

/// Whether the engine can sign with this host-key algorithm.
pub fn host_key_supported(name: &str) -> bool {
    HOST_KEY_IMPLEMENTED.contains(&name)
}

/// Whether the engine runs this cipher.
pub fn cipher_supported(name: &str) -> bool {
    CIPHER_IMPLEMENTED.contains(&name)
}

/// Whether the engine runs this MAC.
pub fn mac_supported(name: &str) -> bool {
    MAC_IMPLEMENTED.contains(&name)
}

/// Whether the engine runs this compression method.
pub fn compression_supported(name: &str) -> bool {
    COMPRESSION_IMPLEMENTED.contains(&name)
}

/// Whether a cipher authenticates on its own (no separate MAC is used).
pub fn cipher_is_aead(name: &str) -> bool {
    matches!(
        name,
        "chacha20-poly1305@openssh.com" | "aes128-gcm@openssh.com" | "aes256-gcm@openssh.com"
    )
}

/// RFC 4251 §6 algorithm-name syntax: printable US-ASCII, no comma or space, 1..=64 chars.
pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_graphic() && b != b',')
}

/// A parsed KEXINIT (either side).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KexInit {
    /// The 16-byte cookie.
    pub cookie: [u8; 16],
    /// `kex_algorithms`.
    pub kex_algorithms: Vec<String>,
    /// `server_host_key_algorithms`.
    pub server_host_key_algorithms: Vec<String>,
    /// `encryption_algorithms_client_to_server`.
    pub encryption_client_to_server: Vec<String>,
    /// `encryption_algorithms_server_to_client`.
    pub encryption_server_to_client: Vec<String>,
    /// `mac_algorithms_client_to_server`.
    pub mac_client_to_server: Vec<String>,
    /// `mac_algorithms_server_to_client`.
    pub mac_server_to_client: Vec<String>,
    /// `compression_algorithms_client_to_server`.
    pub compression_client_to_server: Vec<String>,
    /// `compression_algorithms_server_to_client`.
    pub compression_server_to_client: Vec<String>,
    /// `languages_client_to_server`.
    pub languages_client_to_server: Vec<String>,
    /// `languages_server_to_client`.
    pub languages_server_to_client: Vec<String>,
    /// `first_kex_packet_follows`.
    pub first_kex_packet_follows: bool,
    /// The reserved field.
    pub reserved: u32,
}

/// SSH_MSG_KEXINIT.
pub const MSG_KEXINIT: u8 = 20;

impl KexInit {
    /// Parses a KEXINIT payload (starting with the message number). Trailing bytes are
    /// tolerated and reported through the returned flag.
    pub fn parse(payload: &[u8], max_names: usize) -> Result<(Self, bool), WireError> {
        let mut r = Reader::new(payload);
        let msg = r.u8()?;
        if msg != MSG_KEXINIT {
            return Err(WireError::Truncated);
        }
        let cookie: [u8; 16] = r.bytes(16)?.try_into().map_err(|_| WireError::Truncated)?;
        let out = KexInit {
            cookie,
            kex_algorithms: r.name_list(max_names)?,
            server_host_key_algorithms: r.name_list(max_names)?,
            encryption_client_to_server: r.name_list(max_names)?,
            encryption_server_to_client: r.name_list(max_names)?,
            mac_client_to_server: r.name_list(max_names)?,
            mac_server_to_client: r.name_list(max_names)?,
            compression_client_to_server: r.name_list(max_names)?,
            compression_server_to_client: r.name_list(max_names)?,
            languages_client_to_server: r.name_list(max_names)?,
            languages_server_to_client: r.name_list(max_names)?,
            first_kex_packet_follows: r.bool()?,
            reserved: r.u32()?,
        };
        Ok((out, !r.is_empty()))
    }

    /// The server KEXINIT for a persona proposal and a fresh cookie.
    pub fn from_proposal(p: &KexInitProposal, cookie: [u8; 16]) -> Self {
        Self {
            cookie,
            kex_algorithms: p.kex_algorithms.clone(),
            server_host_key_algorithms: p.server_host_key_algorithms.clone(),
            encryption_client_to_server: p.encryption_client_to_server.clone(),
            encryption_server_to_client: p.encryption_server_to_client.clone(),
            mac_client_to_server: p.mac_client_to_server.clone(),
            mac_server_to_client: p.mac_server_to_client.clone(),
            compression_client_to_server: p.compression_client_to_server.clone(),
            compression_server_to_client: p.compression_server_to_client.clone(),
            languages_client_to_server: p.languages_client_to_server.clone(),
            languages_server_to_client: p.languages_server_to_client.clone(),
            first_kex_packet_follows: p.first_kex_packet_follows,
            reserved: p.reserved,
        }
    }

    /// Encodes the payload, message number included.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::message(MSG_KEXINIT);
        w.raw(&self.cookie)
            .name_list(&self.kex_algorithms)
            .name_list(&self.server_host_key_algorithms)
            .name_list(&self.encryption_client_to_server)
            .name_list(&self.encryption_server_to_client)
            .name_list(&self.mac_client_to_server)
            .name_list(&self.mac_server_to_client)
            .name_list(&self.compression_client_to_server)
            .name_list(&self.compression_server_to_client)
            .name_list(&self.languages_client_to_server)
            .name_list(&self.languages_server_to_client)
            .bool(self.first_kex_packet_follows)
            .u32(self.reserved);
        w.into_vec()
    }

    /// The HASSH input string of a client KEXINIT: `kex;enc_c2s;mac_c2s;comp_c2s`.
    pub fn hassh_string(&self) -> String {
        format!(
            "{};{};{};{}",
            self.kex_algorithms.join(","),
            self.encryption_client_to_server.join(","),
            self.mac_client_to_server.join(","),
            self.compression_client_to_server.join(",")
        )
    }

    /// The HASSH-server input string: `kex;enc_s2c;mac_s2c;comp_s2c`.
    pub fn hassh_server_string(&self) -> String {
        format!(
            "{};{};{};{}",
            self.kex_algorithms.join(","),
            self.encryption_server_to_client.join(","),
            self.mac_server_to_client.join(","),
            self.compression_server_to_client.join(",")
        )
    }
}

/// Lower-case hexadecimal MD5 of `s` (the HASSH digest).
pub fn md5_hex(s: &str) -> String {
    use md5::Digest;
    let digest = md5::Md5::digest(s.as_bytes());
    let mut out = String::with_capacity(32);
    for b in digest.iter() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// The algorithms negotiated for one key exchange.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Negotiated {
    /// Key-exchange method.
    pub kex: String,
    /// Host-key signature algorithm.
    pub host_key: String,
    /// Cipher client → server.
    pub cipher_client_to_server: String,
    /// Cipher server → client.
    pub cipher_server_to_client: String,
    /// MAC client → server (empty for AEAD ciphers).
    pub mac_client_to_server: String,
    /// MAC server → client (empty for AEAD ciphers).
    pub mac_server_to_client: String,
    /// Compression client → server.
    pub compression_client_to_server: String,
    /// Compression server → client.
    pub compression_server_to_client: String,
    /// Language client → server, if any.
    pub language_client_to_server: Option<String>,
    /// Language server → client, if any.
    pub language_server_to_client: Option<String>,
}

/// A category without a common algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoCommon(pub &'static str);

fn first_match(client: &[String], server: &[String], skip_markers: bool) -> Option<String> {
    client
        .iter()
        .filter(|c| !(skip_markers && is_kex_marker(c)))
        .find(|c| server.iter().any(|s| s == *c))
        .cloned()
}

/// Negotiates per RFC 4253 §7.1. AEAD ciphers make the MAC in that direction implicit.
pub fn negotiate(client: &KexInit, server: &KexInit) -> Result<Negotiated, NoCommon> {
    let kex =
        first_match(&client.kex_algorithms, &server.kex_algorithms, true).ok_or(NoCommon("kex"))?;
    let host_key = first_match(
        &client.server_host_key_algorithms,
        &server.server_host_key_algorithms,
        false,
    )
    .ok_or(NoCommon("host key"))?;
    let c2s = first_match(
        &client.encryption_client_to_server,
        &server.encryption_client_to_server,
        false,
    )
    .ok_or(NoCommon("cipher client to server"))?;
    let s2c = first_match(
        &client.encryption_server_to_client,
        &server.encryption_server_to_client,
        false,
    )
    .ok_or(NoCommon("cipher server to client"))?;
    let mac_c2s = if cipher_is_aead(&c2s) {
        String::new()
    } else {
        first_match(
            &client.mac_client_to_server,
            &server.mac_client_to_server,
            false,
        )
        .ok_or(NoCommon("MAC client to server"))?
    };
    let mac_s2c = if cipher_is_aead(&s2c) {
        String::new()
    } else {
        first_match(
            &client.mac_server_to_client,
            &server.mac_server_to_client,
            false,
        )
        .ok_or(NoCommon("MAC server to client"))?
    };
    let comp_c2s = first_match(
        &client.compression_client_to_server,
        &server.compression_client_to_server,
        false,
    )
    .ok_or(NoCommon("compression client to server"))?;
    let comp_s2c = first_match(
        &client.compression_server_to_client,
        &server.compression_server_to_client,
        false,
    )
    .ok_or(NoCommon("compression server to client"))?;
    Ok(Negotiated {
        kex,
        host_key,
        cipher_client_to_server: c2s,
        cipher_server_to_client: s2c,
        mac_client_to_server: mac_c2s,
        mac_server_to_client: mac_s2c,
        compression_client_to_server: comp_c2s,
        compression_server_to_client: comp_s2c,
        language_client_to_server: first_match(
            &client.languages_client_to_server,
            &server.languages_client_to_server,
            false,
        ),
        language_server_to_client: first_match(
            &client.languages_server_to_client,
            &server.languages_server_to_client,
            false,
        ),
    })
}

/// A negotiated name and the predicate saying whether the engine implements it.
type NameCheck<'a> = (&'a str, fn(&str) -> bool);

impl Negotiated {
    /// The first negotiated name the engine cannot run, if any.
    pub fn unimplemented(&self) -> Option<&str> {
        let checks: [NameCheck<'_>; 8] = [
            (&self.kex, |n| KEX_IMPLEMENTED.contains(&n)),
            (&self.host_key, host_key_supported),
            (&self.cipher_client_to_server, cipher_supported),
            (&self.cipher_server_to_client, cipher_supported),
            (&self.mac_client_to_server, |n| {
                n.is_empty() || mac_supported(n)
            }),
            (&self.mac_server_to_client, |n| {
                n.is_empty() || mac_supported(n)
            }),
            (&self.compression_client_to_server, compression_supported),
            (&self.compression_server_to_client, compression_supported),
        ];
        checks.into_iter().find(|(n, ok)| !ok(n)).map(|(n, _)| n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kexinit(kex: &[&str], hk: &[&str], enc: &[&str], mac: &[&str]) -> KexInit {
        let v = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        KexInit {
            cookie: [0; 16],
            kex_algorithms: v(kex),
            server_host_key_algorithms: v(hk),
            encryption_client_to_server: v(enc),
            encryption_server_to_client: v(enc),
            mac_client_to_server: v(mac),
            mac_server_to_client: v(mac),
            compression_client_to_server: v(&["none"]),
            compression_server_to_client: v(&["none"]),
            languages_client_to_server: vec![],
            languages_server_to_client: vec![],
            first_kex_packet_follows: false,
            reserved: 0,
        }
    }

    #[test]
    fn client_preference_wins_and_markers_are_skipped() {
        let c = kexinit(
            &[
                "kex-strict-s-v00@openssh.com",
                "curve25519-sha256",
                "ecdh-sha2-nistp256",
            ],
            &["ssh-ed25519"],
            &["aes128-ctr", "aes256-gcm@openssh.com"],
            &["hmac-sha2-256"],
        );
        let s = kexinit(
            &[
                "ecdh-sha2-nistp256",
                "curve25519-sha256",
                "kex-strict-s-v00@openssh.com",
            ],
            &["rsa-sha2-256", "ssh-ed25519"],
            &["aes256-gcm@openssh.com", "aes128-ctr"],
            &["hmac-sha2-256"],
        );
        let n = negotiate(&c, &s).expect("negotiates");
        assert_eq!(n.kex, "curve25519-sha256");
        assert_eq!(n.host_key, "ssh-ed25519");
        assert_eq!(n.cipher_client_to_server, "aes128-ctr");
        assert_eq!(n.mac_client_to_server, "hmac-sha2-256");
        assert_eq!(n.unimplemented(), None);
    }

    #[test]
    fn aead_makes_mac_implicit() {
        let c = kexinit(
            &["curve25519-sha256"],
            &["ssh-ed25519"],
            &["chacha20-poly1305@openssh.com"],
            &["x"],
        );
        let s = kexinit(
            &["curve25519-sha256"],
            &["ssh-ed25519"],
            &["chacha20-poly1305@openssh.com"],
            &["y"],
        );
        let n = negotiate(&c, &s).expect("negotiates");
        assert_eq!(n.mac_client_to_server, "");
    }

    #[test]
    fn no_common_is_reported() {
        let c = kexinit(&["a"], &["ssh-ed25519"], &["aes128-ctr"], &["hmac-sha1"]);
        let s = kexinit(&["b"], &["ssh-ed25519"], &["aes128-ctr"], &["hmac-sha1"]);
        assert_eq!(negotiate(&c, &s), Err(NoCommon("kex")));
    }

    #[test]
    fn kexinit_round_trip() {
        let k = kexinit(
            &["curve25519-sha256", "ext-info-c"],
            &["ssh-ed25519"],
            &["aes128-ctr"],
            &["hmac-sha1"],
        );
        let enc = k.encode();
        let (parsed, trailing) = KexInit::parse(&enc, 64).expect("parses");
        assert!(!trailing);
        assert_eq!(parsed, k);
        assert_eq!(md5_hex(""), "d41d8cd98f00b204e9800998ecf8427e");
    }
}
