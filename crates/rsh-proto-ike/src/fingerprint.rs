//! A stable client fingerprint computed from the structure of the first message.
//!
//! The canonical text keeps everything a client implementation chooses and drops what changes
//! per connection (SPIs, nonce and key-exchange contents, NAT discovery hashes, cookies):
//!
//! ```text
//! v<major>|x<exchange>|f<flags hex>|p<payload types>|sa<proposals>|ke<group>/<len>|n<len>|vid<md5 prefixes>|nt<notify types>
//! ```
//!
//! A proposal is written `<number>.<protocol>.<spi size>[<transforms>]`, a transform
//! `<type>:<id>(<attr type>=<value>...)` (IKEv1 transforms have type `t`), and a long-form
//! attribute value is its hex. Vendor identifiers appear as the first eight hex digits of
//! their MD5 hash, in wire order. The hash is the first 12 bytes of SHA-256 of the text.

use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::codec::{AttrValue, Attribute, Body, Message};

/// Fingerprint: canonical text and its short hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientFingerprint {
    pub text: String,
    /// Lower-case hex, 24 digits.
    pub hash: String,
}

fn attrs(out: &mut String, attributes: &[Attribute]) {
    out.push('(');
    for (i, a) in attributes.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        match &a.value {
            AttrValue::Short(v) => out.push_str(&format!("{}={}", a.attr_type, v)),
            AttrValue::Long(b) => out.push_str(&format!("{}=x{}", a.attr_type, hex::encode(b))),
        }
    }
    out.push(')');
}

/// Fingerprint of a client's first message.
pub fn fingerprint(message: &Message) -> ClientFingerprint {
    let h = &message.header;
    let mut t = format!("v{}|x{}|f{:02x}|p", h.major(), h.exchange_type, h.flags);
    let types: Vec<String> = message
        .payloads
        .iter()
        .map(|p| p.payload_type.to_string())
        .collect();
    t.push_str(&types.join("-"));
    t.push_str("|sa");
    let mut ke = String::new();
    let mut nonce = String::new();
    let mut vids = Vec::new();
    let mut notifies = Vec::new();
    for p in &message.payloads {
        match &p.body {
            Body::SaV1(sa) => {
                t.push_str(&format!("{}/", sa.doi));
                for pr in &sa.proposals {
                    t.push_str(&format!(
                        "{}.{}.{}[",
                        pr.number,
                        pr.protocol_id,
                        pr.spi.len()
                    ));
                    for tr in &pr.transforms {
                        t.push_str(&format!("t:{}", tr.transform_id));
                        attrs(&mut t, &tr.attributes);
                    }
                    t.push(']');
                }
            }
            Body::SaV2(sa) => {
                for pr in &sa.proposals {
                    t.push_str(&format!(
                        "{}.{}.{}[",
                        pr.number,
                        pr.protocol_id,
                        pr.spi.len()
                    ));
                    for tr in &pr.transforms {
                        t.push_str(&format!("{}:{}", tr.transform_type, tr.transform_id));
                        attrs(&mut t, &tr.attributes);
                    }
                    t.push(']');
                }
            }
            Body::KeV1 { data } => ke = format!("-/{}", data.len()),
            Body::KeV2(k) => ke = format!("{}/{}", k.group, k.data.len()),
            Body::Nonce { data } => nonce = data.len().to_string(),
            Body::VendorId { data } => {
                let d = Md5::digest(data);
                vids.push(hex::encode(d.get(..4).unwrap_or(&[])));
            }
            Body::Notify(n) => notifies.push(n.notify_type.to_string()),
            _ => {}
        }
    }
    t.push_str(&format!(
        "|ke{}|n{}|vid{}|nt{}",
        ke,
        nonce,
        vids.join("-"),
        notifies.join("-")
    ));
    let digest = Sha256::digest(t.as_bytes());
    ClientFingerprint {
        hash: hex::encode(digest.get(..12).unwrap_or(&[])),
        text: t,
    }
}
