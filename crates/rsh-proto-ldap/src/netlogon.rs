//! Active Directory's netlogon ping over CLDAP (MS-ADTS 6.3): a root-entry search whose
//! filter carries `DnsDomain`, `NtVer`, `User` and so on, asking for the `netlogon`
//! attribute, whose value is a binary record.
//!
//! What is answered, and which of the three layouts, follows the Samba AD DC 4.22 reference
//! (see the captured fixtures); every name, identifier and flag comes from
//! [`NetlogonPolicy`].

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::filter::{Ava, Filter};
use crate::store::{DirectoryStore, Entry, EntryId, IndexQuery};

/// The NtVer bit asking for the extended (`EX`) response.
const V5EX: u32 = 0x4;
/// The NtVer bit asking for the server's address in the extended response.
const V5EX_WITH_IP: u32 = 0x8;
/// The NtVer bit asking for the version 5 response.
const V5: u32 = 0x2;

const OP_RESPONSE: u16 = 19;
const OP_USER_UNKNOWN: u16 = 21;
const OP_RESPONSE_EX: u16 = 23;
const OP_USER_UNKNOWN_EX: u16 = 25;

/// Longest user name looked up and echoed, in bytes.
const MAX_USER: usize = 256;

/// The netlogon ping of a domain controller.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetlogonPolicy {
    /// The attribute that makes a root search a ping, and names the record (`netlogon`).
    pub attribute: String,
    /// The domain's GUID in its binary form, as 32 hex digits.
    pub domain_guid: String,
    /// DNS name of the forest.
    pub forest: String,
    /// DNS name of the domain: a ping naming another one gets no answer.
    pub domain: String,
    /// DNS name of the domain controller.
    pub host: String,
    /// NetBIOS name of the domain.
    pub netbios_domain: String,
    /// NetBIOS name of the domain controller.
    pub netbios_computer: String,
    /// The domain controller's site.
    pub server_site: String,
    /// The site the client is put in.
    pub client_site: String,
    /// The `Flags` field (MS-ADTS 6.3.1.2).
    pub flags: u32,
    /// The domain controller's address, sent in the version 5 layout and in the extended
    /// one when asked for.
    pub address: Ipv4Addr,
    /// The attribute a `User` of the ping is looked up in.
    pub user_attribute: String,
    /// The attribute holding the account's control bits.
    pub control_attribute: String,
    /// The control bit of a disabled account, which the ping never knows.
    pub disabled_bit: u32,
    /// `(bit of the AAC assertion, account control bit)`: the user is known when the
    /// account has one of the bits its AAC names.
    pub account_control: Vec<(u32, u32)>,
    /// AAC values that know no account, whatever bits they have.
    #[serde(default)]
    pub unknown_aac: Vec<u32>,
    /// What an `NtVer` that is not four bytes is read as.
    pub unreadable_version: u32,
    /// Only a conjunction is a ping (otherwise a single equality is read too).
    #[serde(default)]
    pub and_only: bool,
    /// A ping naming neither the domain nor its GUID is about this domain (otherwise it gets
    /// no answer).
    #[serde(default)]
    pub answers_unnamed: bool,
    /// What a ping without `NtVer` is read as (`None`: no answer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub absent_version: Option<u32>,
}

impl NetlogonPolicy {
    /// Checks the policy.
    ///
    /// # Errors
    /// A name that cannot be encoded, a GUID that is not 16 bytes or too many mappings.
    pub fn validate(&self) -> Result<(), String> {
        if hex::decode(&self.domain_guid).map_or(true, |g| g.len() != 16) {
            return Err("domain_guid must be 32 hex digits".into());
        }
        let names = [
            &self.forest,
            &self.domain,
            &self.host,
            &self.netbios_domain,
            &self.netbios_computer,
            &self.server_site,
            &self.client_site,
        ];
        let mut names_fit = NameWriter::default();
        for n in names {
            if n.is_empty() || n.len() > 255 || !names_fit.push(n) {
                return Err(format!("name {n:?} cannot be encoded"));
            }
        }
        if self.attribute.is_empty() {
            return Err("attribute is empty".into());
        }
        if self.account_control.len() > 32 {
            return Err("too many account_control pairs".into());
        }
        Ok(())
    }

    /// The record answering a ping with `filter`; `None` when it gets no answer.
    pub(crate) fn answer(&self, filter: &Filter, store: &dyn DirectoryStore) -> Option<Vec<u8>> {
        let q = Query::read(filter, self.and_only)?;
        let version = match q.version {
            Some(v) if v.len() == 4 => u32::from_le_bytes(v.try_into().ok()?),
            Some(_) => self.unreadable_version,
            None => self.absent_version?,
        };
        if q.domain_sid.is_some_and(|s| !is_sid(s)) {
            return None;
        }
        let guid = hex::decode(&self.domain_guid).ok()?;
        match (q.domain, q.guid) {
            (Some(d), _) => {
                let d = d.strip_suffix(b".").unwrap_or(d);
                if !d.eq_ignore_ascii_case(self.domain.as_bytes()) {
                    return None;
                }
            }
            (None, Some(g)) if g == guid.as_slice() => {}
            (None, None) if self.answers_unnamed => {}
            _ => return None,
        }
        let user = q.user.unwrap_or_default();
        if user.len() > MAX_USER {
            return None;
        }
        let known = user.is_empty() || self.knows(store, user, q.account_control);
        // The extended record echoes the bytes sent; the older ones are UTF-16.
        let text = String::from_utf8_lossy(user);
        if version & (V5EX | V5EX_WITH_IP) != 0 {
            self.extended(version, &guid, user, known)
        } else if version & V5 != 0 {
            self.version5(&guid, &text, known)
        } else {
            Some(self.nt40(&text, known))
        }
    }

    /// Whether an enabled account named `user` has one of the control bits `aac` asks for.
    fn knows(&self, store: &dyn DirectoryStore, user: &[u8], aac: u32) -> bool {
        if self.unknown_aac.contains(&aac) {
            return false;
        }
        let wanted = self
            .account_control
            .iter()
            .filter(|(bit, _)| aac & bit != 0)
            .fold(0u32, |all, (_, uac)| all | uac);
        let schema = store.schema();
        let key = schema.canonical(&self.user_attribute);
        let Some(name) = schema.normalize(&key, user) else {
            return false;
        };
        let control = schema.canonical(&self.control_attribute);
        let fits = |e: &Entry| {
            let bits = e
                .get(&control)
                .and_then(|a| a.values.first())
                .and_then(|v| std::str::from_utf8(&v.bytes).ok())
                .and_then(|t| t.trim().parse::<i64>().ok())
                // Stored as a signed 32-bit integer.
                .map(|v| v as u32)
                .unwrap_or_default();
            bits & self.disabled_bit == 0 && bits & wanted != 0
        };
        let named = |e: &Entry| {
            e.get(&key).is_some_and(|a| {
                a.values
                    .iter()
                    .any(|v| schema.normalize(&key, &v.bytes).as_ref() == Some(&name))
            })
        };
        match store.index_lookup(&key, IndexQuery::Equal(&name)) {
            Some(ids) => ids.iter().any(|&i| store.entry(i).is_some_and(fits)),
            None => (0..store.len())
                .filter_map(|i| EntryId::try_from(i).ok())
                .filter_map(|i| store.entry(i))
                .any(|e| named(e) && fits(e)),
        }
    }

    fn pdc_name(&self) -> String {
        format!("\\\\{}", self.netbios_computer)
    }

    /// The NT 4.0 layout, or the first fields of the version 5 one.
    fn old_head(&self, user: &str, known: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let op = if known { OP_RESPONSE } else { OP_USER_UNKNOWN };
        out.extend_from_slice(&op.to_le_bytes());
        for text in [self.pdc_name().as_str(), user, &self.netbios_domain] {
            out.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
            out.extend_from_slice(&[0, 0]);
        }
        out
    }

    fn nt40(&self, user: &str, known: bool) -> Vec<u8> {
        let mut out = self.old_head(user, known);
        trailer(&mut out, 1);
        out
    }

    fn version5(&self, guid: &[u8], user: &str, known: bool) -> Option<Vec<u8>> {
        let mut names = NameWriter {
            out: self.old_head(user, known),
            ..NameWriter::default()
        };
        names.out.extend_from_slice(guid);
        names.out.extend_from_slice(&[0; 16]);
        for n in [&self.forest, &self.domain, &self.host] {
            names.push(n).then_some(())?;
        }
        let mut out = names.out;
        out.extend_from_slice(&u32::from(self.address).to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        trailer(&mut out, 3);
        Some(out)
    }

    fn extended(&self, version: u32, guid: &[u8], user: &[u8], known: bool) -> Option<Vec<u8>> {
        let op = if known {
            OP_RESPONSE_EX
        } else {
            OP_USER_UNKNOWN_EX
        };
        let mut names = NameWriter::default();
        names.out.extend_from_slice(&op.to_le_bytes());
        names.out.extend_from_slice(&[0, 0]);
        names.out.extend_from_slice(&self.flags.to_le_bytes());
        names.out.extend_from_slice(guid);
        for n in [
            self.forest.as_bytes(),
            self.domain.as_bytes(),
            self.host.as_bytes(),
            self.netbios_domain.as_bytes(),
            self.netbios_computer.as_bytes(),
            user,
            self.server_site.as_bytes(),
            self.client_site.as_bytes(),
        ] {
            names.push_bytes(n).then_some(())?;
        }
        let mut out = names.out;
        let mut reply_version = 5;
        if version & V5EX_WITH_IP != 0 {
            reply_version |= V5EX_WITH_IP;
            // A sockaddr_in: its size, AF_INET, port 0, the address, padding.
            out.push(16);
            out.extend_from_slice(&[2, 0, 0, 0]);
            out.extend_from_slice(&self.address.octets());
            out.extend_from_slice(&[0; 8]);
        }
        trailer(&mut out, reply_version);
        Some(out)
    }
}

/// NtVersion, LmNtToken and Lm20Token.
fn trailer(out: &mut Vec<u8>, version: u32) {
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&[0xff; 4]);
}

/// Writes names in the compressed DNS form of netlogon records (RFC 1035 4.1.4): a suffix
/// already written is replaced by a pointer to it.
#[derive(Default)]
struct NameWriter {
    out: Vec<u8>,
    /// Suffixes written and where.
    seen: Vec<(Vec<u8>, usize)>,
}

impl NameWriter {
    /// Appends `name`; `false` when a label is longer than 63 bytes.
    fn push(&mut self, name: &str) -> bool {
        self.push_bytes(name.as_bytes())
    }

    /// Appends a name that need not be text.
    fn push_bytes(&mut self, name: &[u8]) -> bool {
        let mut rest = name;
        while !rest.is_empty() {
            if let Some((_, at)) = self.seen.iter().find(|(s, _)| s == rest)
                && let Ok(at) = u16::try_from(*at)
                && at <= 0x3fff
            {
                self.out.extend_from_slice(&(0xc000 | at).to_be_bytes());
                return true;
            }
            let mut len = rest.iter().position(|b| *b == b'.').unwrap_or(rest.len());
            // A final dot stays part of the last label.
            if rest.len() == len + 1 {
                len += 1;
            }
            let Some(label) = rest.get(..len) else {
                return false;
            };
            let Ok(size) = u8::try_from(len) else {
                return false;
            };
            if size > 63 {
                return false;
            }
            self.seen.push((rest.to_vec(), self.out.len()));
            self.out.push(size);
            self.out.extend_from_slice(label);
            rest = rest.get(len..).unwrap_or_default();
            rest = rest.strip_prefix(b".").unwrap_or(rest);
        }
        self.out.push(0);
        true
    }
}

/// A valid binary SID.
fn is_sid(s: &[u8]) -> bool {
    s.first() == Some(&1)
        && s.get(1)
            .is_some_and(|&n| n <= 15 && s.len() == 8 + 4 * usize::from(n))
}

/// The assertions of a ping.
#[derive(Default)]
struct Query<'f> {
    domain: Option<&'f [u8]>,
    guid: Option<&'f [u8]>,
    domain_sid: Option<&'f [u8]>,
    user: Option<&'f [u8]>,
    version: Option<&'f [u8]>,
    account_control: u32,
}

impl<'f> Query<'f> {
    /// An equality assertion, or an AND of equality assertions; a name given twice keeps
    /// its last value and other names are not looked at.
    fn read(filter: &'f Filter, and_only: bool) -> Option<Self> {
        let items = match filter {
            Filter::And(items) => items.as_slice(),
            f @ Filter::Equality(_) if !and_only => std::slice::from_ref(f),
            _ => return None,
        };
        let mut q = Query::default();
        for item in items {
            let Filter::Equality(Ava { attribute, value }) = item else {
                return None;
            };
            let name = attribute.0.as_slice();
            let value = value.0.as_slice();
            if name.eq_ignore_ascii_case(b"DnsDomain") {
                q.domain = Some(value);
            } else if name.eq_ignore_ascii_case(b"DomainGuid") {
                q.guid = Some(value);
            } else if name.eq_ignore_ascii_case(b"DomainSid") {
                q.domain_sid = Some(value);
            } else if name.eq_ignore_ascii_case(b"User") {
                q.user = Some(value);
            } else if name.eq_ignore_ascii_case(b"NtVer") {
                q.version = Some(value);
            } else if name.eq_ignore_ascii_case(b"AAC")
                && let Ok(v) = <[u8; 4]>::try_from(value)
            {
                q.account_control = u32::from_le_bytes(v);
            }
        }
        Some(q)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn names_of_any_text_are_written_without_a_panic(names in proptest::collection::vec(".{0,80}", 0..6)) {
            let mut w = NameWriter::default();
            let mut total = 0;
            for n in &names {
                total += n.len();
                w.push(n);
            }
            prop_assert!(w.out.len() <= 2 * total + 2 * names.len() + 2);
        }
    }

    #[test]
    fn suffixes_are_written_once() {
        let mut w = NameWriter::default();
        assert!(w.push("a.example"));
        assert!(w.push("b.example"));
        assert!(w.push("a.example"));
        assert_eq!(w.out, b"\x01a\x07example\x00\x01b\xc0\x02\xc0\x00");
    }
}
