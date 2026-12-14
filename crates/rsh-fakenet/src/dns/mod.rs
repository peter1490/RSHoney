//! DNS sinkhole: a sans-IO responder ([`DnsResponder`]) that answers every query from policy,
//! never recurses, and reports what was asked.

pub mod wire;

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::Transport;
use serde::{Deserialize, Serialize};

use crate::config::{Cidr, ConfigError, NamePattern};
use crate::events::{Answer, DnsDetail};
use wire::{Builder, Message, Name, Owner, Question, Section, Soa, class, rcode, rtype};

/// How sink addresses are handed out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum SinkAddressing {
    /// Every name resolves to the same addresses.
    Fixed {
        #[serde(default)]
        v4: Vec<Ipv4Addr>,
        #[serde(default)]
        v6: Vec<Ipv6Addr>,
    },
    /// Every name gets its own address from a pool, so that a later connection to that
    /// address reveals which name the twin resolved (useful for raw-TCP command and control).
    /// The pool must be routed to the fake internet's listeners.
    PerName {
        v4_pool: Cidr,
        #[serde(default)]
        v6_pool: Option<Cidr>,
        /// Names remembered; the oldest is recycled beyond this.
        max_names: usize,
    },
}

impl Default for SinkAddressing {
    fn default() -> Self {
        Self::Fixed {
            v4: Vec::new(),
            v6: Vec::new(),
        }
    }
}

/// Fixed answers for specific names (connectivity checks and the like).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsOverride {
    pub name: NamePattern,
    pub v4: Vec<Ipv4Addr>,
    pub v6: Vec<Ipv6Addr>,
    pub txt: Vec<String>,
    /// Answer NXDOMAIN for this name.
    pub nxdomain: bool,
}

impl Default for DnsOverride {
    fn default() -> Self {
        Self {
            name: NamePattern::parse(""),
            v4: Vec::new(),
            v6: Vec::new(),
            txt: Vec::new(),
            nxdomain: false,
        }
    }
}

/// Templates for synthesised records. Placeholders: `{name}` (the query name, lower case),
/// `{zone}` (its last `soa_zone_labels` labels), `{ip_dashed}` (PTR only: the address with
/// separators replaced by dashes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsTemplates {
    pub mx_exchange: String,
    pub mx_preference: u16,
    pub ns: Vec<String>,
    pub soa_mname: String,
    pub soa_rname: String,
    pub soa_serial: u32,
    pub soa_refresh: u32,
    pub soa_retry: u32,
    pub soa_expire: u32,
    /// Number of trailing labels taken as the zone for `{zone}` and SOA owner names.
    pub soa_zone_labels: u8,
    pub ptr: String,
}

impl Default for DnsTemplates {
    fn default() -> Self {
        Self {
            mx_exchange: "mail.{zone}".into(),
            mx_preference: 10,
            ns: vec!["ns1.{zone}".into(), "ns2.{zone}".into()],
            soa_mname: "ns1.{zone}".into(),
            soa_rname: "hostmaster.{zone}".into(),
            soa_serial: 1,
            soa_refresh: 7_200,
            soa_retry: 3_600,
            soa_expire: 1_209_600,
            soa_zone_labels: 2,
            ptr: "host-{ip_dashed}.localdomain".into(),
        }
    }
}

/// DNS sinkhole policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsPolicy {
    /// TTL of positive answers.
    pub ttl: u32,
    /// TTL (and SOA minimum) of negative answers.
    pub negative_ttl: u32,
    pub sink: SinkAddressing,
    /// Names answered NXDOMAIN.
    pub nxdomain: Vec<NamePattern>,
    /// Per-name fixed answers, checked first.
    pub overrides: Vec<DnsOverride>,
    pub templates: DnsTemplates,
    /// TXT strings returned for TXT queries (empty: NODATA).
    pub txt: Vec<String>,
    /// AA flag.
    pub authoritative: bool,
    /// RA flag.
    pub recursion_available: bool,
    /// UDP payload size advertised in EDNS responses.
    pub edns_udp_payload: u16,
    /// Answer `ANY` with the A and AAAA records (otherwise NODATA).
    pub any_returns_addresses: bool,
    /// Response code for classes other than IN and for zone transfers.
    pub refuse_rcode: u8,
}

impl Default for DnsPolicy {
    fn default() -> Self {
        Self {
            ttl: 300,
            negative_ttl: 60,
            sink: SinkAddressing::default(),
            nxdomain: Vec::new(),
            overrides: Vec::new(),
            templates: DnsTemplates::default(),
            txt: Vec::new(),
            authoritative: false,
            recursion_available: true,
            edns_udp_payload: 1_232,
            any_returns_addresses: true,
            refuse_rcode: 5,
        }
    }
}

impl DnsPolicy {
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        if self.refuse_rcode > 15 {
            return Err(ConfigError::new("dns.refuse_rcode must be <= 15"));
        }
        if let SinkAddressing::PerName {
            v4_pool,
            v6_pool,
            max_names,
        } = &self.sink
        {
            if !v4_pool.network.is_ipv4() || v4_pool.host_bits() < 2 {
                return Err(ConfigError::new(
                    "dns.sink.v4_pool must be an IPv4 block of at least /30",
                ));
            }
            if let Some(p) = v6_pool
                && (p.network.is_ipv4() || p.host_bits() < 2)
            {
                return Err(ConfigError::new("dns.sink.v6_pool must be an IPv6 block"));
            }
            if *max_names == 0 || *max_names > 1_000_000 {
                return Err(ConfigError::new(
                    "dns.sink.max_names must be in 1..=1000000",
                ));
            }
        }
        Ok(())
    }

    /// Whether the policy can answer A queries at all.
    pub fn has_v4_sink(&self) -> bool {
        match &self.sink {
            SinkAddressing::Fixed { v4, .. } => !v4.is_empty(),
            SinkAddressing::PerName { .. } => true,
        }
    }
}

/// Bidirectional map between names and per-name sink addresses.
#[derive(Debug)]
pub struct NameTable {
    v4_pool: Option<Cidr>,
    v6_pool: Option<Cidr>,
    capacity: usize,
    by_name: HashMap<String, (Option<Ipv4Addr>, Option<Ipv6Addr>)>,
    by_addr: HashMap<IpAddr, String>,
    order: VecDeque<String>,
    next_v4: u64,
    next_v6: u128,
    free_v4: Vec<Ipv4Addr>,
    free_v6: Vec<Ipv6Addr>,
}

fn usable_hosts(pool: &Cidr) -> u128 {
    let bits = pool.host_bits();
    if bits >= 127 {
        u128::MAX
    } else {
        // Skip the network address and the last address of the block.
        (1u128 << bits).saturating_sub(2)
    }
}

impl NameTable {
    fn new(policy: &DnsPolicy) -> Self {
        let (v4_pool, v6_pool, max) = match &policy.sink {
            SinkAddressing::PerName {
                v4_pool,
                v6_pool,
                max_names,
            } => (Some(*v4_pool), *v6_pool, *max_names),
            SinkAddressing::Fixed { .. } => (None, None, 0),
        };
        let mut capacity = max;
        for pool in [v4_pool, v6_pool].into_iter().flatten() {
            capacity = capacity.min(usize::try_from(usable_hosts(&pool)).unwrap_or(usize::MAX));
        }
        Self {
            v4_pool,
            v6_pool,
            capacity,
            by_name: HashMap::new(),
            by_addr: HashMap::new(),
            order: VecDeque::new(),
            next_v4: 0,
            next_v6: 0,
            free_v4: Vec::new(),
            free_v6: Vec::new(),
        }
    }

    /// The name a per-name sink address was handed out for.
    pub fn name_for(&self, ip: IpAddr) -> Option<String> {
        let ip = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        self.by_addr.get(&ip).cloned()
    }

    /// Number of names currently mapped.
    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    /// Whether no name is mapped.
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    fn evict_oldest(&mut self) {
        if let Some(old) = self.order.pop_front()
            && let Some((v4, v6)) = self.by_name.remove(&old)
        {
            if let Some(a) = v4 {
                self.by_addr.remove(&IpAddr::V4(a));
                self.free_v4.push(a);
            }
            if let Some(a) = v6 {
                self.by_addr.remove(&IpAddr::V6(a));
                self.free_v6.push(a);
            }
        }
    }

    fn alloc_v4(&mut self) -> Option<Ipv4Addr> {
        let pool = self.v4_pool?;
        if let Some(a) = self.free_v4.pop() {
            return Some(a);
        }
        let offset = u128::from(self.next_v4).checked_add(1)?;
        if offset > usable_hosts(&pool) {
            return None;
        }
        self.next_v4 = self.next_v4.checked_add(1)?;
        let IpAddr::V4(net) = pool.network else {
            return None;
        };
        let host = u32::from(net).checked_add(u32::try_from(offset).ok()?)?;
        Some(Ipv4Addr::from(host))
    }

    fn alloc_v6(&mut self) -> Option<Ipv6Addr> {
        let pool = self.v6_pool?;
        if let Some(a) = self.free_v6.pop() {
            return Some(a);
        }
        let offset = self.next_v6.checked_add(1)?;
        if offset > usable_hosts(&pool) {
            return None;
        }
        self.next_v6 = offset;
        let IpAddr::V6(net) = pool.network else {
            return None;
        };
        Some(Ipv6Addr::from(u128::from(net).checked_add(offset)?))
    }

    /// Addresses for `name`, allocating them if needed.
    fn assign(&mut self, name: &str) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
        if let Some(entry) = self.by_name.get(name) {
            return *entry;
        }
        if self.capacity == 0 {
            return (None, None);
        }
        while self.by_name.len() >= self.capacity {
            self.evict_oldest();
        }
        let v4 = self.alloc_v4();
        let v6 = self.alloc_v6();
        if let Some(a) = v4 {
            self.by_addr.insert(IpAddr::V4(a), name.to_owned());
        }
        if let Some(a) = v6 {
            self.by_addr.insert(IpAddr::V6(a), name.to_owned());
        }
        self.by_name.insert(name.to_owned(), (v4, v6));
        self.order.push_back(name.to_owned());
        (v4, v6)
    }
}

/// Result of handling one DNS message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsOutcome {
    /// Bytes to send back (`None`: drop silently).
    pub response: Option<Vec<u8>>,
    pub detail: DnsDetail,
    pub answer: Answer,
    pub notes: Vec<String>,
}

/// Sans-IO DNS sinkhole.
#[derive(Debug)]
pub struct DnsResponder {
    policy: DnsPolicy,
    names: Arc<Mutex<NameTable>>,
}

/// A record to encode: section, owner (`None`: the question name), type, TTL, RDATA.
type RecordSpec = (Section, Option<Name>, u16, u32, Vec<u8>);

struct Answers {
    rcode: u16,
    records: Vec<RecordSpec>,
    shown: Vec<String>,
}

impl Answers {
    fn new(rcode: u16) -> Self {
        Self {
            rcode,
            records: Vec::new(),
            shown: Vec::new(),
        }
    }
}

impl DnsResponder {
    /// A responder for `policy`.
    pub fn new(policy: DnsPolicy) -> Self {
        let names = Arc::new(Mutex::new(NameTable::new(&policy)));
        Self { policy, names }
    }

    /// The per-name address table (empty in fixed mode).
    pub fn names(&self) -> Arc<Mutex<NameTable>> {
        Arc::clone(&self.names)
    }

    /// The policy.
    pub fn policy(&self) -> &DnsPolicy {
        &self.policy
    }

    fn dropped(id: u16, reason: &str) -> DnsOutcome {
        DnsOutcome {
            response: None,
            detail: DnsDetail {
                id,
                qname: String::new(),
                qtype: 0,
                qtype_name: String::new(),
                qclass: 0,
                rcode: "DROPPED".into(),
                answers: Vec::new(),
            },
            answer: Answer::Refused {
                reason: reason.to_owned(),
            },
            notes: vec![reason.to_owned()],
        }
    }

    fn flags(&self, query: &wire::Header, rcode: u16) -> u16 {
        let mut f: u16 = 0x8000 | (u16::from(query.opcode()) << 11) | (rcode & 0x0f);
        if self.policy.authoritative {
            f |= 0x0400;
        }
        if query.rd() {
            f |= 0x0100;
        }
        if self.policy.recursion_available {
            f |= 0x0080;
        }
        if query.cd() {
            f |= 0x0010;
        }
        f
    }

    /// Handles one DNS message received over `transport`.
    pub fn respond(&self, query: &[u8], transport: Transport) -> DnsOutcome {
        let Ok(header) = wire::parse_header(query) else {
            return Self::dropped(0, "message shorter than a DNS header");
        };
        if header.is_response() {
            return Self::dropped(header.id, "unsolicited DNS response");
        }
        let msg = match wire::parse_message(query) {
            Ok(m) => m,
            Err(e) => {
                let b = Builder::new(header.id, self.flags(&header, rcode::FORMERR));
                return DnsOutcome {
                    response: Some(b.finish()),
                    detail: DnsDetail {
                        id: header.id,
                        qname: String::new(),
                        qtype: 0,
                        qtype_name: String::new(),
                        qclass: 0,
                        rcode: "FORMERR".into(),
                        answers: Vec::new(),
                    },
                    answer: Answer::Refused {
                        reason: format!("malformed query: {e}"),
                    },
                    notes: vec![format!("malformed query: {e}")],
                };
            }
        };
        let question = msg.questions.first().cloned();
        let answers = self.decide(&msg, question.as_ref());
        self.encode(&msg, question.as_ref(), answers, transport)
    }

    fn decide(&self, msg: &Message, q: Option<&Question>) -> Answers {
        let refuse = u16::from(self.policy.refuse_rcode);
        if msg.header.opcode() != 0 {
            return Answers::new(rcode::NOTIMP);
        }
        if let Some(e) = msg.edns
            && e.version > 0
        {
            return Answers::new(rcode::BADVERS);
        }
        let Some(q) = q else {
            return Answers::new(rcode::FORMERR);
        };
        if msg.header.qdcount != 1 {
            return Answers::new(rcode::FORMERR);
        }
        if q.qclass != class::IN && q.qclass != class::ANY {
            return Answers::new(refuse);
        }
        if q.qtype == rtype::AXFR || q.qtype == rtype::IXFR {
            return Answers::new(refuse);
        }
        let lname = q.name.to_lowercase();
        let zone = q
            .name
            .suffix(usize::from(self.policy.templates.soa_zone_labels.max(1)))
            .to_lowercase();
        let ovr = self
            .policy
            .overrides
            .iter()
            .find(|o| o.name.matches(&lname));
        let nx = ovr.map(|o| o.nxdomain).unwrap_or(false)
            || (ovr.is_none() && self.policy.nxdomain.iter().any(|p| p.matches(&lname)));
        if nx {
            let mut a = Answers::new(rcode::NXDOMAIN);
            self.push_soa(&mut a, Section::Authority, &q.name, &zone, &lname);
            return a;
        }
        let mut a = Answers::new(rcode::NOERROR);
        let ttl = self.policy.ttl;
        match q.qtype {
            rtype::A | rtype::AAAA | rtype::ANY => {
                if q.qtype == rtype::ANY && !self.policy.any_returns_addresses {
                    // NODATA below.
                } else {
                    let (v4s, v6s) = self.addresses(&lname, ovr);
                    if q.qtype != rtype::AAAA {
                        for ip in v4s {
                            a.records.push((
                                Section::Answer,
                                None,
                                rtype::A,
                                ttl,
                                wire::rdata_a(ip),
                            ));
                            a.shown.push(format!("A {ip}"));
                        }
                    }
                    if q.qtype != rtype::A {
                        for ip in v6s {
                            a.records.push((
                                Section::Answer,
                                None,
                                rtype::AAAA,
                                ttl,
                                wire::rdata_aaaa(ip),
                            ));
                            a.shown.push(format!("AAAA {ip}"));
                        }
                    }
                }
            }
            rtype::MX => {
                let t = &self.policy.templates;
                if let Ok(ex) = Name::parse(&expand(&t.mx_exchange, &lname, &zone, "")) {
                    a.shown
                        .push(format!("MX {} {}", t.mx_preference, ex.to_presentation()));
                    a.records.push((
                        Section::Answer,
                        None,
                        rtype::MX,
                        ttl,
                        wire::rdata_mx(t.mx_preference, &ex),
                    ));
                }
            }
            rtype::NS => {
                for tpl in &self.policy.templates.ns {
                    if let Ok(ns) = Name::parse(&expand(tpl, &lname, &zone, "")) {
                        a.shown.push(format!("NS {}", ns.to_presentation()));
                        a.records.push((
                            Section::Answer,
                            None,
                            rtype::NS,
                            ttl,
                            wire::rdata_name(&ns),
                        ));
                    }
                }
            }
            rtype::SOA => {
                self.push_soa(&mut a, Section::Answer, &q.name, &zone, &lname);
            }
            rtype::TXT => {
                let texts = ovr
                    .filter(|o| !o.txt.is_empty())
                    .map(|o| &o.txt)
                    .unwrap_or(&self.policy.txt);
                for t in texts {
                    a.shown.push(format!("TXT {t:?}"));
                    a.records
                        .push((Section::Answer, None, rtype::TXT, ttl, wire::rdata_txt(t)));
                }
            }
            rtype::PTR => {
                if let Some(ip) = reverse_ip(&q.name) {
                    let dashed = ip_dashed(ip);
                    if let Ok(target) =
                        Name::parse(&expand(&self.policy.templates.ptr, &lname, &zone, &dashed))
                    {
                        a.shown.push(format!("PTR {}", target.to_presentation()));
                        a.records.push((
                            Section::Answer,
                            None,
                            rtype::PTR,
                            ttl,
                            wire::rdata_name(&target),
                        ));
                    }
                }
            }
            _ => {}
        }
        if a.records.is_empty() {
            self.push_soa(&mut a, Section::Authority, &q.name, &zone, &lname);
        }
        a
    }

    fn addresses(&self, lname: &str, ovr: Option<&DnsOverride>) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
        if let Some(o) = ovr
            && (!o.v4.is_empty() || !o.v6.is_empty())
        {
            return (o.v4.clone(), o.v6.clone());
        }
        match &self.policy.sink {
            SinkAddressing::Fixed { v4, v6 } => (v4.clone(), v6.clone()),
            SinkAddressing::PerName { .. } => {
                let (v4, v6) = self.names.lock().assign(lname);
                (v4.into_iter().collect(), v6.into_iter().collect())
            }
        }
    }

    fn push_soa(&self, a: &mut Answers, section: Section, qname: &Name, zone: &str, lname: &str) {
        let t = &self.policy.templates;
        let owner = qname.suffix(usize::from(t.soa_zone_labels.max(1)));
        let (Ok(mname), Ok(rname)) = (
            Name::parse(&expand(&t.soa_mname, lname, zone, "")),
            Name::parse(&expand(&t.soa_rname, lname, zone, "")),
        ) else {
            return;
        };
        let soa = Soa {
            mname,
            rname,
            serial: t.soa_serial,
            refresh: t.soa_refresh,
            retry: t.soa_retry,
            expire: t.soa_expire,
            minimum: self.policy.negative_ttl,
        };
        let ttl = if section == Section::Answer {
            self.policy.ttl
        } else {
            self.policy.negative_ttl
        };
        if section == Section::Answer {
            a.shown.push(format!(
                "SOA {} {} {}",
                soa.mname.to_presentation(),
                soa.rname.to_presentation(),
                soa.serial
            ));
        }
        let owner = if owner == *qname { None } else { Some(owner) };
        a.records
            .push((section, owner, rtype::SOA, ttl, wire::rdata_soa(&soa)));
    }

    fn encode(
        &self,
        msg: &Message,
        q: Option<&Question>,
        answers: Answers,
        transport: Transport,
    ) -> DnsOutcome {
        let header = &msg.header;
        let ext = answers.rcode >> 4;
        let limit = match transport {
            Transport::Tcp => 65_535usize,
            Transport::Udp => match msg.edns {
                Some(e) => usize::from(
                    e.udp_payload
                        .max(512)
                        .min(self.policy.edns_udp_payload.max(512)),
                ),
                None => 512,
            },
        };
        let build = |with_records: bool, tc: bool| -> Vec<u8> {
            let mut flags = self.flags(header, answers.rcode);
            if tc {
                flags |= 0x0200;
            }
            let mut b = Builder::new(header.id, flags);
            if let Some(q) = q {
                b.question(q);
            }
            if with_records {
                for (section, owner, rt, ttl, rdata) in &answers.records {
                    let owner = match owner {
                        Some(n) => Owner::Name(n),
                        None => Owner::Question,
                    };
                    // RDATA built here is always far below 64 KiB.
                    let _ = b.record(*section, owner, *rt, class::IN, *ttl, rdata);
                }
            }
            if let Some(e) = msg.edns {
                b.opt(
                    self.policy.edns_udp_payload,
                    u8::try_from(ext).unwrap_or(0),
                    e.dnssec_ok,
                );
            }
            b.finish()
        };
        let mut notes = Vec::new();
        let mut response = build(true, false);
        if response.len() > limit {
            response = build(false, true);
            notes.push("truncated (TC)".to_owned());
        }
        let (qname, qtype, qclass) = match q {
            Some(q) => (q.name.to_presentation(), q.qtype, q.qclass),
            None => (String::new(), 0, 0),
        };
        let answer = match answers.rcode {
            rcode::NOERROR => {
                if answers.shown.is_empty() {
                    notes.push("nodata".to_owned());
                }
                Answer::Sinkholed
            }
            rcode::NXDOMAIN => Answer::NxDomain,
            other => Answer::Refused {
                reason: wire::rcode_name(other),
            },
        };
        DnsOutcome {
            response: Some(response),
            detail: DnsDetail {
                id: header.id,
                qname,
                qtype,
                qtype_name: wire::type_name(qtype),
                qclass,
                rcode: wire::rcode_name(answers.rcode),
                answers: answers.shown,
            },
            answer,
            notes,
        }
    }
}

fn expand(template: &str, name: &str, zone: &str, ip_dashed: &str) -> String {
    template
        .replace("{name}", name)
        .replace("{zone}", zone)
        .replace("{ip_dashed}", ip_dashed)
}

fn ip_dashed(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(a) => a.to_string().replace('.', "-"),
        IpAddr::V6(a) => a
            .segments()
            .iter()
            .map(|s| format!("{s:x}"))
            .collect::<Vec<_>>()
            .join("-"),
    }
}

/// Parses `d.c.b.a.in-addr.arpa` and the 32-nibble `ip6.arpa` form.
pub fn reverse_ip(name: &Name) -> Option<IpAddr> {
    let labels: Vec<String> = name
        .labels()
        .iter()
        .map(|l| String::from_utf8_lossy(l).to_ascii_lowercase())
        .collect();
    let n = labels.len();
    if n == 6 && labels.get(4)? == "in-addr" && labels.get(5)? == "arpa" {
        let mut octets = [0u8; 4];
        for (i, slot) in octets.iter_mut().enumerate() {
            let label = labels.get(3 - i)?;
            if label.is_empty() || label.len() > 3 || !label.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *slot = label.parse().ok()?;
        }
        return Some(IpAddr::V4(Ipv4Addr::from(octets)));
    }
    if n == 34 && labels.get(32)? == "ip6" && labels.get(33)? == "arpa" {
        let mut value: u128 = 0;
        for i in (0..32).rev() {
            let label = labels.get(i)?;
            if label.len() != 1 {
                return None;
            }
            let nibble = u128::from(u8::from_str_radix(label, 16).ok()?);
            value = (value << 4) | nibble;
        }
        return Some(IpAddr::V6(Ipv6Addr::from(value)));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::wire::{Builder, Question, class, parse_message, rtype};
    use super::*;

    fn fixed_policy() -> DnsPolicy {
        DnsPolicy {
            sink: SinkAddressing::Fixed {
                v4: vec![Ipv4Addr::new(10, 66, 0, 1)],
                v6: vec!["fd66::1".parse().unwrap()],
            },
            nxdomain: vec![NamePattern::parse("*.blocked.example")],
            overrides: vec![DnsOverride {
                name: NamePattern::parse("check.example"),
                v4: vec![Ipv4Addr::new(192, 0, 2, 55)],
                ..DnsOverride::default()
            }],
            txt: vec!["v=spf1 -all".into()],
            ..DnsPolicy::default()
        }
    }

    fn q(name: &str, qtype: u16) -> Vec<u8> {
        let mut b = Builder::new(0xbeef, 0x0100);
        b.question(&Question {
            name: Name::parse(name).unwrap(),
            qtype,
            qclass: class::IN,
        });
        b.finish()
    }

    #[test]
    fn a_query_gets_sink() {
        let r = DnsResponder::new(fixed_policy());
        let out = r.respond(&q("c2.evil.example", rtype::A), Transport::Udp);
        assert_eq!(out.answer, Answer::Sinkholed);
        assert_eq!(out.detail.answers, vec!["A 10.66.0.1"]);
        assert_eq!(out.detail.qname, "c2.evil.example");
        let resp = parse_message(&out.response.unwrap()).unwrap();
        assert_eq!(resp.header.id, 0xbeef);
        assert!(resp.header.is_response());
        assert_eq!(resp.header.ancount, 1);
        assert_eq!(resp.header.flags & 0x000f, 0);
    }

    #[test]
    fn aaaa_override_nxdomain_mx_txt_ptr() {
        let r = DnsResponder::new(fixed_policy());
        let aaaa = r.respond(&q("x.example", rtype::AAAA), Transport::Udp);
        assert_eq!(aaaa.detail.answers, vec!["AAAA fd66::1"]);
        let ovr = r.respond(&q("check.example", rtype::A), Transport::Udp);
        assert_eq!(ovr.detail.answers, vec!["A 192.0.2.55"]);
        let nx = r.respond(&q("a.blocked.example", rtype::A), Transport::Udp);
        assert_eq!(nx.answer, Answer::NxDomain);
        assert_eq!(nx.detail.rcode, "NXDOMAIN");
        let resp = parse_message(&nx.response.unwrap()).unwrap();
        assert_eq!(resp.header.nscount, 1);
        let mx = r.respond(&q("www.corp.example", rtype::MX), Transport::Udp);
        assert_eq!(mx.detail.answers, vec!["MX 10 mail.corp.example"]);
        let txt = r.respond(&q("corp.example", rtype::TXT), Transport::Udp);
        assert_eq!(txt.detail.answers, vec!["TXT \"v=spf1 -all\""]);
        let ptr = r.respond(&q("4.3.2.1.in-addr.arpa", rtype::PTR), Transport::Udp);
        assert_eq!(ptr.detail.answers, vec!["PTR host-1-2-3-4.localdomain"]);
        let other = r.respond(&q("x.example", 65), Transport::Udp);
        assert_eq!(other.answer, Answer::Sinkholed);
        assert!(other.notes.contains(&"nodata".to_owned()));
    }

    #[test]
    fn refuses_chaos_and_axfr_and_drops_responses() {
        let r = DnsResponder::new(fixed_policy());
        let mut b = Builder::new(1, 0);
        b.question(&Question {
            name: Name::parse("version.bind").unwrap(),
            qtype: rtype::TXT,
            qclass: 3,
        });
        let out = r.respond(&b.finish(), Transport::Udp);
        assert_eq!(out.detail.rcode, "REFUSED");
        let axfr = r.respond(&q("corp.example", rtype::AXFR), Transport::Tcp);
        assert_eq!(axfr.detail.rcode, "REFUSED");
        let mut response = q("x.example", rtype::A);
        response[2] |= 0x80;
        assert!(r.respond(&response, Transport::Udp).response.is_none());
        assert!(r.respond(&[1, 2, 3], Transport::Udp).response.is_none());
    }

    #[test]
    fn malformed_gets_formerr() {
        let r = DnsResponder::new(fixed_policy());
        let mut bad = vec![0, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        bad.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        let out = r.respond(&bad, Transport::Udp);
        assert_eq!(out.detail.rcode, "FORMERR");
        let resp = parse_message(&out.response.unwrap()).unwrap();
        assert_eq!(resp.header.flags & 0x0f, 1);
    }

    #[test]
    fn per_name_pool_maps_back() {
        let policy = DnsPolicy {
            sink: SinkAddressing::PerName {
                v4_pool: "198.18.0.0/30".parse().unwrap(),
                v6_pool: None,
                max_names: 100,
            },
            ..DnsPolicy::default()
        };
        let r = DnsResponder::new(policy);
        let a = r.respond(&q("one.example", rtype::A), Transport::Udp);
        assert_eq!(a.detail.answers, vec!["A 198.18.0.1"]);
        let b = r.respond(&q("two.example", rtype::A), Transport::Udp);
        assert_eq!(b.detail.answers, vec!["A 198.18.0.2"]);
        let again = r.respond(&q("ONE.example", rtype::A), Transport::Udp);
        assert_eq!(again.detail.answers, vec!["A 198.18.0.1"]);
        let names = r.names();
        assert_eq!(
            names
                .lock()
                .name_for("198.18.0.2".parse().unwrap())
                .as_deref(),
            Some("two.example")
        );
        // /30 has two usable hosts: a third name recycles the oldest address.
        let c = r.respond(&q("three.example", rtype::A), Transport::Udp);
        assert_eq!(c.detail.answers, vec!["A 198.18.0.1"]);
        assert_eq!(
            names
                .lock()
                .name_for("198.18.0.1".parse().unwrap())
                .as_deref(),
            Some("three.example")
        );
        assert_eq!(names.lock().len(), 2);
    }

    #[test]
    fn edns_badvers_and_truncation() {
        let policy = DnsPolicy {
            sink: SinkAddressing::Fixed {
                v4: (1..=60).map(|i| Ipv4Addr::new(10, 0, 0, i)).collect(),
                v6: Vec::new(),
            },
            ..DnsPolicy::default()
        };
        let r = DnsResponder::new(policy);
        let out = r.respond(&q("big.example", rtype::A), Transport::Udp);
        assert!(out.notes.iter().any(|n| n.contains("truncated")));
        let resp = parse_message(out.response.as_ref().unwrap()).unwrap();
        assert!(resp.header.flags & 0x0200 != 0);
        assert_eq!(resp.header.ancount, 0);
        let tcp = r.respond(&q("big.example", rtype::A), Transport::Tcp);
        assert_eq!(
            parse_message(&tcp.response.unwrap())
                .unwrap()
                .header
                .ancount,
            60
        );

        let mut b = Builder::new(5, 0x0100);
        b.question(&Question {
            name: Name::parse("x.example").unwrap(),
            qtype: rtype::A,
            qclass: class::IN,
        });
        let mut bytes = b.finish();
        // Hand-written OPT with version 1.
        bytes[11] = 1;
        bytes.extend_from_slice(&[0, 0, 41, 4, 0, 0, 1, 0, 0, 0, 0]);
        let out = r.respond(&bytes, Transport::Udp);
        assert_eq!(out.detail.rcode, "BADVERS");
        let resp = parse_message(&out.response.unwrap()).unwrap();
        assert_eq!(resp.edns.unwrap().ext_rcode, 1);
    }

    #[test]
    fn reverse_names() {
        let v6 =
            Name::parse("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa")
                .unwrap();
        assert_eq!(reverse_ip(&v6), Some("2001:db8::1".parse().unwrap()));
        assert_eq!(
            reverse_ip(&Name::parse("1.2.3.999.in-addr.arpa").unwrap()),
            None
        );
    }
}
