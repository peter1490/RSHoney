//! Pivoting on the client SYN: from one connection to every event and source whose TCP/IP
//! stack announced itself the same way.
//!
//! The values come from the flat `rshoney_connection_client_syn_*` columns, so a pivot is an
//! ordinary [`Filter`] that the ClickHouse store and the in-memory double both answer.
//! A [`SynFingerprint`] keeps what a sender's stack chooses (options and their order, window,
//! MSS, initial TTL, don't-fragment, quirks) and leaves out what differs from packet to packet
//! (sequence number, IP identification, timestamp values, lengths, payload).
//!
//! Every value is as the sender sent it: a fingerprint is a lead, not an identification.

use rsh_core::event::{ClientSynDetail, FlatRow, FlatValue};
use serde::{Deserialize, Serialize};

use crate::events::{AggregateQuery, Aggregation, Filter, SearchQuery, TimeRange};

/// Prefix of the client SYN columns.
const PREFIX: &str = "rshoney_connection_client_syn_";

/// The columns a fingerprint is read from, without the prefix.
const FIELDS: [&str; 14] = [
    "ip_version",
    "ip_ttl",
    "ip_df",
    "ip_options",
    "window",
    "mss",
    "window_scale",
    "sack_permitted",
    "layout",
    "ecn_setup",
    "options_malformed",
    "data_after_eol",
    "x2",
    "urgent",
];

fn column(field: &str) -> String {
    format!("{PREFIX}{field}")
}

/// How a pivot treats the TTL, which falls by one at every router.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TtlMatch {
    /// The same guessed initial TTL (32, 64, 128 or 255): any distance.
    #[default]
    Initial,
    /// The same TTL as observed.
    Exact,
    /// TTL not compared.
    Any,
}

/// How loosely a pivot compares two fingerprints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SynMatch {
    /// TTL.
    pub ttl: TtlMatch,
    /// Compare the MSS (it follows the path's MTU as well as the stack).
    pub mss: bool,
    /// Compare the window (some stacks derive it from the MSS).
    pub window: bool,
}

impl Default for SynMatch {
    fn default() -> Self {
        Self {
            ttl: TtlMatch::Initial,
            mss: true,
            window: true,
        }
    }
}

/// What a client SYN says about the sender's stack. `None`: the SYN did not say.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SynFingerprint {
    /// IP version.
    pub ip_version: Option<u8>,
    /// TTL or hop limit as observed.
    pub ttl: Option<u8>,
    /// Don't-fragment bit.
    pub df: Option<bool>,
    /// IPv4 options or IPv6 extension headers, hexadecimal.
    pub ip_options: Option<String>,
    /// TCP window.
    pub window: Option<u16>,
    /// MSS offered.
    pub mss: Option<u16>,
    /// Window-scale shift.
    pub window_scale: Option<u8>,
    /// SACK permitted.
    pub sack_permitted: Option<bool>,
    /// TCP option layout, wire order.
    pub layout: Option<String>,
    /// ECN setup.
    pub ecn_setup: Option<bool>,
    /// Malformed options.
    pub options_malformed: Option<bool>,
    /// Data after end-of-options.
    pub data_after_eol: Option<bool>,
    /// TCP reserved bits.
    pub reserved_bits: Option<u8>,
    /// Whether the urgent pointer was not zero.
    pub urgent_set: Option<bool>,
}

impl SynFingerprint {
    /// The columns to select so that [`SynFingerprint::from_row`] can read a row.
    pub fn columns() -> Vec<String> {
        FIELDS.iter().map(|f| column(f)).collect()
    }

    /// From the SYN of an event. `None` when it says nothing about the stack.
    pub fn from_detail(syn: &ClientSynDetail) -> Option<Self> {
        let ip = syn.ip.as_ref();
        Self {
            ip_version: ip.and_then(|i| i.version),
            ttl: ip.and_then(|i| i.ttl),
            df: ip.and_then(|i| i.df),
            ip_options: ip.and_then(|i| i.options.clone()),
            window: syn.window,
            mss: syn.mss,
            window_scale: syn.window_scale,
            sack_permitted: syn.sack_permitted,
            layout: syn.layout.clone(),
            ecn_setup: syn.ecn_setup,
            options_malformed: syn.options_malformed,
            data_after_eol: syn.data_after_eol,
            reserved_bits: syn.x2,
            urgent_set: syn.urgent.map(|u| u != 0),
        }
        .known()
    }

    /// From the SYN of an event.
    pub fn from_event(event: &rsh_core::Event) -> Option<Self> {
        Self::from_detail(event.rshoney.connection.as_ref()?.client_syn.as_ref()?)
    }

    /// From a stored row that selected [`SynFingerprint::columns`]. `None` when the row has
    /// no SYN.
    pub fn from_row(row: &FlatRow) -> Option<Self> {
        let get = |f: &str| row.get(&column(f));
        let number = |f: &str| match get(f) {
            Some(FlatValue::UInt(x)) => Some(*x),
            _ => None,
        };
        let byte = |f: &str| number(f).and_then(|x| u8::try_from(x).ok());
        let short = |f: &str| number(f).and_then(|x| u16::try_from(x).ok());
        let flag = |f: &str| match get(f) {
            Some(FlatValue::Bool(b)) => Some(*b),
            _ => None,
        };
        let text = |f: &str| match get(f) {
            Some(FlatValue::String(s)) => Some(s.clone()),
            _ => None,
        };
        Self {
            ip_version: byte("ip_version"),
            ttl: byte("ip_ttl"),
            df: flag("ip_df"),
            ip_options: text("ip_options"),
            window: short("window"),
            mss: short("mss"),
            window_scale: byte("window_scale"),
            sack_permitted: flag("sack_permitted"),
            layout: text("layout"),
            ecn_setup: flag("ecn_setup"),
            options_malformed: flag("options_malformed"),
            data_after_eol: flag("data_after_eol"),
            reserved_bits: byte("x2"),
            urgent_set: number("urgent").map(|u| u != 0),
        }
        .known()
    }

    /// `None` when neither the IP version, the window nor the option layout is known.
    fn known(self) -> Option<Self> {
        (self.ip_version.is_some() || self.window.is_some() || self.layout.is_some())
            .then_some(self)
    }

    /// The initial TTL the sender most likely used: the observed one rounded up to 32, 64,
    /// 128 or 255.
    pub fn initial_ttl(&self) -> Option<u8> {
        self.ttl.map(|t| match t {
            0..=32 => 32,
            33..=64 => 64,
            65..=128 => 128,
            _ => 255,
        })
    }

    /// A compact, stable text form for display and grouping:
    /// `version:initial_ttl:ip_option_bytes:mss:window,scale:layout:quirks`, with `-` where the
    /// SYN did not say. Quirks are `df`, `ecn`, `bad` (malformed options), `eol+` (data after
    /// end-of-options), `rsv` (reserved bits), `urg+` (urgent pointer).
    pub fn signature(&self) -> String {
        fn or_dash<T: std::fmt::Display>(v: Option<T>) -> String {
            v.map_or_else(|| "-".to_owned(), |x| x.to_string())
        }
        let quirks: Vec<&str> = [
            (self.df == Some(true), "df"),
            (self.ecn_setup == Some(true), "ecn"),
            (self.options_malformed == Some(true), "bad"),
            (self.data_after_eol == Some(true), "eol+"),
            (self.reserved_bits.is_some_and(|x| x != 0), "rsv"),
            (self.urgent_set == Some(true), "urg+"),
        ]
        .into_iter()
        .filter_map(|(set, name)| set.then_some(name))
        .collect();
        format!(
            "{}:{}:{}:{}:{},{}:{}:{}",
            or_dash(self.ip_version),
            or_dash(self.initial_ttl()),
            or_dash(self.ip_options.as_ref().map(|o| o.len() / 2)),
            or_dash(self.mss),
            or_dash(self.window),
            or_dash(self.window_scale),
            or_dash(self.layout.as_deref()),
            quirks.join(",")
        )
    }

    /// The rows whose SYN has this fingerprint, compared as `how` says. A value the
    /// fingerprint does not have matches only rows that do not have it either; rows without a
    /// SYN never match.
    pub fn filter(&self, how: SynMatch) -> Filter {
        let mut all = vec![Filter::or(
            ["ip_version", "window", "layout"].map(|f| Filter::NotNull { column: column(f) }),
        )];
        let mut want = |field: &str, value: Option<crate::events::Value>| {
            let column = column(field);
            all.push(match value {
                Some(value) => Filter::Eq { column, value },
                None => Filter::IsNull { column },
            });
        };
        let number = |v: Option<u64>| v.map(crate::events::Value::from);
        let flag = |v: Option<bool>| v.map(crate::events::Value::from);
        want("ip_version", number(self.ip_version.map(u64::from)));
        want("ip_df", flag(self.df));
        want(
            "ip_options",
            self.ip_options.clone().map(crate::events::Value::from),
        );
        if how.window {
            want("window", number(self.window.map(u64::from)));
        }
        if how.mss {
            want("mss", number(self.mss.map(u64::from)));
        }
        want("window_scale", number(self.window_scale.map(u64::from)));
        want("sack_permitted", flag(self.sack_permitted));
        want(
            "layout",
            self.layout.clone().map(crate::events::Value::from),
        );
        want("ecn_setup", flag(self.ecn_setup));
        want("options_malformed", flag(self.options_malformed));
        want("data_after_eol", flag(self.data_after_eol));
        want("x2", number(self.reserved_bits.map(u64::from)));
        match self.urgent_set {
            Some(true) => all.push(Filter::Gt {
                column: column("urgent"),
                value: 0_u64.into(),
            }),
            Some(false) => want("urgent", number(Some(0))),
            None => want("urgent", None),
        }
        match (how.ttl, self.ttl) {
            (TtlMatch::Any, _) => {}
            (_, None) => all.push(Filter::IsNull {
                column: column("ip_ttl"),
            }),
            (TtlMatch::Exact, Some(t)) => all.push(Filter::eq(&column("ip_ttl"), u64::from(t))),
            (TtlMatch::Initial, Some(_)) => {
                let top = self.initial_ttl().unwrap_or(u8::MAX);
                let above: u8 = match top {
                    64 => 32,
                    128 => 64,
                    255 => 128,
                    _ => 0,
                };
                if above > 0 {
                    all.push(Filter::Gt {
                        column: column("ip_ttl"),
                        value: u64::from(above).into(),
                    });
                }
                all.push(Filter::Le {
                    column: column("ip_ttl"),
                    value: u64::from(top).into(),
                });
            }
        }
        Filter::and(all)
    }

    /// The events with this fingerprint, newest first.
    pub fn events_query(&self, range: TimeRange, how: SynMatch, limit: u32) -> SearchQuery {
        SearchQuery::new(range, self.filter(how), limit)
    }

    /// The source addresses that sent this fingerprint, most events first.
    pub fn sources_query(&self, range: TimeRange, how: SynMatch, limit: u32) -> AggregateQuery {
        AggregateQuery {
            range,
            filter: self.filter(how),
            aggregation: Aggregation::TopN {
                column: "source_ip".into(),
                limit,
            },
        }
    }
}

/// The most frequent TCP option layouts of the range: where a pivot can start.
pub fn layouts_query(range: TimeRange, limit: u32) -> AggregateQuery {
    AggregateQuery {
        range,
        filter: Filter::NotNull {
            column: column("layout"),
        },
        aggregation: Aggregation::TopN {
            column: column("layout"),
            limit,
        },
    }
}
