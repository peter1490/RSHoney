//! Turning an observation into a persona.
//!
//! Every value is read from the conversations or the kernel settings of the observation
//! where they can show it, and recorded with its origin. What an exchange of packets cannot
//! show (a bound never reached, a timer longer than the run) is taken from the kernel's
//! published behaviour and marked `assumed` in the provenance.

use std::collections::{BTreeMap, BTreeSet};

use super::Observation;
use super::analyze::{self, Seen};
use super::decode::{Body, Tcp};
use crate::persona::{
    AckRule, ActiveOpenSpec, ChecksumRule, CloseAction, ClosedPortProbes, CodeRule, ConnectionSpec,
    CookieWhen, DataAfterClose, DfRule, EchoSpec, EcnSpec, Exhausted, FieldRule16, FlowLabelRule,
    FragmentSpec, HalfOpenSpec, Icmp6ErrorSpec, IcmpBehaviour, IpBehaviour, IpIdMode, IpOverride,
    Ipv6Behaviour, Ipv6OptionSpec, Ipv6Override, IsnSpec, LayoutItem, MalformedPolicy, MssRule,
    NeighborSpec, NetPersona, OldAckLimit, OpenPortProbes, OptKind, OptionLayout, OptionSlot,
    OptionValues, OverlapPolicy, Padding, PathMtuSpec, PayloadIntegrity, PayloadRule, ProbeReply,
    Provenance, QuoteRule, RateLimit, RateScope, ReplyClass, ReplyQuirks, RetransmitSchedule,
    ReturnedRules, RtoSpec, SackBlocks, SeqRule, SynAckSpec, SynCondition, SynCookieSpec,
    SynDataPolicy, SynValidation, SynView, TcpBehaviour, TcpReply, TimestampClock, TosRule,
    TsEcrRule, TsOffset, UdpBehaviour, UdpClosedReply, UnreachableSpec, UrgentPointer, UrgentSpec,
    WindowGrowth, WindowRule,
};
use crate::wire::tcp::TcpFlags;

mod edge;

/// A persona and where each of its values comes from.
#[derive(Clone, Debug)]
pub struct Compiled {
    /// The persona.
    pub persona: NetPersona,
    /// Value name (as in the persona document) to the evidence behind it.
    pub provenance: BTreeMap<String, String>,
}

struct Build<'a> {
    o: &'a Observation,
    provenance: BTreeMap<String, String>,
}

type Result<T> = std::result::Result<T, String>;

/// A conversation's SYN-ACK window, the longest segment the prober sent, and per
/// acknowledgment the data acknowledged and the window offered, in bytes.
type AckSeries = (u32, u32, Vec<(u32, u32)>);

impl Build<'_> {
    fn note(&mut self, field: &str, how: impl Into<String>) {
        self.provenance.insert(field.to_owned(), how.into());
    }

    fn assumed(&mut self, field: &str, why: &str) {
        self.note(
            field,
            format!("assumed, not shown by the observation: {why}"),
        );
    }

    fn seen(&self, id: &str) -> Result<Vec<Seen>> {
        self.o.seen(id)
    }

    /// A kernel setting read on the observed system.
    fn setting(&mut self, field: &str, name: &str) -> Result<u64> {
        let v = self
            .o
            .sysctl(name)
            .ok_or_else(|| format!("the observation lacks the setting {name}"))?;
        self.note(field, format!("kernel setting {name} = {v}"));
        Ok(v)
    }

    /// The first SYN-ACK of a conversation.
    fn syn_ack(&self, id: &str) -> Result<(Seen, Tcp)> {
        let v = self.seen(id)?;
        let (s, t) = analyze::syn_ack(&v).ok_or_else(|| format!("{id}: no SYN-ACK"))?;
        Ok((s.clone(), t.clone()))
    }

    /// The first sent and first received packet that are not background.
    fn pair(&self, id: &str) -> Result<(Seen, Seen)> {
        let v = self.seen(id)?;
        let tx = v.iter().find(|s| s.tx());
        let rx = v.iter().find(|s| s.rx());
        match (tx, rx) {
            (Some(t), Some(r)) => Ok((t.clone(), r.clone())),
            _ => Err(format!("{id}: no exchange")),
        }
    }

    fn answered(&self, id: &str) -> Result<bool> {
        Ok(self.seen(id)?.iter().any(Seen::rx))
    }
}

/// The type-of-service rule that turns each request byte into the reply byte.
fn tos_rule(pairs: &[(u8, u8)]) -> Result<TosRule> {
    let fits = |f: &dyn Fn(u8) -> u8| pairs.iter().all(|(q, r)| f(*q) == *r);
    // Whether the byte is copied whole or without its ECN bits shows only where a request
    // had one of them set.
    let ecn_probed = pairs.iter().any(|(q, _)| q & 3 != 0);
    if fits(&|_| 0) {
        Ok(TosRule::Zero)
    } else if fits(&|q| q) {
        if !ecn_probed {
            return Err(format!(
                "copied type of service, but no request had an ECN bit set: {pairs:?}"
            ));
        }
        Ok(TosRule::Echo)
    } else if fits(&|q| q & 0xfc) {
        Ok(TosRule::EchoDscp)
    } else if fits(&|q| (q & 0x1e) | 0xc0) {
        Ok(TosRule::InternetControl)
    } else {
        Err(format!("no type-of-service rule fits {pairs:?}"))
    }
}

/// The don't-fragment rule for `(request, reply)` bits.
fn df_rule(pairs: &[(bool, bool)]) -> Result<DfRule> {
    let fits = |f: &dyn Fn(bool) -> bool| pairs.iter().all(|(q, r)| f(*q) == *r);
    if fits(&|_| true) {
        Ok(DfRule::Set)
    } else if fits(&|_| false) {
        Ok(DfRule::Clear)
    } else if fits(&|q| q) {
        Ok(DfRule::Echo)
    } else if fits(&|q| !q) {
        Ok(DfRule::Invert)
    } else {
        Err(format!("no don't-fragment rule fits {pairs:?}"))
    }
}

fn flags(t: &Tcp) -> TcpFlags {
    TcpFlags(t.flags)
}

impl Build<'_> {
    fn tos_of(&self, ids: &[&str]) -> Result<TosRule> {
        let mut pairs = Vec::new();
        for id in ids {
            let (q, r) = self.pair(id)?;
            pairs.push((q.ip.tos, r.ip.tos));
        }
        tos_rule(&pairs)
    }

    fn df_of(&self, ids: &[&str]) -> Result<DfRule> {
        let mut pairs = Vec::new();
        for id in ids {
            let (q, r) = self.pair(id)?;
            pairs.push((q.ip.df, r.ip.df));
        }
        df_rule(&pairs)
    }

    fn ip(&mut self) -> Result<IpBehaviour> {
        let (sa, _) = self.syn_ack("syn4/linux")?;
        self.note("ip.ttl", "syn4/linux");
        self.note("ip.df", "syn4/linux: the SYN-ACK");
        let df = if sa.ip.df { DfRule::Set } else { DfRule::Clear };
        let tos = self.tos_of(&["syn4/tos"])?;
        self.note(
            "ip.tos",
            "syn4/tos: the SYN-ACK to a SYN with a type of service",
        );

        let hz = self.ident_clock()?;
        let generators = BTreeMap::from([
            ("zero".to_owned(), IpIdMode::Zero),
            (
                "peer".to_owned(),
                IpIdMode::PerDestinationTicks { hz, buckets: 2048 },
            ),
            (
                "flow".to_owned(),
                IpIdMode::PerFlow {
                    step: 1,
                    buckets: 4096,
                },
            ),
        ]);
        self.check_ids()?;

        let mut per_class = BTreeMap::new();
        let mut class = |b: &mut Build<'_>,
                         class: ReplyClass,
                         name: &str,
                         df: Option<DfRule>,
                         tos: Option<TosRule>,
                         ip_id: Option<&str>,
                         from: &str| {
            b.note(&format!("ip.per_class.{name}"), from);
            per_class.insert(
                class,
                IpOverride {
                    ttl: None,
                    df,
                    tos,
                    ip_id: ip_id.map(str::to_owned),
                },
            );
        };

        let echo_df = self.df_of(&["icmp4/echo", "icmp4/echo-nodf"])?;
        let echo_tos = self.tos_of(&["icmp4/echo-tos", "icmp4/echo-ecn", "icmp4/echo-ect"])?;
        class(
            self,
            ReplyClass::IcmpEchoReply,
            "icmp_echo_reply",
            Some(echo_df),
            Some(echo_tos),
            Some("peer"),
            "icmp4/echo, icmp4/echo-nodf, icmp4/echo-tos, echo-ecn, echo-ect, echo-series",
        );
        let err_df = self.df_of(&["udp4/closed-4", "udp4/closed-nodf"])?;
        let err_tos = self.tos_of(&[
            "udp4/closed-tos",
            "udp4/closed-tos-ce",
            "udp4/closed-tos-all",
            "udp4/closed-4",
        ])?;
        class(
            self,
            ReplyClass::IcmpError,
            "icmp_error",
            Some(err_df),
            Some(err_tos),
            Some("peer"),
            "udp4/closed-4, udp4/closed-nodf, udp4/closed-tos, udp4/closed-series",
        );
        let info_df = self.df_of(&["icmp4/timestamp"])?;
        let info_tos = self.tos_of(&[
            "icmp4/timestamp",
            "icmp4/timestamp-tos",
            "icmp4/timestamp-ecn",
        ])?;
        class(
            self,
            ReplyClass::IcmpInfoReply,
            "icmp_info_reply",
            Some(info_df),
            Some(info_tos),
            Some("peer"),
            "icmp4/timestamp, icmp4/timestamp-tos, icmp4/timestamp-ecn",
        );
        let udp_df = self.df_of(&["udp4/echo"])?;
        class(
            self,
            ReplyClass::Udp,
            "udp",
            Some(udp_df),
            None,
            Some("peer"),
            "udp4/echo: the echo service's datagrams",
        );
        let closed_tos = self.tos_of(&[
            "probe4/closed/syn-tos",
            "probe4/closed/fin-tos",
            "probe4/closed/ecn-syn",
            "probe4/closed/ecn-fin",
            "probe4/closed/ecn-ack",
        ])?;
        class(
            self,
            ReplyClass::ClosedPortReset,
            "closed_port_reset",
            None,
            Some(closed_tos),
            None,
            "probe4/closed/syn-tos, fin-tos, ecn-syn, ecn-fin, ecn-ack",
        );
        let open_tos = self.tos_of(&[
            "probe4/open/ack-tos",
            "probe4/open/ecn-ack-ect",
            "probe4/open/ecn-ack-ce",
            "probe4/open/ecn-ack-all",
        ])?;
        class(
            self,
            ReplyClass::OpenPortReset,
            "open_port_reset",
            None,
            Some(open_tos),
            None,
            "probe4/open/ack-tos, ecn-ack-ect, ecn-ack-ce, ecn-ack-all",
        );
        class(
            self,
            ReplyClass::Established,
            "established",
            None,
            None,
            Some("flow"),
            "data4/push-large: consecutive identifiers within a connection",
        );
        class(
            self,
            ReplyClass::ActiveOpen,
            "active_open",
            None,
            None,
            Some("flow"),
            "active4/connect: the SYN carries a connection's identifier",
        );
        class(
            self,
            ReplyClass::Minisocket,
            "minisocket",
            None,
            None,
            Some("zero"),
            "fin4/listener-first and synrcv/old-seq: acknowledgments without a socket carry 0",
        );

        let fragments = Some(self.fragments4()?);
        let path_mtu = Some(self.path_mtu(4)?);
        self.note("ip.mtu", "the link of the observation");
        let drop_source_routed = self.drop_source_routed()?;
        let report_bad_options = self.report_bad_options()?;
        Ok(IpBehaviour {
            ttl: sa.ip.ttl,
            df,
            tos,
            ip_id: "zero".into(),
            ip_id_generators: generators,
            per_class,
            fragments,
            mtu: Some(self.o.reference.mtu),
            path_mtu,
            fragment_ip_id: None,
            drop_source_routed,
            report_bad_options,
        })
    }

    /// The clock behind the random part of per-destination identifiers: the smallest usual
    /// rate that explains every increment seen.
    fn ident_clock(&mut self) -> Result<u32> {
        let mut fastest = 0.0_f64;
        for id in ["icmp4/echo-series", "udp4/closed-series", "udp4/echo"] {
            let v = self.seen(id)?;
            let rx: Vec<&Seen> = v.iter().filter(|s| s.rx()).collect();
            for w in rx.windows(2) {
                let [a, b] = w else { continue };
                let step = (b.ip.id as u16).wrapping_sub(a.ip.id as u16);
                let dt = b.ms() - a.ms();
                if step == 0 {
                    return Err(format!("{id}: the identifier did not grow"));
                }
                if dt > 5.0 && step < 2000 {
                    fastest = fastest.max(f64::from(step - 1) * 1000.0 / dt);
                }
            }
        }
        // Replies are timed where they arrive, which stretches and shrinks single steps:
        // the tick the kernel was built with is taken where the observation records it.
        let (hz, how) = match self.o.sysctl("build/config_hz") {
            Some(hz) => (
                u32::try_from(hz).map_err(|e| e.to_string())?,
                "the kernel's build (CONFIG_HZ)",
            ),
            None => (
                [100u32, 250, 300, 1000]
                    .into_iter()
                    .find(|c| f64::from(*c) * 1.1 >= fastest)
                    .ok_or_else(|| {
                        format!("identifiers grow faster than any clock ({fastest:.0}/s)")
                    })?,
                "the slowest common tick that covers the fastest step",
            ),
        };
        self.note(
            "ip.ip_id_generators.peer",
            format!(
                "icmp4/echo-series, udp4/closed-series, udp4/echo: increments of up to \
                 {fastest:.0} a second; a {hz} Hz clock, {how}"
            ),
        );
        self.note(
            "ip.ip_id_generators.flow",
            "data4/push-large: one more per segment",
        );
        self.note(
            "ip.ip_id",
            "syn4/linux and probe4: SYN-ACK and reset carry 0",
        );
        Ok(hz)
    }

    fn check_ids(&self) -> Result<()> {
        let (sa, _) = self.syn_ack("syn4/linux")?;
        let (_, rst) = self.pair("probe4/closed/syn")?;
        if sa.ip.id != 0 || rst.ip.id != 0 {
            return Err("SYN-ACK or reset with a nonzero identifier".into());
        }
        let v = self.seen("data4/push-large")?;
        let ids: Vec<u16> = analyze::rx_tcp(&v)
            .filter(|(_, t)| !t.syn() && t.payload > 0)
            .map(|(s, _)| s.ip.id as u16)
            .collect();
        if ids.len() < 3 || !ids.windows(2).all(|w| w[1] == w[0].wrapping_add(1)) {
            return Err("data4/push-large: identifiers are not consecutive".into());
        }
        Ok(())
    }

    fn fragments4(&mut self) -> Result<FragmentSpec> {
        let timeout = self.fragment_timeout("frag4/timeout-first", "net/ipv4/ipfrag_time", 11)?;
        self.note(
            "ip.fragments.timeout_ms",
            "frag4/timeout-first and net/ipv4/ipfrag_time",
        );
        if self.answered("frag4/overlap")? || !self.answered("frag4/duplicate")? {
            return Err("frag4: overlap handling unlike the one known".into());
        }
        self.note(
            "ip.fragments.overlap",
            "frag4/overlap dropped, frag4/duplicate answered; which other overlaps survive is \
             the engine's `discard_partial`, compared with Linux by the linux_stack test",
        );
        self.note("ip.fragments.time_exceeded", "frag4/timeout-first");
        let trim = self.answered("frag4/odd")?;
        self.note("ip.fragments.trim_unaligned", "frag4/odd");
        self.note("ip.fragments.min_fragment_payload", "frag4/tiny answered");
        let empty_discards = self.empty_fragment_discards(4, "ip.fragments")?;
        let combine_ecn = self.fragment_ecn(4, "ip.fragments")?;
        Ok(FragmentSpec {
            timeout_ms: timeout,
            overlap: OverlapPolicy::DiscardPartial,
            time_exceeded: true,
            min_fragment_payload: 0,
            trim_unaligned: trim,
            empty_discards,
            combine_ecn,
        })
    }

    /// Whether a fragment without data costs the datagram it belongs to.
    fn empty_fragment_discards(&mut self, family: u8, prefix: &str) -> Result<bool> {
        let ids = [
            format!("frag{family}/empty-middle"),
            format!("frag{family}/empty-last"),
        ];
        let mut answered = 0;
        for id in &ids {
            answered += usize::from(self.echo_answered(id)?);
        }
        self.note(&format!("{prefix}.empty_discards"), ids.join(", "));
        match answered {
            0 => Ok(true),
            n if n == ids.len() => Ok(false),
            _ => Err(format!("{}: only some were answered", ids.join(", "))),
        }
    }

    /// Whether the ECN bits of the fragments of a datagram are combined.
    fn fragment_ecn(&mut self, family: u8, prefix: &str) -> Result<bool> {
        let mixed = [
            format!("frag{family}/ecn-not-ect"),
            format!("frag{family}/ecn-not-ce"),
        ];
        let mut answered = 0;
        for id in &mixed {
            answered += usize::from(self.echo_answered(id)?);
        }
        let marked = format!("frag{family}/ecn-ect-ce");
        self.note(
            &format!("{prefix}.combine_ecn"),
            format!("{}, {marked}", mixed.join(", ")),
        );
        if answered == mixed.len() {
            return Ok(false);
        }
        let v = self.seen(&marked)?;
        let congestion = v
            .iter()
            .find(|s| s.rx() && s.icmp().is_some_and(|m| m.kind == 0 || m.kind == 129))
            .is_some_and(|s| s.ip.tos & 3 == 3);
        if answered != 0 || !congestion {
            return Err(format!(
                "{}, {marked}: the ECN bits are handled unlike any rule known",
                mixed.join(", ")
            ));
        }
        Ok(true)
    }

    /// Whether an echo request of the conversation was answered with an echo reply.
    fn echo_answered(&self, id: &str) -> Result<bool> {
        Ok(analyze::rx_icmp(&self.seen(id)?).any(|(_, m)| m.kind == 0 || m.kind == 129))
    }

    /// The reassembly time: the setting, checked against when the error arrived.
    fn fragment_timeout(&self, id: &str, setting: &str, kind: u8) -> Result<u32> {
        let v = self.seen(id)?;
        let start = v
            .iter()
            .find(|s| s.tx())
            .ok_or_else(|| format!("{id}: empty"))?
            .ms();
        let at = analyze::rx_icmp(&v)
            .find(|(_, m)| m.kind == kind)
            .ok_or_else(|| format!("{id}: no time exceeded"))?
            .0
            .ms();
        let seconds = self
            .o
            .sysctl(setting)
            .ok_or_else(|| format!("the observation lacks the setting {setting}"))?;
        let expected = seconds as f64 * 1000.0;
        if at - start < expected - 1000.0 || at - start > expected + 3000.0 {
            return Err(format!(
                "{id}: time exceeded after {:.0} ms, {setting} is {seconds} s",
                at - start
            ));
        }
        u32::try_from(seconds * 1000).map_err(|e| e.to_string())
    }

    /// Whether the system split the answer to the last echo request or datagram of a
    /// conversation.
    fn ends_fragmented(&self, id: &str) -> Result<bool> {
        let v = self.seen(id)?;
        let last_probe = v
            .iter()
            .rposition(|s| {
                s.tx()
                    && (matches!(s.ip.body, Body::Udp { .. })
                        || s.icmp().is_some_and(|m| m.kind == 8 || m.kind == 128))
            })
            .ok_or_else(|| format!("{id}: no probe"))?;
        let after = v.get(last_probe..).unwrap_or(&[]);
        Ok(after.iter().any(|s| s.rx() && s.ip.fragment))
    }

    fn path_mtu(&mut self, family: u8) -> Result<PathMtuSpec> {
        let prefix = if family == 4 {
            "ip.path_mtu"
        } else {
            "ipv6.path_mtu"
        };
        let name = |f: &str| format!("{prefix}.{f}");
        let lifetime = if family == 4 {
            "net/ipv4/route/mtu_expires"
        } else {
            "net/ipv6/route/mtu_expires"
        };
        let lifetime = self.setting(&name("lifetime_ms"), lifetime)?;
        let min = if family == 4 {
            let min = self.setting(&name("min_mtu"), "net/ipv4/route/min_pmtu")?;
            // The first fragment after a report below the floor shows the floor in use.
            let v = self.seen("pmtu4/echo-300")?;
            let first = v
                .iter()
                .find(|s| s.rx() && s.ip.fragment && s.ip.offset == 0)
                .ok_or("pmtu4/echo-300: nothing was split")?;
            if u64::from(first.ip.len) != 20 + ((min.saturating_sub(20)) & !7) {
                return Err(format!(
                    "pmtu4/echo-300: a fragment of {} bytes with min_pmtu {min}",
                    first.ip.len
                ));
            }
            min
        } else {
            if self.ends_fragmented("pmtu6/echo-low")? {
                return Err("pmtu6/echo-low: a report under 1280 was believed".into());
            }
            self.note(
                &name("min_mtu"),
                "pmtu6/echo-low: a report of 1000 changes nothing",
            );
            1280
        };
        let clear_df = if family == 4 {
            let v = self.seen("pmtu4/udp-below-floor")?;
            let reply = v
                .iter()
                .find(|s| s.rx() && s.ip.offset == 0)
                .ok_or("pmtu4/udp-below-floor: no datagram")?;
            self.note(&name("clear_df_below_min"), "pmtu4/udp-below-floor");
            !reply.ip.df
        } else {
            false
        };
        let next = self.ends_fragmented(&format!("pmtu{family}/tcp-at-next"))?;
        self.note(
            &name("quote_next_byte"),
            format!("pmtu{family}/tcp-at-next"),
        );
        if self.ends_fragmented(&format!("pmtu{family}/tcp-beyond"))? {
            return Err(format!(
                "pmtu{family}/tcp-beyond: a quote of unsent data was believed"
            ));
        }
        let renewed = self.ends_fragmented(&format!("expiry{family}/renew"))?;
        let early = self.ends_fragmented(&format!("expiry{family}/early"))?;
        if early {
            return Err(format!(
                "expiry{family}/early: an early repeat renewed the entry, which is not modelled"
            ));
        }
        self.note(
            &name("renew_after_half"),
            format!("expiry{family}/renew against expiry{family}/early (entries of 10 s)"),
        );
        self.assumed(
            &name("udp_any_port"),
            "a quoted datagram counts when its socket exists; only an open port was quoted",
        );
        let advertise = {
            let id = format!("pmtu{family}/tcp");
            let v = self.seen(&id)?;
            let sizes: Vec<u16> = analyze::rx_tcp(&v)
                .filter(|(_, t)| t.syn())
                .filter_map(|(_, t)| t.parsed.mss)
                .collect();
            let [before, after] = sizes.as_slice() else {
                return Err(format!("{id}: not two SYN-ACKs with an MSS"));
            };
            self.note(
                &name("advertise_learned"),
                format!("{id}: a second connection advertises {after}, the first {before}"),
            );
            after < before
        };
        Ok(PathMtuSpec {
            min_mtu: u16::try_from(min).map_err(|e| e.to_string())?,
            lifetime_ms: u32::try_from(lifetime.saturating_mul(1000)).map_err(|e| e.to_string())?,
            clear_df_below_min: clear_df,
            udp_any_port: false,
            quote_next_byte: next,
            renew_after_half: renewed,
            advertise_learned: advertise,
            keep_df_on_syn_ack: clear_df && self.syn_ack_keeps_df(&name("keep_df_on_syn_ack"))?,
        })
    }

    /// Whether the SYN-ACK of a connection opened after a report below the floor still has
    /// the don't-fragment bit, its data not.
    fn syn_ack_keeps_df(&mut self, field: &str) -> Result<bool> {
        let id = "pmtu4/tcp-below-floor";
        let v = self.seen(id)?;
        let at = v
            .iter()
            .rposition(|s| s.rx() && s.tcp().is_some_and(Tcp::syn))
            .ok_or_else(|| format!("{id}: no second SYN-ACK"))?;
        let after = v.get(at..).unwrap_or(&[]);
        let data_clear = analyze::rx_tcp(after).any(|(s, t)| t.payload > 0 && !s.ip.df);
        if !data_clear {
            return Err(format!("{id}: the data of the second connection has DF"));
        }
        self.note(field, id);
        Ok(after.first().is_some_and(|s| s.ip.df))
    }

    // ---------------------------------------------------------------------------------------
    // TCP
    // ---------------------------------------------------------------------------------------

    fn isn(&mut self) -> Result<IsnSpec> {
        // The same addresses and ports again and again: the difference is the clock alone.
        let v = self.seen("isn4/same")?;
        let all: Vec<(f64, u32)> = analyze::rx_tcp(&v)
            .filter(|(_, t)| t.syn())
            .map(|(s, t)| (s.ms(), t.seq))
            .collect();
        let (Some(first), Some(last)) = (all.first(), all.last()) else {
            return Err("isn4/same: no SYN-ACK".into());
        };
        let span = last.0 - first.0;
        if all.len() < 3 || span < 50.0 {
            return Err("isn4/same: too short to show a clock".into());
        }
        let rate = f64::from(last.1.wrapping_sub(first.1)) * 1000.0 / span;
        // 64 ns a tick, the rate of Linux's sequence clock.
        let linux = 15_625_000u32;
        if analyze::snap(rate, &[linux], 0.05).is_some() {
            self.note(
                "tcp.isn",
                format!(
                    "isn4/same: one address pair's sequence grows at {rate:.0}/s, a clock of \
                     64 ns a tick under a keyed hash of the 4-tuple (isn4/ports)"
                ),
            );
            Ok(IsnSpec::HashedClock { clock_hz: linux })
        } else {
            self.note("tcp.isn", format!("isn4/same: no clock ({rate:.0}/s)"));
            Ok(IsnSpec::Random)
        }
    }

    fn timestamps(&mut self) -> Result<TimestampClock> {
        let v = self.seen("isn4/same")?;
        let all: Vec<(f64, u32)> = analyze::rx_tcp(&v)
            .filter(|(_, t)| t.syn())
            .filter_map(|(s, t)| Some((s.ms(), t.parsed.timestamp?.0)))
            .collect();
        let (Some(first), Some(last)) = (all.first(), all.last()) else {
            return Err("isn4/same: no timestamps".into());
        };
        let rate = f64::from(last.1.wrapping_sub(first.1)) * 1000.0 / (last.0 - first.0);
        let hz = analyze::snap(rate, &[100, 250, 1000], 0.08)
            .ok_or_else(|| format!("timestamp clock of {rate:.0} Hz"))?;
        self.note("tcp.timestamps.hz", format!("isn4/same: {rate:.0} Hz"));
        // One offset for every port of an address pair, another for another pair.
        let offsets = |id: &str| -> Result<Vec<f64>> {
            Ok(analyze::rx_tcp(&self.seen(id)?)
                .filter(|(_, t)| t.syn())
                .filter_map(|(s, t)| {
                    Some(f64::from(t.parsed.timestamp?.0) - s.ms() * f64::from(hz) / 1000.0)
                })
                .collect())
        };
        let ports = offsets("isn4/ports")?;
        let base = ports.first().copied().ok_or("isn4/ports: no SYN-ACK")?;
        if ports.iter().any(|o| (o - base).abs() > 200.0) {
            return Err("isn4/ports: the timestamp offset follows the port".into());
        }
        let others: Vec<f64> = ["syn4/linux", "syn4/mss", "syn6/linux"]
            .iter()
            .filter_map(|id| offsets(id).ok()?.first().copied())
            .collect();
        let offset = if others.iter().any(|o| (o - base).abs() > 3_600_000.0) {
            self.note(
                "tcp.timestamps.offset",
                "isn4/ports: one offset for every port of an address pair; other pairs \
                 (syn4/linux, syn4/mss, syn6/linux) have others",
            );
            TsOffset::RandomPerPeer
        } else {
            self.note("tcp.timestamps.offset", "one offset for every peer");
            TsOffset::RandomPerHost
        };
        Ok(TimestampClock { hz, offset })
    }

    /// The SYN of a conversation as layout conditions see it, with the SYN-ACK.
    fn view(&self, id: &str) -> Result<(SynView, Tcp, Tcp)> {
        let v = self.seen(id)?;
        let (_, syn) = analyze::first_tx_tcp(&v).ok_or_else(|| format!("{id}: no SYN"))?;
        let (_, sa) = analyze::syn_ack(&v).ok_or_else(|| format!("{id}: no SYN-ACK"))?;
        let view = SynView {
            mss: syn.parsed.mss,
            window_scale: syn.parsed.window_scale,
            sack_permitted: syn.parsed.sack_permitted,
            timestamp: syn.parsed.timestamp.is_some(),
            ecn_setup: flags(syn).has(TcpFlags::ECE | TcpFlags::CWR),
        };
        Ok((view, syn.clone(), sa.clone()))
    }

    /// The SYN-ACK conversations of one family.
    fn syn_ids(&self, family: u8) -> Vec<String> {
        let prefix = format!("syn{family}/");
        self.o
            .conversations
            .iter()
            .filter(|c| c.id.starts_with(&prefix) && c.variant == "default")
            .filter(|c| analyze::syn_ack(&analyze::seen(c)).is_some())
            .map(|c| c.id.clone())
            .collect()
    }

    fn syn_ack_spec(&mut self) -> Result<SynAckSpec> {
        let (_, linux) = self.syn_ack("syn4/linux")?;
        let mss = linux.parsed.mss.ok_or("syn4/linux: no MSS")?;
        let ws = linux
            .parsed
            .window_scale
            .ok_or("syn4/linux: no window scale")?;
        let (_, linux6) = self.syn_ack("syn6/linux")?;
        let mss6 = linux6.parsed.mss.ok_or("syn6/linux: no MSS")?;
        let (small, _) = (self.view("syn4/mss536")?, ());
        if small.2.parsed.mss != Some(mss) {
            return Err("syn4/mss536: the advertised MSS follows the peer's".into());
        }
        self.note("tcp.syn_ack.mss", "syn4/linux, syn4/mss536, syn4/mss9000");
        self.note("tcp.syn_ack.window_scale", "syn4/linux");

        let timestamps = |x: OptKind| SynCondition::Offered(x);
        let sack = SynCondition::Offered(OptKind::SackPermitted);
        let layout = OptionLayout {
            items: vec![
                LayoutItem {
                    when: SynCondition::Always,
                    emit: vec![OptionSlot::Mss],
                },
                LayoutItem {
                    when: SynCondition::All(vec![sack.clone(), timestamps(OptKind::Timestamp)]),
                    emit: vec![OptionSlot::SackPermitted, OptionSlot::Timestamp],
                },
                LayoutItem {
                    when: SynCondition::All(vec![
                        sack.clone(),
                        SynCondition::NotOffered(OptKind::Timestamp),
                    ]),
                    emit: vec![OptionSlot::Nop, OptionSlot::Nop, OptionSlot::SackPermitted],
                },
                LayoutItem {
                    when: SynCondition::All(vec![
                        SynCondition::NotOffered(OptKind::SackPermitted),
                        timestamps(OptKind::Timestamp),
                    ]),
                    emit: vec![OptionSlot::Nop, OptionSlot::Nop, OptionSlot::Timestamp],
                },
                LayoutItem {
                    when: timestamps(OptKind::WindowScale),
                    emit: vec![OptionSlot::Nop, OptionSlot::WindowScale],
                },
            ],
            padding: Padding::Eol,
        };

        let limit = u16::MAX;
        let window = WindowRule::WholeSegments { limit };
        let mut checked = 0;
        for family in [4u8, 6] {
            let own = if family == 4 { mss } else { mss6 };
            for id in self.syn_ids(family) {
                let (view, syn, sa) = self.view(&id)?;
                let seg = own - if view.timestamp { 12 } else { 0 };
                let want = (limit / seg) * seg;
                if sa.window != want {
                    return Err(format!(
                        "{id}: window {}, whole segments give {want}",
                        sa.window
                    ));
                }
                let values = OptionValues {
                    mss: own,
                    window_scale: ws,
                    timestamp: sa.parsed.timestamp.unwrap_or_default(),
                    sack_blocks: SackBlocks::default(),
                };
                let rendered = layout.render(&view, &values).bytes;
                if rendered != sa.options {
                    return Err(format!(
                        "{id}: options {:02x?}, the layout gives {rendered:02x?}",
                        sa.options
                    ));
                }
                if let (Some((tsval, _)), Some((_, tsecr))) =
                    (syn.parsed.timestamp, sa.parsed.timestamp)
                    && tsval != tsecr
                {
                    return Err(format!("{id}: TSecr does not echo"));
                }
                checked += 1;
            }
        }
        self.note(
            "tcp.syn_ack.window",
            format!("the window of all {checked} SYN-ACKs of syn4/* and syn6/*"),
        );
        self.note(
            "tcp.syn_ack.options",
            format!("the option bytes of all {checked} SYN-ACKs of syn4/* and syn6/*"),
        );
        self.note("tcp.syn_ack.tsecr", "syn4/*, syn6/*");

        let (_, _, ecn) = self.view("syn4/ecn")?;
        let (_, _, ect) = self.view("syn4/ecn-ect")?;
        let setup_reply = TcpFlags(ecn.flags & (TcpFlags::ECE | TcpFlags::CWR));
        let refuse = ect.flags & TcpFlags::ECE == 0;
        self.note("tcp.syn_ack.ecn.setup_reply", "syn4/ecn");
        self.note("tcp.syn_ack.ecn.refuse_ect_syn", "syn4/ecn-ect");
        let ecn = self.ecn_feedback(EcnSpec {
            setup_reply,
            mark_data_ect: false,
            refuse_ect_syn: refuse,
            echo_congestion: false,
            cwr_on_repeated_data: false,
            window_on_echo_percent: None,
            retransmissions_not_ect: false,
        })?;

        let retransmit = self.schedule("rto4/synack", "tcp.syn_ack.retransmit", &[32_000])?;
        Ok(SynAckSpec {
            window,
            window_scale: ws,
            mss: MssRule {
                value: mss,
                clamp_to_peer: false,
            },
            options: layout,
            tsecr: TsEcrRule::Echo,
            ecn,
            quirks: ReplyQuirks::default(),
            retransmit,
        })
    }

    /// The waits between a SYN or SYN-ACK and its repeats: what the conversation shows,
    /// followed by `later`, the waits beyond its end.
    fn schedule(&mut self, id: &str, field: &str, later: &[u32]) -> Result<RetransmitSchedule> {
        let v = self.seen(id)?;
        let syns: Vec<f64> = analyze::rx_tcp(&v)
            .filter(|(_, t)| t.syn())
            .map(|(s, _)| s.ms())
            .collect();
        // The first one may have waited for address resolution, so a passive open counts
        // from the SYN that asked.
        let mut times = syns.clone();
        if let Some((s, _)) = analyze::first_tx_tcp(&v).filter(|(_, t)| t.syn() && !t.has_ack())
            && let Some(first) = times.first_mut()
        {
            *first = s.ms();
        }
        let waits: Vec<u32> = analyze::gaps(&times)
            .into_iter()
            .map(|g| analyze::round_to(g, 1000))
            .collect();
        if waits.len() < 4 || waits.contains(&0) {
            return Err(format!("{id}: waits {waits:?}"));
        }
        self.note(
            &format!("{field}.timeouts_ms"),
            format!(
                "{id}: the first {} waits; the last {} assumed (beyond the run)",
                waits.len(),
                later.len()
            ),
        );
        self.note(
            &format!("{field}.on_exhausted"),
            format!("{id}: no reset seen"),
        );
        let mut timeouts_ms = waits;
        timeouts_ms.extend_from_slice(later);
        Ok(RetransmitSchedule {
            timeouts_ms,
            on_exhausted: Exhausted::Silent,
        })
    }

    /// The reply rule shared by `ids`: the flags, sequence and acknowledgment rules that fit
    /// every exchange, `Silent` when none was answered.
    fn reply(&self, ids: &[String], open_syn: bool) -> Result<ProbeReply> {
        let mut replies = Vec::new();
        let mut silent = 0;
        for id in ids {
            let v = self.seen(id)?;
            let (_, probe) = analyze::first_tx_tcp(&v).ok_or_else(|| format!("{id}: no probe"))?;
            match analyze::first_rx_tcp(&v) {
                Some((_, r)) => replies.push((id, probe.clone(), r.clone())),
                None => silent += 1,
            }
        }
        if replies.is_empty() {
            return Ok(ProbeReply::Silent);
        }
        if silent > 0 {
            return Err(format!("{ids:?}: some answered, some not"));
        }
        if open_syn && replies.iter().all(|(_, _, r)| r.syn()) {
            return Ok(ProbeReply::Handshake);
        }
        let first = replies.first().map(|(_, _, r)| (r.flags, r.window));
        if replies
            .iter()
            .any(|(_, _, r)| Some((r.flags, r.window)) != first || !r.options.is_empty())
        {
            return Err(format!(
                "{ids:?}: replies differ in flags, window or options"
            ));
        }
        let (bits, window) = first.unwrap_or_default();
        let seq_rules = [SeqRule::Zero, SeqRule::ProbeAck, SeqRule::ProbeAckPlus1];
        let seq = seq_rules
            .into_iter()
            .find(|rule| {
                replies.iter().all(|(_, p, r)| match rule {
                    SeqRule::Zero => r.seq == 0,
                    SeqRule::ProbeAck => r.seq == p.ack,
                    SeqRule::ProbeAckPlus1 => r.seq == p.ack.wrapping_add(1),
                    SeqRule::Random | SeqRule::Isn => false,
                })
            })
            .ok_or_else(|| format!("{ids:?}: no sequence rule"))?;
        let ack_rules = [
            AckRule::Zero,
            AckRule::ProbeSeqPlusLen,
            AckRule::ProbeSeqPlus1,
            AckRule::ProbeSeq,
            AckRule::ProbeAck,
        ];
        let ack = ack_rules
            .into_iter()
            .find(|rule| {
                replies.iter().all(|(_, p, r)| match rule {
                    AckRule::Zero => r.ack == 0,
                    AckRule::ProbeSeqPlusLen => r.ack == p.seq.wrapping_add(p.len()),
                    AckRule::ProbeSeqPlus1 => r.ack == p.seq.wrapping_add(1),
                    AckRule::ProbeSeq => r.ack == p.seq,
                    AckRule::ProbeAck => r.ack == p.ack,
                    AckRule::Random => false,
                })
            })
            .ok_or_else(|| format!("{ids:?}: no acknowledgment rule"))?;
        Ok(ProbeReply::Reply(TcpReply {
            flags: TcpFlags(bits),
            seq,
            ack,
            window,
            options: Vec::new(),
            padding: Padding::Eol,
            data: Default::default(),
            quirks: ReplyQuirks::default(),
            ip: IpOverride::default(),
        }))
    }

    /// The reply of a port to probes of the named conversations, in both families.
    fn class(&mut self, port: &str, field: &str, names: &[&str]) -> Result<ProbeReply> {
        let ids: Vec<String> = [4, 6]
            .iter()
            .flat_map(|f| names.iter().map(move |n| format!("probe{f}/{port}/{n}")))
            .collect();
        let open_syn = port == "open" && field == "syn";
        let reply = self.reply(&ids, open_syn)?;
        self.note(
            &format!("tcp.{port}_port.{field}"),
            format!("probe4/{port}/ and probe6/{port}/ {}", names.join(", ")),
        );
        Ok(reply)
    }

    fn open_port(&mut self) -> Result<OpenPortProbes> {
        let syn = self.class("open", "syn", &["syn", "synpsh", "ecnsyn"])?;
        if syn != ProbeReply::Handshake {
            return Err("probe/open/syn: no handshake".into());
        }
        Ok(OpenPortProbes {
            syn_fin: self.class("open", "syn_fin", &["synfin"])?,
            syn_ack: self.class("open", "syn_ack", &["synack"])?,
            null: self.class("open", "null", &["null"])?,
            ack: self.class("open", "ack", &["ack", "ack-tos", "ack-data", "finack"])?,
            fin: self.class("open", "fin", &["fin", "fin-tos"])?,
            xmas: self.class("open", "xmas", &["xmas"])?,
            other: self.class("open", "other", &["urg", "psh"])?,
        })
    }

    fn closed_port(&mut self) -> Result<ClosedPortProbes> {
        Ok(ClosedPortProbes {
            syn: self.class(
                "closed",
                "syn",
                &["syn", "syn-tos", "syn-data", "synpsh", "ecnsyn"],
            )?,
            syn_fin: self.class("closed", "syn_fin", &["synfin"])?,
            syn_ack: self.class("closed", "syn_ack", &["synack"])?,
            null: self.class("closed", "null", &["null"])?,
            ack: self.class("closed", "ack", &["ack", "ack-tos", "ack-data", "finack"])?,
            fin: self.class("closed", "fin", &["fin", "fin-tos"])?,
            xmas: self.class("closed", "xmas", &["xmas"])?,
            other: self.class("closed", "other", &["urg", "psh"])?,
        })
    }

    /// Whether the system sends a pure acknowledgment after the last packet the prober sent
    /// that `probe` picks.
    fn acked_after(&self, id: &str, probe: impl Fn(&Tcp) -> bool) -> Result<bool> {
        let v = self.seen(id)?;
        let at = v
            .iter()
            .position(|s| s.tx() && s.tcp().is_some_and(&probe))
            .ok_or_else(|| format!("{id}: the probe is missing"))?;
        let next = v
            .get(at + 1..)
            .unwrap_or(&[])
            .iter()
            .take_while(|s| s.rx() || s.tcp().is_some_and(&probe))
            .find(|s| s.rx());
        Ok(next
            .and_then(Seen::tcp)
            .is_some_and(|t| t.flags == TcpFlags::ACK && t.payload == 0))
    }

    /// Whether an acknowledgment that echoes a timestamp nobody sent leaves the connection
    /// half open and is answered.
    fn checks_tsecr(&self) -> Result<bool> {
        let bare = |t: &Tcp| !t.syn() && !t.rst() && t.payload == 0;
        let future = self.acked_after("synrcv/tsecr-future", bare)?;
        let past = self.acked_after("synrcv/tsecr-past", bare)?;
        let zero = self.acked_after("synrcv/tsecr-zero", bare)?;
        match (future, past, zero) {
            (true, true, false) => Ok(true),
            (false, false, false) => Ok(false),
            other => Err(format!("synrcv/tsecr-*: future, past, zero: {other:?}")),
        }
    }

    /// Whether a half-open connection judges a segment as a listener does: a wrong
    /// acknowledgment number first, then the timestamps for any flags, and only then resets
    /// and SYNs. It shows as resets and SYN+ACKs that leave the connection usable.
    fn listener_order(&self) -> Result<bool> {
        let ids = [
            "synrcv4/rstack-badack",
            "synrcv4/synack-badack",
            "synrcv4/rst-badts",
            "synrcv4/rst-oldts",
            "synrcv4/syn-badts",
        ];
        let mut served = Vec::new();
        for id in ids {
            served.push(analyze::rx_tcp(&self.seen(id)?).any(|(_, t)| t.payload > 0));
        }
        if served.iter().all(|s| !s) {
            return Ok(false);
        }
        if !served.iter().all(|s| *s) {
            return Err(format!("{ids:?}: still usable afterwards: {served:?}"));
        }
        // The same order for what is answered.
        let v = self.seen("synrcv4/badack-badts")?;
        if !analyze::rx_tcp(&v).any(|(_, t)| t.rst()) {
            return Err("synrcv4/badack-badts: no reset".into());
        }
        let no_ack = |t: &Tcp| !t.syn() && t.flags & TcpFlags::ACK == 0;
        if !self.acked_after("synrcv4/noack-badts", no_ack)? {
            return Err("synrcv4/noack-badts: not acknowledged".into());
        }
        Ok(true)
    }

    /// Whether the acknowledgment of a half-open connection copies the DSCP of what it
    /// answers.
    fn half_open_ack_dscp(&self) -> Result<bool> {
        let id = "tos4/half-open";
        let v = self.seen(id)?;
        let at = v
            .iter()
            .position(|s| s.tx() && s.ip.tos != 0 && s.tcp().is_some_and(|t| !t.syn()))
            .ok_or_else(|| format!("{id}: no probe"))?;
        let sent = v.get(at).map_or(0, |s| s.ip.tos);
        let reply = v
            .get(at..)
            .unwrap_or(&[])
            .iter()
            .find(|s| s.rx())
            .ok_or_else(|| format!("{id}: not answered"))?;
        match reply.ip.tos {
            0 => Ok(false),
            t if t == sent & 0xfc && sent & 3 != 0 => Ok(true),
            t => Err(format!("{id}: {sent:#04x} answered with {t:#04x}")),
        }
    }

    /// Whether a reset closed the connection of a conversation that sends one the system can
    /// only obey if it takes it as exact: the prober's later segment then meets no
    /// connection and is answered with a reset.
    fn reset_taken(&self, id: &str) -> Result<bool> {
        Ok(analyze::rx_tcp(&self.seen(id)?).any(|(_, t)| t.rst()))
    }

    fn reset_after_fin(&mut self) -> Result<bool> {
        let one = self.reset_taken("reset/after-fin")?;
        if self.reset_taken("reset/after-fin-2")? {
            return Err("reset/after-fin-2: a reset two bytes early was taken".into());
        }
        self.note(
            "tcp.connection.reset_after_peer_fin",
            "reset/after-fin, reset/after-fin-2",
        );
        Ok(one)
    }

    /// Whether the FIN travels on the last data segment when data is still unsent as the
    /// application closes.
    fn fin_on_last_data(&mut self) -> Result<bool> {
        let mut with_data = Vec::new();
        for id in ["close4/two-small", "close4/answer-16000"] {
            let v = self.seen(id)?;
            if !analyze::rx_tcp(&v).any(|(_, t)| t.fin()) {
                return Err(format!("{id}: no FIN"));
            }
            with_data.push(analyze::rx_tcp(&v).any(|(_, t)| t.fin() && t.payload > 0));
        }
        self.note(
            "tcp.connection.fin_on_last_data",
            "close4/two-small, close4/answer-16000",
        );
        match with_data.as_slice() {
            [a, b] if a == b => Ok(*a),
            _ => Err("close4/*: the FIN travels with data in one conversation only".into()),
        }
    }

    /// Whether a retransmission repeats segments as they were first sent: the prober stays
    /// silent after data of which only the first part has left.
    fn retransmit_as_sent(&mut self) -> Result<bool> {
        let id = "quiet4/m300x4-nosack";
        let v = self.seen(id)?;
        let data: Vec<u32> = analyze::rx_tcp(&v)
            .filter(|(_, t)| t.payload > 0 && !t.syn())
            .map(|(_, t)| t.payload)
            .collect();
        let (Some(first), true) = (data.first(), data.len() > 1) else {
            return Err(format!("{id}: nothing was sent twice"));
        };
        self.note("tcp.connection.retransmit_as_sent", id);
        Ok(data.iter().all(|n| n == first))
    }

    /// Whether a retransmission takes the FIN, which left alone, along with the data.
    fn retransmit_collapse(&mut self) -> Result<bool> {
        let id = "quiet4/c1000-nosack";
        let v = self.seen(id)?;
        if !analyze::rx_tcp(&v).any(|(_, t)| t.fin() && t.payload == 0) {
            return Err(format!("{id}: the FIN did not leave alone"));
        }
        self.note("tcp.connection.retransmit_collapse", id);
        Ok(analyze::rx_tcp(&v).any(|(_, t)| t.fin() && t.payload > 0))
    }

    /// Whether the acknowledgment of the first segment of `id` that arrives a second time
    /// echoes its timestamp.
    fn echoes_repeat(&self, id: &str) -> Result<bool> {
        let v = self.seen(id)?;
        let mut end: Option<u32> = None;
        for (at, t) in v
            .iter()
            .enumerate()
            .filter_map(|(at, s)| Some((at, s.tcp().filter(|_| s.tx())?)))
        {
            let len = t.payload + u32::from(t.fin()) + u32::from(t.syn());
            let past = t.seq.wrapping_add(len);
            let again = len > 0 && end.is_some_and(|e| (past.wrapping_sub(e) as i32) <= 0);
            if !again {
                if len > 0 {
                    end = Some(past);
                }
                continue;
            }
            let sent = t
                .parsed
                .timestamp
                .ok_or_else(|| format!("{id}: no timestamp"))?
                .0;
            let echo = analyze::rx_tcp(v.get(at..).unwrap_or(&[]))
                .find(|(_, a)| a.payload == 0 && !a.syn())
                .and_then(|(_, a)| a.parsed.timestamp)
                .ok_or_else(|| format!("{id}: the repetition was not acknowledged"))?
                .1;
            return Ok(echo == sent);
        }
        Err(format!("{id}: nothing was sent twice"))
    }

    /// Whether what arrives a second time moves the timestamp to echo.
    fn ts_recent_from_duplicates(&mut self) -> Result<bool> {
        let data = self.echoes_repeat("dup4/data")?;
        if self.echoes_repeat("dup4/fin")? != data
            || self.echoes_repeat("dup4/fin-close-wait")? != data
        {
            return Err("dup4/*: data, a FIN and a FIN in CLOSE-WAIT disagree".into());
        }
        if self.echoes_repeat("dup4/old-bytes")? {
            return Err("dup4/old-bytes: bytes older than the last ones moved the echo".into());
        }
        self.note(
            "tcp.connection.ts_recent_from_duplicates",
            "dup4/data, dup4/fin, dup4/fin-close-wait; not dup4/old-bytes",
        );
        Ok(data)
    }

    /// Whether a FIN counts in SACK blocks, and one received again is reported.
    fn sack_covers_fin(&mut self) -> Result<bool> {
        // The block reported for data with a FIN ahead of a hole.
        let id = "fin4/hole";
        let v = self.seen(id)?;
        let sent = v
            .iter()
            .find(|s| s.tx() && s.tcp().is_some_and(|t| t.fin() && t.payload > 0))
            .and_then(Seen::tcp)
            .ok_or_else(|| format!("{id}: no FIN with data"))?;
        let block = analyze::rx_tcp(&v)
            .find_map(|(_, t)| t.parsed.sack_blocks.first().copied())
            .ok_or_else(|| format!("{id}: no SACK block"))?;
        let counted = match block.1.wrapping_sub(sent.seq).checked_sub(sent.payload) {
            Some(1) => true,
            Some(0) => false,
            _ => return Err(format!("{id}: a block of {block:?}")),
        };
        // A FIN that arrives a second time.
        let id = "fin4/again";
        let v = self.seen(id)?;
        let reported = analyze::rx_tcp(&v).any(|(_, t)| !t.parsed.sack_blocks.is_empty());
        if reported != counted {
            return Err(format!(
                "{id} and fin4/hole disagree about whether a FIN counts in SACK blocks"
            ));
        }
        self.note("tcp.connection.sack_covers_fin", "fin4/hole, fin4/again");
        Ok(counted)
    }

    /// Whether queued data waits for the persist timer while the window is smaller than a
    /// segment, with nothing in flight.
    fn holds_window_limited(&mut self) -> Result<bool> {
        let mut held = Vec::new();
        for (id, window) in [("window/reopen-500", 500u16), ("window/reopen-128", 1)] {
            let v = self.seen(id)?;
            let opened = v
                .iter()
                .position(|s| s.tx() && s.tcp().is_some_and(|t| t.window == window))
                .ok_or_else(|| format!("{id}: the window was not reopened"))?;
            let at = v.get(opened).map_or(0.0, Seen::ms);
            let after = analyze::rx_tcp(v.get(opened..).unwrap_or(&[]))
                .find(|(_, t)| t.payload > 0)
                .map(|(s, _)| s.ms() - at)
                .ok_or_else(|| format!("{id}: nothing was sent into the window"))?;
            held.push(after > 150.0);
        }
        self.note(
            "tcp.connection.hold_window_limited",
            "window/reopen-500, window/reopen-128",
        );
        match held.as_slice() {
            [a, b] if a == b => Ok(*a),
            _ => Err("window/reopen-*: held in one conversation, sent at once in the other".into()),
        }
    }

    /// Whether the congestion window starts again after the connection was idle.
    fn slow_start_after_idle(&mut self) -> Result<bool> {
        Ok(self.setting(
            "tcp.connection.slow_start_after_idle",
            "net/ipv4/tcp_slow_start_after_idle",
        )? != 0)
    }

    fn connection(&mut self) -> Result<ConnectionSpec> {
        let (_, sa) = self.syn_ack("syn4/linux")?;
        self.note(
            "tcp.connection.rcv_buffer",
            "the window of syn4/linux's SYN-ACK",
        );
        let wmem = self
            .o
            .sysctls
            .get("net/ipv4/tcp_wmem")
            .and_then(|v| v.split_whitespace().nth(2))
            .and_then(|v| v.parse().ok())
            .ok_or("the observation lacks net/ipv4/tcp_wmem")?;
        self.note(
            "tcp.connection.snd_buffer",
            "kernel setting net/ipv4/tcp_wmem (maximum)",
        );
        let cwnd = self.initial_window()?;
        let max_retransmits =
            self.setting("tcp.connection.max_retransmits", "net/ipv4/tcp_retries2")?;
        let fin_wait = self.setting(
            "tcp.connection.fin_wait2_timeout_ms",
            "net/ipv4/tcp_fin_timeout",
        )?;
        let time_wait = self.time_wait()?;
        let tail_probe = self.tail_probe()?;
        let variance = self.variance_floor()?;
        let (quick, on_read) = self.quick_acks()?;
        let interval = self.invalid_interval()?;
        let push = self.push_every()?;

        let seg = self.seen("data4/w100")?;
        let data = analyze::rx_tcp(&seg)
            .find(|(_, t)| t.payload > 0)
            .ok_or("data4/w100: no data")?
            .1;
        if !data.options.starts_with(&[1, 1, 8, 10]) {
            return Err("data4/w100: segments carry other options".into());
        }
        self.note(
            "tcp.connection.segment_options",
            "data4/w100 (timestamps) and ooo4/holes (SACK blocks)",
        );
        let segment_options = OptionLayout {
            items: vec![
                LayoutItem {
                    when: SynCondition::Offered(OptKind::Timestamp),
                    emit: vec![OptionSlot::Nop, OptionSlot::Nop, OptionSlot::Timestamp],
                },
                LayoutItem {
                    when: SynCondition::Offered(OptKind::SackPermitted),
                    emit: vec![OptionSlot::Nop, OptionSlot::Nop, OptionSlot::SackBlocks],
                },
            ],
            padding: Padding::Eol,
        };

        let abort = self.seen("reset/abort")?;
        let (_, rst) = analyze::rx_tcp(&abort)
            .find(|(_, t)| t.rst())
            .ok_or("reset/abort: no reset")?;
        let reset_flags = flags(rst);
        let current = rst.window != 0;
        self.note("tcp.connection.reset_flags", "reset/abort");
        self.note(
            "tcp.connection.reset_window_current",
            "reset/abort: the reset carries the connection's window",
        );

        let with_options = !rst.options.is_empty();
        self.note("tcp.connection.reset_with_options", "reset/abort");

        let keepalive = self.seen("keepalive/unanswered")?;
        let keepalive_resets = analyze::rx_tcp(&keepalive).any(|(_, t)| t.rst());
        self.note(
            "tcp.connection.keepalive_timeout_resets",
            "keepalive/unanswered",
        );
        let delay_fin_ack = self.fin_ack_waits()?;
        let minshall = self.short_segment_overtakes()?;
        let unscaled = self.unscaled_window_is_kept()?;
        let window_growth = self.window_growth()?;
        let timestamp_hz = self.timestamps()?.hz;
        let probe_floor_ms = self.probe_floor(timestamp_hz)?;
        let sample_handshake = self.handshake_is_sampled()?;

        let unread = self.seen("fin4/unread")?;
        let close_unread = if analyze::rx_tcp(&unread).any(|(_, t)| t.rst()) {
            CloseAction::Reset
        } else {
            CloseAction::Fin
        };
        self.note("tcp.connection.close_with_unread_data", "fin4/unread");
        let after = self.seen("fin4/data-after-close")?;
        let data_after_close = if analyze::rx_tcp(&after).any(|(_, t)| t.rst()) {
            DataAfterClose::Reset
        } else {
            DataAfterClose::Ack
        };
        self.note("tcp.connection.data_after_close", "fin4/data-after-close");
        let challenge = self.acked_after("challenge4/rst-inwindow", Tcp::rst)?;
        self.note("tcp.connection.challenge_ack", "challenge4/rst-inwindow");
        let ignore_unsent = !self
            .seen("challenge4/ack-future")?
            .iter()
            .rev()
            .take_while(|s| !s.tx() || s.tcp().is_some_and(|t| !t.rst()))
            .any(|s| s.rx() && s.tcp().is_some_and(|t| t.payload == 0 && !t.syn()))
            || !self.acked_after("challenge4/ack-future", |t| t.payload == 0 && !t.syn())?;
        self.note("tcp.connection.ignore_unsent_ack", "challenge4/ack-future");

        let dsack = self.seen("challenge4/data-old")?;
        let dsack = analyze::rx_tcp(&dsack).any(|(_, t)| !t.parsed.sack_blocks.is_empty());
        self.note("tcp.connection.dsack", "challenge4/data-old");

        let urgent_zero = self.echoed("urgent/zero")? < self.sent("urgent/zero")?;
        self.note(
            "tcp.connection.urgent",
            "urgent/middle, urgent/zero: the urgent byte is not read",
        );
        if self.echoed("urgent/middle")? >= self.sent("urgent/middle")? {
            return Err("urgent/middle: the urgent byte stayed in the stream".into());
        }

        let half_open = HalfOpenSpec {
            ack_unacceptable: self.acked_after("synrcv/old-seq", |t| !t.syn() && !t.rst())?,
            reset_on_syn: {
                let v = self.seen("synrcv/new-syn")?;
                analyze::rx_tcp(&v).any(|(_, t)| t.rst() && t.seq == 0)
            },
            challenge_rst: self.acked_after("synrcv/rst-inwindow", Tcp::rst)?,
            // Data after the reset finds no connection.
            reset_on_rst: {
                let v = self.seen("synrcv/rst-inwindow")?;
                analyze::rx_tcp(&v).any(|(_, t)| t.rst())
            },
            check_tsecr: self.checks_tsecr()?,
            ack_echoes_dscp: self.half_open_ack_dscp()?,
            ack_number_first: self.listener_order()?,
        };
        self.note(
            "tcp.connection.half_open",
            "synrcv/old-seq, synrcv/new-syn, synrcv/rst-inwindow, synrcv/tsecr-*, \
             tos4/half-open; synrcv4/*-badts, synrcv4/*-badack, synrcv4/rst-oldts",
        );

        self.assumed(
            "tcp.connection.old_ack_limit",
            "challenge4/ack-old is challenged; the bound is that of the kernel's source",
        );
        self.assumed(
            "tcp.connection.ignore_data_after_fin",
            "kernel source (tcp_data_queue)",
        );
        self.assumed(
            "tcp.connection.silent_rst_in_time_wait",
            "kernel source (tcp_timewait_state_process)",
        );
        self.assumed(
            "tcp.connection.half_window_segments_above",
            "kernel source (tcp_bound_to_half_wnd)",
        );
        self.assumed("tcp.connection.reassembly", "kernel source");
        self.assumed("tcp.connection.sack_recovery", "kernel source");
        self.assumed("tcp.connection.newreno", "kernel source");
        self.note(
            "tcp.connection.nagle",
            "data4/push-burst: small writes are gathered",
        );
        self.assumed("tcp.connection.on_retransmit_exhausted", "kernel source");
        self.assumed(
            "tcp.connection.ack_every_segments",
            "ack/pairs: one per two",
        );
        self.assumed(
            "tcp.connection.delayed_ack_ms",
            "TCP_ATO_MIN; ack/delayed-echo shows 41 ms",
        );
        self.note(
            "tcp.connection.rto",
            "rto4/synack (initial); kernel source for the bounds TCP_RTO_MIN and TCP_RTO_MAX",
        );

        Ok(ConnectionSpec {
            rcv_buffer: u32::from(sa.window),
            window_growth,
            probe_floor_ms,
            snd_buffer: wmem,
            initial_cwnd_segments: cwnd,
            rto: RtoSpec {
                initial_ms: 1000,
                min_ms: 200,
                max_ms: 120_000,
                variance_min_ms: variance,
                sample_handshake,
            },
            max_retransmits: u8::try_from(max_retransmits).map_err(|e| e.to_string())?,
            on_retransmit_exhausted: Exhausted::Silent,
            delayed_ack_ms: 40,
            ack_every_segments: 2,
            keepalive: None,
            keepalive_timeout_resets: keepalive_resets,
            delay_fin_ack,
            half_open_icmp_aborts: self.half_open_aborts(4)?,
            half_open_icmp6_aborts: self.half_open_aborts(6)?,
            retransmit_into_zero_window: self.retransmit_into_zero_window()?,
            undo_spurious_recovery: self.undo_spurious_recovery()?,
            window_grows_by_acked: self.window_grows_by_acked()?,
            slow_start_after_idle: self.slow_start_after_idle()?,
            reset_at_sack_edge: {
                self.note("tcp.connection.reset_at_sack_edge", "reset/sack-edge");
                self.reset_taken("reset/sack-edge")?
            },
            reset_after_peer_fin: self.reset_after_fin()?,
            sack_covers_fin: self.sack_covers_fin()?,
            fin_on_last_data: self.fin_on_last_data()?,
            retransmit_as_sent: self.retransmit_as_sent()?,
            retransmit_collapse: self.retransmit_collapse()?,
            ts_recent_from_duplicates: self.ts_recent_from_duplicates()?,
            hold_window_limited: self.holds_window_limited()?,
            accept_straddling_window: self.accept_straddling_window()?,
            time_wait_ms: time_wait,
            fin_wait2_timeout_ms: u32::try_from(fin_wait * 1000).map_err(|e| e.to_string())?,
            close_with_unread_data: close_unread,
            challenge_ack: challenge,
            segment_options,
            reset_flags,
            reset_window: 0,
            reassembly: OverlapPolicy::First,
            sack_recovery: true,
            newreno: true,
            nagle: true,
            nagle_minshall: minshall,
            unscaled_window_in_segments: unscaled,
            urgent: UrgentSpec {
                pointer: UrgentPointer::AfterLast,
                out_of_band: true,
                zero_is_first: urgent_zero,
                read_stops_at_mark: self.read_stops_at_mark()?,
            },
            data_after_close,
            old_ack_limit: OldAckLimit::MaxWindowAcked,
            half_open,
            ignore_data_after_fin: true,
            silent_rst_in_time_wait: true,
            half_window_segments_above: Some(536),
            quick_acks: quick,
            ack_on_read: on_read,
            interactive_ack: self.interactive()?,
            invalid_ack_interval_ms: interval,
            ignore_unsent_ack: ignore_unsent,
            tail_loss_probe: tail_probe,
            push_every_segments: push,
            dsack,
            reset_window_current: current,
            reset_with_options: with_options,
        })
    }

    /// Payload bytes the prober sent in a conversation.
    fn sent(&self, id: &str) -> Result<u64> {
        Ok(self
            .seen(id)?
            .iter()
            .filter(|s| s.tx())
            .filter_map(|s| Some(u64::from(s.tcp()?.payload)))
            .sum())
    }

    /// Payload bytes the system sent back.
    fn echoed(&self, id: &str) -> Result<u64> {
        Ok(self
            .seen(id)?
            .iter()
            .filter(|s| s.rx())
            .filter_map(|s| Some(u64::from(s.tcp()?.payload)))
            .sum())
    }

    /// Data segments of the first flight, before the prober acknowledged any.
    fn initial_window(&mut self) -> Result<u16> {
        let v = self.seen("data4/flight")?;
        // One flight shares a timestamp; the tail loss probe that follows it (new data sent
        // past the window when no acknowledgment comes) has a later one.
        let mut count = 0u16;
        let mut first = None;
        for s in &v {
            let Some(t) = s.tcp() else { continue };
            if s.rx() && t.payload > 0 {
                let ts = t.parsed.timestamp.ok_or("data4/flight: no timestamps")?.0;
                // A tail loss probe with new data follows no sooner than a timer tick pair.
                if ts.wrapping_sub(*first.get_or_insert(ts)) > 5 {
                    break;
                }
                count += 1;
            } else if first.is_some() && s.tx() {
                break;
            }
        }
        if count == 0 {
            return Err("data4/flight: no flight".into());
        }
        self.note(
            "tcp.connection.initial_cwnd_segments",
            "data4/flight: segments sent at once before the first acknowledgment",
        );
        Ok(count)
    }

    fn time_wait(&mut self) -> Result<u32> {
        let early = self.seen("fin4/timewait-early")?;
        let late = self.seen("fin4/timewait-late")?;
        let last_rst = |v: &[Seen]| {
            v.iter()
                .rev()
                .find_map(|s| s.rx().then(|| s.tcp().map(Tcp::rst)).flatten())
        };
        match (last_rst(&early), last_rst(&late)) {
            (Some(false), Some(true)) => {
                self.note(
                    "tcp.connection.time_wait_ms",
                    "fin4/timewait-early (55 s: acknowledged) and -late (66 s: reset); 60 s is \
                     TCP_TIMEWAIT_LEN",
                );
                Ok(60_000)
            }
            other => Err(format!("fin4/timewait: {other:?}")),
        }
    }

    /// Whether the first repeat of a segment does not back off.
    fn tail_probe(&mut self) -> Result<bool> {
        let gaps = self.data_gaps("rto4/data")?;
        let (Some(a), Some(b)) = (gaps.first(), gaps.get(1)) else {
            return Err("rto4/data: too few repeats".into());
        };
        self.note(
            "tcp.connection.tail_loss_probe",
            format!("rto4/data: the first two repeats come {a:.0} and {b:.0} ms apart"),
        );
        Ok(b / a < 1.5)
    }

    /// The waits between a data segment and its repeats.
    fn data_gaps(&self, id: &str) -> Result<Vec<f64>> {
        let v = self.seen(id)?;
        let mut by_seq: BTreeMap<u32, Vec<f64>> = BTreeMap::new();
        for (s, t) in analyze::rx_tcp(&v).filter(|(_, t)| t.payload > 0 && !t.syn()) {
            by_seq.entry(t.seq).or_default().push(s.ms());
        }
        let longest = by_seq
            .values()
            .max_by_key(|v| v.len())
            .ok_or_else(|| format!("{id}: no data"))?;
        Ok(analyze::gaps(longest))
    }

    /// The least variance term of the timeout: after steady round trips, how far past the
    /// round trip the first timeout falls.
    fn variance_floor(&mut self) -> Result<u32> {
        let v = self.seen("rto4/data-steady")?;
        // Round trips: a data segment and the acknowledgment the prober sent for it.
        let mut sent: BTreeMap<u32, f64> = BTreeMap::new();
        let mut trips = Vec::new();
        for s in &v {
            let Some(t) = s.tcp() else { continue };
            if s.rx() && t.payload > 0 {
                sent.entry(t.seq.wrapping_add(t.payload)).or_insert(s.ms());
            } else if s.tx()
                && t.payload == 0
                && let Some(at) = sent.remove(&t.ack)
            {
                trips.push(s.ms() - at);
            }
        }
        let rtt = analyze::median(&trips).ok_or("rto4/data-steady: no round trip")?;
        let wait = *self
            .data_gaps("rto4/data-steady")?
            .first()
            .ok_or("rto4/data-steady: no repeat")?;
        let floor = if wait - rtt >= 150.0 { 200 } else { 0 };
        self.note(
            "tcp.connection.rto.variance_min_ms",
            format!("rto4/data-steady: round trips of {rtt:.0} ms, then a timeout of {wait:.0} ms"),
        );
        Ok(floor)
    }

    /// How many data segments get their own acknowledgment at the start, and whether a
    /// short pushed segment is acknowledged when read after that.
    fn quick_acks(&mut self) -> Result<(u8, bool)> {
        // Pairs of full segments: each is acknowledged by itself until the quota is spent.
        let v = self.seen("ack/pairs")?;
        let mut last = None;
        let mut single = 0u8;
        let mut size = 0;
        for s in &v {
            let Some(t) = s.tcp() else { continue };
            if s.tx() {
                size = size.max(t.payload);
                continue;
            }
            if t.syn() {
                continue;
            }
            if let Some(prev) = last {
                if t.ack.wrapping_sub(prev) > size {
                    break;
                }
                if t.ack != prev {
                    single = single.saturating_add(1);
                }
            } else {
                single = single.saturating_add(1);
            }
            last = Some(t.ack);
        }
        let quick = if (15..=18).contains(&single) {
            16
        } else {
            single
        };
        self.note(
            "tcp.connection.quick_acks",
            format!("ack/pairs: {single} segments acknowledged one by one (TCP_MAX_QUICKACKS 16)"),
        );
        let small = self.seen("ack/quick")?;
        let sent = small
            .iter()
            .filter(|s| s.tx() && s.tcp().is_some_and(|t| t.payload > 0))
            .count();
        let acks = small
            .iter()
            .filter(|s| s.rx() && s.tcp().is_some_and(|t| t.payload == 0 && !t.syn()))
            .count();
        let on_read = acks + 2 >= sent && sent > usize::from(quick);
        self.note(
            "tcp.connection.ack_on_read",
            format!("ack/quick: {acks} acknowledgments for {sent} short pushed segments"),
        );
        Ok((quick, on_read))
    }

    /// Whether replies that come quickly make acknowledgments ride on them.
    fn interactive(&mut self) -> Result<bool> {
        let v = self.seen("ack/piggyback")?;
        let requests = v
            .iter()
            .filter(|s| s.tx() && s.tcp().is_some_and(|t| t.payload > 0))
            .count();
        let bare = v
            .iter()
            .filter(|s| s.rx() && s.tcp().is_some_and(|t| t.payload == 0 && !t.syn()))
            .count();
        self.note(
            "tcp.connection.interactive_ack",
            format!("ack/piggyback: {bare} bare acknowledgments for {requests} requests"),
        );
        Ok(bare * 3 < requests)
    }

    fn invalid_interval(&mut self) -> Result<u32> {
        let v = self.seen("challenge4/ack-old")?;
        let old: Vec<f64> = v
            .iter()
            .filter(|s| s.tx() && s.tcp().is_some_and(|t| t.payload == 0 && !t.rst()))
            .skip(2)
            .map(Seen::ms)
            .collect();
        let first = old.first().copied().ok_or("challenge4/ack-old: no probe")?;
        let answers = v
            .iter()
            .filter(|s| s.rx() && s.ms() >= first && s.tcp().is_some_and(|t| t.payload == 0))
            .count();
        if answers * 2 > old.len() {
            self.note(
                "tcp.connection.invalid_ack_interval_ms",
                "challenge4/ack-old: no limit",
            );
            return Ok(0);
        }
        let ms = self.setting(
            "tcp.connection.invalid_ack_interval_ms",
            "net/ipv4/tcp_invalid_ratelimit",
        )?;
        u32::try_from(ms).map_err(|e| e.to_string())
    }

    /// The usual number of full segments from one PSH to the next in long writes.
    fn push_every(&mut self) -> Result<u8> {
        let mut runs: BTreeMap<u8, u32> = BTreeMap::new();
        for c in &self.o.conversations {
            if !c.id.starts_with("data4/") {
                continue;
            }
            let v = analyze::seen(c);
            let mut segments: Vec<(u32, u32, bool)> = Vec::new();
            let mut isn = None;
            for (_, t) in analyze::rx_tcp(&v) {
                if t.syn() {
                    isn = Some(t.seq);
                } else if t.payload > 0
                    && let Some(i) = isn
                {
                    let at = t.seq.wrapping_sub(i);
                    if segments.iter().all(|(a, _, _)| *a != at) {
                        segments.push((at, t.payload, t.psh()));
                    }
                }
            }
            segments.sort_unstable();
            let full = segments.iter().map(|(_, l, _)| *l).max().unwrap_or(0);
            let mut run = 0u8;
            for (_, len, psh) in segments {
                if len < full {
                    run = 0;
                    continue;
                }
                run = run.saturating_add(1);
                if psh {
                    *runs.entry(run).or_default() += 1;
                    run = 0;
                }
            }
        }
        let total: u32 = runs.values().sum();
        // The mean run: where the marks fall varies from run to run, and what is to be kept
        // is how often one comes.
        let sum: u32 = runs
            .iter()
            .map(|(length, n)| u32::from(*length).saturating_mul(*n))
            .sum();
        let every = sum
            .saturating_add(total / 2)
            .checked_div(total)
            .and_then(|m| u8::try_from(m).ok())
            .ok_or("data4: no pushed segment")?;
        self.note(
            "tcp.connection.push_every_segments",
            format!(
                "data4/*: the mean of {total} runs of full segments that end with PSH; the \
                 kernel's positions vary from run to run"
            ),
        );
        Ok(every)
    }

    /// Whether the peer's FIN waits to be acknowledged with the system's own. An application
    /// that does not close within the delayed-ACK time gets a bare acknowledgment even so,
    /// while a system that acknowledged at once would never send the two together.
    fn fin_ack_waits(&mut self) -> Result<bool> {
        let mut together = false;
        for id in ["fin4/peer-first", "fin6/peer-first"] {
            let v = self.seen(id)?;
            let at = v
                .iter()
                .position(|s| s.tx() && s.tcp().is_some_and(Tcp::fin))
                .ok_or_else(|| format!("{id}: no FIN from the prober"))?;
            let first = v
                .iter()
                .skip(at.saturating_add(1))
                .filter(|s| s.rx())
                .find_map(Seen::tcp)
                .ok_or_else(|| format!("{id}: no answer to the FIN"))?;
            together |= first.fin();
        }
        self.note(
            "tcp.connection.delay_fin_ack",
            "fin4/peer-first, fin6/peer-first: an answer to the FIN is the system's own FIN",
        );
        Ok(together)
    }

    /// Whether data is timed by the round trip of the handshake: a FIN nobody acknowledges
    /// comes again well before the initial timeout.
    fn handshake_is_sampled(&mut self) -> Result<bool> {
        let v = self.seen("rto4/fin")?;
        let fins: Vec<f64> = analyze::rx_tcp(&v)
            .filter(|(_, t)| t.fin())
            .map(|(s, _)| s.ms())
            .collect();
        let gap = analyze::gaps(&fins)
            .first()
            .copied()
            .ok_or("rto4/fin: the FIN was sent once")?;
        self.note(
            "tcp.connection.rto.sample_handshake",
            format!("rto4/fin: the unanswered FIN comes again after {gap:.0} ms"),
        );
        Ok(gap < 700.0)
    }

    /// The rule of the window of an outgoing SYN, when both families offer the largest whole
    /// number of the segments they advertise.
    /// The wait a tail loss probe adds to two round trips: `data4/loss` leaves a flight
    /// unacknowledged, and the last segment comes again; the round trip is the handshake's.
    fn probe_floor(&mut self, timestamp_hz: u32) -> Result<u32> {
        let v = self.seen("data4/loss")?;
        let syn_ack = v
            .iter()
            .find(|s| !s.tx() && s.tcp().is_some_and(|t| t.syn()))
            .map(|s| s.t_us);
        let ack = v
            .iter()
            .find(|s| s.tx() && s.tcp().is_some_and(|t| !t.syn() && t.has_ack()))
            .map(|s| s.t_us);
        let mut sent: Vec<(u32, u64, Option<u32>)> = Vec::new();
        let mut gap = None;
        for s in v.iter().filter(|s| !s.tx()) {
            let Some(t) = s.tcp().filter(|t| t.payload > 0) else {
                continue;
            };
            let stamp = t.parsed.timestamp.map(|x| x.0);
            match sent.iter().find(|x| x.0 == t.seq) {
                Some((_, arrived, first)) => {
                    // The sender's own clock where it is on the segment: the path can hold
                    // the first copy back until the second follows.
                    gap = Some(match (stamp, first) {
                        (Some(b), Some(a)) => {
                            u64::from(b.wrapping_sub(*a)) * 1_000_000
                                / u64::from(timestamp_hz.max(1))
                        }
                        _ => s.t_us.saturating_sub(*arrived),
                    });
                    break;
                }
                None => sent.push((t.seq, s.t_us, stamp)),
            }
        }
        let (Some(syn_ack), Some(ack), Some(gap)) = (syn_ack, ack, gap) else {
            return Ok(0);
        };
        // Past 100 ms it is the retransmission timer, not a probe.
        if gap > 100_000 {
            return Ok(0);
        }
        let rtt = ack.saturating_sub(syn_ack);
        // Scheduling delay only adds to the wait: round down to a tick of a 250 Hz clock.
        let ms = gap
            .saturating_sub(rtt.saturating_mul(2))
            .saturating_add(500)
            / 4000
            * 4;
        self.note(
            "tcp.connection.probe_floor_ms",
            format!(
                "data4/loss: the probe {gap} us after the segment, round trip {rtt} us; rounded \
                 down to a multiple of 4 ms (assumed timer tick)"
            ),
        );
        Ok(u32::try_from(ms).unwrap_or(0))
    }

    /// How the window grows under full segments (`ack/full`: they are read at once) and how
    /// much unread data it has room for (`window/fill`: nothing is read).
    fn window_growth(&mut self) -> Result<Option<WindowGrowth>> {
        let series = |b: &Build<'_>, id: &str| -> Result<AckSeries> {
            let (_, sa) = b.syn_ack(id)?;
            let shift = sa.parsed.window_scale.unwrap_or(0).min(14);
            let v = b.seen(id)?;
            let segment = v
                .iter()
                .filter(|s| s.tx())
                .filter_map(Seen::tcp)
                .map(|t| t.payload)
                .max()
                .unwrap_or(0);
            let acks = analyze::rx_tcp(&v)
                .filter(|(_, t)| !t.syn() && !t.rst() && t.has_ack())
                .map(|(_, t)| (t.ack.wrapping_sub(sa.ack), u32::from(t.window) << shift))
                .collect();
            Ok((u32::from(sa.window), segment, acks))
        };
        let (initial, segment, full) = series(self, "ack/full")?;
        let first = full
            .iter()
            .find(|(acked, _)| *acked == segment)
            .map(|(_, w)| *w)
            .ok_or("ack/full: the first segment was not acknowledged alone")?;
        if segment == 0 || first <= initial {
            return Ok(None);
        }
        let ceiling = full.iter().map(|(_, w)| *w).max().unwrap_or(first);
        let (_, _, unread) = series(self, "window/fill")?;
        // Whether shorter segments raise the window too.
        let (start, smaller, shorter) = series(self, "ack/pairs")?;
        let mut min_segment = if shorter.iter().any(|(_, w)| *w > start.saturating_add(1024)) {
            smaller
        } else {
            segment
        };
        // A segment a little shorter than a full one that was seen to raise the window
        // lowers the bar.
        let (start, straddling, out_of_order) = series(self, "overwin4/straddle")?;
        if out_of_order
            .iter()
            .any(|(_, w)| *w > start.saturating_add(1024))
        {
            min_segment = min_segment.min(straddling);
        }
        let capacity = unread
            .iter()
            .rfind(|(_, w)| *w > 0)
            .map(|(acked, w)| acked.saturating_add(*w))
            .ok_or("window/fill: no window was offered")?;
        self.note(
            "tcp.connection.window_growth",
            format!(
                "ack/full: the window after the first segment is {first}, at most {ceiling}; \
                 window/fill: the last window with nothing read; at least {min_segment} bytes to \
                 grow (overwin4/straddle, ack/pairs)"
            ),
        );
        let sent = self
            .seen("ack/full")?
            .iter()
            .filter(|s| s.tx() && s.tcp().is_some_and(|t| t.payload == segment))
            .count();
        let alone = full
            .iter()
            .filter(|(acked, _)| *acked > 0 && acked % segment == 0)
            .count();
        Ok(Some(WindowGrowth {
            per_segment: u8::try_from((first - initial) / segment).unwrap_or(u8::MAX),
            ceiling,
            capacity,
            min_segment: u16::try_from(min_segment).unwrap_or(u16::MAX),
            // Every segment of the run, not every other one past the quick ones.
            quick_ack: alone >= sent && sent > 20,
        }))
    }

    /// Whether a short segment leaves while earlier full ones are still unacknowledged.
    fn short_segment_overtakes(&mut self) -> Result<bool> {
        let mut found = None;
        for c in &self.o.conversations {
            if !c.id.starts_with("data4/") {
                continue;
            }
            let v = analyze::seen(c);
            let mut sent_to = None::<u32>;
            for (s, t) in analyze::rx_tcp(&v).filter(|(_, t)| t.payload > 0 && !t.syn()) {
                let end = t.seq.wrapping_add(t.payload);
                let new = sent_to.is_none_or(|x| (end.wrapping_sub(x) as i32) > 0);
                if new {
                    sent_to = Some(end);
                }
                if !new || !t.psh() || t.fin() || t.payload >= 1448 {
                    continue;
                }
                // What the prober had acknowledged when this segment left.
                let acked = v
                    .iter()
                    .filter(|x| x.tx() && x.t_us < s.t_us)
                    .filter_map(Seen::tcp)
                    .filter(|x| x.has_ack())
                    .map(|x| x.ack)
                    .next_back();
                if acked.is_some_and(|a| (t.seq.wrapping_sub(a) as i32) > 0) {
                    found.get_or_insert_with(|| c.id.clone());
                }
            }
        }
        self.note(
            "tcp.connection.nagle_minshall",
            format!(
                "data4/*: a short tail leaves while full segments are unacknowledged ({})",
                found.as_deref().unwrap_or("never seen")
            ),
        );
        Ok(found.is_some())
    }

    /// Whether a connection without window scaling keeps its window where the SYN-ACK put
    /// its right edge instead of opening it again as data is read.
    fn unscaled_window_is_kept(&mut self) -> Result<bool> {
        let (_, sa) = self.syn_ack("rto4/data-nots")?;
        let v = self.seen("rto4/data-nots")?;
        let sent: u32 = v
            .iter()
            .filter(|s| s.tx())
            .filter_map(Seen::tcp)
            .map(|t| t.payload)
            .sum();
        let kept = u32::from(sa.window).saturating_sub(sent);
        let mut data = analyze::rx_tcp(&v).filter(|(_, t)| !t.syn()).peekable();
        let kept = data.peek().is_some() && data.all(|(_, t)| u32::from(t.window) == kept);
        self.note(
            "tcp.connection.unscaled_window_in_segments",
            "rto4/data-nots: the window stays the SYN-ACK's less what was received",
        );
        Ok(kept)
    }

    /// Whether the echo of data with an urgent byte breaks where that byte was.
    fn read_stops_at_mark(&mut self) -> Result<bool> {
        let v = self.seen("urgent/middle")?;
        let urgent = v
            .iter()
            .filter(|s| s.tx())
            .filter_map(Seen::tcp)
            .find(|t| t.urgent != 0)
            .map(|t| u32::from(t.urgent))
            .ok_or("urgent/middle: no urgent data")?;
        let first = analyze::rx_tcp(&v)
            .find(|(_, t)| t.payload > 0)
            .map(|(_, t)| t.payload)
            .ok_or("urgent/middle: no echo")?;
        self.note(
            "tcp.connection.urgent.read_stops_at_mark",
            "urgent/middle: the echo breaks before the urgent byte",
        );
        Ok(first.saturating_add(1) == urgent)
    }

    fn active_window_rule(&mut self) -> Result<Option<WindowRule>> {
        let mut whole = true;
        for id in ["active4/connect", "active6/connect"] {
            let v = self.seen(id)?;
            let (_, syn) = analyze::rx_tcp(&v)
                .find(|(_, t)| t.syn())
                .ok_or_else(|| format!("{id}: no SYN"))?;
            let mss = syn.parsed.mss.unwrap_or(0).max(1);
            whole &= syn.window == (u16::MAX / mss) * mss;
        }
        self.note(
            "tcp.active_open.window_rule",
            "active4/connect, active6/connect: whole segments of the advertised MSS",
        );
        Ok(whole.then_some(WindowRule::WholeSegments { limit: u16::MAX }))
    }

    fn active_open(&mut self) -> Result<ActiveOpenSpec> {
        let v = self.seen("active4/connect")?;
        let (_, syn) = analyze::rx_tcp(&v)
            .find(|(_, t)| t.syn())
            .ok_or("active4/connect: no SYN")?;
        let mut options = Vec::new();
        let mut rest = syn.options.as_slice();
        while let Some((&kind, tail)) = rest.split_first() {
            let slot = match kind {
                1 => OptionSlot::Nop,
                2 => OptionSlot::Mss,
                3 => OptionSlot::WindowScale,
                4 => OptionSlot::SackPermitted,
                8 => OptionSlot::Timestamp,
                other => return Err(format!("active4/connect: option {other}")),
            };
            let len = if kind == 1 {
                1
            } else {
                usize::from(*tail.first().ok_or("active4/connect: cut option")?).max(2)
            };
            options.push(slot);
            rest = rest.get(len..).unwrap_or(&[]);
        }
        self.note("tcp.active_open.window", "active4/connect");
        self.note("tcp.active_open.options", "active4/connect");
        self.note("tcp.active_open.ecn_setup", "active4/connect");
        let window = syn.window;
        let ecn_setup = flags(syn).has(TcpFlags::ECE | TcpFlags::CWR);
        let retransmit = self.schedule(
            "active4/unanswered",
            "tcp.active_open.retransmit",
            &[8_000, 16_000, 32_000, 64_000],
        )?;
        let window_rule = self.active_window_rule()?;
        Ok(ActiveOpenSpec {
            window,
            window_rule,
            options,
            padding: Padding::Eol,
            ecn_setup,
            retransmit,
        })
    }

    fn syn_cookies(&mut self) -> Result<SynCookieSpec> {
        let enabled = self
            .o
            .sysctl("net/ipv4/tcp_syncookies")
            .ok_or("the observation lacks net/ipv4/tcp_syncookies")?;
        let (_, sa) = self.syn_ack("cookie4/linux")?;
        let in_timestamp = sa.parsed.window_scale.is_some();
        self.note(
            "tcp.syn_cookies.when",
            format!("kernel setting net/ipv4/tcp_syncookies = {enabled}"),
        );
        self.note(
            "tcp.syn_cookies.options_in_timestamp",
            "cookie4/linux, cookie4/nots",
        );
        // The first segment of a rebuilt connection shows the window chosen for it: whole
        // segments of the MSS alone, rounded up to the scale unit.
        let mut whole = true;
        for (id, mss) in [("cookie4/connect", 1460u16), ("cookie6/connect", 1440)] {
            let v = self.seen(id)?;
            let (_, sa) = analyze::syn_ack(&v).ok_or_else(|| format!("{id}: no SYN-ACK"))?;
            let shift = sa.parsed.window_scale.unwrap_or(0).min(14);
            let first = analyze::rx_tcp(&v)
                .find(|(_, t)| !t.syn())
                .map(|(_, t)| u32::from(t.window))
                .ok_or_else(|| format!("{id}: nothing after the handshake"))?;
            let segments = u32::from((u16::MAX / mss) * mss);
            whole &= first == segments.div_ceil(1u32 << shift);
        }
        self.note(
            "tcp.syn_cookies.established_window",
            "cookie4/connect, cookie6/connect: the window of the first segment",
        );
        self.assumed(
            "tcp.syn_cookies",
            "the cookie's counter and lifetime are those of the kernel's source",
        );
        let own = self.syn_ack("cookie4/linux")?.1.parsed.mss.unwrap_or(0);
        let mss_table = self
            .cookie_mss_table(4, own)?
            .ok_or("no cookie4/data-* conversations")?;
        Ok(SynCookieSpec {
            when: CookieWhen::Overflow,
            mss_table,
            counter_bits: 8,
            mss_bits: 2,
            period_ms: 60_000,
            valid_periods: 2,
            syn_ack_options: None,
            options_in_timestamp: in_timestamp,
            established_window: whole.then_some(WindowRule::WholeSegments { limit: u16::MAX }),
        })
    }

    /// The MSS values a cookie of one address family can hold, from connections rebuilt
    /// from cookies for SYNs that offered different ones (`cookie4/data-mss1300`): the size
    /// of the segments sent and the window show which value was restored. `None` when the
    /// observation has no such conversations.
    fn cookie_mss_table(&mut self, family: u8, own: u16) -> Result<Option<Vec<u16>>> {
        let prefix = format!("cookie{family}/data-");
        // What the SYN offered, the largest segment, the window of the first segment after
        // the handshake, and the bytes the system had received by then.
        let mut probes: Vec<(Option<u16>, u16, u32, u32)> = Vec::new();
        for c in &self.o.conversations {
            let Some(rest) = c.id.strip_prefix(&prefix) else {
                continue;
            };
            let offered = match rest.strip_prefix("mss") {
                Some(n) => Some(n.parse::<u16>().map_err(|e| format!("{}: {e}", c.id))?),
                None if rest == "nomss" => None,
                None => continue,
            };
            let v = self.seen(&c.id)?;
            let segment = self.largest_segment(&c.id)?;
            let window = analyze::rx_tcp(&v)
                .find(|(_, t)| !t.syn())
                .map(|(_, t)| u32::from(t.window))
                .ok_or_else(|| format!("{}: nothing after the handshake", c.id))?;
            let received = v
                .iter()
                .find_map(|s| s.tcp().filter(|t| s.tx() && t.payload > 0))
                .map_or(0, |t| t.payload);
            probes.push((offered, segment, window, received));
        }
        if probes.is_empty() {
            return Ok(None);
        }
        probes.sort_by_key(|p| p.0);
        // The window is the largest whole number of the cookie's segments, less what has
        // arrived unless the system had reason to leave it as it was.
        let fits = |mss: u16, window: u32, received: u32| {
            let whole = u32::from((u16::MAX / mss.max(1)) * mss);
            whole == window || whole == window.saturating_add(received)
        };
        let mut table: Vec<u16> = Vec::new();
        let mut previous: Option<(Option<u16>, u16, u32)> = None;
        for &(offered, segment, window, received) in &probes {
            if previous.is_none_or(|p| (p.1, p.2) != (segment, window)) {
                let value = if segment < own {
                    Some(segment)
                } else {
                    let low = previous.and_then(|p| p.0).map_or(own, |m| m.max(own));
                    let high = offered.unwrap_or(own);
                    (low..=high).rev().find(|m| fits(*m, window, received))
                };
                let value = value.ok_or_else(|| {
                    format!("{prefix}*: no MSS gives segments of {segment} and window {window}")
                })?;
                if table.last().is_some_and(|last| *last >= value) {
                    return Err(format!("{prefix}*: the values found do not ascend"));
                }
                table.push(value);
            }
            previous = Some((offered, segment, window));
        }
        let default = self.largest_segment(&format!("data{family}/nomss-bare"))?;
        for &(offered, segment, window, received) in &probes {
            let peer = offered.unwrap_or(default);
            let held = table
                .iter()
                .rev()
                .find(|m| **m <= peer)
                .or_else(|| table.first())
                .copied()
                .unwrap_or(0);
            if held.min(own) != segment || !fits(held, window, received) {
                return Err(format!(
                    "{prefix}*: an offer of {offered:?} does not fit the table {table:?}"
                ));
            }
        }
        let field = if family == 4 {
            "tcp.syn_cookies.mss_table"
        } else {
            "ipv6.cookie_mss_table"
        };
        self.note(
            field,
            format!(
                "{prefix}*: segment sizes and windows of connections rebuilt for {} offers",
                probes.len()
            ),
        );
        Ok(Some(table))
    }

    /// The largest data segment of a conversation, TCP options included.
    fn largest_segment(&self, id: &str) -> Result<u16> {
        let largest = analyze::rx_tcp(&self.seen(id)?)
            .filter(|(_, t)| t.payload > 0 && !t.syn())
            .map(|(_, t)| {
                t.payload
                    .saturating_add(u32::try_from(t.options.len()).unwrap_or(0))
            })
            .max()
            .ok_or_else(|| format!("{id}: no data"))?;
        u16::try_from(largest).map_err(|e| e.to_string())
    }

    /// The segment size used towards a peer that named none, options included.
    fn default_peer_mss(&mut self) -> Result<u16> {
        let largest = self.largest_segment("data4/nomss")?;
        self.note(
            "tcp.syn_validation.default_peer_mss",
            "data4/nomss: the largest segment to a peer that named no MSS, options included",
        );
        Ok(largest)
    }

    fn tcp(&mut self) -> Result<TcpBehaviour> {
        let isn = self.isn()?;
        let timestamps = self.timestamps()?;
        let syn_ack = self.syn_ack_spec()?;
        let (_, data) = self.pair("syn4/data")?;
        let syn_data = match data.tcp() {
            Some(t) if t.ack == self.view("syn4/data")?.1.seq.wrapping_add(1) => {
                SynDataPolicy::Discard
            }
            _ => return Err("syn4/data: the data was acknowledged".into()),
        };
        self.note(
            "tcp.syn_data",
            "syn4/data: the SYN-ACK acknowledges the SYN alone",
        );
        let malformed = if self.answered("opt4/overrun")? {
            MalformedPolicy::Accept
        } else {
            MalformedPolicy::Silent
        };
        self.note(
            "tcp.syn_validation.malformed_options",
            "opt4/overrun: an option that runs past the header ends the list",
        );
        let option_filter = self.option_filter()?;
        let wrong_size = self.seen("syn4/shortmss")?;
        let wrong_size = analyze::syn_ack(&wrong_size).is_some();
        self.note(
            "tcp.syn_validation.ignore_wrong_sized_options",
            "syn4/shortmss: an MSS option of three bytes",
        );
        self.assumed("tcp.syn_validation.max_window_scale", "RFC 7323");
        let default_peer_mss = self.default_peer_mss()?;
        let zero_mss_is_absent = self.largest_segment("data4/mss0")? == default_peer_mss;
        self.note(
            "tcp.syn_validation.zero_mss_is_absent",
            "data4/mss0: the segments to a peer whose MSS option is 0",
        );
        let min_peer_mss = self.setting(
            "tcp.syn_validation.min_peer_mss",
            "net/ipv4/tcp_min_snd_mss",
        )?;
        let backlog = self.setting("tcp.backlog", "net/core/somaxconn")?;
        self.assumed("tcp.on_backlog_full", "a listener's queue was never filled");
        Ok(TcpBehaviour {
            isn,
            timestamps,
            syn_ack,
            syn_validation: SynValidation {
                malformed_options: malformed,
                ignore_wrong_sized_options: wrong_size,
                max_window_scale: 14,
                min_peer_mss: u16::try_from(min_peer_mss).map_err(|e| e.to_string())?,
                default_peer_mss,
                zero_mss_is_absent,
            },
            option_filter,
            open_port: self.open_port()?,
            closed_port: self.closed_port()?,
            backlog: u16::try_from(backlog).unwrap_or(u16::MAX),
            on_backlog_full: ProbeReply::Silent,
            connection: self.connection()?,
            active_open: self.active_open()?,
            syn_data,
            syn_cookies: Some(self.syn_cookies()?),
        })
    }

    // ---------------------------------------------------------------------------------------
    // ICMP and UDP
    // ---------------------------------------------------------------------------------------

    fn echo_spec(&mut self, family: u8) -> Result<EchoSpec> {
        let prefix = if family == 4 {
            "icmp.echo"
        } else {
            "ipv6.echo"
        };
        let id = |n: &str| format!("icmp{family}/{n}");
        let (request, reply) = self.pair(&id("echo-code9"))?;
        let (Some(q), Some(r)) = (request.icmp(), reply.icmp()) else {
            return Err("echo-code9: not ICMP".into());
        };
        let code = if r.code == q.code {
            CodeRule::Echo
        } else {
            CodeRule::Zero
        };
        let (big, back) = self.pair(&id("echo-big"))?;
        let (Some(q), Some(r)) = (big.icmp(), back.icmp()) else {
            return Err("echo-big: not ICMP".into());
        };
        if q.data != r.data || q.bytes != r.bytes {
            return Err("echo-big: the payload was not echoed".into());
        }
        let v = self.seen(&format!("rate{family}/echo"))?;
        let asked = v.iter().filter(|s| s.tx()).count();
        let got = analyze::rx_icmp(&v)
            .filter(|(_, m)| m.kind == if family == 4 { 0 } else { 129 })
            .count();
        if got * 10 < asked * 9 {
            return Err(format!("rate{family}/echo: {got} of {asked} answered"));
        }
        self.note(
            prefix,
            format!(
                "icmp{family}/echo, echo-code9, echo-big; rate{family}/echo: {got} of {asked} \
                 quick requests answered, so no limit"
            ),
        );
        Ok(EchoSpec {
            respond: true,
            respond_to_nonzero_code: true,
            code,
            payload: PayloadRule::Echo,
            max_request_payload: None,
            rate_limit: None,
        })
    }

    /// The token bucket the refusals of closed UDP ports show: the burst answered at once,
    /// and the refill rate.
    fn error_rate(&mut self, family: u8, field: &str) -> Result<RateLimit> {
        let kind = if family == 4 { 3 } else { 1 };
        let replies = |b: &Build<'_>, name: &str| -> Result<(usize, Vec<f64>)> {
            let v = b.seen(&format!("rate{family}/{name}"))?;
            let asked = v.iter().filter(|s| s.tx() && s.icmp().is_none()).count();
            let at = analyze::rx_icmp(&v)
                .filter(|(_, m)| m.kind == kind)
                .map(|(s, _)| s.ms())
                .collect();
            Ok((asked, at))
        };
        let (_, flood) = replies(self, "unreach-flood")?;
        let start = flood.first().copied().ok_or("unreach-flood: nothing")?;
        // The burst: what comes before the first pause of more than 50 ms.
        let burst = 1 + flood.windows(2).take_while(|w| w[1] - w[0] < 50.0).count();
        let last = flood.last().copied().unwrap_or(start);
        let (asked, steady) = replies(self, "unreach-steady")?;
        let per_second = if steady.len() + 2 >= asked {
            // Every request at five a second was answered: the flood shows the rate.
            let refills = flood.len().saturating_sub(burst);
            let span = last - flood.get(burst.saturating_sub(1)).copied().unwrap_or(start);
            refills as f64 * 1000.0 / span.max(1.0)
        } else {
            let first = steady.first().copied().unwrap_or(0.0);
            let until = steady.last().copied().unwrap_or(first);
            steady.len().saturating_sub(burst) as f64 * 1000.0 / (until - first).max(1.0)
        };
        let per_second = analyze::snap(per_second, &[1, 2, 5, 10, 20, 50, 100], 0.35)
            .ok_or_else(|| format!("rate{family}: {per_second:.1} a second"))?;
        let burst = u32::try_from(burst).map_err(|e| e.to_string())?;
        self.note(
            field,
            format!(
                "rate{family}/unreach-flood (burst of {burst}) and rate{family}/unreach-steady; \
                 the bucket per destination is assumed from the kernel's source"
            ),
        );
        Ok(RateLimit {
            burst,
            per_second,
            scope: RateScope::PerDestination,
        })
    }

    fn icmp(&mut self) -> Result<IcmpBehaviour> {
        let echo = self.echo_spec(4)?;
        let v = self.seen("udp4/closed-1400")?;
        let error = v
            .iter()
            .find(|s| s.rx())
            .ok_or("udp4/closed-1400: silent")?;
        let max = u16::try_from(error.ip.len).map_err(|e| e.to_string())?;
        self.note(
            "icmp.unreachable.quote",
            "udp4/closed-1400: the length of the error",
        );

        let (sent, reply) = self.pair("udp4/closed-4")?;
        let m = reply.icmp().ok_or("udp4/closed-4: not ICMP")?;
        let unused = u32::from_be_bytes(m.rest);
        let c = self
            .o
            .conversation("udp4/closed-4")
            .ok_or("udp4/closed-4 missing")?;
        let original = c
            .packets
            .iter()
            .find(|p| p.dir == super::Dir::Tx)
            .ok_or("udp4/closed-4: empty")?;
        if m.bytes != original.bytes.as_slice() {
            return Err("udp4/closed-4: the quote differs from the datagram".into());
        }
        let _ = sent;
        self.note(
            "icmp.unreachable.returned",
            "udp4/closed-4: the quote is the datagram byte for byte",
        );
        self.note("icmp.unreachable.unused", "udp4/closed-4");
        let rate = self.error_rate(4, "icmp.unreachable.rate_limit")?;

        let v = self.seen("icmp4/timestamp")?;
        let timestamp_reply = analyze::rx_icmp(&v).any(|(_, m)| m.kind == 14);
        self.note("icmp.timestamp_reply", "icmp4/timestamp");
        if self.answered("icmp4/netmask")? {
            return Err("icmp4/netmask answered".into());
        }
        self.note("icmp.address_mask_reply", "icmp4/netmask: silent");
        let v = self.seen("icmp4/protocol")?;
        let protocol_unreachable = analyze::rx_icmp(&v).any(|(_, m)| m.kind == 3 && m.code == 2);
        self.note("icmp.protocol_unreachable", "icmp4/protocol");
        let silent_protocols = self.silent_protocols(4)?;
        self.note("icmp.silent_protocols", "proto4/numbers");
        Ok(IcmpBehaviour {
            echo,
            unreachable: UnreachableSpec {
                quote: QuoteRule::UpTo { max_reply_len: max },
                unused,
                returned: ReturnedRules {
                    total_length: FieldRule16::Echo,
                    id: FieldRule16::Echo,
                    ip_checksum: ChecksumRule::Echo,
                    udp_checksum: ChecksumRule::Echo,
                    payload: PayloadIntegrity::Echo,
                },
                rate_limit: Some(rate),
            },
            timestamp_reply,
            address_mask_reply: None,
            protocol_unreachable,
            silent_protocols,
        })
    }

    // ---------------------------------------------------------------------------------------
    // IPv6
    // ---------------------------------------------------------------------------------------

    fn ipv6(&mut self) -> Result<Ipv6Behaviour> {
        let (sa, t) = self.syn_ack("syn6/linux")?;
        self.note("ipv6.hop_limit", "syn6/linux");
        let mss = t.parsed.mss;
        self.note("ipv6.mss", "syn6/linux");
        let traffic_class = self.tos_of(&["syn6/tos"])?;
        self.note("ipv6.traffic_class", "syn6/tos");
        if sa.ip.flow_label == 0 {
            return Err("syn6/linux: no flow label".into());
        }
        let flow_label = self.flow_label()?;
        let default_peer_mss = self.default_peer_mss6()?;
        let cookie_mss_table = self.cookie_mss_table(6, mss.unwrap_or(0))?;

        let mut per_class = BTreeMap::new();
        for (class, name, ids) in [
            (
                ReplyClass::ClosedPortReset,
                "closed_port_reset",
                &[
                    "probe6/closed/syn-tos",
                    "probe6/closed/fin-tos",
                    "probe6/closed/ecn-syn",
                    "probe6/closed/ecn-fin",
                    "probe6/closed/ecn-ack",
                ][..],
            ),
            (
                ReplyClass::OpenPortReset,
                "open_port_reset",
                &[
                    "probe6/open/ack-tos",
                    "probe6/open/ecn-ack-ect",
                    "probe6/open/ecn-ack-ce",
                    "probe6/open/ecn-ack-all",
                ][..],
            ),
            (
                ReplyClass::IcmpEchoReply,
                "icmp_echo_reply",
                &["icmp6/echo-tos", "icmp6/echo-ecn", "icmp6/echo-ect"][..],
            ),
            (
                ReplyClass::IcmpError,
                "icmp_error",
                &[
                    "udp6/closed-tos",
                    "udp6/closed-tos-ce",
                    "udp6/closed-tos-all",
                ][..],
            ),
        ] {
            let rule = self.tos_of(ids)?;
            self.note(&format!("ipv6.per_class.{name}"), ids.join(", "));
            per_class.insert(
                class,
                Ipv6Override {
                    hop_limit: None,
                    traffic_class: Some(rule),
                    flow_label: None,
                },
            );
        }

        let echo = self.echo_spec(6)?;
        let v = self.seen("udp6/closed-1400")?;
        let error = v
            .iter()
            .find(|s| s.rx())
            .ok_or("udp6/closed-1400: silent")?;
        let max = u16::try_from(error.ip.len).map_err(|e| e.to_string())?;
        self.note(
            "ipv6.errors.max_reply_len",
            "udp6/closed-1400: the length of the error",
        );
        let unused = error.icmp().map_or(0, |m| u32::from_be_bytes(m.rest));
        self.note("ipv6.errors.unused", "udp6/closed-1400");
        let rate = self.error_rate(6, "ipv6.errors.rate_limit")?;

        let v = self.seen("icmp6/next-header")?;
        let unknown = analyze::rx_icmp(&v).any(|(_, m)| m.kind == 4 && m.code == 1);
        self.note("ipv6.unknown_next_header", "icmp6/next-header");
        let mut silent_next_headers = self.silent_protocols(6)?;
        // A system with no AH answers it like any other unknown number.
        let unprocessed_headers = if silent_next_headers.contains(&51) {
            Vec::new()
        } else {
            vec![51]
        };
        silent_next_headers.retain(|n| *n != 51);
        self.note("ipv6.silent_next_headers", "proto6/numbers");
        self.note(
            "ipv6.unprocessed_headers",
            "proto6/numbers: 51 is reported as an unknown next header",
        );
        let silent_routing_types = self.silent_routing_types()?;

        let neighbor = self.neighbor()?;
        let fragments = {
            let timeout =
                self.fragment_timeout("frag6/timeout-first", "net/ipv6/ip6frag_time", 3)?;
            if self.answered("frag6/overlap")?
                && analyze::rx_icmp(&self.seen("frag6/overlap")?).any(|(_, m)| m.kind == 129)
            {
                return Err("frag6/overlap: an overlapped datagram was answered".into());
            }
            self.note(
                "ipv6.fragments",
                "frag6/timeout-first and net/ipv6/ip6frag_time, frag6/overlap, frag6/duplicate",
            );
            FragmentSpec {
                timeout_ms: timeout,
                overlap: OverlapPolicy::DiscardPartial,
                time_exceeded: true,
                min_fragment_payload: 0,
                trim_unaligned: false,
                empty_discards: self.empty_fragment_discards(6, "ipv6.fragments")?,
                combine_ecn: self.fragment_ecn(6, "ipv6.fragments")?,
            }
        };
        self.note("ipv6.mtu", "the link of the observation");
        let path_mtu = self.path_mtu(6)?;
        let v = self.seen("frag6/short-tcp")?;
        let header_chain = analyze::rx_icmp(&v).any(|(_, m)| m.kind == 4 && m.code == 3);
        self.note(
            "ipv6.header_chain_errors",
            "frag6/short-tcp, frag6/short-udp",
        );
        let v = self.seen("frag6/odd")?;
        let fragment_errors = analyze::rx_icmp(&v).any(|(_, m)| m.kind == 4 && m.code == 0);
        self.note("ipv6.fragment_errors", "frag6/odd, frag6/oversize-odd");

        let skip = self.answered("icmp6/opt-skip")?;
        let discard = self.answered("icmp6/opt-discard")?;
        let v = self.seen("icmp6/opt-problem")?;
        let problem = analyze::rx_icmp(&v).any(|(_, m)| m.kind == 4 && m.code == 2);
        if !skip || discard || !problem {
            return Err("icmp6/opt-*: options are not processed as RFC 8200 says".into());
        }
        self.note(
            "ipv6.options",
            "icmp6/opt-skip, opt-discard, opt-problem, dopt-problem",
        );

        Ok(Ipv6Behaviour {
            hop_limit: sa.ip.ttl,
            traffic_class,
            flow_label,
            per_class,
            mss,
            default_peer_mss: Some(default_peer_mss),
            cookie_mss_table,
            echo,
            errors: Icmp6ErrorSpec {
                max_reply_len: max,
                unused,
                rate_limit: Some(rate),
            },
            unknown_next_header: unknown,
            neighbor: Some(neighbor),
            fragments: Some(fragments),
            path_mtu_discovery: true,
            mtu: Some(self.o.reference.mtu),
            path_mtu: Some(path_mtu),
            header_chain_errors: header_chain,
            options: Some(self.option_limits(Ipv6OptionSpec::default())?),
            silent_next_headers,
            unprocessed_headers,
            silent_routing_types,
            fragment_errors,
        })
    }

    /// How IPv6 flow labels change, from the same exchanges repeated.
    fn flow_label(&mut self) -> Result<FlowLabelRule> {
        // Whether all, or one only, of the labels of the packets `pick` keeps are alike.
        let distinct = |v: &[Seen], pick: &dyn Fn(&Seen) -> bool| {
            let labels: Vec<u32> = v
                .iter()
                .filter(|s| s.rx() && pick(s))
                .map(|s| s.ip.flow_label)
                .collect();
            let count = labels.iter().collect::<BTreeSet<_>>().len();
            (labels.len(), count)
        };
        let within = self.seen("data6/w100")?;
        let (sent, labels) = distinct(&within, &|_| true);
        if sent < 2 || labels != 1 {
            return Err("data6/w100: the flow label changes within a connection".into());
        }
        let syn = |s: &Seen| s.tcp().is_some_and(Tcp::syn);
        let data = |s: &Seen| s.tcp().is_some_and(|t| t.payload > 0 && !t.syn());
        // SYN-ACKs sent again, connections of one address pair and ports after each other,
        // and data sent again after timeouts (the first repetition is a loss probe, which
        // keeps the label).
        let repeated = distinct(&self.seen("rto6/synack")?, &syn);
        let again = distinct(&self.seen("isn6/same")?, &syn);
        let timeouts = distinct(&self.seen("rto6/data")?, &data);
        let all = [repeated, again, timeouts];
        if all.iter().any(|(n, _)| *n < 4) {
            return Err(format!("the flow label: too few packets to tell: {all:?}"));
        }
        let redrawn = |(n, distinct): (usize, usize)| distinct + 2 >= n;
        let rule = if all.iter().all(|x| redrawn(*x)) {
            // A packet that belongs to no connection: by ICMPv6 type.
            let types = self.seen("flow6/types")?;
            let of = |kind: u8| {
                analyze::rx_icmp(&types)
                    .filter(move |(_, m)| m.kind == kind)
                    .map(|(s, _)| s.ip.flow_label)
                    .next()
            };
            match (of(129), of(1)) {
                (Some(echo), Some(unreachable)) if echo != unreachable => {}
                other => {
                    return Err(format!(
                        "flow6/types: echo reply and unreachable labels: {other:?}"
                    ));
                }
            }
            FlowLabelRule::PerConnection
        } else if all.iter().all(|(_, distinct)| *distinct == 1) {
            FlowLabelRule::PerFlow
        } else {
            return Err(format!(
                "the flow label: (packets, distinct labels) of rto6/synack, isn6/same and \
                 rto6/data fit no rule: {all:?}"
            ));
        };
        self.note(
            "ipv6.flow_label",
            "data6/w100 (one label within a connection), rto6/synack and rto6/data (a new one \
             at each repetition of the SYN-ACK and each retransmission timeout), isn6/same (a \
             new one per connection), flow6/types (ICMPv6 errors and echo replies differ)",
        );
        Ok(rule)
    }

    /// The segment size used over IPv6 towards a peer that named none, options included.
    fn default_peer_mss6(&mut self) -> Result<u16> {
        let largest = self.largest_segment("data6/nomss")?;
        let bare = self.largest_segment("data6/nomss-bare")?;
        if largest != bare {
            return Err(format!(
                "data6/nomss: {largest} bytes with options, {bare} without"
            ));
        }
        self.note(
            "ipv6.default_peer_mss",
            "data6/nomss, data6/nomss-bare: the largest segment to a peer that named no MSS, \
             options included",
        );
        Ok(largest)
    }

    fn neighbor(&mut self) -> Result<NeighborSpec> {
        let advert = |b: &Build<'_>, id: &str| -> Result<([u8; 4], u32)> {
            let c =
                b.o.conversation(id)
                    .ok_or_else(|| format!("{id} missing"))?;
            let v = analyze::all(c);
            analyze::rx_icmp(&v)
                .find(|(_, m)| m.kind == 136)
                .map(|(_, m)| (m.rest, m.data))
                .ok_or_else(|| format!("{id}: no advertisement"))
        };
        let (multicast, with_address) = advert(self, "ndp/solicit")?;
        let (unicast, without) = advert(self, "ndp/unicast")?;
        let answer_dad = advert(self, "ndp/dad").is_ok();
        let router = multicast[0] & 0x80 != 0;
        let override_flag = multicast[0] & 0x20 != 0;
        let bare = unicast[0] & 0x20 == 0 && without < with_address;
        self.note("ipv6.neighbor", "ndp/solicit, ndp/unicast, ndp/dad");
        self.assumed(
            "ipv6.neighbor.link_address",
            "the deployment's own: a TUN front end has no link layer",
        );
        Ok(NeighborSpec {
            router,
            override_flag,
            link_address: None,
            answer_dad,
            bare_unicast_reply: bare,
        })
    }
}

/// Compiles the persona `name` from an observation.
///
/// # Errors
/// The observation lacks a conversation or a setting a value is read from, or shows a
/// behaviour that the persona model cannot express.
pub fn persona(o: &Observation, name: &str) -> Result<Compiled> {
    let mut b = Build {
        o,
        provenance: BTreeMap::new(),
    };
    let ip = b.ip()?;
    let tcp = b.tcp()?;
    let icmp = b.icmp()?;
    let udp_silent = !b.answered("udp4/closed-4")?;
    b.note("udp.closed_port", "udp4/closed-4");
    let ipv6 = if o.reference.target6.is_some() {
        Some(b.ipv6()?)
    } else {
        None
    };
    let r = &o.reference;
    let persona = NetPersona {
        name: name.to_owned(),
        description: format!(
            "{} ({}), compiled from an observation of {}",
            r.system, r.kernel, r.observed_at
        ),
        provenance: Provenance::Captured {
            reference: format!("{}, {}", r.system, r.image),
            capture: "observation.json".into(),
        },
        ip,
        tcp,
        icmp,
        udp: UdpBehaviour {
            closed_port: if udp_silent {
                UdpClosedReply::Silent
            } else {
                UdpClosedReply::PortUnreachable
            },
        },
        ipv6,
    };
    persona.validate().map_err(|e| e.to_string())?;
    Ok(Compiled {
        persona,
        provenance: b.provenance,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copied_type_of_service_needs_a_probe_with_ecn_bits() {
        // DSCP values alone do not tell a whole copy from one without the ECN bits.
        assert!(tos_rule(&[(0x08, 0x08), (0x04, 0x04)]).is_err());
        assert_eq!(tos_rule(&[(0x08, 0x08), (0xff, 0xff)]), Ok(TosRule::Echo));
        assert_eq!(
            tos_rule(&[(0x08, 0x08), (0xff, 0xfc), (0x02, 0x00)]),
            Ok(TosRule::EchoDscp)
        );
        assert_eq!(
            tos_rule(&[(0x08, 0xc8), (0x0f, 0xce)]),
            Ok(TosRule::InternetControl)
        );
        assert_eq!(tos_rule(&[(0x08, 0x00), (0xff, 0x00)]), Ok(TosRule::Zero));
    }
}
