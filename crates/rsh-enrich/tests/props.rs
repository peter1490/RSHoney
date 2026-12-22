//! Property tests: prefix matching against a naive model, and no panic on arbitrary input.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use proptest::prelude::*;
use rsh_enrich::listfmt::{CsvFormat, ListFormat, ParseLimits, aggregate, parse_list};
use rsh_enrich::mmdb::FieldPath;
use rsh_enrich::prefix::PrefixTable;
#[cfg(feature = "http-provider")]
use rsh_enrich::provider::http::{FieldMapping, map_response, parse_timestamp};
use rsh_enrich::rdns::sanitize_dns_name;

/// The naive model's view of an entry: canonical (IPv4-mapped IPv6 folded into IPv4).
fn canon(net: IpNet) -> IpNet {
    if let IpNet::V6(n) = net
        && n.prefix_len() >= 96
        && let Some(v4) = n.network().to_ipv4_mapped()
    {
        return IpNet::V4(Ipv4Net::new(v4, n.prefix_len() - 96).expect("len").trunc());
    }
    net.trunc()
}

fn naive_matches(entries: &[(IpNet, u32)], ip: IpAddr) -> Vec<(IpNet, Vec<u32>)> {
    let ip = ip.to_canonical();
    let mut out: Vec<(IpNet, Vec<u32>)> = Vec::new();
    for (net, v) in entries {
        let net = canon(*net);
        if net.contains(&ip) {
            match out.iter_mut().find(|(n, _)| *n == net) {
                Some((_, vs)) => vs.push(*v),
                None => out.push((net, vec![*v])),
            }
        }
    }
    out.sort_by_key(|e| std::cmp::Reverse(e.0.prefix_len()));
    out
}

fn table(entries: &[(IpNet, u32)]) -> PrefixTable<Vec<u32>> {
    PrefixTable::build(entries.iter().map(|(n, v)| (*n, vec![*v])), |a, b| {
        a.extend(b)
    })
    .expect("table")
}

fn check(entries: &[(IpNet, u32)], probes: &[IpAddr]) {
    let t = table(entries);
    for ip in probes {
        let expected = naive_matches(entries, *ip);
        let got: Vec<(IpNet, Vec<u32>)> = t
            .matches(*ip)
            .into_iter()
            .map(|m| (m.prefix, m.value.clone()))
            .collect();
        assert_eq!(got, expected, "address {ip}");
        assert_eq!(
            t.longest_match(*ip).map(|m| m.prefix),
            expected.first().map(|e| e.0)
        );
    }
}

/// IPv4 prefixes concentrated in a small space so that they overlap and nest.
fn v4_net() -> impl Strategy<Value = IpNet> {
    (0u32..4, any::<u16>(), 0u8..=32).prop_map(|(hi, lo, len)| {
        let addr = Ipv4Addr::from((hi << 30) | (u32::from(lo) << 8) | (u32::from(lo) & 0xff));
        IpNet::V4(Ipv4Net::new(addr, len).expect("len"))
    })
}

fn v6_net() -> impl Strategy<Value = IpNet> {
    (0u128..4, any::<u32>(), 0u8..=128, any::<bool>()).prop_map(|(hi, lo, len, mapped)| {
        let addr = if mapped {
            // Inside ::ffff:0:0/96, to exercise IPv4-mapped folding.
            (0xffffu128 << 32) | u128::from(lo)
        } else {
            (hi << 126) | (u128::from(lo) << 64) | u128::from(lo)
        };
        IpNet::V6(Ipv6Net::new(Ipv6Addr::from(addr), len).expect("len"))
    })
}

/// Probe addresses: inside, at the edges of, and just outside the generated prefixes.
fn probes_for(entries: &[(IpNet, u32)], extra: &[IpAddr]) -> Vec<IpAddr> {
    let mut out = extra.to_vec();
    for (n, _) in entries {
        let n = n.trunc();
        out.push(n.network());
        out.push(n.broadcast());
        match n {
            IpNet::V4(v) => {
                let s = u32::from(v.network());
                let e = u32::from(v.broadcast());
                out.extend(s.checked_sub(1).map(|x| IpAddr::V4(x.into())));
                out.extend(e.checked_add(1).map(|x| IpAddr::V4(x.into())));
            }
            IpNet::V6(v) => {
                let s = u128::from(v.network());
                let e = u128::from(v.broadcast());
                out.extend(s.checked_sub(1).map(|x| IpAddr::V6(x.into())));
                out.extend(e.checked_add(1).map(|x| IpAddr::V6(x.into())));
            }
        }
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, .. ProptestConfig::default() })]

    #[test]
    fn prefix_table_matches_naive_model_v4(
        nets in prop::collection::vec((v4_net(), 0u32..8), 0..40),
        extra in prop::collection::vec(any::<u32>(), 0..20),
    ) {
        let extra: Vec<IpAddr> = extra.into_iter().map(|a| IpAddr::V4(a.into())).collect();
        check(&nets, &probes_for(&nets, &extra));
    }

    #[test]
    fn prefix_table_matches_naive_model_v6_and_mixed(
        v6 in prop::collection::vec((v6_net(), 0u32..8), 0..30),
        v4 in prop::collection::vec((v4_net(), 0u32..8), 0..10),
        extra in prop::collection::vec(any::<u128>(), 0..20),
    ) {
        let mut nets = v6;
        nets.extend(v4);
        let extra: Vec<IpAddr> = extra.into_iter().map(|a| IpAddr::V6(a.into())).collect();
        check(&nets, &probes_for(&nets, &extra));
    }

    #[test]
    fn within_and_covering_match_naive_model(
        nets in prop::collection::vec((v4_net(), 0u32..4), 0..30),
        query in v4_net(),
    ) {
        let t = table(&nets);
        let q = query.trunc();
        let mut covering: Vec<IpNet> = nets.iter().map(|(n, _)| canon(*n))
            .filter(|n| n.contains(&q)).collect();
        covering.sort_by_key(|n| std::cmp::Reverse(n.prefix_len()));
        covering.dedup();
        let got: Vec<IpNet> = t.covering(q).into_iter().map(|m| m.prefix).collect();
        prop_assert_eq!(got, covering);
        let mut within: Vec<IpNet> = nets.iter().map(|(n, _)| canon(*n))
            .filter(|n| q.contains(n)).collect();
        within.sort_by(|a, b| a.network().cmp(&b.network()).then(a.prefix_len().cmp(&b.prefix_len())));
        within.dedup();
        let got: Vec<IpNet> = t.within(q, usize::MAX).into_iter().map(|m| m.prefix).collect();
        prop_assert_eq!(got, within);
    }

    #[test]
    fn aggregate_preserves_coverage(
        nets in prop::collection::vec(v4_net(), 0..30),
        probes in prop::collection::vec(any::<u32>(), 0..30),
    ) {
        let merged = aggregate(&nets);
        let probes: Vec<IpAddr> = probes.into_iter().map(|a| IpAddr::V4(a.into()))
            .chain(nets.iter().flat_map(|n| [n.network(), n.broadcast()]))
            .collect();
        for ip in probes {
            let before = nets.iter().any(|n| n.contains(&ip));
            let after = merged.iter().any(|n| n.contains(&ip));
            prop_assert_eq!(before, after, "{}", ip);
        }
        prop_assert!(merged.len() <= nets.len());
    }

    #[test]
    fn list_parser_never_panics_on_text(text in ".{0,2000}") {
        let limits = ParseLimits { max_entries: 50, max_issues: 5, max_line_len: 200, max_prefixes_per_range: 16 };
        for format in [ListFormat::Auto, ListFormat::Asn] {
            let r = parse_list(&text, format, &limits);
            prop_assert!(r.prefixes.len() + r.asns.len() <= 50);
            prop_assert!(r.issues.len() <= 5);
        }
    }

    #[test]
    fn list_parser_never_panics_on_bytes(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        let text = String::from_utf8_lossy(&bytes);
        let _ = parse_list(&text, ListFormat::Auto, &ParseLimits::default());
    }

    #[test]
    fn list_parser_reads_what_it_is_given(
        nets in prop::collection::vec(prop_oneof![v4_net(), v6_net()], 0..30),
        asns in prop::collection::vec(any::<u32>(), 0..10),
    ) {
        let mut text = String::from("# generated\n");
        for n in &nets {
            text.push_str(&format!("{n} ; comment\n"));
        }
        for a in &asns {
            text.push_str(&format!("AS{a}\n"));
        }
        let r = parse_list(&text, ListFormat::Auto, &ParseLimits::default());
        let expected: Vec<IpNet> = nets.iter().map(|n| n.trunc()).collect();
        prop_assert_eq!(r.prefixes, expected);
        prop_assert_eq!(r.asns, asns);
    }

    #[test]
    fn line_grammar_fragments_never_panic(
        parts in prop::collection::vec(prop_oneof![
            Just("-".to_string()), Just("/".to_string()), Just("AS".to_string()),
            Just(" ".to_string()), Just("#".to_string()), Just("::".to_string()),
            Just("\n".to_string()), "[0-9a-f.:]{0,12}".prop_map(|s| s),
        ], 0..40)
    ) {
        let text: String = parts.concat();
        let _ = parse_list(&text, ListFormat::Asn, &ParseLimits::default());
    }

    #[test]
    fn csv_fragments_never_panic_and_stay_within_limits(
        parts in prop::collection::vec(prop_oneof![
            Just("\"".to_string()), Just(",".to_string()), Just("\n".to_string()),
            Just("\r".to_string()), Just(" ".to_string()), Just("#".to_string()),
            "[0-9a-f.:/é]{0,12}".prop_map(|s| s),
        ], 0..200),
        column in 0usize..4,
        header in any::<bool>(),
        max_line_len in 1usize..80,
    ) {
        let text: String = parts.concat();
        let limits = ParseLimits { max_entries: 20, max_issues: 5, max_line_len, max_prefixes_per_range: 16 };
        let format = ListFormat::Csv(CsvFormat { column, header, ..CsvFormat::default() });
        let r = parse_list(&text, format, &limits);
        prop_assert!(r.prefixes.len() + r.asns.len() <= 20);
        prop_assert!(r.issues.len() <= 5);
        prop_assert!(r.lines <= text.lines().count());
        prop_assert!(r.truncated || r.lines == text.lines().count());
    }

    /// Well-formed CSV with any text in a quoted field gives back exactly its entries,
    /// whether that field comes before or after the entry column.
    #[test]
    fn csv_entries_survive_any_quoted_neighbour(
        rows in prop::collection::vec((any::<u32>(), "[ -~é\n]{0,80}", any::<bool>()), 0..20),
        note_first in any::<bool>(),
        crlf in any::<bool>(),
    ) {
        let end = if crlf { "\r\n" } else { "\n" };
        let mut text = String::new();
        let mut expected = Vec::new();
        for (addr, note, quote_addr) in &rows {
            let ip = IpAddr::V4((*addr).into());
            expected.push(IpNet::from(ip));
            let ip = if *quote_addr { format!("\"{ip}\"") } else { ip.to_string() };
            let note = format!("\"{}\"", note.replace('"', "\"\""));
            if note_first {
                text.push_str(&format!("{note},{ip}{end}"));
            } else {
                text.push_str(&format!("{ip},{note}{end}"));
            }
        }
        let column = if note_first { 2 } else { 1 };
        let format = ListFormat::Csv(CsvFormat { column, ..CsvFormat::default() });
        let r = parse_list(&text, format, &ParseLimits::default());
        prop_assert_eq!(&r.prefixes, &expected, "{:?}", r.issues);
        prop_assert_eq!(r.issue_count, 0);
    }

    #[test]
    fn dns_name_sanitizer_never_panics(raw in ".{0,300}") {
        if let Some(n) = sanitize_dns_name(&raw) {
            prop_assert!(n.len() <= 253);
            prop_assert!(n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || b == b'.'));
        }
    }

    #[test]
    fn field_path_parser_never_panics(raw in ".{0,100}") {
        let _ = FieldPath::parse(&raw);
    }

    #[cfg(feature = "http-provider")]
    #[test]
    fn provider_mapping_never_panics(raw in ".{0,400}", ts in ".{0,80}", n in any::<f64>()) {
        let mapping = FieldMapping {
            found: Some("/a".into()),
            classification: Some("/b".into()),
            tags: Some("/c".into()),
            first_seen: Some("/d".into()),
            last_seen: Some("/e".into()),
            confidence: Some("/f".into()),
            confidence_scale: 100.0,
            reference: Some("/g".into()),
            ..FieldMapping::default()
        };
        let ip: IpAddr = "192.0.2.1".parse().expect("ip");
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
            let _ = map_response(&mapping, &v, ip);
        }
        let v = serde_json::json!({"a": raw, "b": raw, "c": [raw, n], "d": ts, "e": n, "f": n, "g": raw});
        let _ = map_response(&mapping, &v, ip);
        let _ = parse_timestamp(&serde_json::json!(ts));
        let _ = parse_timestamp(&serde_json::json!(n));
    }
}
