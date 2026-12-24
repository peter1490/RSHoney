//! The command-line side: running the conversations and reading and writing documents.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rsh_netstack::NetPersona;
use rsh_netstack::observe::{Conversation, Observation, Reference, SCHEMA};

use super::link::Link;
use super::peer::Peer;
use super::scenarios::{self, Group, Scenario};

/// `--name value` options and positional arguments.
#[derive(Default)]
pub struct Flags {
    values: BTreeMap<String, Vec<String>>,
    pub rest: Vec<String>,
}

impl Flags {
    pub fn parse(args: &[String]) -> Flags {
        let mut f = Flags::default();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.strip_prefix("--") {
                Some(name @ ("raw" | "no-ipv6")) => {
                    f.values.entry(name.into()).or_default().push(String::new());
                }
                Some(name) => {
                    let v = it.next().cloned().unwrap_or_default();
                    f.values.entry(name.into()).or_default().push(v);
                }
                None => f.rest.push(a.clone()),
            }
        }
        f
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.values
            .get(name)
            .and_then(|v| v.last())
            .map(String::as_str)
    }

    pub fn all(&self, name: &str) -> &[String] {
        self.values.get(name).map_or(&[], Vec::as_slice)
    }

    pub fn need(&self, name: &str) -> Result<&str, String> {
        self.get(name).ok_or_else(|| format!("--{name} is needed"))
    }

    pub fn parse_value<T: std::str::FromStr>(&self, name: &str) -> Result<T, String> {
        self.need(name)?
            .parse()
            .map_err(|_| format!("--{name}: not understood"))
    }
}

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

fn write(path: &str, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| format!("{path}: {e}"))
}

pub fn load_persona(path: &str) -> Result<NetPersona, String> {
    let text = read(path)?;
    let persona: NetPersona = serde_yaml_ng::with::singleton_map_recursive::deserialize(
        serde_yaml_ng::Deserializer::from_str(&text),
    )
    .map_err(|e| format!("{path}: {e}"))?;
    persona.validate().map_err(|e| format!("{path}: {e}"))?;
    Ok(persona)
}

fn load_observation(path: &str) -> Result<Observation, String> {
    let o: Observation = serde_json::from_str(&read(path)?).map_err(|e| format!("{path}: {e}"))?;
    if o.schema != SCHEMA {
        return Err(format!("{path}: schema {:?}", o.schema));
    }
    Ok(o)
}

fn save_observation(path: &str, o: &Observation) -> Result<(), String> {
    let text = serde_json::to_string_pretty(o).map_err(|e| e.to_string())?;
    write(path, &(text + "\n"))
}

/// The kernel settings the persona depends on, printed as a JSON object.
pub fn sysctls() -> Result<(), String> {
    const NAMES: &[&str] = &[
        "kernel/osrelease",
        "net/core/rmem_default",
        "net/core/rmem_max",
        "net/core/somaxconn",
        "net/core/wmem_default",
        "net/core/wmem_max",
        "net/ipv4/icmp_echo_ignore_all",
        "net/ipv4/icmp_msgs_burst",
        "net/ipv4/icmp_msgs_per_sec",
        "net/ipv4/icmp_ratelimit",
        "net/ipv4/icmp_ratemask",
        "net/ipv4/ip_default_ttl",
        "net/ipv4/ip_forward",
        "net/ipv4/ip_local_port_range",
        "net/ipv4/ip_no_pmtu_disc",
        "net/ipv4/ipfrag_high_thresh",
        "net/ipv4/ipfrag_time",
        "net/ipv4/route/min_advmss",
        "net/ipv4/route/min_pmtu",
        "net/ipv4/route/mtu_expires",
        "net/ipv4/tcp_abort_on_overflow",
        "net/ipv4/tcp_adv_win_scale",
        "net/ipv4/tcp_autocorking",
        "net/ipv4/tcp_base_mss",
        "net/ipv4/tcp_challenge_ack_limit",
        "net/ipv4/tcp_comp_sack_delay_ns",
        "net/ipv4/tcp_comp_sack_nr",
        "net/ipv4/tcp_congestion_control",
        "net/ipv4/tcp_dsack",
        "net/ipv4/tcp_early_retrans",
        "net/ipv4/tcp_ecn",
        "net/ipv4/tcp_fin_timeout",
        "net/ipv4/tcp_frto",
        "net/ipv4/tcp_invalid_ratelimit",
        "net/ipv4/tcp_keepalive_intvl",
        "net/ipv4/tcp_keepalive_probes",
        "net/ipv4/tcp_keepalive_time",
        "net/ipv4/tcp_max_syn_backlog",
        "net/ipv4/tcp_max_tw_buckets",
        "net/ipv4/tcp_min_snd_mss",
        "net/ipv4/tcp_moderate_rcvbuf",
        "net/ipv4/tcp_mtu_probing",
        "net/ipv4/tcp_no_metrics_save",
        "net/ipv4/tcp_notsent_lowat",
        "net/ipv4/tcp_recovery",
        "net/ipv4/tcp_reflect_tos",
        "net/ipv4/tcp_retries1",
        "net/ipv4/tcp_retries2",
        "net/ipv4/tcp_rfc1337",
        "net/ipv4/tcp_rmem",
        "net/ipv4/tcp_sack",
        "net/ipv4/tcp_shrink_window",
        "net/ipv4/tcp_slow_start_after_idle",
        "net/ipv4/tcp_syn_linear_timeouts",
        "net/ipv4/tcp_syn_retries",
        "net/ipv4/tcp_synack_retries",
        "net/ipv4/tcp_syncookies",
        "net/ipv4/tcp_timestamps",
        "net/ipv4/tcp_tw_reuse",
        "net/ipv4/tcp_window_scaling",
        "net/ipv4/tcp_wmem",
        "net/ipv4/tcp_workaround_signed_windows",
        "net/ipv6/auto_flowlabels",
        "net/ipv6/bindv6only",
        "net/ipv6/conf/all/hop_limit",
        "net/ipv6/conf/all/mtu",
        "net/ipv6/conf/eth0/hop_limit",
        "net/ipv6/flowlabel_consistency",
        "net/ipv6/flowlabel_reflect",
        "net/ipv6/icmp/echo_ignore_all",
        "net/ipv6/icmp/ratelimit",
        "net/ipv6/icmp/ratemask",
        "net/ipv6/ip6frag_high_thresh",
        "net/ipv6/ip6frag_time",
        "net/ipv6/route/min_adv_mss",
        "net/ipv6/route/mtu_expires",
    ];
    let mut map = BTreeMap::new();
    for name in NAMES {
        if let Ok(v) = std::fs::read_to_string(format!("/proc/sys/{name}")) {
            let v = v.split_ascii_whitespace().collect::<Vec<_>>().join(" ");
            map.insert((*name).to_owned(), v);
        }
    }
    // The guest of scripts/vm.Dockerfile carries the tick rate its kernel was built with.
    if let Ok(build) = std::fs::read_to_string("/etc/rsh-kernel-config")
        && let Some(hz) = build.trim().strip_prefix("CONFIG_HZ=")
    {
        map.insert("build/config_hz".to_owned(), hz.to_owned());
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&map).map_err(|e| e.to_string())?
    );
    Ok(())
}

/// The addresses of conversation `n`: its own in each family.
fn source(v6: bool, n: usize, base4: Ipv4Addr, base6: Ipv6Addr) -> IpAddr {
    if v6 {
        IpAddr::V6(Ipv6Addr::from(u128::from(base6) + n as u128 + 1))
    } else {
        let n = n as u32;
        IpAddr::V4(Ipv4Addr::from(
            u32::from(base4) + 256 * (n / 200) + n % 200 + 1,
        ))
    }
}

struct Plan {
    link: Arc<Link>,
    target4: Ipv4Addr,
    target6: Ipv6Addr,
    base4: Ipv4Addr,
    base6: Ipv6Addr,
    variant: String,
}

impl Plan {
    fn run(&self, n: usize, s: &Scenario) -> (usize, Conversation) {
        let src = source(s.v6, n, self.base4, self.base6);
        let dst = if s.v6 {
            IpAddr::V6(self.target6)
        } else {
            IpAddr::V4(self.target4)
        };
        let mut peer = Peer::new(self.link.clone(), src, dst);
        peer.restart_clock();
        (s.run)(&mut peer);
        (
            n,
            Conversation {
                id: s.id.clone(),
                variant: self.variant.clone(),
                packets: peer.log,
                notes: peer.notes,
            },
        )
    }
}

pub fn probe(flags: &Flags) -> Result<(), String> {
    let interface = flags.need("iface")?;
    let target4: Ipv4Addr = flags.parse_value("target4")?;
    let ipv6 = flags.get("no-ipv6").is_none();
    let target6: Ipv6Addr = if ipv6 {
        flags.parse_value("target6")?
    } else {
        Ipv6Addr::UNSPECIFIED
    };
    let variant = flags.get("variant").unwrap_or("default").to_owned();
    let link = Link::open(interface, flags.get("raw").is_none(), target4)
        .map_err(|e| format!("link: {e}"))?;
    let plan = Plan {
        link,
        target4,
        target6,
        base4: flags.parse_value("spoof4")?,
        base6: if ipv6 {
            flags.parse_value("spoof6")?
        } else {
            Ipv6Addr::UNSPECIFIED
        },
        variant: variant.clone(),
    };
    let list = match variant.as_str() {
        "cookies" => scenarios::cookies(),
        "keepalive" => scenarios::keepalive(),
        "expiry" => scenarios::expiry(),
        _ => scenarios::all(),
    };
    let only = flags.all("only");
    let chosen: Vec<(usize, Scenario)> = list
        .into_iter()
        .enumerate()
        .filter(|(_, s)| ipv6 || !s.v6)
        .filter(|(_, s)| only.is_empty() || only.iter().any(|o| s.id.starts_with(o.as_str())))
        .collect();
    eprintln!("{} conversations ({variant})", chosen.len());
    let started = Instant::now();
    let of = |g: Group| chosen.iter().filter(move |(_, s)| s.group == g);
    let mut done: Vec<(usize, Conversation)> = Vec::new();
    std::thread::scope(|scope| {
        let plan = &plan;
        let long: Vec<_> = of(Group::Long)
            .map(|(n, s)| scope.spawn(move || plan.run(*n, s)))
            .collect();
        let short: Vec<_> = of(Group::Short).collect();
        for batch in short.chunks(6) {
            let running: Vec<_> = batch
                .iter()
                .map(|(n, s)| scope.spawn(move || plan.run(*n, s)))
                .collect();
            done.extend(running.into_iter().filter_map(|t| t.join().ok()));
        }
        eprintln!("short conversations done at {:?}", started.elapsed());
        done.extend(long.into_iter().filter_map(|t| t.join().ok()));
        eprintln!("long conversations done at {:?}", started.elapsed());
    });
    std::thread::sleep(Duration::from_millis(500));
    for (n, s) in of(Group::Alone) {
        done.push(plan.run(*n, s));
    }
    eprintln!("all done at {:?}", started.elapsed());
    if done.len() != chosen.len() {
        return Err("a conversation failed".into());
    }
    done.sort_by_key(|(n, _)| *n);
    let observation = Observation {
        schema: SCHEMA.into(),
        reference: Reference {
            target4: Some(target4),
            target6: ipv6.then_some(target6),
            ..Reference::default()
        },
        sysctls: BTreeMap::new(),
        conversations: done.into_iter().map(|(_, c)| c).collect(),
        tools: BTreeMap::new(),
    };
    save_observation(flags.need("out")?, &observation)
}

/// Joins the runs of the variants, the tool readings, the settings and the description of the
/// reference into one document.
pub fn merge(flags: &Flags) -> Result<(), String> {
    let mut files = flags.rest.iter();
    let mut base = load_observation(files.next().ok_or("a base document is needed")?)?;
    for more in files {
        base.conversations
            .extend(load_observation(more)?.conversations);
    }
    for tool in flags.all("tool") {
        let (name, path) = tool.split_once('=').ok_or("--tool NAME=FILE")?;
        let lines = read(path)?.lines().map(str::to_owned).collect();
        base.tools.insert(name.to_owned(), lines);
    }
    if let Some(path) = flags.get("sysctls") {
        base.sysctls = serde_json::from_str(&read(path)?).map_err(|e| format!("{path}: {e}"))?;
        if let Some(release) = base.sysctls.get("kernel/osrelease") {
            base.reference.kernel = release.clone();
        }
    }
    let r = &mut base.reference;
    for (name, value) in [
        ("system", &mut r.system),
        ("image", &mut r.image),
        ("observed-at", &mut r.observed_at),
        ("link", &mut r.link),
    ] {
        if let Some(v) = flags.get(name) {
            *value = v.to_owned();
        }
    }
    if let Some(m) = flags.get("mtu") {
        r.mtu = m.parse().map_err(|_| "--mtu")?;
    }
    r.commands.extend(flags.all("command").iter().cloned());
    save_observation(flags.need("out")?, &base)
}

/// Writes the persona, the observation it was compiled from and the origin of its values.
pub fn compile(flags: &Flags) -> Result<(), String> {
    let observation = load_observation(flags.need("observation")?)?;
    let dir = flags.need("out")?;
    let compiled = rsh_netstack::observe::compile::persona(&observation, flags.need("name")?)?;
    std::fs::create_dir_all(dir).map_err(|e| format!("{dir}: {e}"))?;
    let mut yaml = Vec::new();
    serde_yaml_ng::with::singleton_map_recursive::serialize(
        &compiled.persona,
        &mut serde_yaml_ng::Serializer::new(&mut yaml),
    )
    .map_err(|e| e.to_string())?;
    let yaml = String::from_utf8(yaml).map_err(|e| e.to_string())?;
    let header = "# Compiled from observation.json by `tcpip_lab compile`; do not edit by hand.\n\
                  # provenance.json says where each value comes from.\n";
    write(&format!("{dir}/persona.yaml"), &format!("{header}{yaml}"))?;
    save_observation(&format!("{dir}/observation.json"), &observation)?;
    let provenance = serde_json::json!({ "provenance": compiled.provenance });
    let text = serde_json::to_string_pretty(&provenance).map_err(|e| e.to_string())?;
    write(&format!("{dir}/provenance.json"), &(text + "\n"))?;
    let r = &observation.reference;
    let mut source = format!(
        "# Where the observation in this directory was taken.\n\
         system: {}\nkernel: {}\nimage: \"{}\"\nobserved_at: \"{}\"\nlink: {} (MTU {})\n\
         tool: rsh-netstack examples/tcpip_lab\ncommands:\n",
        r.system, r.kernel, r.image, r.observed_at, r.link, r.mtu
    );
    for command in &r.commands {
        source.push_str(&format!("  - {command:?}\n"));
    }
    write(&format!("{dir}/source.yaml"), &source)
}

pub fn compare(flags: &Flags) -> Result<(), String> {
    let reference = load_observation(flags.need("reference")?)?;
    let observed = load_observation(flags.need("observed")?)?;
    let report = rsh_netstack::observe::compare::compare(&reference, &observed);
    let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    write(flags.need("out")?, &(text + "\n"))?;
    print!("{report}");
    Ok(())
}
