//! Lab probe: runs scripted client conversations (`tests/scenario`) against a PostgreSQL
//! server on a TCP port (the Golden Lab reference or a candidate), records every backend
//! message with timings, and compares transcripts.
//!
//! ```text
//! cargo run --example lab_probe -- run --target 127.0.0.1:18160 --scenarios S.yaml --out ref.json [--reps 3] [--only ID]...
//! cargo run --example lab_probe -- compare --scenarios S.yaml --expected ref.json --actual cand.json
//! cargo run --example lab_probe -- fixture --scenarios S.yaml --in ref.json --out reference-transcripts.json
//! cargo run --example lab_probe -- timing --in ref.json [--in cand.json]
//! cargo run --example lab_probe -- serve --listen 127.0.0.1:0 --persona persona.yaml \
//!     --exchanges exchanges.yaml --accounts lab-accounts.yaml [--replication] [--peer IP:PORT]
//! cargo run --example lab_probe -- derive --scenarios S.yaml --in reference-transcripts.json \
//!     [--scenarios R.yaml --in replication-transcripts.json] \
//!     [--families generalise.yaml] \
//!     --contexts pg_settings.txt --persona persona.yaml --exchanges exchanges.yaml
//! ```
//!
//! `derive` writes the recorded-exchange descriptor and rewrites the generated settings block
//! of the persona (between `# BEGIN GENERATED SETTINGS` and `# END GENERATED SETTINGS`) from
//! the transcripts; see `derive.rs`.
//!
//! `compare` normalises both sides (SCRAM nonce, salt and signature, BackendKeyData, the
//! scenario's masks) and exits 3 on any difference. `fixture` checks that every repetition of
//! a scenario normalises to the same transcript and writes one normalised transcript per
//! scenario. Nothing here acts on server output beyond recording it.

#[path = "../../tests/scenario/mod.rs"]
mod scenario;

mod derive;

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env,
};
use rsh_proto_postgres::{PgPersona, PgServices, RecordedResponder, serve_connection};

use scenario::{Transcript, first_difference, load, normalize, run};

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn args_all(args: &[String], name: &str) -> Vec<String> {
    args.iter()
        .enumerate()
        .filter(|(_, a)| *a == name)
        .filter_map(|(i, _)| args.get(i + 1).cloned())
        .collect()
}

fn read_transcripts(path: &str) -> Result<Vec<Transcript>, Box<dyn std::error::Error>> {
    Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
}

/// The accounts of `lab-accounts.yaml`: the only ones that log in.
struct Accounts(BTreeMap<String, String>);

impl AuthPolicy for Accounts {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        c: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let user = c.username.clone().unwrap_or_default();
        let decision = match (&c.secret, self.0.get(&user)) {
            (CapturedSecret::Plaintext { password }, Some(p)) if p == password => {
                AuthDecision::Accept { principal: user }
            }
            (CapturedSecret::ChallengeResponse { .. }, Some(_)) => {
                AuthDecision::Accept { principal: user }
            }
            _ => AuthDecision::Reject,
        };
        Box::pin(async move { decision })
    }

    fn known_password(&self, _: &str, username: &str, _: Option<&str>) -> Option<String> {
        self.0.get(username).cloned()
    }
}

/// Serves the engine with a persona and its recorded exchanges, so that the tools a client
/// uses (and `run`) can be pointed at it as at the reference. Stops when it is killed.
async fn serve(args: &[String]) -> Result<ExitCode, Box<dyn std::error::Error>> {
    #[derive(serde::Deserialize)]
    struct File {
        accounts: Vec<Account>,
    }
    #[derive(serde::Deserialize)]
    struct Account {
        user: String,
        password: String,
    }
    let read = |flag: &str| -> Result<String, Box<dyn std::error::Error>> {
        Ok(std::fs::read_to_string(arg(args, flag).ok_or(flag)?)?)
    };
    let mut persona: PgPersona = serde_yaml_ng::from_str(&read("--persona")?)?;
    if args.iter().any(|a| a == "--replication") {
        persona.auth.rules.insert(
            0,
            serde_yaml_ng::from_str(
                "{ connection: any, replication: true, method: scram-sha-256 }",
            )?,
        );
    }
    persona.validate()?;
    let persona = Arc::new(persona);
    let accounts: File = serde_yaml_ng::from_str(&read("--accounts")?)?;
    let accounts = Accounts(
        accounts
            .accounts
            .into_iter()
            .map(|a| (a.user, a.password))
            .collect(),
    );
    let responder = RecordedResponder::from_yaml(&read("--exchanges")?)?;
    let services =
        Arc::new(PgServices::new(Arc::new(responder)).with_auth_policy(Arc::new(accounts)));
    let peer = arg(args, "--peer").map(|p| p.parse()).transpose()?;
    let listener = tokio::net::TcpListener::bind(
        arg(args, "--listen").unwrap_or_else(|| "127.0.0.1:0".into()),
    )
    .await?;
    println!("listening on {}", listener.local_addr()?);
    loop {
        let (io, from) = listener.accept().await?;
        io.set_nodelay(true)?;
        let conn = ConnInfo {
            peer: peer.unwrap_or(from),
            ..ConnInfo::for_test()
        };
        let env: Arc<dyn Env> = Arc::new(rsh_base::SystemEnv::new());
        tokio::spawn(serve_connection(
            io,
            conn,
            persona.clone(),
            services.clone(),
            env,
        ));
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().cloned().unwrap_or_default();
    match cmd.as_str() {
        "run" => {
            let target = arg(&args, "--target").ok_or("--target HOST:PORT")?;
            let file = load(&std::fs::read_to_string(
                arg(&args, "--scenarios").ok_or("--scenarios")?,
            )?)?;
            let out = arg(&args, "--out").ok_or("--out")?;
            let reps: usize = arg(&args, "--reps")
                .map(|r| r.parse())
                .transpose()?
                .unwrap_or(1);
            let only = args_all(&args, "--only");
            let pause: u64 = arg(&args, "--pause-ms")
                .map(|r| r.parse())
                .transpose()?
                .unwrap_or(100);
            let mut all = Vec::new();
            for rep in 0..reps {
                for sc in &file.scenarios {
                    if !only.is_empty() && !only.contains(&sc.id) {
                        continue;
                    }
                    let mut io = tokio::net::TcpStream::connect(&target).await?;
                    io.set_nodelay(true)?;
                    let t = run(&mut io, sc).await;
                    eprintln!(
                        "rep {rep} {}: {} replies{}",
                        sc.id,
                        t.replies.len(),
                        t.note
                            .as_deref()
                            .map(|n| format!(" ({n})"))
                            .unwrap_or_default()
                    );
                    all.push(t);
                    drop(io);
                    tokio::time::sleep(Duration::from_millis(pause)).await;
                }
            }
            std::fs::write(&out, serde_json::to_string_pretty(&all)?)?;
            Ok(ExitCode::SUCCESS)
        }
        "compare" => {
            let file = load(&std::fs::read_to_string(
                arg(&args, "--scenarios").ok_or("--scenarios")?,
            )?)?;
            let expected = read_transcripts(&arg(&args, "--expected").ok_or("--expected")?)?;
            let actual = read_transcripts(&arg(&args, "--actual").ok_or("--actual")?)?;
            let mut same = 0;
            let mut differ = 0;
            let mut missing = 0;
            for sc in &file.scenarios {
                let e = expected.iter().find(|t| t.scenario == sc.id);
                let a = actual.iter().find(|t| t.scenario == sc.id);
                match (e, a) {
                    (Some(e), Some(a)) => {
                        let (e, a) = (normalize(sc, e), normalize(sc, a));
                        match first_difference(&e, &a) {
                            None => {
                                same += 1;
                                println!("SAME    {}", sc.id);
                            }
                            Some(d) => {
                                differ += 1;
                                println!("DIFFER  {}: {d}", sc.id);
                            }
                        }
                    }
                    _ => {
                        missing += 1;
                        println!("MISSING {}", sc.id);
                    }
                }
            }
            println!("same {same}, different {differ}, missing {missing}");
            Ok(if differ == 0 && missing == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(3)
            })
        }
        "fixture" => {
            let file = load(&std::fs::read_to_string(
                arg(&args, "--scenarios").ok_or("--scenarios")?,
            )?)?;
            let input = read_transcripts(&arg(&args, "--in").ok_or("--in")?)?;
            let out = arg(&args, "--out").ok_or("--out")?;
            let mut fixture = Vec::new();
            let mut unstable = 0;
            for sc in &file.scenarios {
                let runs: Vec<Transcript> = input
                    .iter()
                    .filter(|t| t.scenario == sc.id)
                    .map(|t| normalize(sc, t))
                    .collect();
                let Some(first) = runs.first() else {
                    eprintln!("no run of {}", sc.id);
                    continue;
                };
                for (i, r) in runs.iter().enumerate().skip(1) {
                    if let Some(d) = first_difference(first, r) {
                        unstable += 1;
                        eprintln!("UNSTABLE {} run {i}: {d}", sc.id);
                    }
                }
                fixture.push(first.clone());
            }
            std::fs::write(&out, serde_json::to_string_pretty(&fixture)? + "\n")?;
            eprintln!(
                "{} scenarios, {unstable} unstable repetitions",
                fixture.len()
            );
            Ok(if unstable == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(3)
            })
        }
        "timing" => {
            for path in args_all(&args, "--in") {
                let ts = read_transcripts(&path)?;
                let mut by: BTreeMap<(String, usize), Vec<f64>> = BTreeMap::new();
                for t in &ts {
                    for (i, r) in t.replies.iter().enumerate() {
                        if let Some(ms) = r.first_byte_ms.or(r.total_ms) {
                            by.entry((t.scenario.clone(), i)).or_default().push(ms);
                        }
                    }
                }
                println!("== {path}");
                for ((sc, i), mut v) in by {
                    v.sort_by(f64::total_cmp);
                    let med = v.get(v.len() / 2).copied().unwrap_or(0.0);
                    println!(
                        "{sc:40} reply {i}: n={} min={:.2} median={med:.2} max={:.2} ms",
                        v.len(),
                        v.first().copied().unwrap_or(0.0),
                        v.last().copied().unwrap_or(0.0)
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        "serve" => serve(&args).await,
        "derive" => {
            // One or more `--scenarios` with their `--in`, in the same order.
            let each = |flag: &str| -> Vec<String> {
                args.windows(2)
                    .filter(|w| w[0] == flag)
                    .map(|w| w[1].clone())
                    .collect()
            };
            let (files, inputs) = (each("--scenarios"), each("--in"));
            if files.is_empty() || files.len() != inputs.len() {
                return Err("--scenarios and --in in pairs".into());
            }
            let mut pairs = Vec::new();
            for (file, input) in files.iter().zip(&inputs) {
                pairs.push((
                    load(&std::fs::read_to_string(file)?)?,
                    read_transcripts(input)?,
                ));
            }
            let contexts = std::fs::read_to_string(arg(&args, "--contexts").ok_or("--contexts")?)?;
            let persona_path = arg(&args, "--persona").ok_or("--persona")?;
            let exchanges_path = arg(&args, "--exchanges").ok_or("--exchanges")?;
            let superuser = arg(&args, "--superuser").unwrap_or_else(|| "postgres".into());
            let defaults = arg(&args, "--defaults").unwrap_or_else(|| "login-default-db".into());
            let mut d = derive::Derived::default();
            let persona: serde_yaml_ng::Value =
                serde_yaml_ng::from_str(&std::fs::read_to_string(&persona_path)?)?;
            d.engine_roles = persona
                .get("roles")
                .and_then(|r| r.get("switching"))
                .is_some();
            d.engine_cursors = persona.get("cursors").is_some();
            d.superusers = persona
                .get("superusers")
                .and_then(|s| s.as_sequence())
                .into_iter()
                .flatten()
                .filter_map(|s| s.as_str().map(str::to_owned))
                .collect();
            for (file, input) in &pairs {
                for sc in &file.scenarios {
                    if let Some(t) = input.iter().find(|t| t.scenario == sc.id) {
                        d.add(sc, &derive::unmask(sc, &normalize(sc, t)));
                    }
                }
            }
            let mut x = d.exchanges();
            if let Some(path) = arg(&args, "--families") {
                let families: Vec<derive::Family> =
                    serde_yaml_ng::from_str(&std::fs::read_to_string(path)?)?;
                for f in &families {
                    x.exchanges.push(d.family(f)?);
                }
            }
            let n = x.exchanges.len();
            rsh_proto_postgres::RecordedResponder::new(x.clone())?;
            let header = "# Recorded exchanges of PostgreSQL 18.7 (lab reference postgres-18.7), written by\n\
                          # `lab_probe derive` from reference-transcripts.json and\n\
                          # replication-transcripts.json and families-transcripts.json in this\n\
                          # directory, the families from generalise.yaml.\n\
                          # Do not edit by hand: change scenarios.yaml, capture again and derive\n\
                          # (PROVENANCE.md).\n";
            // Enums as single-key maps (`{ template: … }`), the form the descriptor parser reads.
            let mut yaml = Vec::new();
            serde_yaml_ng::with::singleton_map_recursive::serialize(
                &x,
                &mut serde_yaml_ng::Serializer::new(&mut yaml),
            )?;
            let yaml = String::from_utf8(yaml)?;
            rsh_proto_postgres::RecordedResponder::from_yaml(&yaml)?;
            std::fs::write(&exchanges_path, format!("{header}{yaml}"))?;
            // Persona: replace the generated settings block.
            const BEGIN: &str = "# BEGIN GENERATED SETTINGS";
            const END: &str = "# END GENERATED SETTINGS";
            let text = std::fs::read_to_string(&persona_path)?;
            let (Some(b), Some(e)) = (text.find(BEGIN), text.find(END)) else {
                return Err("persona has no generated settings markers".into());
            };
            let head_end = text[..b].rfind('\n').map_or(0, |i| i + 1);
            let after = text[b..].find('\n').map_or(text.len(), |i| b + i + 1);
            let tail_start = text[..e].rfind('\n').map_or(0, |i| i + 1);
            let without = format!("{}{}", &text[..head_end], &text[tail_start..]);
            let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(&without)?;
            let skip: Vec<String> = v
                .get("settings")
                .and_then(|s| s.as_sequence())
                .into_iter()
                .flatten()
                .filter_map(|s| s.get("name").and_then(|n| n.as_str()).map(str::to_owned))
                .collect();
            // Value checks: types and ranges from `pg_settings`, names from the captured list.
            let checks = match (arg(&args, "--types"), arg(&args, "--values")) {
                (Some(types), Some(values)) => Some(derive::value_checks(
                    &std::fs::read_to_string(types)?,
                    &serde_yaml_ng::from_str(&std::fs::read_to_string(values)?)?,
                )?),
                _ => None,
            };
            let lines = d.settings_yaml(&superuser, &contexts, &defaults, &skip, checks.as_ref());
            let count = lines.len();
            let new = format!(
                "{}{}{}\n{}",
                &text[..after],
                "",
                lines.join("\n"),
                &text[tail_start..]
            );
            let persona: rsh_proto_postgres::PgPersona = serde_yaml_ng::from_str(&new)?;
            persona.validate()?;
            std::fs::write(&persona_path, new)?;
            for note in &d.notes {
                eprintln!("note: {note}");
            }
            eprintln!(
                "{n} exchanges, {count} generated settings ({} hand-written)",
                skip.len()
            );
            Ok(ExitCode::SUCCESS)
        }
        _ => {
            eprintln!(
                "usage: lab_probe run|compare|fixture|timing|serve|derive … (see the source header)"
            );
            Ok(ExitCode::from(2))
        }
    }
}
