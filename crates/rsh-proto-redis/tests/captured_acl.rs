//! Replay of the permission surveys of Redis 8.12.2
//! (`tests/fixtures/captured-redis-8.12.2/s24` and `s26`): users created with `ACL SETUSER`, what they
//! are refused (commands, keys, channels; inside `MULTI` and scripts), the entries of
//! `ACL LOG`, and rules changed under a connected user.
//!
//! Every reply is compared byte for byte, with these normalisations: in an `ACL LOG` entry
//! the age, the client line, the number and the times are the reference's.
//!
//! Replies the engine does not reproduce are listed in `known()` with their cause; the test
//! fails on any other difference and also when a listed one starts to match.

mod replay;

use replay::*;

/// The recording writes a connection the server closed as `<closed>`; here it reads as
/// nothing. Gives the engine's `ACL LOG` entries the run's own values of the reference.
fn log_entries(args: &[Vec<u8>], want: &str, got: &str) -> String {
    if want == "<closed>" && got.is_empty() {
        return want.to_owned();
    }
    let is = |i: usize, w: &str| {
        args.get(i)
            .is_some_and(|a| a.eq_ignore_ascii_case(w.as_bytes()))
    };
    if !(is(0, "ACL") && is(1, "LOG")) {
        return got.to_owned();
    }
    let reference: Vec<&str> = want.split("\\r\\n").collect();
    let mut tokens: Vec<String> = got.split("\\r\\n").map(str::to_owned).collect();
    if reference.len() != tokens.len() {
        return got.to_owned();
    }
    let own = [
        "age-seconds",
        "client-info",
        "entry-id",
        "timestamp-created",
        "timestamp-last-updated",
    ];
    for i in 0..tokens.len() {
        if !own.contains(&tokens[i].as_str()) {
            continue;
        }
        // A number follows at once; a string follows its length.
        let width = if tokens.get(i + 1).is_some_and(|t| t.starts_with('$')) {
            2
        } else {
            1
        };
        for j in i + 1..=i + width {
            if j < tokens.len() {
                tokens[j] = reference[j].to_owned();
            }
        }
    }
    tokens.join("\\r\\n")
}

fn known() -> &'static [(&'static str, &'static str)] {
    &[]
}

#[tokio::test(flavor = "multi_thread")]
async fn permissions_of_created_users() {
    let mut diffs = Diffs::default();
    scenes(&mut diffs, "s24/acl.json", log_entries).await;
    finish(diffs, known());
}

/// Rules in mixed case and rules that replace earlier ones, shard channels, an `EXEC` that
/// may not run, patterns with spaces, `ACL DRYRUN` of odd command lines and `ACL LOG` counts
/// (`s26`).
#[tokio::test(flavor = "multi_thread")]
async fn permissions_again() {
    let mut diffs = Diffs::default();
    scenes(&mut diffs, "s26/acl.json", log_entries).await;
    finish(diffs, known());
}

/// A rule of `ACL SETUSER`: the forms the server knows and arbitrary text.
fn rule() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
    use proptest::prelude::*;
    prop_oneof![
        prop_oneof![
            Just("on"),
            Just("off"),
            Just("nopass"),
            Just("allkeys"),
            Just("resetkeys"),
            Just("allchannels"),
            Just("resetchannels"),
            Just("allcommands"),
            Just("nocommands"),
            Just("reset"),
            Just(">pw"),
            Just("+@all"),
            Just("-@read"),
            Just("+get"),
            Just("-get"),
            Just("+select|0"),
            Just("+config|get"),
            Just("~a*"),
            Just("%R~r*"),
            Just("&c*"),
            Just("(~s* +set)"),
        ]
        .prop_map(|s| s.as_bytes().to_vec()),
        "[+\\-~&%>#(]?[a-z|@* )\\\\]{0,12}".prop_map(String::into_bytes),
        proptest::collection::vec(any::<u8>(), 0..24),
    ]
}

/// A command the restricted user tries.
fn attempt() -> impl proptest::strategy::Strategy<Value = Vec<Vec<u8>>> {
    use proptest::prelude::*;
    let word = prop_oneof![
        prop_oneof![
            Just("a"),
            Just("r1"),
            Just("s1"),
            Just("other"),
            Just("0"),
            Just("1"),
            Just("get"),
            Just("chan"),
        ]
        .prop_map(|s| s.as_bytes().to_vec()),
        proptest::collection::vec(any::<u8>(), 0..8),
    ];
    let name = prop_oneof![
        Just("GET"),
        Just("SET"),
        Just("MSET"),
        Just("DEL"),
        Just("SELECT"),
        Just("CONFIG"),
        Just("ACL"),
        Just("SUBSCRIBE"),
        Just("PUBLISH"),
        Just("MULTI"),
        Just("EXEC"),
        Just("EVAL"),
        Just("SORT"),
        Just("PING"),
        Just("HELLO"),
    ];
    (name, proptest::collection::vec(word, 0..5)).prop_map(|(name, mut args)| {
        args.insert(0, name.as_bytes().to_vec());
        args
    })
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]

    /// Any rules, then any commands as that user: every reply is well-formed, and a user
    /// whose rules give no command reads nothing.
    #[test]
    fn hostile_rules_and_commands(
        rules in proptest::collection::vec(rule(), 0..8),
        commands in proptest::collection::vec(attempt(), 1..16),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let world = World::new();
            let mut admin = world.connect(2).await;
            let word = |s: &str| s.as_bytes().to_vec();
            admin.cmd(&[word("SET"), word("a"), word("secret")]).await;
            admin.cmd(&[word("ACL"), word("SETUSER"), word("u"), word("on"), word(">pw")]).await;
            for r in &rules {
                let got = admin
                    .cmd(&[word("ACL"), word("SETUSER"), word("u"), r.clone()])
                    .await;
                proptest::prop_assert!(got.starts_with(['+', '-']), "rule answered {got:?}");
            }
            let listed = admin.cmd(&[word("ACL"), word("GETUSER"), word("u")]).await;
            proptest::prop_assert!(listed.starts_with(['*', '%']), "{listed:?}");
            let mut user = world.connect(2).await;
            let login = user.cmd(&[word("AUTH"), word("u"), word("pw")]).await;
            if login != "+OK\\r\\n" {
                return Ok(());
            }
            let nothing = user.cmd(&[word("GET"), word("a")]).await;
            if rules.is_empty() {
                proptest::prop_assert!(nothing.starts_with("-NOPERM"), "{nothing:?}");
            }
            for args in &commands {
                let got = user.cmd(args).await;
                proptest::prop_assert!(
                    got.is_empty() || got.starts_with(['+', '-', ':', '$', '*', '%', '~', '_', '>']),
                    "{} answered {got:?}",
                    shown(args)
                );
                if got.is_empty() {
                    break;
                }
            }
            let pong = admin.cmd(&[word("PING")]).await;
            proptest::prop_assert_eq!(pong, "+PONG\\r\\n");
            Ok(())
        })?;
    }
}
