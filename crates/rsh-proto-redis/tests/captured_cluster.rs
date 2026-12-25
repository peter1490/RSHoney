//! Replay of the survey of `CLUSTER` (on a server without cluster support) and of the
//! arguments of `LOLWUT` on Redis 8.12.2 (`tests/fixtures/captured-redis-8.12.2/s25`).
//!
//! Every reply is compared byte for byte, with these normalisations: the client number of a
//! `HELLO` reply is the reference's; a poem or a drawing of `LOLWUT` differs from call to
//! call on the reference, so of those only the kind of reply and the closing paragraph are
//! compared.
//!
//! Replies the engine does not reproduce are listed in `known()` with their cause; the test
//! fails on any other difference and also when a listed one starts to match.

mod replay;

use replay::*;

/// The kind and the closing line (the attribution) of a reply of art.
fn art(reply: &str) -> Option<(char, &str)> {
    let kind = reply.chars().next()?;
    let mut body = reply.strip_suffix("\\r\\n")?;
    while let Some(shorter) = body.strip_suffix("\\n") {
        body = shorter;
    }
    let tail = body.rsplit_once("\\n")?.1;
    (matches!(kind, '$' | '=') && tail.contains("Redis ver.") || tail.contains("1962"))
        .then_some((kind, tail))
}

fn normalise(args: &[Vec<u8>], want: &str, got: &str) -> String {
    let name = args.first().map(|a| a.to_ascii_uppercase());
    match name.as_deref() {
        Some(b"LOLWUT") if art(want).is_some() && art(want) == art(got) => want.to_owned(),
        Some(b"HELLO") => {
            let before = |s: &str| s.split("$2\\r\\nid\\r\\n:").next().map(str::to_owned);
            if before(want) == before(got) {
                want.to_owned()
            } else {
                got.to_owned()
            }
        }
        _ => got.to_owned(),
    }
}

fn known() -> &'static [(&'static str, &'static str)] {
    &[]
}

#[tokio::test(flavor = "multi_thread")]
async fn cluster_and_lolwut() {
    let mut diffs = Diffs::default();
    scenes(&mut diffs, "s25/cluster.json", normalise).await;
    finish(diffs, known());
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(48))]

    /// Any arguments of either command get one well-formed reply.
    #[test]
    fn hostile_arguments(
        lolwut in proptest::bool::ANY,
        words in proptest::collection::vec(
            proptest::prop_oneof![
                proptest::strategy::Just(b"VERSION".to_vec()),
                proptest::strategy::Just(b"5".to_vec()),
                proptest::strategy::Just(b"SLOTS".to_vec()),
                proptest::collection::vec(proptest::prelude::any::<u8>(), 0..24),
            ],
            0..6,
        ),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let world = World::new();
            let mut c = world.connect(2).await;
            let mut args = vec![if lolwut { b"LOLWUT".to_vec() } else { b"CLUSTER".to_vec() }];
            args.extend(words);
            let got = c.cmd(&args).await;
            proptest::prop_assert!(got.starts_with(['-', '$']), "{} answered {got:?}", shown(&args));
            let pong = c.cmd(&[b"PING".to_vec()]).await;
            proptest::prop_assert_eq!(pong, "+PONG\\r\\n");
            Ok(())
        })?;
    }
}
