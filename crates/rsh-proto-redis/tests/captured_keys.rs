//! Replay of the S28 survey of Redis 8.12.2
//! (`tests/fixtures/captured-redis-8.12.2/s28`): which keys a command reads and writes and
//! what `%R~`/`%W~` rules then allow, how patterns add up, the script cache across
//! connections, function libraries, argument refusals, what a script is told, `XSETID` and
//! what a blocked command answers after its keys or its user change.
//!
//! Every reply is compared byte for byte, with the normalisation of `ACL LOG` entries of the
//! permission surveys. Replies the engine does not reproduce are listed in `known()` with
//! their cause.

mod replay;

use replay::*;

fn known() -> &'static [(&'static str, &'static str)] {
    &[(
        "s28/other.json/login_without_a_password[3]",
        "a login moves the connection to the keyspace of its principal, so a key written \
         before it is not there after it",
    )]
}

#[tokio::test(flavor = "multi_thread")]
async fn keys_rules_libraries_and_blocked_commands() {
    let mut diffs = Diffs::default();
    scenes(&mut diffs, "s28/other.json", log_entries).await;
    finish(diffs, known());
}
