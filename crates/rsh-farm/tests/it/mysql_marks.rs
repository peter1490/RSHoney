#![cfg(feature = "svc-mysql")]
//! The manifest and event marks of what a MySQL client sends before it is logged in: its
//! handshake packet and its answer for another plugin than the one it is then asked for both
//! hold the answer to the server's challenge.

use serde_json::Value;

use crate::common::*;
use crate::svc_mysql_support::{LEGACY, MY, MyConn, Variant, my_farm};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_handshake_and_the_answer_for_another_plugin_are_marked() {
    let mut farm = my_farm(Variant::A).await;
    let addr = farm.addr(DECOY_IP, MY);
    // Answered for the greeting's plugin, then asked to switch: a wrong password, so that
    // the first answer is kept.
    let (_c, login) = MyConn::open(addr, false, LEGACY.0, "Not-the-password-1", None).await;
    assert!(!login.ok, "{login:?}");
    assert_eq!(
        login.plugins,
        ["caching_sha2_password", "mysql_native_password"]
    );
    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);

    // In the manifest.
    let labels = artifact_labels(&farm, &events);
    for name in ["mysql-handshake-response", "mysql-initial-response"] {
        let of_name: Vec<&String> = labels
            .iter()
            .map(|(_, label)| label)
            .filter(|label| label.starts_with(name))
            .collect();
        assert_eq!(
            of_name,
            [&format!("{name};{CREDENTIAL_MARK}")],
            "{labels:?}"
        );
    }
    // And in the events that name the objects.
    for (pointer, dataset) in [
        ("/rshoney/db/handshake_packet/access", "rshoney.db"),
        (
            "/rshoney/credential/initial_response/response/access",
            "rshoney.credential",
        ),
    ] {
        let marks: Vec<&str> = of_dataset(&events, dataset)
            .iter()
            .filter_map(|e| e.pointer(pointer).and_then(Value::as_str))
            .collect();
        assert_eq!(marks, ["credential"], "{pointer}: {events:?}");
    }
    farm.stop().await;
}
