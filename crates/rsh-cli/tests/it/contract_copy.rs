//! The contract embedded in `rsh` is a byte copy of `schemas/openapi.json`.
//!
//! When the API's contract changes, refresh the copy with
//! `RSH_UPDATE_CONTRACT=1 cargo test contract_copy` and review the difference.

use std::path::PathBuf;

fn paths() -> (PathBuf, PathBuf) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    (
        root.join("contract/openapi.json"),
        root.join("../../schemas/openapi.json"),
    )
}

#[test]
fn contract_copy_matches_schemas_openapi() {
    let (copy, source) = paths();
    let Ok(want) = std::fs::read(&source) else {
        eprintln!(
            "skipped: {} not found (crate built outside the workspace)",
            source.display()
        );
        return;
    };
    if std::env::var_os("RSH_UPDATE_CONTRACT").is_some_and(|v| v == "1") {
        std::fs::write(&copy, &want).expect("refresh the embedded contract");
        return;
    }
    let have = std::fs::read(&copy).expect("embedded contract");
    assert!(
        have == want,
        "crates/rsh-cli/contract/openapi.json differs from schemas/openapi.json: \
         refresh it with `RSH_UPDATE_CONTRACT=1 cargo test contract_copy` and rebuild"
    );
    assert_eq!(
        rsh_cli::contract::EMBEDDED.as_bytes(),
        &have[..],
        "rebuild after refreshing the copy"
    );
}

#[test]
fn embedded_contract_parses_with_every_operation_used() {
    let c = rsh_cli::contract::contract().expect("contract");
    for op in [
        "whoAmI",
        "searchSessions",
        "getSession",
        "listAlerts",
        "getAlert",
        "acknowledgeAlert",
        "closeAlert",
        "listDecoys",
        "getDecoy",
        "createDecoy",
        "replaceDecoy",
        "deleteDecoy",
        "setDecoyLifecycle",
        "rotateDecoy",
        "listKillSwitches",
        "getKillSwitch",
        "engageKillSwitch",
        "listApprovals",
        "getApproval",
        "createApproval",
        "approveApproval",
        "rejectApproval",
        "executeApproval",
        "listFeeds",
        "addFeedEntries",
        "listExploits",
        "getExploit",
        "getExposure",
        "downloadObject",
        "listSensors",
        "listFarmNodes",
        "listTwinPools",
        "listPersonas",
    ] {
        assert!(c.op(op).is_some(), "{op} missing from the contract");
    }
}
