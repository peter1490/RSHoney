//! Writes the session keeps ask for a stateful server; reads of what it kept do not.

mod common;

use std::sync::Arc;

use common::*;
use rsh_proto_mysql::{MyEventKind, MyPersona, MyServices, RecordedResponder, StatementOutcome};

fn captured(name: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/captured-mysql-8.4.13/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path).expect("fixture")
}

#[tokio::test]
async fn session_writes_ask_for_a_twin_and_reads_do_not() {
    let responder = Arc::new(
        RecordedResponder::from_yaml(&captured("exchanges.yaml")).expect("exchanges load"),
    );
    let persona: MyPersona =
        serde_yaml_ng::from_str(&captured("persona.yaml")).expect("persona parses");
    let mut opts = Opts::new(persona);
    opts.services = Some(MyServices::new(responder.clone()));
    opts.honey = Honey::with(&[("root", "LabRoot-2026")]);
    let mut h = start(opts);
    let caps = cap::BASE | cap::DEPRECATE_EOF;
    let statements = [
        ("CREATE TABLE rsh_e (a int)", true),
        ("INSERT INTO rsh_e VALUES (1)", true),
        ("SELECT * FROM rsh_e", false),
        ("SHOW CREATE TABLE rsh_e", false),
        ("UPDATE rsh_e SET a=2", true),
        ("DELETE FROM rsh_e", true),
        ("TRUNCATE TABLE rsh_e", true),
        ("DROP TABLE rsh_e", true),
        ("CREATE USER rsh_u IDENTIFIED BY 'x'", true),
        ("GRANT SELECT ON *.* TO rsh_u", true),
        ("SHOW GRANTS FOR rsh_u", false),
        (
            "SELECT 'x' INTO OUTFILE '/var/lib/mysql-files/rsh_e.txt'",
            true,
        ),
        ("SET GLOBAL general_log='ON'", true),
        ("SELECT @@version", false),
    ];
    {
        let mut raw = Raw::new(&mut h.client);
        login(
            &mut raw,
            caps,
            "root",
            "LabRoot-2026",
            Some("northwind_erp"),
        )
        .await;
        for (statement, _) in statements {
            raw.query(caps, statement).await;
        }
    }
    let (_, events) = finish(h).await;
    let answered: Vec<bool> = events
        .iter()
        .filter_map(|e| match &e.kind {
            MyEventKind::Statement {
                outcome: StatementOutcome::Answered { source, error },
                ..
            } => {
                assert!(!error, "{source}");
                Some(responder.escalates(source))
            }
            _ => None,
        })
        .collect();
    let expected: Vec<bool> = statements.iter().map(|(_, e)| *e).collect();
    assert_eq!(answered, expected);
}
