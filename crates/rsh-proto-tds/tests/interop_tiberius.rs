//! Interoperability with a maintained pure-Rust TDS client (tiberius): pre-login, TLS carried
//! inside pre-login packets with a throw-away certificate the client verifies, encrypted and
//! login-only-encrypted logins, strict (TLS-first) mode, recorded queries with rows, errors.

mod common;

use std::sync::Arc;

use common::*;
use rsh_proto_tds::{EndReason, TdsEventKind, TdsSummary, TlsOutcome, serve_connection};
use tiberius::{AuthMethod, Client, Config, EncryptionLevel, IntoRow};
use tokio::io::DuplexStream;
use tokio::task::JoinHandle;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

type Tib = Client<Compat<DuplexStream>>;

struct Setup {
    persona: Arc<rsh_proto_tds::TdsPersona>,
    alpn: &'static [&'static str],
    tls12_only: bool,
}

async fn connect(
    setup: Setup,
    enc: EncryptionLevel,
    user: &str,
    pw: &str,
    database: Option<&str>,
) -> (
    tiberius::Result<Tib>,
    JoinHandle<TdsSummary>,
    Arc<rsh_proto_tds::EventLog>,
) {
    let tls = Arc::new(RustlsUpgrader::with_versions(setup.alpn, setup.tls12_only));
    let (s, log) = services();
    let s = s.with_tls(tls.clone());
    let (client_io, server_io) = tokio::io::duplex(1 << 20);
    let h = tokio::spawn(async move {
        serve_connection(
            server_io,
            rsh_base::ConnInfo::for_test(),
            setup.persona,
            Arc::new(s),
            env(),
        )
        .await
        .expect("persona valid")
    });
    let mut config = Config::new();
    config.host("localhost");
    config.port(1433);
    config.authentication(AuthMethod::sql_server(user, pw));
    config.encryption(enc);
    config.trust_cert_ca_bundle(tls.cert_der.clone());
    if let Some(db) = database {
        config.database(db);
    }
    let client = Client::connect(config, client_io.compat_write()).await;
    (client, h, log)
}

/// Alpha behind a TLS 1.2-only upgrader: the client's whole handshake stays inside
/// pre-login packets.
fn alpha_setup() -> Setup {
    Setup {
        persona: alpha(),
        alpn: &[],
        tls12_only: true,
    }
}

async fn version(client: &mut Tib) -> String {
    let row = client
        .simple_query("SELECT @@VERSION")
        .await
        .expect("query")
        .into_row()
        .await
        .expect("row")
        .expect("one row");
    row.get::<&str, _>(0).expect("text").to_owned()
}

fn tls_outcomes(log: &rsh_proto_tds::EventLog) -> Vec<TlsOutcome> {
    kinds(log)
        .into_iter()
        .filter_map(|k| match k {
            TdsEventKind::Tls(o) => Some(o),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn encrypted_login_recorded_rows_and_errors() {
    let (client, h, log) = connect(
        alpha_setup(),
        EncryptionLevel::Required,
        "sa",
        "alpha-pass",
        Some("appdb"),
    )
    .await;
    let mut client = client.expect("tiberius logs in over TLS");

    assert_eq!(
        version(&mut client).await,
        "Illustrative Server 9.9 on ALPHA-HOST"
    );

    // Parameterised query: tiberius sends sp_executesql over RPC.
    let rows = client
        .query(
            "select name from sys.databases where database_id = @P1",
            &[&6i32],
        )
        .await
        .expect("rpc")
        .into_first_result()
        .await
        .expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<&str, _>(0), Some("appdb"));

    // Session state reaches recorded answers.
    let row = client
        .simple_query("SELECT SUSER_NAME(), DB_NAME(), @@SPID")
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<&str, _>(0), Some("sa"));
    assert_eq!(row.get::<&str, _>(1), Some("appdb"));
    assert_eq!(row.get::<i16, _>(2), Some(51));

    // A miss surfaces as a server error with the persona's number and text.
    let err = match client.simple_query("SELECT * FROM dbo.Payroll").await {
        Ok(s) => s.into_results().await.expect_err("miss is an error"),
        Err(e) => e,
    };
    match err {
        tiberius::error::Error::Server(e) => {
            assert_eq!(e.code(), 60200);
            assert_eq!(e.message(), "Alpha: the statement could not be processed.");
            assert_eq!(e.class(), 16);
        }
        other => panic!("{other:?}"),
    }
    // The connection survives the error.
    assert_eq!(
        version(&mut client).await,
        "Illustrative Server 9.9 on ALPHA-HOST"
    );

    drop(client);
    let summary = h.await.unwrap();
    assert_eq!(summary.end_reason, EndReason::ClientClosed);
    assert!(summary.tls.is_some());
    assert_eq!(summary.encryption, Some(rsh_proto_tds::EncMode::Full));
    assert!(
        matches!(&tls_outcomes(&log)[..], [TlsOutcome::Upgraded { stage, .. }] if stage == "prelogin")
    );
}

#[tokio::test]
async fn login_only_encryption_then_clear() {
    let (client, h, log) = connect(
        alpha_setup(),
        EncryptionLevel::Off,
        "sa",
        "alpha-pass",
        None,
    )
    .await;
    let mut client = client.expect("login-only TLS");
    assert_eq!(
        version(&mut client).await,
        "Illustrative Server 9.9 on ALPHA-HOST"
    );
    drop(client);
    let summary = h.await.unwrap();
    assert_eq!(summary.encryption, Some(rsh_proto_tds::EncMode::LoginOnly));
    let o = tls_outcomes(&log);
    assert!(matches!(o[0], TlsOutcome::Upgraded { .. }));
    assert!(matches!(o[1], TlsOutcome::LoginOnlyEnded));
}

#[tokio::test]
async fn no_encryption_when_neither_side_wants_it() {
    let (client, h, log) = connect(
        alpha_setup(),
        EncryptionLevel::NotSupported,
        "sa",
        "alpha-pass",
        None,
    )
    .await;
    let mut client = client.expect("clear login");
    assert_eq!(
        version(&mut client).await,
        "Illustrative Server 9.9 on ALPHA-HOST"
    );
    drop(client);
    let summary = h.await.unwrap();
    assert!(summary.tls.is_none());
    assert!(tls_outcomes(&log).is_empty());
    // The clear-text password was captured.
    assert!(kinds(&log).iter().any(|k| matches!(k, TdsEventKind::Credential { credential, .. }
        if credential.secret == rsh_base::CapturedSecret::Plaintext { password: "alpha-pass".into() })));
}

#[tokio::test]
async fn failed_login_is_a_server_error() {
    let (client, h, log) = connect(
        alpha_setup(),
        EncryptionLevel::Required,
        "sa",
        "guess",
        None,
    )
    .await;
    match client {
        Err(tiberius::error::Error::Server(e)) => {
            assert_eq!(e.code(), 60100);
            assert_eq!(e.message(), "Alpha: login refused for 'sa'.");
        }
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("login must fail"),
    }
    assert_eq!(h.await.unwrap().end_reason, EndReason::LoginFailed);
    // The password was captured even though it travelled inside TLS.
    assert!(
        kinds(&log)
            .iter()
            .any(|k| matches!(k, TdsEventKind::Credential { credential, .. }
        if credential.secret == rsh_base::CapturedSecret::Plaintext { password: "guess".into() }))
    );
}

#[tokio::test]
async fn strict_tls_first_mode() {
    // Alpha with strict mode accepted. (Beta answers a random thread id in pre-login, which
    // this client asserts against, so it is exercised by the hand-written client instead.)
    let mut p = persona("alpha");
    p.tls.strict = rsh_proto_tds::StrictMode::Accept;
    let setup = Setup {
        persona: Arc::new(p),
        alpn: &["tds/8.0"],
        tls12_only: false,
    };
    let (client, h, log) = connect(setup, EncryptionLevel::Strict, "sa", "alpha-pass", None).await;
    let mut client = client.expect("strict login");
    assert_eq!(
        version(&mut client).await,
        "Illustrative Server 9.9 on ALPHA-HOST"
    );
    drop(client);
    let summary = h.await.unwrap();
    assert_eq!(
        summary.tls.as_ref().and_then(|t| t.alpn.as_deref()),
        Some("tds/8.0")
    );
    assert!(
        matches!(&tls_outcomes(&log)[..], [TlsOutcome::Upgraded { stage, .. }] if stage == "strict")
    );
}

#[tokio::test]
async fn tls13_in_prelogin_needs_raw_record_tolerance() {
    // With TLS 1.3 this client sends its last flight unwrapped. Alpha refuses that…
    let setup = Setup {
        persona: alpha(),
        alpn: &[],
        tls12_only: false,
    };
    let (client, h, log) =
        connect(setup, EncryptionLevel::Required, "sa", "alpha-pass", None).await;
    assert!(client.is_err());
    assert!(matches!(
        h.await.unwrap().end_reason,
        EndReason::TlsFailed { .. }
    ));
    assert!(matches!(
        &tls_outcomes(&log)[..],
        [TlsOutcome::Failed { .. }]
    ));

    // …and a persona with `accept_raw_records` lets it through.
    let mut p = persona("alpha");
    p.tls.accept_raw_records = true;
    let setup = Setup {
        persona: Arc::new(p),
        alpn: &[],
        tls12_only: false,
    };
    let (client, h, _log) =
        connect(setup, EncryptionLevel::Required, "sa", "alpha-pass", None).await;
    let mut client = client.expect("TLS 1.3 login with tolerance");
    assert_eq!(
        version(&mut client).await,
        "Illustrative Server 9.9 on ALPHA-HOST"
    );
    drop(client);
    assert_eq!(
        h.await.unwrap().tls.map(|t| t.version),
        Some("TLSv1_3".to_owned())
    );
}

#[tokio::test]
async fn tls_required_but_no_upgrader() {
    // The persona asks for TLS, the deployment has no upgrader: the connection ends.
    let (s, log) = services();
    let (client_io, server_io) = tokio::io::duplex(1 << 16);
    let h = tokio::spawn(serve_connection(
        server_io,
        rsh_base::ConnInfo::for_test(),
        alpha(),
        Arc::new(s),
        env(),
    ));
    let mut config = Config::new();
    config.authentication(AuthMethod::sql_server("sa", "alpha-pass"));
    config.encryption(EncryptionLevel::Required);
    config.trust_cert();
    assert!(
        Client::connect(config, client_io.compat_write())
            .await
            .is_err()
    );
    let summary = h.await.unwrap().unwrap();
    assert!(matches!(summary.end_reason, EndReason::TlsFailed { .. }));
    assert!(matches!(&tls_outcomes(&log)[..], [TlsOutcome::Unavailable]));
}

#[tokio::test]
async fn bulk_insert_is_decoded_and_counted() {
    let tls = Arc::new(RustlsUpgrader::with_versions(&[], true));
    let (s, observer) = bulk_services();
    let s = s.with_tls(tls.clone());
    let (client_io, server_io) = tokio::io::duplex(1 << 20);
    let persona = Arc::new(mars_bulk_persona("alpha"));
    let h = tokio::spawn(serve_connection(
        server_io,
        rsh_base::ConnInfo::for_test(),
        persona,
        Arc::new(s),
        env(),
    ));
    let mut config = Config::new();
    config.host("localhost");
    config.port(1433);
    config.authentication(AuthMethod::sql_server("sa", "alpha-pass"));
    config.encryption(EncryptionLevel::Required);
    config.trust_cert_ca_bundle(tls.cert_der.clone());
    let mut client = Client::connect(config, client_io.compat_write())
        .await
        .expect("login");

    // Enough rows to take several packets.
    let total = 2_000u64;
    let mut req = client.bulk_insert("t").await.expect("bulk start");
    for i in 0..total {
        let row = (format!("row {i}"), i as i32).into_row();
        req.send(row).await.expect("row");
    }
    let done = req.finalize().await.expect("bulk end");
    assert_eq!(done.total(), total);
    drop(client);
    h.await.unwrap().unwrap();

    let loads = observer.loads.lock().unwrap();
    assert_eq!(loads.len(), 1);
    let load = &loads[0];
    assert_eq!(load.error, None);
    assert!(load.done);
    assert_eq!(load.row_count, total);
    assert!(
        load.truncated,
        "rows beyond the kept limit are only counted"
    );
    assert_eq!(load.columns.len(), 2);
    assert_eq!(
        load.rows[1],
        vec![Some("row 1".to_owned()), Some("1".to_owned())]
    );
}

/// Entra ID access tokens (the security-token library of `FEDAUTH`), as tiberius sends them.
#[tokio::test]
async fn access_token_login_is_captured() {
    for (token, accepted) in [("good-token", true), ("stolen-token", false)] {
        let tls = Arc::new(RustlsUpgrader::with_versions(&[], true));
        let (s, log) = services();
        let s = s.with_tls(tls.clone());
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let h = tokio::spawn(serve_connection(
            server_io,
            rsh_base::ConnInfo::for_test(),
            // tiberius debug-asserts that the server's THREADID option is empty.
            Arc::new(persona_replacing(
                "beta",
                "value: { random: { len: 4 } }, when: client_sent",
                "value: { hex: \"\" }, when: client_sent",
            )),
            Arc::new(s),
            env(),
        ));
        let mut config = Config::new();
        config.host("localhost");
        config.port(1433);
        config.authentication(AuthMethod::aad_token(token));
        config.encryption(EncryptionLevel::Required);
        config.trust_cert_ca_bundle(tls.cert_der.clone());
        let client = Client::connect(config, client_io.compat_write()).await;
        match client {
            Ok(mut c) => {
                assert!(accepted, "{token} was accepted");
                c.simple_query("select @@version")
                    .await
                    .expect("query")
                    .into_results()
                    .await
                    .expect("rows");
                drop(c);
            }
            Err(e) => {
                assert!(!accepted, "{token}: {e}");
                assert!(e.to_string().contains("token rejected"), "{e}");
            }
        }
        let summary = h.await.unwrap().unwrap();
        assert_eq!(summary.principal.is_some(), accepted);
        assert!(log.events().iter().any(|e| matches!(
            &e.kind,
            TdsEventKind::Credential { credential, .. }
                if credential.secret == rsh_base::CapturedSecret::Hash {
                    scheme: "fedauth-security-token".into(),
                    value: token.into(),
                }
        )));
    }
}
