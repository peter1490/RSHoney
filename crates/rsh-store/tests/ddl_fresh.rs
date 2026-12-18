//! The generated SQL in `deploy/dev/init/{clickhouse,postgres}` matches the code.
//! Regenerate with `RSH_UPDATE_SQL=1 cargo test --test ddl_fresh`.

use std::path::Path;

use rsh_store::sqlfiles;

#[test]
fn generated_sql_is_fresh() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if std::env::var_os("RSH_UPDATE_SQL").is_some() {
        let changed = sqlfiles::write(&root).expect("write generated SQL");
        for p in changed {
            eprintln!("updated {}", p.display());
        }
    }
    let drift = sqlfiles::check(&root).expect("read generated SQL");
    assert!(
        drift.is_empty(),
        "generated SQL differs from the checked-in files; run \
         `cd crates/rsh-store && RSH_UPDATE_SQL=1 cargo test --test ddl_fresh`: {drift:?}"
    );
}
