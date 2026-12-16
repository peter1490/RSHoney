//! `Classification::paths`: the file path a statement names, apart from its other literals
//! (for `SELECT '<payload>' INTO OUTFILE '/p'` the path is `/p`, never the payload).

use rsh_proto_mysql::sqltok::{self, Dialect};
use rsh_proto_mysql::{Classification, StatementClass, default_classifier};

fn classify(sql: &str) -> Classification {
    let d = &Dialect::MYSQL;
    let t = sqltok::tokenize(sql.as_bytes(), d, 1000);
    let n = sqltok::normalize(&t.tokens, d, false);
    default_classifier().classify(&t.tokens, &n, &Default::default())
}

#[test]
fn outfile_path_is_not_the_payload() {
    let c = classify("SELECT '<?php system($_GET[\"c\"]); ?>' INTO OUTFILE '/var/www/html/s.php'");
    assert_eq!(c.paths, vec!["/var/www/html/s.php".to_string()]);
    // The older field still lists every literal, payload first.
    assert_eq!(
        c.targets.first().map(String::as_str),
        Some("<?php system($_GET[\"c\"]); ?>")
    );
    assert!(c.classes.contains(&StatementClass::FileWrite));
}

#[test]
fn dumpfile_load_file_and_infile() {
    assert_eq!(
        classify("select 0x4d5a into dumpfile '/usr/lib/mysql/plugin/x.so'").paths,
        vec!["/usr/lib/mysql/plugin/x.so".to_string()]
    );
    assert_eq!(
        classify("SELECT LOAD_FILE('/etc/passwd')").paths,
        vec!["/etc/passwd".to_string()]
    );
    assert_eq!(
        classify("LOAD DATA LOCAL INFILE '/etc/shadow' INTO TABLE t").paths,
        vec!["/etc/shadow".to_string()]
    );
}

#[test]
fn soname_and_log_file_variables() {
    assert_eq!(
        classify("CREATE FUNCTION sys_exec RETURNS INT SONAME 'lib_mysqludf_sys.so'").paths,
        vec!["lib_mysqludf_sys.so".to_string()]
    );
    assert_eq!(
        classify("SET GLOBAL general_log_file = '/var/www/html/shell.php'").paths,
        vec!["/var/www/html/shell.php".to_string()]
    );
    assert_eq!(
        classify("set @@global.slow_query_log_file='/tmp/x.php'").paths,
        vec!["/tmp/x.php".to_string()]
    );
}

#[test]
fn ordinary_statements_name_no_path() {
    assert!(
        classify("SELECT 'a', 'b' FROM t WHERE x = '/etc/passwd'")
            .paths
            .is_empty()
    );
    assert!(classify("INSERT INTO t VALUES ('/p')").paths.is_empty());
}
