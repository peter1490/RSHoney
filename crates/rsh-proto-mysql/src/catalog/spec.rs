//! The `catalog` section of an exchange descriptor: what the mechanism needs to know about the
//! server it stands for. Every text, name and layout here is read from a reference.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::responder::{ColumnSpec, ErrorRef};
use crate::template::Template;

/// Error keys the mechanism raises; a descriptor with a `catalog` section names each.
pub(crate) const REQUIRED_ERRORS: [&str; 89] = [
    "unknown_database",
    "no_such_table",
    "unknown_table",
    "unknown_column",
    "column_count",
    "no_default",
    "bad_null",
    "duplicate_key",
    "incorrect_value",
    "incorrect_datetime",
    "out_of_range",
    "data_too_long",
    "truncated",
    "data_truncated",
    "column_comment_too_long",
    "table_comment_too_long",
    "field_specified_twice",
    "truncated_double",
    "fk_child",
    "fk_parent",
    "fk_drop",
    "fk_truncate",
    "table_exists",
    "database_exists",
    "database_missing",
    "system_schema",
    "database_denied",
    "table_denied",
    "wrong_datetime",
    "create_user_denied",
    "user_operation",
    "grant_creates_user",
    "password_no_user",
    "no_grant",
    "syntax",
    "proxy_denied",
    "plugin_not_loaded",
    "file_exists",
    "secure_file_priv",
    "file_denied",
    "too_many_rows",
    "user_missing_note",
    "user_exists_note",
    "values_deprecated",
    "file_not_found",
    "duplicate_column",
    "no_such_grant_table",
    "revoke_no_user",
    "calc_found_rows_deprecated",
    "found_rows_deprecated",
    "cant_drop",
    "display_width",
    "auto_key",
    "global_access_denied",
    "host_unresolved",
    "savepoint_missing",
    "unknown_charset",
    "unknown_collation",
    "collation_mismatch",
    "utf8_alias",
    "utf8mb3_deprecated",
    "utf8mb3_collation",
    "bad_database_name",
    "bad_table_name",
    "bad_column_name",
    "name_too_long",
    "column_specifier",
    "width_out_of_range",
    "column_too_long",
    "precision_too_big",
    "scale_too_big",
    "scale_above_precision",
    "unsigned_deprecated",
    "blob_default",
    "invalid_default",
    "duplicate_value",
    "multiple_primary",
    "duplicate_key_name",
    "key_column_missing",
    "primary_null",
    "key_too_long",
    "row_too_big",
    "blob_key",
    "json_key",
    "unknown_engine",
    "account_name_too_long",
    "database_grant_global",
    "illegal_table_grant",
    "illegal_privilege_level",
];

/// What a login account may change.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    /// Every privilege on everything, `CREATE USER`, `FILE` and `SET GLOBAL` included.
    #[serde(default)]
    pub global: bool,
    /// Databases it may change the tables of (without `global`).
    #[serde(default)]
    pub databases: Vec<String>,
}

/// A foreign key of the recorded schema (`ON DELETE`/`UPDATE` restrict).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForeignKey {
    /// Constraint name.
    pub name: String,
    /// Database of both tables.
    pub database: String,
    /// Referencing table.
    pub table: String,
    /// Referencing column.
    pub column: String,
    /// Referenced table.
    pub referenced_table: String,
    /// Referenced column.
    pub referenced_column: String,
}

/// Wire layout of a column a session declares, by type name (`int`, `varchar`, `decimal`…).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColumnType {
    /// Character set number.
    pub charset: u16,
    /// Length of the type (for a character type, per declared character; for `decimal`,
    /// added to the precision).
    pub length: u32,
    /// Wire type name.
    #[serde(rename = "type")]
    pub type_name: String,
    /// Flags of a nullable column without key.
    #[serde(default)]
    pub flags: u16,
    /// Decimals.
    #[serde(default)]
    pub decimals: u8,
}

/// The `info` strings of data statements.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Info {
    /// Multi-row inserts and `ALTER TABLE`: `{records}`, `{duplicates}`, `{warnings}`.
    pub records: Template,
    /// `UPDATE`: `{matched}`, `{changed}`, `{warnings}`.
    pub matched: Template,
}

/// `SHOW DATABASES`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShowDatabases {
    /// The result column (a `LIKE` pattern is appended to its name).
    pub column: ColumnSpec,
    /// The column while `character_set_results` is NULL (as Connector/J sets it): the server
    /// then describes it in its own character set. Absent: not handled.
    #[serde(default)]
    pub column_unconverted: Option<ColumnSpec>,
    /// Table id listing the databases a session sees, by `when`.
    pub table: String,
    /// Its column of names.
    pub name_column: String,
    /// Extra status bits.
    #[serde(default)]
    pub status_add: u16,
}

/// Listings of tables and structure of tables a session made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShowTables {
    /// Table id whose column lays out `SHOW TABLES`.
    pub names: String,
    /// Table id whose columns lay out `SHOW FULL TABLES`.
    pub full: String,
    /// Database those two name.
    pub database: String,
    /// Table type of a table a session created.
    pub table_type: String,
    /// Table id whose columns lay out `DESCRIBE`.
    pub describe: String,
    /// Columns of `information_schema.TABLES` known for a table a session created, with their
    /// values (`{db}` and `{table}` substituted). A query that reads another column of such a
    /// table is not handled.
    pub known_columns: BTreeMap<String, String>,
}

/// `SHOW CREATE TABLE` of a table a session created.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShowCreate {
    /// The `Table` column.
    pub table: ColumnSpec,
    /// The `Create Table` column.
    pub statement: ColumnSpec,
    /// What follows the closing parenthesis; `{auto_increment}` stands for
    /// ` AUTO_INCREMENT=n` once a row has taken an id.
    pub options: String,
}

/// `SHOW WARNINGS`, `SHOW ERRORS` and their counts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostics {
    /// `Level`.
    pub level: ColumnSpec,
    /// `Code`.
    pub code: ColumnSpec,
    /// `Message`.
    pub message: ColumnSpec,
    /// `SHOW COUNT(*) WARNINGS`.
    pub warning_count: ColumnSpec,
    /// `SHOW COUNT(*) ERRORS`.
    pub error_count: ColumnSpec,
}

/// Recorded grants of one account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantAccount {
    /// User.
    pub user: String,
    /// Host.
    pub host: String,
    /// Lines of `SHOW GRANTS`.
    pub lines: Vec<String>,
}

/// Accounts and privileges.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grants {
    /// Static privileges in the order `SHOW GRANTS` writes them.
    pub privileges: Vec<String>,
    /// Dynamic privileges `ALL` includes on `*.*`.
    pub dynamic: Vec<String>,
    /// Privileges that exist only on `*.*`.
    #[serde(default)]
    pub global_only: Vec<String>,
    /// Privileges a single table takes.
    #[serde(default)]
    pub table_privileges: Vec<String>,
    /// Accounts the reference has.
    pub accounts: Vec<GrantAccount>,
    /// Column of `SHOW GRANTS`; its name may use `{user}` and `{host}`.
    pub column: ColumnSpec,
    /// Authentication plugins that are loaded.
    pub plugins: Vec<String>,
    /// Table id of `mysql.user`.
    pub users_table: String,
    /// The user whose `mysql.user` row a new account's row is copied from.
    pub row_template: String,
    /// Columns of `mysql.user` not known for a new account.
    #[serde(default)]
    pub unknown_columns: Vec<String>,
}

/// Server-side files.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Files {
    /// The variable naming the only directory statements may read and write.
    pub directory_variable: String,
    /// Column of `LOAD_FILE()`.
    pub load_file: ColumnSpec,
    /// Column of `HEX(LOAD_FILE())`.
    pub hex: ColumnSpec,
    /// Column of `LENGTH(LOAD_FILE())`.
    pub length: ColumnSpec,
}

/// The section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogSpec {
    /// Databases of the reference.
    pub databases: Vec<String>,
    /// Databases whose name ignores case.
    #[serde(default)]
    pub ignore_case_databases: Vec<String>,
    /// System databases: their tables are not changed here (a statement that would is not
    /// handled).
    #[serde(default)]
    pub system_databases: Vec<String>,
    /// System databases in which an account with global privileges may make tables of its
    /// own, as the reference let it.
    #[serde(default)]
    pub writable_system_databases: Vec<String>,
    /// The words that are no identifiers without quotes, lower case.
    #[serde(default)]
    pub reserved_words: Vec<String>,
    /// What each login user may change; other users' statements are not handled.
    pub accounts: BTreeMap<String, Access>,
    /// Foreign keys.
    #[serde(default)]
    pub foreign_keys: Vec<ForeignKey>,
    /// The variable that switches foreign-key checks off.
    pub foreign_key_variable: String,
    /// Layouts of declared types.
    #[serde(default)]
    pub column_types: BTreeMap<String, ColumnType>,
    /// What a definition or an account name may say.
    pub limits: DefinitionLimits,
    /// Errors and notes by key (see the crate's list of keys).
    pub errors: BTreeMap<String, ErrorRef>,
    /// `info` strings.
    pub info: Info,
    /// `SHOW DATABASES`.
    #[serde(default)]
    pub show_databases: Option<ShowDatabases>,
    /// Table listings.
    #[serde(default)]
    pub show_tables: Option<ShowTables>,
    /// `SHOW CREATE TABLE`.
    #[serde(default)]
    pub show_create_table: Option<ShowCreate>,
    /// `SHOW WARNINGS`.
    #[serde(default)]
    pub diagnostics: Option<Diagnostics>,
    /// Accounts.
    #[serde(default)]
    pub grants: Option<Grants>,
    /// Files.
    #[serde(default)]
    pub files: Option<Files>,
    /// Table maintenance.
    #[serde(default)]
    pub maintenance: Option<Maintenance>,
}

/// The limits of the reference on what definitions, account names and values may say: an
/// attacker reads them from the refusals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefinitionLimits {
    /// Characters of a database, table, column or key name.
    pub name_characters: usize,
    /// Bytes a key may have.
    pub key_bytes: u64,
    /// Bytes a row may have, `BLOB` and `TEXT` apart.
    pub row_bytes: u64,
    /// Display width of an integer type.
    pub display_width: u64,
    /// Characters of `CHAR` and `BINARY`.
    pub char_length: u64,
    /// Bits of `BIT`.
    pub bit_width: u64,
    /// Precision of `DECIMAL`.
    pub decimal_precision: u64,
    /// Scale of `DECIMAL`.
    pub decimal_scale: u64,
    /// Digits of a fraction of a second.
    pub fraction_digits: u64,
    /// Characters of a column's comment.
    pub column_comment: usize,
    /// Characters of a table's comment.
    pub table_comment: usize,
    /// Characters of a user name.
    pub user_name: usize,
    /// Characters of a host name.
    pub host_name: usize,
    /// The first time a `TIMESTAMP` holds, in UTC (`YYYY-MM-DD HH:MM:SS`).
    pub timestamp_first: String,
    /// The last time a `TIMESTAMP` holds, in UTC.
    pub timestamp_last: String,
}

impl CatalogSpec {
    /// The first required error key the section does not define.
    pub(crate) fn missing_error(&self) -> Option<&'static str> {
        REQUIRED_ERRORS
            .into_iter()
            .find(|k| !self.errors.contains_key(*k))
    }

    pub(crate) fn columns(&self) -> Vec<&ColumnSpec> {
        let mut v: Vec<&ColumnSpec> = Vec::new();
        v.extend(self.show_databases.as_ref().map(|s| &s.column));
        if let Some(s) = &self.show_create_table {
            v.extend([&s.table, &s.statement]);
        }
        if let Some(d) = &self.diagnostics {
            v.extend([
                &d.level,
                &d.code,
                &d.message,
                &d.warning_count,
                &d.error_count,
            ]);
        }
        v.extend(self.grants.as_ref().map(|g| &g.column));
        if let Some(f) = &self.files {
            v.extend([&f.load_file, &f.hex, &f.length]);
        }
        v.extend(self.maintenance.iter().flat_map(|m| &m.columns));
        v
    }
}

/// `OPTIMIZE`, `CHECK`, `ANALYZE` and `REPAIR TABLE`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Maintenance {
    /// `Table`, `Op`, `Msg_type`, `Msg_text`.
    pub columns: Vec<ColumnSpec>,
    /// For each verb (lower case) the `[Msg_type, Msg_text]` rows of an existing table.
    pub tables: BTreeMap<String, Vec<[String; 2]>>,
    /// Rows for a table that does not exist (`{db}`, `{table}`).
    pub missing: Vec<[String; 2]>,
    /// Rows for a database that does not exist (`{db}`, `{table}`).
    pub no_database: Vec<[String; 2]>,
}
