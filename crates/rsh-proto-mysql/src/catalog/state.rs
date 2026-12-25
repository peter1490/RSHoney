//! What a session changed: its tables, accounts and files. Held per connection and bounded;
//! a statement that would exceed a bound is not handled.

use serde::{Deserialize, Serialize};

/// Tables a session may hold (created, changed or dropped).
pub(crate) const MAX_TABLES: usize = 64;
/// Rows of one of them.
pub(crate) const MAX_ROWS: usize = 512;
/// Columns of a table a session creates.
pub(crate) const MAX_COLUMNS: usize = 64;
/// Bytes of one value, a user variable's included.
pub(crate) const MAX_VALUE: usize = 128 * 1024;
/// Bytes of all values and files together.
pub(crate) const MAX_BYTES: usize = 512 * 1024;
/// Savepoints of a transaction.
pub(crate) const MAX_SAVEPOINTS: usize = 16;
/// Accounts a session may hold.
pub(crate) const MAX_USERS: usize = 32;
/// Grants of one account.
pub(crate) const MAX_GRANTS: usize = 32;
/// Files a session may have written.
pub(crate) const MAX_FILES: usize = 16;
/// Conditions the diagnostics area keeps.
pub(crate) const MAX_NOTES: usize = 64;

/// One entry of the diagnostics area that is not the statement's error.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    /// `Note`, `Warning` or `Error`.
    pub level: NoteLevel,
    /// Error number.
    pub code: u16,
    /// Text.
    pub message: String,
}

/// Level of a [`Note`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NoteLevel {
    /// `Note`.
    Note,
    /// `Warning`.
    Warning,
    /// `Error`.
    Error,
}

impl NoteLevel {
    pub(crate) fn name(self) -> &'static str {
        match self {
            NoteLevel::Note => "Note",
            NoteLevel::Warning => "Warning",
            NoteLevel::Error => "Error",
        }
    }
}

/// A column of a table a session holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionColumn {
    /// Name.
    pub name: String,
    /// Type as `SHOW COLUMNS` writes it (`int unsigned`, `varchar(80)`).
    pub ty: String,
    /// `NULL` allowed.
    pub nullable: bool,
    /// Part of the primary key.
    pub primary: bool,
    /// Has a unique key.
    #[serde(default)]
    pub unique: bool,
    /// Leads a key that is not unique over it alone (`SHOW COLUMNS` says `MUL`).
    #[serde(default)]
    pub multiple: bool,
    /// Declared default (`None`: none, or `NULL` for a nullable column).
    pub default: Option<String>,
    /// `auto_increment`.
    pub auto_increment: bool,
}

/// Rows and structure of a table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableData {
    /// Columns.
    pub columns: Vec<SessionColumn>,
    /// Rows, values as the server would send them (binary columns hold any bytes).
    pub rows: Vec<Vec<Option<Vec<u8>>>>,
    /// The next generated id.
    pub next_auto: u64,
    /// `columns` say everything the definition did, so `SHOW CREATE TABLE` can write it.
    #[serde(default)]
    pub renderable: bool,
}

impl TableData {
    pub(crate) fn size(&self) -> usize {
        self.rows
            .iter()
            .flatten()
            .map(|v| v.as_ref().map_or(1, |s| s.len().saturating_add(1)))
            .sum()
    }

    pub(crate) fn column(&self, name: &str) -> Option<usize> {
        self.columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(name))
    }
}

/// What became of a table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TableState {
    /// It no longer exists.
    Dropped,
    /// Its rows and columns as the session left them.
    Data(TableData),
    /// It exists, but what it holds is not known here: reading it is not handled.
    Opaque,
}

/// A table the session created, changed or dropped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTable {
    /// Database.
    pub database: String,
    /// Name.
    pub name: String,
    /// The session created it (the reference has no such table).
    pub created: bool,
    /// What became of it.
    pub state: TableState,
}

/// Privileges at one level.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// `ALL PRIVILEGES`.
    pub all: bool,
    /// Privileges, upper case.
    pub privileges: Vec<String>,
    /// `WITH GRANT OPTION`.
    pub grant_option: bool,
}

impl Grant {
    pub(crate) fn is_empty(&self) -> bool {
        !self.all && self.privileges.is_empty() && !self.grant_option
    }
}

/// Grants on a database or a table (`table` empty: the database).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedGrant {
    /// Database as written in the grant.
    pub database: String,
    /// Table, or empty.
    pub table: String,
    /// What is granted.
    pub grant: Grant,
}

/// An account the session created, changed or dropped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionUser {
    /// User.
    pub user: String,
    /// Host.
    pub host: String,
    /// The session created it (else one of the reference's).
    pub created: bool,
    /// It no longer exists.
    pub dropped: bool,
    /// Its grants on `*.*`.
    pub global: Grant,
    /// `ALL` on `*.*` includes the dynamic privileges.
    pub dynamic: bool,
    /// Its grants on databases and tables.
    pub scoped: Vec<ScopedGrant>,
    /// A recorded account whose grants were changed: they are not known here any more.
    pub altered: bool,
}

/// A file a statement wrote with `INTO OUTFILE` or `INTO DUMPFILE`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionFile {
    /// Absolute path with `.` and `..` resolved.
    pub path: String,
    /// Contents.
    pub content: Vec<u8>,
}

/// The tables as they stood at a `SAVEPOINT`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Savepoint {
    /// Name as written.
    pub name: String,
    /// The tables then.
    pub tables: Vec<SessionTable>,
}

/// The next generated id of a table whose changes were rolled back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counter {
    /// Database.
    pub database: String,
    /// Table.
    pub name: String,
    /// Next id.
    pub next: u64,
}

/// Everything a session changed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalog {
    /// Tables.
    #[serde(default)]
    pub tables: Vec<SessionTable>,
    /// Accounts.
    #[serde(default)]
    pub users: Vec<SessionUser>,
    /// Files.
    #[serde(default)]
    pub files: Vec<SessionFile>,
    /// Savepoints of the open transaction, oldest first.
    #[serde(default)]
    pub savepoints: Vec<Savepoint>,
    /// Id counters that outlive a rollback.
    #[serde(default)]
    pub counters: Vec<Counter>,
}

impl Catalog {
    /// What was changed without its contents: tables without their rows, files without their
    /// bytes and no savepoints. A miss event carries this, so that a client repeating misses
    /// does not have the session's data copied for each.
    pub(crate) fn outline(&self) -> Catalog {
        let state = |s: &TableState| match s {
            TableState::Data(d) => TableState::Data(TableData {
                columns: d.columns.clone(),
                rows: Vec::new(),
                next_auto: d.next_auto,
                renderable: d.renderable,
            }),
            TableState::Dropped => TableState::Dropped,
            TableState::Opaque => TableState::Opaque,
        };
        Catalog {
            tables: self
                .tables
                .iter()
                .map(|t| SessionTable {
                    database: t.database.clone(),
                    name: t.name.clone(),
                    created: t.created,
                    state: state(&t.state),
                })
                .collect(),
            users: self.users.clone(),
            files: self
                .files
                .iter()
                .map(|f| SessionFile {
                    path: f.path.clone(),
                    content: Vec::new(),
                })
                .collect(),
            savepoints: Vec::new(),
            counters: self.counters.clone(),
        }
    }

    /// Nothing was changed.
    pub fn is_empty(&self) -> bool {
        self.tables.is_empty()
            && self.users.is_empty()
            && self.files.is_empty()
            && self.savepoints.is_empty()
            && self.counters.is_empty()
    }

    /// Puts the tables back as `tables` had them. An id the server has set aside is not given
    /// again, so each table's counter is kept.
    pub(crate) fn restore(&mut self, mut tables: Vec<SessionTable>) {
        let used: Vec<(String, String, u64)> = self
            .tables
            .iter()
            .filter(|t| !t.created)
            .filter_map(|t| match &t.state {
                TableState::Data(d) => Some((t.database.clone(), t.name.clone(), d.next_auto)),
                _ => None,
            })
            .collect();
        for (database, name, next) in used {
            self.count(&database, &name, next);
        }
        for t in &mut tables {
            if let TableState::Data(d) = &mut t.state {
                let counted = self.counter(&t.database, &t.name);
                if let Some(TableState::Data(now)) =
                    self.table(&t.database, &t.name).map(|n| &n.state)
                {
                    d.next_auto = d.next_auto.max(now.next_auto);
                }
                d.next_auto = d.next_auto.max(counted);
            }
        }
        self.tables = tables;
    }

    /// The next id a table of the reference must not go below.
    pub(crate) fn counter(&self, database: &str, name: &str) -> u64 {
        self.counters
            .iter()
            .find(|c| c.database == database && c.name == name)
            .map_or(1, |c| c.next)
    }

    fn count(&mut self, database: &str, name: &str, next: u64) {
        for c in &mut self.counters {
            if c.database == database && c.name == name {
                c.next = c.next.max(next);
                return;
            }
        }
        if self.counters.len() < MAX_TABLES {
            self.counters.push(Counter {
                database: database.to_owned(),
                name: name.to_owned(),
                next,
            });
        }
    }

    /// Forgets the counter of a table that was dropped or emptied.
    pub(crate) fn forget_counter(&mut self, database: &str, name: &str) {
        self.counters
            .retain(|c| !(c.database == database && c.name == name));
    }

    /// The entry of a table.
    pub fn table(&self, database: &str, name: &str) -> Option<&SessionTable> {
        self.tables
            .iter()
            .find(|t| t.database == database && t.name == name)
    }

    /// Replaces or adds the entry of a table.
    pub(crate) fn put_table(&mut self, table: SessionTable) {
        match self
            .tables
            .iter_mut()
            .find(|t| t.database == table.database && t.name == table.name)
        {
            Some(t) => *t = table,
            None => self.tables.push(table),
        }
    }

    pub(crate) fn remove_table(&mut self, database: &str, name: &str) {
        self.tables
            .retain(|t| !(t.database == database && t.name == name));
    }

    /// Within the bounds of this module.
    pub(crate) fn fits(&self) -> bool {
        let rows_ok = self.tables.iter().all(|t| match &t.state {
            TableState::Data(d) => {
                d.rows.len() <= MAX_ROWS
                    && d.columns.len() <= MAX_COLUMNS
                    && d.rows
                        .iter()
                        .flatten()
                        .flatten()
                        .all(|v| v.len() <= MAX_VALUE)
            }
            _ => true,
        });
        let size = |t: &SessionTable| match &t.state {
            TableState::Data(d) => d.size(),
            _ => 1,
        };
        let bytes = self
            .tables
            .iter()
            .chain(self.savepoints.iter().flat_map(|s| &s.tables))
            .map(size)
            .chain(self.files.iter().map(|f| f.content.len()))
            .fold(0usize, usize::saturating_add);
        rows_ok
            && bytes <= MAX_BYTES
            && self.tables.len() <= MAX_TABLES
            && self.files.len() <= MAX_FILES
            && self.savepoints.len() <= MAX_SAVEPOINTS
            && self.users.len() <= MAX_USERS
            && self.users.iter().all(|u| u.scoped.len() <= MAX_GRANTS)
    }
}
