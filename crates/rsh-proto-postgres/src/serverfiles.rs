//! The server's files as `pg_read_file`, `pg_read_binary_file`, `pg_ls_dir` and `lo_import`
//! show them to a superuser, from what a descriptor records.
//!
//! A path is answered only where the recordings decide it: a file whose contents are
//! recorded, a listed directory, a name missing from a listed directory, an unreadable
//! path. Everything else is left to the exchanges or reported as a miss. Nothing here reads
//! the host: paths are only keys into the descriptor.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::sqltok::{Token, TokenKind};
use crate::txmodes::ColumnType;

/// Longest path looked up.
const MAX_PATH: usize = 4096;

/// The `server_files` section of a descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerFiles {
    /// The setting that holds the directory relative paths start from.
    #[serde(default = "data_directory")]
    pub base_setting: String,
    /// Absolute path of a listed directory → the names `pg_ls_dir` returns for it, in its
    /// order (with `.` and `..` when they were recorded).
    #[serde(default)]
    pub directories: BTreeMap<String, Vec<String>>,
    /// Directories known to exist whose names are not recorded.
    #[serde(default)]
    pub subdirectories: BTreeSet<String>,
    /// Absolute path of a file → its contents.
    #[serde(default)]
    pub files: BTreeMap<String, FileContent>,
    /// Files and directories (with all below them) the server's account may not read.
    #[serde(default)]
    pub unreadable: BTreeSet<String>,
    /// Result column type of each function.
    #[serde(default)]
    pub columns: BTreeMap<FileFunction, ColumnType>,
    /// Error fields (code letter, text) by case; `{path}` stands for the path.
    #[serde(default)]
    pub errors: BTreeMap<FileError, Vec<(String, String)>>,
    /// The longest length a file function reads; above it `LengthTooLarge` is the answer.
    /// `None`: no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_length: Option<i64>,
    /// The object identifier `lo_import` gives when the client names none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lo_import_oid: Option<u32>,
    /// What the completion tag starts with; the row count follows.
    #[serde(default)]
    pub tag_prefix: String,
}

fn data_directory() -> String {
    "data_directory".to_owned()
}

impl Default for ServerFiles {
    fn default() -> Self {
        Self {
            base_setting: data_directory(),
            directories: BTreeMap::new(),
            subdirectories: BTreeSet::new(),
            files: BTreeMap::new(),
            unreadable: BTreeSet::new(),
            columns: BTreeMap::new(),
            errors: BTreeMap::new(),
            lo_import_oid: None,
            max_length: None,
            tag_prefix: String::new(),
        }
    }
}

/// Contents of a recorded file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FileContent {
    /// Text.
    Text(String),
    /// Bytes, as hexadecimal digits.
    Hex {
        /// The digits.
        hex: String,
    },
}

impl FileContent {
    /// The bytes of the file.
    pub fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Text(s) => s.as_bytes().to_vec(),
            Self::Hex { hex } => hex::decode(hex).unwrap_or_default(),
        }
    }
}

/// A function this module answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileFunction {
    /// `pg_read_file`.
    PgReadFile,
    /// `pg_read_binary_file`.
    PgReadBinaryFile,
    /// `pg_ls_dir`.
    PgLsDir,
    /// `lo_import`.
    LoImport,
}

impl FileFunction {
    /// The function's name.
    pub fn name(self) -> &'static str {
        match self {
            Self::PgReadFile => "pg_read_file",
            Self::PgReadBinaryFile => "pg_read_binary_file",
            Self::PgLsDir => "pg_ls_dir",
            Self::LoImport => "lo_import",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        [
            Self::PgReadFile,
            Self::PgReadBinaryFile,
            Self::PgLsDir,
            Self::LoImport,
        ]
        .into_iter()
        .find(|f| f.name() == name)
    }
}

/// An error case of a file function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileError {
    /// Reading a file that does not exist.
    ReadMissing,
    /// Reading a file the server may not read.
    ReadDenied,
    /// Reading through a file as if it were a directory.
    ReadNotDirectory,
    /// Reading a directory.
    ReadDirectory,
    /// Listing a directory that does not exist.
    ListMissing,
    /// Listing a directory the server may not read.
    ListDenied,
    /// Listing a file.
    ListNotDirectory,
    /// Importing a file that does not exist.
    ImportMissing,
    /// Importing a file the server may not read.
    ImportDenied,
    /// Importing a directory.
    ImportDirectory,
    /// A negative length.
    NegativeLength,
    /// A length above `max_length`.
    LengthTooLarge,
}

/// One argument of a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Arg {
    /// A string.
    Text(String),
    /// A whole number.
    Integer(i64),
    /// `true` or `false`.
    Bool(bool),
    /// `$n`, from 1.
    Param(usize),
}

/// A statement that only calls one file function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileCall {
    /// The function.
    pub function: FileFunction,
    /// Name of the result column.
    pub column: String,
    /// Its arguments.
    pub args: Vec<Arg>,
}

/// `SELECT [pg_catalog.]f(…) [[AS] name]` or `SELECT * FROM [pg_catalog.]f(…)` with `f` a
/// file function and literal or parameter arguments.
pub fn parse_call(toks: &[Token]) -> Option<FileCall> {
    let toks = match toks.split_last() {
        Some((last, head)) if last.is_punct(";") => head,
        _ => toks,
    };
    let is = |i: usize, w: &str| toks.get(i).is_some_and(|t| t.is_word(w));
    let punct = |i: usize, p: &str| toks.get(i).is_some_and(|t| t.is_punct(p));
    if !is(0, "select") {
        return None;
    }
    let from = punct(1, "*") && is(2, "from");
    let mut i = if from { 3 } else { 1 };
    if is(i, "pg_catalog") && punct(i + 1, ".") {
        i += 2;
    }
    let function = toks
        .get(i)
        .filter(|t| t.kind == TokenKind::Word)
        .and_then(|t| FileFunction::from_name(&t.value))?;
    i += 1;
    if !punct(i, "(") {
        return None;
    }
    i += 1;
    let mut args = Vec::new();
    loop {
        if args.len() > 4 {
            return None;
        }
        let negative = punct(i, "-");
        if negative {
            i += 1;
        }
        let t = toks.get(i)?;
        let arg = match t.kind {
            TokenKind::Number => {
                let n: i64 = t.value.parse().ok()?;
                Arg::Integer(if negative { n.checked_neg()? } else { n })
            }
            _ if negative => return None,
            TokenKind::String => Arg::Text(t.value.clone()),
            TokenKind::Param => Arg::Param(t.value.strip_prefix('$')?.parse().ok()?),
            TokenKind::Word if t.value == "true" || t.value == "false" => {
                Arg::Bool(t.value == "true")
            }
            _ => return None,
        };
        i += 1;
        if punct(i, "::") {
            i += 1;
            if !is(i, "text") {
                return None;
            }
            i += 1;
        }
        args.push(arg);
        if punct(i, ",") {
            i += 1;
            continue;
        }
        if punct(i, ")") {
            i += 1;
            break;
        }
        return None;
    }
    let column = match toks.get(i..).unwrap_or_default() {
        [] => function.name().to_owned(),
        [name] if !from && alias(name) => name.value.clone(),
        [a, name] if !from && a.is_word("as") && alias(name) => name.value.clone(),
        _ => return None,
    };
    Some(FileCall {
        function,
        column,
        args,
    })
}

/// A word or quoted name that can follow an expression.
fn alias(t: &Token) -> bool {
    match t.kind {
        TokenKind::QuotedIdent => true,
        TokenKind::Word => ![
            "from", "where", "order", "group", "limit", "offset", "union", "into", "for",
        ]
        .contains(&t.value.as_str()),
        _ => false,
    }
}

/// `path` as the server writes it in messages: no repeated or trailing `/`, no `.`
/// segments, `..` applied where there is something to apply it to.
pub fn canonical_path(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let absolute = path.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => match out.last() {
                Some(&"..") | None if !absolute => out.push(".."),
                None => {}
                Some(_) => {
                    out.pop();
                }
            },
            s => out.push(s),
        }
    }
    let joined = out.join("/");
    if absolute {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".to_owned()
    } else {
        joined
    }
}

/// What stands at an absolute path.
#[derive(Debug, PartialEq, Eq)]
enum Node<'a> {
    File(&'a FileContent),
    Directory(Option<&'a [String]>),
    Missing,
    NotDirectory,
    Denied,
    /// The recordings do not say.
    Unknown,
}

/// A value of a result row: the text form (`None`: NULL) and, for `bytea`, the bytes.
pub type FileRow = Option<(Vec<u8>, Option<Vec<u8>>)>;

/// The answer to a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileAnswer {
    /// Rows of one column.
    Rows(Vec<FileRow>),
    /// The error's fields.
    Error(Vec<(u8, String)>),
}

impl ServerFiles {
    fn node(&self, absolute: &str) -> Node<'_> {
        if self.unreadable.contains("/") {
            return Node::Denied;
        }
        let mut here = String::new();
        let mut segments = absolute.split('/').filter(|s| !s.is_empty()).peekable();
        while let Some(segment) = segments.next() {
            let parent = if here.is_empty() { "/" } else { &here };
            let next = format!("{here}/{segment}");
            if self.unreadable.contains(&next) {
                return Node::Denied;
            }
            if self.directories.contains_key(&next) || self.subdirectories.contains(&next) {
                here = next;
                continue;
            }
            let last = segments.peek().is_none();
            if let Some(content) = self.files.get(&next) {
                return if last {
                    Node::File(content)
                } else {
                    Node::NotDirectory
                };
            }
            return match self.directories.get(parent) {
                Some(names) if !names.iter().any(|n| n == segment) => Node::Missing,
                _ => Node::Unknown,
            };
        }
        let here = if here.is_empty() { "/" } else { &here };
        Node::Directory(self.directories.get(here).map(Vec::as_slice))
    }

    fn error(&self, case: FileError, path: &str) -> Option<FileAnswer> {
        let fields = self.errors.get(&case)?;
        Some(FileAnswer::Error(
            fields
                .iter()
                .map(|(code, value)| {
                    let code = code.as_bytes().first().copied().unwrap_or(b'M');
                    (code, value.replace("{path}", path))
                })
                .collect(),
        ))
    }

    /// Answers a call whose parameters are all bound. `base` is the directory relative
    /// paths start from, `escape` whether `bytea_output` is `escape`. `None`: not decided
    /// by the recordings.
    pub fn answer(&self, call: &FileCall, base: &str, escape: bool) -> Option<FileAnswer> {
        let Some(Arg::Text(path)) = call.args.first() else {
            return None;
        };
        if path.len() > MAX_PATH || path.contains('\0') {
            return None;
        }
        let shown = canonical_path(path);
        let absolute = if shown.is_empty() || shown.starts_with('/') {
            shown.clone()
        } else {
            canonical_path(&format!("{base}/{shown}"))
        };
        let node = if absolute.is_empty() {
            Node::Missing
        } else {
            self.node(&absolute)
        };
        match (call.function, call.args.get(1..).unwrap_or_default()) {
            (FileFunction::PgReadFile | FileFunction::PgReadBinaryFile, rest) => {
                let (range, missing_ok) = match rest {
                    [] => (None, false),
                    [Arg::Bool(ok)] => (None, *ok),
                    [Arg::Integer(o), Arg::Integer(n)] => (Some((*o, *n)), false),
                    [Arg::Integer(o), Arg::Integer(n), Arg::Bool(ok)] => (Some((*o, *n)), *ok),
                    _ => return None,
                };
                if range.is_some_and(|(_, n)| n < 0) {
                    return self.error(FileError::NegativeLength, &shown);
                }
                if let (Some(max), Some((_, n))) = (self.max_length, range)
                    && n > max
                {
                    return self.error(FileError::LengthTooLarge, &shown);
                }
                match node {
                    Node::File(content) => {
                        let bytes = slice(content.bytes(), range)?;
                        let cell = if call.function == FileFunction::PgReadBinaryFile {
                            (bytea_text(&bytes, escape), Some(bytes))
                        } else {
                            std::str::from_utf8(&bytes).ok()?;
                            (bytes, None)
                        };
                        Some(FileAnswer::Rows(vec![Some(cell)]))
                    }
                    Node::Missing if missing_ok => Some(FileAnswer::Rows(vec![None])),
                    Node::Missing => self.error(FileError::ReadMissing, &shown),
                    Node::Denied => self.error(FileError::ReadDenied, &shown),
                    Node::NotDirectory => self.error(FileError::ReadNotDirectory, &shown),
                    Node::Directory(_) => self.error(FileError::ReadDirectory, &shown),
                    Node::Unknown => None,
                }
            }
            (FileFunction::PgLsDir, rest) => {
                let (missing_ok, dots) = match rest {
                    [] => (false, false),
                    [Arg::Bool(ok), Arg::Bool(dots)] => (*ok, *dots),
                    _ => return None,
                };
                match node {
                    Node::Directory(Some(names)) => {
                        // `.` and `..` are asked for only where their place is recorded.
                        if dots && !names.iter().any(|n| n == ".") {
                            return None;
                        }
                        Some(FileAnswer::Rows(
                            names
                                .iter()
                                .filter(|n| dots || (*n != "." && *n != ".."))
                                .map(|n| Some((n.clone().into_bytes(), None)))
                                .collect(),
                        ))
                    }
                    Node::Missing if missing_ok => Some(FileAnswer::Rows(Vec::new())),
                    Node::Missing => self.error(FileError::ListMissing, &shown),
                    Node::Denied => self.error(FileError::ListDenied, &shown),
                    Node::File(_) | Node::NotDirectory => {
                        self.error(FileError::ListNotDirectory, &shown)
                    }
                    Node::Directory(None) | Node::Unknown => None,
                }
            }
            (FileFunction::LoImport, rest) => {
                let oid = match rest {
                    [] | [Arg::Integer(0)] => None,
                    [Arg::Integer(n)] => Some(u32::try_from(*n).ok()?),
                    _ => return None,
                };
                match node {
                    Node::File(_) => {
                        let oid = oid.or(self.lo_import_oid)?;
                        Some(FileAnswer::Rows(vec![Some((
                            oid.to_string().into_bytes(),
                            None,
                        ))]))
                    }
                    Node::Missing => self.error(FileError::ImportMissing, &shown),
                    Node::Denied => self.error(FileError::ImportDenied, &shown),
                    Node::Directory(_) => self.error(FileError::ImportDirectory, &shown),
                    Node::NotDirectory | Node::Unknown => None,
                }
            }
        }
    }
}

/// The part of a file an offset (from the end when negative) and a length name.
fn slice(mut bytes: Vec<u8>, range: Option<(i64, i64)>) -> Option<Vec<u8>> {
    let Some((offset, length)) = range else {
        return Some(bytes);
    };
    let len = bytes.len();
    let start = if offset >= 0 {
        usize::try_from(offset).map_or(len, |o| o.min(len))
    } else {
        // Seeking before the start fails in the product with a text not recorded here.
        len.checked_sub(usize::try_from(offset.unsigned_abs()).ok()?)?
    };
    let length = usize::try_from(length).ok()?;
    bytes.truncate(start.saturating_add(length).min(len));
    bytes.drain(..start);
    Some(bytes)
}

/// `bytea` in its text form.
fn bytea_text(bytes: &[u8], escape: bool) -> Vec<u8> {
    if !escape {
        return format!("\\x{}", hex::encode(bytes)).into_bytes();
    }
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x20..=0x7e => out.push(b),
            _ => out.extend_from_slice(format!("\\{b:03o}").as_bytes()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqltok::{Dialect, tokenize};

    fn call(q: &str) -> Option<FileCall> {
        parse_call(&tokenize(q.as_bytes(), &Dialect::POSTGRES, 100).tokens)
    }

    #[test]
    fn canonical_paths_as_the_product_writes_them() {
        for (path, shown) in [
            ("/etc//hostname", "/etc/hostname"),
            ("/nonexistent/../etc/./hostname/", "/etc/hostname"),
            ("a/b/../../x//y/.", "x/y"),
            ("./PG_VERSION", "PG_VERSION"),
            ("../x", "../x"),
            ("/..", "/"),
            ("./", "."),
            ("", ""),
        ] {
            assert_eq!(canonical_path(path), shown, "{path}");
        }
    }

    #[test]
    fn calls_are_recognised_in_their_forms() {
        for q in [
            "SELECT pg_read_file('/etc/passwd')",
            "select pg_catalog.pg_read_file( '/etc/passwd' ) ;",
            "SELECT pg_read_file('/etc/passwd'::text) AS x",
            "SELECT * FROM pg_ls_dir('.')",
            "SELECT pg_read_file('x', -4, 100, true)",
            "SELECT lo_import($1, $2)",
        ] {
            assert!(call(q).is_some(), "{q}");
        }
        for q in [
            "SELECT pg_read_file('/etc/passwd') FROM t",
            "SELECT pg_read_file(path)",
            "SELECT length(pg_read_file('x'))",
            "SELECT pg_read_file('x'), 1",
            "SELECT * FROM pg_ls_dir('.') AS t(x)",
            "SELECT pg_read_file(",
        ] {
            assert!(call(q).is_none(), "{q}");
        }
    }

    fn files() -> ServerFiles {
        ServerFiles {
            directories: [
                ("/".to_owned(), vec!["etc".to_owned(), "proc".to_owned()]),
                (
                    "/etc".to_owned(),
                    ["..", "hostname", ".", "ssl", "other"]
                        .map(str::to_owned)
                        .to_vec(),
                ),
            ]
            .into(),
            subdirectories: ["/etc/ssl".to_owned()].into(),
            files: [("/etc/hostname".to_owned(), FileContent::Text("db\n".into()))].into(),
            unreadable: ["/root".to_owned()].into(),
            errors: [
                FileError::ReadMissing,
                FileError::ReadDenied,
                FileError::ReadNotDirectory,
                FileError::ReadDirectory,
                FileError::ListMissing,
            ]
            .map(|e| (e, vec![("M".to_owned(), format!("{e:?} \"{{path}}\""))]))
            .into(),
            ..ServerFiles::default()
        }
    }

    #[test]
    fn only_what_the_recordings_decide_is_answered() {
        let files = files();
        let answer = |q: &str| files.answer(&call(q).unwrap(), "/etc", false);
        let message = |q: &str| match answer(q) {
            Some(FileAnswer::Error(f)) => f[0].1.clone(),
            other => panic!("{q}: {other:?}"),
        };
        assert_eq!(
            answer("SELECT pg_read_file('hostname', 1, 1)"),
            Some(FileAnswer::Rows(vec![Some((b"b".to_vec(), None))]))
        );
        assert_eq!(
            message("SELECT pg_read_file('/etc//nothing')"),
            "ReadMissing \"/etc/nothing\""
        );
        assert_eq!(
            message("SELECT pg_read_file('/root/x')"),
            "ReadDenied \"/root/x\""
        );
        assert_eq!(
            message("SELECT pg_read_file('/etc/hostname/x')"),
            "ReadNotDirectory \"/etc/hostname/x\""
        );
        assert_eq!(
            message("SELECT pg_read_file('/etc/ssl')"),
            "ReadDirectory \"/etc/ssl\""
        );
        // Present but not recorded, or below something not listed: no answer.
        for q in [
            "SELECT pg_read_file('/etc/other')",
            "SELECT pg_read_file('/proc/version')",
            "SELECT pg_read_file('/etc/ssl/cert.pem')",
            "SELECT pg_ls_dir('/etc/ssl')",
            "SELECT lo_import('/etc/other')",
        ] {
            assert_eq!(answer(q), None, "{q}");
        }
    }
}
