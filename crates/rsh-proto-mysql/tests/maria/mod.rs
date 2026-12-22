//! The engine set up like the MariaDB 11.8 server of
//! `tests/fixtures/captured-mariadb-11.8`: the illustrative persona with the captured values
//! laid over it, and a responder holding the two tables the captured client reads.

use rsh_base::BoxFuture;
use rsh_proto_mysql::codec::ColumnDef;
use rsh_proto_mysql::{
    Answer, Cell, ErrorOut, MyPersona, OkInfo, QueryPath, QueryRequest, QueryResponder,
    StatementResult,
};
use serde_yaml_ng::Value;

pub const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/captured-mariadb-11.8"
);

pub fn read(path: &str) -> String {
    std::fs::read_to_string(path).expect("fixture readable")
}

fn overlay(base: &mut Value, over: Value) {
    match (base, over) {
        (Value::Mapping(b), Value::Mapping(o)) => {
            for (k, v) in o {
                match b.get_mut(&k) {
                    Some(slot) => overlay(slot, v),
                    None => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (slot, over) => *slot = over,
    }
}

pub fn persona() -> MyPersona {
    let base = format!(
        "{}/tests/fixtures/illustrative-mysql-alpha.yaml",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut value: Value = serde_yaml_ng::from_str(&read(&base)).expect("base parses");
    let over: Value =
        serde_yaml_ng::from_str(&read(&format!("{DIR}/overlay.yaml"))).expect("overlay parses");
    overlay(&mut value, over);
    let persona: MyPersona = serde_yaml_ng::from_value(value).expect("persona parses");
    persona.validate().expect("persona validates");
    persona
}

// ------------------------------------------------------------------------------------------
// The two tables of the capture, as far as the scenarios read them.
// ------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Col {
    table: &'static str,
    name: &'static str,
    charset: u16,
    length: u32,
    type_code: u8,
    flags: u16,
}

const LONG: u8 = 3;
const VAR_STRING: u8 = 0xfd;
const STRING: u8 = 0xfe;
const BLOB: u8 = 0xfc;
const GEOMETRY: u8 = 0xff;

const ID: Col = Col {
    table: "t",
    name: "id",
    charset: 63,
    length: 11,
    type_code: LONG,
    flags: 0x4203,
};
const V: Col = Col {
    table: "t",
    name: "v",
    charset: 255,
    length: 80,
    type_code: VAR_STRING,
    flags: 0x4004,
};
const N: Col = Col {
    table: "t",
    name: "n",
    charset: 63,
    length: 11,
    type_code: LONG,
    flags: 0,
};

fn column(c: Col) -> ColumnDef {
    ColumnDef {
        catalog: "def".into(),
        schema: "rshlab".into(),
        table: c.table.into(),
        org_table: c.table.into(),
        name: c.name.into(),
        org_name: c.name.into(),
        charset: c.charset,
        length: c.length,
        type_code: c.type_code,
        flags: c.flags,
        decimals: 0,
        extended_type: None,
        extended_format: None,
    }
}

/// A column of an expression.
fn expression(name: &str, charset: u16, length: u32, type_code: u8, decimals: u8) -> ColumnDef {
    ColumnDef {
        catalog: "def".into(),
        name: name.into(),
        charset,
        length,
        type_code,
        flags: if type_code == VAR_STRING { 1 } else { 0x81 },
        decimals,
        ..ColumnDef::default()
    }
}

fn result(columns: Option<Vec<ColumnDef>>, rows: Vec<Vec<Cell>>) -> StatementResult {
    StatementResult {
        source: "test".into(),
        columns,
        rows,
        ok: OkInfo::default(),
        error: None,
        warnings: 0,
        status_add: 0,
        effects: Vec::new(),
    }
}

fn error(code: u16, state: &str, message: String) -> StatementResult {
    let mut r = result(None, Vec::new());
    r.error = Some(ErrorOut::Fields {
        code,
        state: state.into(),
        message,
    });
    r
}

fn text(v: &str) -> Cell {
    Cell::Value(v.as_bytes().to_vec())
}

/// The rows of `rshlab.t` after the first bulk commands.
const ROWS: [(&str, &str, Option<&str>); 4] = [
    ("1", "a", Some("1")),
    ("2", "b", Some("2")),
    ("3", "c", None),
    ("4", "d", Some("7")),
];

fn rows(filter: impl Fn(&str) -> bool, with_n: bool) -> Vec<Vec<Cell>> {
    ROWS.iter()
        .filter(|(id, _, _)| filter(id))
        .map(|(id, v, n)| {
            let mut row = vec![text(id), text(v)];
            if with_n {
                row.push(n.map_or(Cell::Null, text));
            }
            row
        })
        .collect()
}

pub struct Tables {
    /// Whether the bulk updates of the capture ran (`n` of `a` and `b` changed).
    pub updated: bool,
}

impl Tables {
    fn answer(&self, req: &QueryRequest<'_>) -> Option<StatementResult> {
        let sql = req.statement.raw.as_str();
        let param = |i: usize| {
            req.params
                .and_then(|p| p.get(i))
                .and_then(|p| p.value.as_deref())
                .map(|v| String::from_utf8_lossy(v).into_owned())
        };
        let executing = req.path == QueryPath::Execute;
        Some(match sql {
            "SELECT 1" => {
                let mut one = expression("1", 63, 1, LONG, 0);
                one.flags = 0x81;
                result(Some(vec![one]), vec![vec![text("1")]])
            }
            "INSERT INTO rshlab.t (v, n) VALUES (?, ?)" => {
                if !executing {
                    return Some(result(None, Vec::new()));
                }
                let v = param(0)?;
                // The first bulk insert holds `a` to `c`; a second `a` or `u1` collides.
                let id = match (v.as_str(), param(1).unwrap_or_default().as_str()) {
                    ("a", "2") | ("u1", "2") => {
                        return Some(error(
                            1062,
                            "23000",
                            format!("Duplicate entry '{v}' for key 'v'"),
                        ));
                    }
                    ("a", _) => 1,
                    ("b", _) => 2,
                    ("c", _) => 3,
                    ("d", _) => 4,
                    ("e" | "f", _) => 5,
                    ("u1", _) => 8,
                    ("u2", _) => 9,
                    ("u3", _) => 10,
                    ("n2", _) => 14,
                    _ => 99,
                };
                let mut r = result(None, Vec::new());
                r.ok.affected_rows = 1;
                r.ok.last_insert_id = id;
                r
            }
            // `DEFAULT` sends no value for `n`.
            "UPDATE rshlab.t SET n = ? WHERE v = ?" => {
                let mut r = result(None, Vec::new());
                if executing {
                    let matched = matches!(param(1)?.as_str(), "a" | "b" | "u1");
                    r.ok.affected_rows = u64::from(matched);
                }
                r
            }
            "SELECT id, v, n FROM rshlab.t ORDER BY id" => {
                let mut r = result(
                    Some(vec![column(ID), column(V), column(N)]),
                    rows(|_| true, true),
                );
                r.status_add = 0x20;
                r
            }
            "SELECT id, v, n FROM rshlab.t WHERE id <= 3 ORDER BY id" => {
                let (a, b) = if self.updated {
                    ("10", "30")
                } else {
                    ("1", "2")
                };
                result(
                    Some(vec![column(ID), column(V), column(N)]),
                    vec![
                        vec![text("1"), text("a"), text(a)],
                        vec![text("2"), text("b"), text(b)],
                        vec![text("3"), text("c"), Cell::Null],
                    ],
                )
            }
            "SELECT id, v FROM rshlab.t WHERE id = ?" => {
                let wanted = param(0).unwrap_or_default();
                let found = if executing {
                    rows(|id| id == wanted, false)
                } else {
                    Vec::new()
                };
                result(Some(vec![column(ID), column(V)]), found)
            }
            "SELECT ?" => match param(0) {
                Some(v) if executing => {
                    let length = u32::try_from(v.len() * 4).ok()?;
                    result(
                        Some(vec![expression("?", 255, length, VAR_STRING, 39)]),
                        vec![vec![Cell::Value(v.into_bytes())]],
                    )
                }
                // Prepared, the column has no type yet.
                _ => {
                    let mut c = expression("?", 63, 0, 6, 0);
                    c.flags = 0x80;
                    result(Some(vec![c]), Vec::new())
                }
            },
            "SELECT * FROM rshlab.no_such_table" => error(
                1146,
                "42S02",
                "Table 'rshlab.no_such_table' doesn't exist".into(),
            ),
            "SET @rshlab = 1" => result(None, Vec::new()),
            "SHOW DATABASES" => {
                let mut c = expression("Database", 255, 256, VAR_STRING, 0);
                c.schema = "information_schema".into();
                c.table = "SCHEMATA".into();
                c.org_table = "SCHEMATA".into();
                c.org_name = "SCHEMA_NAME".into();
                c.flags = 0x1001;
                let names = [
                    "information_schema",
                    "mysql",
                    "performance_schema",
                    "rshlab",
                    "sys",
                ];
                let mut r = result(Some(vec![c]), names.map(|n| vec![text(n)]).to_vec());
                r.status_add = 0x20;
                r
            }
            "SELECT j, u, i4, i6, p FROM rshlab.x" => {
                let x = |name: &str, charset, length, type_code, flags| {
                    let mut c = column(Col {
                        table: "x",
                        name: "",
                        charset,
                        length,
                        type_code,
                        flags,
                    });
                    c.name = name.into();
                    c.org_name = name.into();
                    c
                };
                let mut j = x("j", 255, u32::MAX, BLOB, 0x90);
                j.extended_format = Some("json".into());
                let mut u = x("u", 255, 144, STRING, 0xa0);
                u.extended_type = Some("uuid".into());
                let mut i4 = x("i4", 255, 60, STRING, 0xa0);
                i4.extended_type = Some("inet4".into());
                let mut i6 = x("i6", 255, 156, STRING, 0xa0);
                i6.extended_type = Some("inet6".into());
                let mut p = x("p", 63, u32::MAX, GEOMETRY, 0x90);
                p.extended_type = Some("point".into());
                // POINT(1,2): SRID 0, little-endian WKB.
                let mut point = vec![0, 0, 0, 0, 1, 1, 0, 0, 0];
                point.extend_from_slice(&1f64.to_le_bytes());
                point.extend_from_slice(&2f64.to_le_bytes());
                let mut r = result(
                    Some(vec![j, u, i4, i6, p]),
                    vec![vec![
                        text("{\"a\":1}"),
                        text("123e4567-e89b-12d3-a456-426614174000"),
                        text("192.0.2.1"),
                        text("2001:db8::1"),
                        Cell::Value(point),
                    ]],
                );
                r.status_add = 0x20;
                r
            }
            _ => return None,
        })
    }
}

impl QueryResponder for Tables {
    fn respond<'a>(&'a self, req: &'a QueryRequest<'a>) -> BoxFuture<'a, Answer> {
        let answer = self
            .answer(req)
            .map_or(Answer::Miss, |r| Answer::Results(vec![r]));
        Box::pin(async move { answer })
    }
}
