//! Row creation through RowStatus (RFC 2579 §2, "RowStatus"): the state table of the textual
//! convention, the error of each refused transition, and what the creating source then reads.
//! The table and the error codes are invented; a persona supplies both.

mod common;

use std::net::SocketAddr;

use common::*;
use rsh_proto_snmp::persona::{
    RowColumnDesc, RowCreationDesc, SnmpPersona, VersionedError, WriteMode,
};
use rsh_proto_snmp::value::ValueType;
use rsh_proto_snmp::{Oid, Value};

const ENTRY: &str = "1.3.6.1.4.1.32473.9.1.1";
const NAME: u32 = 2;
const LIMIT: u32 = 3;
const STATUS: u32 = 4;

const ACTIVE: i32 = 1;
const NOT_IN_SERVICE: i32 = 2;
const NOT_READY: i32 = 3;
const CREATE_AND_GO: i32 = 4;
const CREATE_AND_WAIT: i32 = 5;
const DESTROY: i32 = 6;

// Error-status values of RFC 3416, as this persona assigns them.
const OK: i32 = 0;
const WRONG_TYPE: i32 = 7;
const WRONG_VALUE: i32 = 10;
const NO_CREATION: i32 = 11;
const INCONSISTENT: i32 = 12;
const OVERLAY_FULL: i32 = 13;
const NO_SUCH: i32 = 18;

fn err(v1: i32, v2: i32) -> VersionedError {
    VersionedError { v1, v2 }
}

fn row_persona() -> SnmpPersona {
    let mut p = persona("edge-router");
    for c in &mut p.communities {
        if c.write_view.is_some() {
            c.write_view = Some("all".into());
        }
    }
    p.writes.mode = WriteMode::Overlay;
    p.writes.writable.push(oid("1.3.6.1.4.1.32473.9"));
    p.writes.writable.push(oid("1.3.6.1.2.1.2.2.1"));
    p.writes.no_such = err(2, NO_SUCH);
    p.writes.wrong_type = err(3, WRONG_TYPE);
    p.writes.overlay_full = err(5, OVERLAY_FULL);
    p.writes.rows = vec![RowCreationDesc {
        entry: oid(ENTRY),
        status_column: STATUS,
        columns: vec![
            RowColumnDesc {
                column: NAME,
                value_type: ValueType::OctetString,
                required: true,
                default: None,
                checks: Vec::new(),
                missing_row: None,
                read_only: false,
                from_index: None,
                copy_of: None,
                row_checks: Vec::new(),
                ends_at_nul: false,
                error: None,
                cases: Vec::new(),
            },
            RowColumnDesc {
                column: LIMIT,
                value_type: ValueType::Integer,
                required: false,
                default: None,
                checks: Vec::new(),
                missing_row: None,
                read_only: false,
                from_index: None,
                copy_of: None,
                row_checks: Vec::new(),
                ends_at_nul: false,
                error: None,
                cases: Vec::new(),
            },
        ],
        max_index_arcs: 2,
        inconsistent_value: err(5, INCONSISTENT),
        wrong_value: err(3, WRONG_VALUE),
        no_creation: err(2, NO_CREATION),
        unknown_column: None,
        incomplete_create_and_go: false,
        repeated_status: false,
        clone: None,
        first_status_counts: false,
        wait_status: None,
        stays_not_ready: false,
        active_not_in_service: None,
        destroy_missing: None,
        index: None,
    }];
    p
}

fn cell(column: u32, index: u32) -> Oid {
    oid(&format!("{ENTRY}.{column}.{index}"))
}

fn status(index: u32, v: i32) -> (Oid, Value) {
    (cell(STATUS, index), Value::Integer(i64::from(v)))
}

fn name(index: u32, v: &str) -> (Oid, Value) {
    (cell(NAME, index), Value::OctetString(v.to_owned().into()))
}

struct Rows {
    h: Harness,
    rid: i32,
}

impl Rows {
    fn new() -> Self {
        Self::with(row_persona())
    }

    fn with(p: SnmpPersona) -> Self {
        p.validate().expect("persona");
        Rows {
            h: Harness::with(p, &tree()),
            rid: 0,
        }
    }

    /// Sets as community `private`; returns (error-status, error-index).
    fn set_from(&mut self, from: SocketAddr, vbs: &[(Oid, Value)]) -> (i32, i32) {
        self.rid += 1;
        let req = set(1, "private", self.rid, vbs);
        let r = response_pdu(&self.h.ask_from(from, &req).expect("answer"));
        // A response echoes the request's varbinds, accepted or not.
        assert_eq!(r.varbinds.len(), vbs.len());
        (r.error_status, r.error_index)
    }

    fn set(&mut self, vbs: &[(Oid, Value)]) -> (i32, i32) {
        self.set_from(peer(), vbs)
    }

    fn get_from(&mut self, from: SocketAddr, o: &Oid) -> Value {
        self.rid += 1;
        let req = get(1, "public", self.rid, &[&o.to_string()]);
        let r = response_pdu(&self.h.ask_from(from, &req).expect("answer"));
        r.varbinds[0].value.clone()
    }

    fn state(&mut self, index: u32) -> Option<i32> {
        match self.get_from(peer(), &cell(STATUS, index)) {
            Value::Integer(v) => Some(v as i32),
            Value::NoSuchObject | Value::NoSuchInstance => None,
            other => panic!("status read {other:?}"),
        }
    }

    /// Get-next walk of the table as `from` sees it.
    fn walk(&mut self, from: SocketAddr) -> Vec<String> {
        let mut at = ENTRY.to_owned();
        let mut seen = Vec::new();
        loop {
            self.rid += 1;
            let req = get_next(1, "public", self.rid, &[&at]);
            let r = response_pdu(&self.h.ask_from(from, &req).expect("answer"));
            let n = r.varbinds[0].name.to_string();
            let Some(rest) = n.strip_prefix(&format!("{ENTRY}.")) else {
                return seen;
            };
            if r.varbinds[0].value == Value::EndOfMibView {
                return seen;
            }
            seen.push(rest.to_owned());
            assert!(seen.len() < 64);
            at = n;
        }
    }
}

fn other_source() -> SocketAddr {
    "203.0.113.99:5000".parse().expect("address")
}

#[test]
fn create_and_go_makes_an_active_row() {
    let mut r = Rows::new();
    assert_eq!(r.state(7), None);
    assert_eq!(
        r.set(&[status(7, CREATE_AND_GO), name(7, "seven")]),
        (OK, 0)
    );
    assert_eq!(r.state(7), Some(ACTIVE));
    assert_eq!(
        r.get_from(peer(), &cell(NAME, 7)),
        Value::OctetString("seven".into())
    );
    assert_eq!(r.set(&[status(5, CREATE_AND_GO), name(5, "five")]), (OK, 0));
    // Column first, then index: the order of a real table.
    assert_eq!(r.walk(peer()), ["2.5", "2.7", "4.5", "4.7"]);
    // Get-bulk goes through the same merge.
    let req = get_bulk("public", 99, 0, 5, &[ENTRY]);
    let p = response_pdu(&r.h.ask(&req).expect("answer"));
    let got: Vec<String> = names(&p)
        .into_iter()
        .take(4)
        .map(|n| n.trim_start_matches(ENTRY).to_owned())
        .collect();
    assert_eq!(got, [".2.5", ".2.7", ".4.5", ".4.7"]);
}

#[test]
fn rows_belong_to_the_source_that_made_them() {
    let mut r = Rows::new();
    assert_eq!(r.set(&[status(7, CREATE_AND_GO), name(7, "mine")]), (OK, 0));
    assert_eq!(
        r.get_from(other_source(), &cell(STATUS, 7)),
        Value::NoSuchObject
    );
    assert!(r.walk(other_source()).is_empty());
    assert_eq!(
        r.set_from(other_source(), &[status(7, ACTIVE)]),
        (INCONSISTENT, 1)
    );
}

#[test]
fn create_and_wait_goes_through_not_ready_and_not_in_service() {
    let mut r = Rows::new();
    assert_eq!(r.set(&[status(1, CREATE_AND_WAIT)]), (OK, 0));
    assert_eq!(r.state(1), Some(NOT_READY));
    // notReady: activating or suspending needs the required column first.
    assert_eq!(r.set(&[status(1, ACTIVE)]), (INCONSISTENT, 1));
    assert_eq!(r.set(&[status(1, NOT_IN_SERVICE)]), (INCONSISTENT, 1));
    // An optional column does not make the row ready; the required one does.
    let limit = (cell(LIMIT, 1), Value::Integer(10));
    assert_eq!(r.set(std::slice::from_ref(&limit)), (OK, 0));
    assert_eq!(r.state(1), Some(NOT_READY));
    assert_eq!(r.set(&[name(1, "one")]), (OK, 0));
    assert_eq!(r.state(1), Some(NOT_IN_SERVICE));
    assert_eq!(r.set(&[status(1, ACTIVE)]), (OK, 0));
    assert_eq!(r.state(1), Some(ACTIVE));
    // Writing a column of an active row keeps it active.
    assert_eq!(r.set(&[name(1, "uno")]), (OK, 0));
    assert_eq!(r.state(1), Some(ACTIVE));
    assert_eq!(r.set(&[status(1, NOT_IN_SERVICE)]), (OK, 0));
    assert_eq!(r.state(1), Some(NOT_IN_SERVICE));
    assert_eq!(r.set(&[status(1, DESTROY)]), (OK, 0));
    assert_eq!(r.state(1), None);
    assert!(r.walk(peer()).is_empty());
}

#[test]
fn a_waiting_row_with_its_columns_is_ready_at_once() {
    let mut r = Rows::new();
    assert_eq!(
        r.set(&[status(2, CREATE_AND_WAIT), name(2, "two")]),
        (OK, 0)
    );
    assert_eq!(r.state(2), Some(NOT_IN_SERVICE));
    // RFC 2579 note 2: the missing columns may arrive with the activation.
    assert_eq!(r.set(&[status(3, CREATE_AND_WAIT)]), (OK, 0));
    assert_eq!(r.set(&[status(3, ACTIVE), name(3, "three")]), (OK, 0));
    assert_eq!(r.state(3), Some(ACTIVE));
}

#[test]
fn refused_transitions_carry_the_persona_errors() {
    let mut r = Rows::new();
    // A row that does not exist.
    assert_eq!(r.set(&[status(9, ACTIVE)]), (INCONSISTENT, 1));
    assert_eq!(r.set(&[status(9, NOT_IN_SERVICE)]), (INCONSISTENT, 1));
    assert_eq!(r.set(&[status(9, DESTROY)]), (OK, 0));
    assert_eq!(r.set(&[status(9, CREATE_AND_GO)]), (INCONSISTENT, 1));
    assert_eq!(r.state(9), None);
    for v in [0, NOT_READY, 7, -1] {
        assert_eq!(r.set(&[status(9, v)]), (WRONG_VALUE, 1), "{v}");
    }
    // An existing one.
    assert_eq!(r.set(&[status(9, CREATE_AND_GO), name(9, "nine")]), (OK, 0));
    assert_eq!(r.set(&[status(9, CREATE_AND_GO)]), (INCONSISTENT, 1));
    assert_eq!(r.set(&[status(9, CREATE_AND_WAIT)]), (INCONSISTENT, 1));
    assert_eq!(r.set(&[status(9, NOT_READY)]), (WRONG_VALUE, 1));
    assert_eq!(r.state(9), Some(ACTIVE));
    // Cells.
    assert_eq!(r.set(&[name(8, "no row")]), (NO_CREATION, 1));
    assert_eq!(
        r.set(&[(cell(7, 9), Value::Integer(1))]),
        (NO_CREATION, 1),
        "a column managers cannot set"
    );
    assert_eq!(
        r.set(&[(cell(NAME, 9), Value::Integer(1))]),
        (WRONG_TYPE, 1)
    );
    assert_eq!(
        r.set(&[(cell(STATUS, 9), Value::OctetString("4".into()))]),
        (WRONG_TYPE, 1)
    );
    // Too many index arcs, or none: not a cell of the table.
    for o in [format!("{ENTRY}.2.1.2.3"), format!("{ENTRY}.2")] {
        assert_eq!(
            r.set(&[(oid(&o), Value::OctetString("x".into()))]),
            (NO_SUCH, 1),
            "{o}"
        );
    }
}

#[test]
fn a_set_is_applied_whole_or_not_at_all() {
    let mut r = Rows::new();
    let bad = (cell(NAME, 2), Value::Integer(5));
    let (e, i) = r.set(&[status(1, CREATE_AND_GO), name(1, "one"), bad]);
    assert_eq!((e, i), (WRONG_TYPE, 3));
    assert_eq!(r.state(1), None);
    // A refusal found only when the row is evaluated.
    let (e, i) = r.set(&[
        status(1, CREATE_AND_GO),
        name(1, "one"),
        status(2, CREATE_AND_GO),
    ]);
    assert_eq!((e, i), (INCONSISTENT, 3));
    assert_eq!(r.state(1), None);
    // Two status values for one row.
    let (e, _) = r.set(&[status(4, CREATE_AND_WAIT), status(4, DESTROY)]);
    assert_eq!(e, INCONSISTENT);
    assert_eq!(r.state(4), None);
}

#[test]
fn rows_of_the_shared_tree_change_state_but_are_not_created_or_destroyed() {
    // Make the interface table creatable, with ifAdminStatus standing in for its RowStatus.
    let mut p = row_persona();
    p.writes.rows.push(RowCreationDesc {
        entry: oid("1.3.6.1.2.1.2.2.1"),
        status_column: 1,
        ..p.writes.rows[0].clone()
    });
    p.writes.rows[1].columns.retain(|c| c.column != 1);
    let mut r = Rows::with(p);
    let st = |v: i32| (oid("1.3.6.1.2.1.2.2.1.1.1"), Value::Integer(i64::from(v)));
    assert_eq!(r.set(&[st(NOT_IN_SERVICE)]), (OK, 0));
    assert_eq!(
        r.get_from(peer(), &oid("1.3.6.1.2.1.2.2.1.1.1")),
        Value::Integer(2)
    );
    assert_eq!(r.set(&[st(CREATE_AND_GO)]), (INCONSISTENT, 1));
    assert_eq!(r.set(&[st(CREATE_AND_WAIT)]), (INCONSISTENT, 1));
    assert_eq!(r.set(&[st(DESTROY)]).1, 1);
    assert_ne!(r.set(&[st(DESTROY)]).0, OK);
    assert_eq!(r.set(&[st(NOT_READY)]), (WRONG_VALUE, 1));
}

#[test]
fn the_overlay_of_a_source_is_bounded_and_expires() {
    let mut p = row_persona();
    p.safety.overlay.max_entries_per_source = 5;
    let ttl = p.safety.overlay.ttl_secs;
    let mut r = Rows::with(p);
    assert_eq!(r.set(&[status(1, CREATE_AND_GO), name(1, "a")]), (OK, 0));
    assert_eq!(r.set(&[status(2, CREATE_AND_GO), name(2, "b")]), (OK, 0));
    assert_eq!(
        r.set(&[status(3, CREATE_AND_GO), name(3, "c")]),
        (OVERLAY_FULL, 1)
    );
    assert_eq!(r.state(3), None);
    // Destroying makes room.
    assert_eq!(r.set(&[status(1, DESTROY)]), (OK, 0));
    assert_eq!(r.set(&[status(3, CREATE_AND_GO), name(3, "c")]), (OK, 0));
    r.h.env
        .advance(std::time::Duration::from_secs(ttl.saturating_add(1)));
    let now = r.h.now();
    let _ = r.h.agent.handle_timeout(now);
    assert_eq!(r.state(3), None);
}

#[test]
fn version_1_uses_its_own_codes_and_readers_cannot_create() {
    let mut r = Rows::new();
    let req = set(0, "private", 1, &[status(9, ACTIVE)]);
    let p = response_pdu(&r.h.ask(&req).expect("answer"));
    assert_eq!((p.error_status, p.error_index), (5, 1));
    let req = set(1, "public", 2, &[status(9, CREATE_AND_WAIT)]);
    let p = response_pdu(&r.h.ask(&req).expect("answer"));
    assert_ne!(p.error_status, OK);
    assert_eq!(r.state(9), None);
}
