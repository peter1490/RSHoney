//! Line editor and pager, byte for byte, with scripted input.

mod common;

use rsh_clishell::term::{
    CompletionResult, EditOutcome, LineAssist, LineEditor, NoAssist, Pager, PagerStep, TerminalSpec,
};

fn spec() -> TerminalSpec {
    common::netos().dialect.terminal.clone()
}

/// Feeds `input`; returns everything echoed and the outcomes.
fn feed(ed: &mut LineEditor, input: &[u8], assist: &dyn LineAssist) -> (Vec<u8>, Vec<EditOutcome>) {
    let mut out = Vec::new();
    let mut outcomes = Vec::new();
    for b in input {
        if let Some(o) = ed.feed(*b, assist, &mut out) {
            outcomes.push(o);
        }
    }
    (out, outcomes)
}

struct Fixed;

impl LineAssist for Fixed {
    fn complete(&self, before: &[u8]) -> CompletionResult {
        match before {
            b"sh" => CompletionResult {
                insert: b"ow ".to_vec(),
                ..Default::default()
            },
            b"show i" => CompletionResult {
                listing: Some(b"interfaces  ip\n".to_vec()),
                ..Default::default()
            },
            _ => CompletionResult {
                bell: true,
                ..Default::default()
            },
        }
    }

    fn help(&self, before: &[u8]) -> Option<Vec<u8>> {
        (before == b"show ").then(|| b"  version  System\n".to_vec())
    }
}

fn editor() -> LineEditor {
    let mut ed = LineEditor::new(&spec(), 4096, 100);
    ed.begin(b"r>");
    ed
}

#[test]
fn typing_and_erasing() {
    let mut ed = editor();
    let (out, o) = feed(&mut ed, b"show\x7f", &NoAssist);
    assert_eq!(out, b"show\x08 \x08");
    assert!(o.is_empty());
    assert_eq!(ed.buffer(), b"sho");
    let (out, _) = feed(&mut ed, b"\x08\x08\x08\x08", &NoAssist);
    assert_eq!(
        out, b"\x08 \x08\x08 \x08\x08 \x08",
        "erasing at column 0 is silent"
    );
    assert_eq!(ed.buffer(), b"");
}

#[test]
fn cursor_movement_and_mid_line_edits() {
    let mut ed = editor();
    let (out, _) = feed(&mut ed, b"abcd\x1b[D\x1b[D", &NoAssist);
    assert_eq!(out, b"abcd\x08\x08");
    assert_eq!(ed.cursor(), 2);
    // Erase before the cursor in the middle: move left, rewrite the tail, blank, move back.
    let (out, _) = feed(&mut ed, b"\x7f", &NoAssist);
    assert_eq!(out, b"\x08cd \x08\x08\x08");
    assert_eq!(ed.buffer(), b"acd");
    // Insert in the middle: the tail is rewritten and the cursor moved back.
    let (out, _) = feed(&mut ed, b"X", &NoAssist);
    assert_eq!(out, b"Xcd\x08\x08");
    assert_eq!(ed.buffer(), b"aXcd");
    // Home, end.
    let (out, _) = feed(&mut ed, b"\x01", &NoAssist);
    assert_eq!(out, b"\x08\x08");
    let (out, _) = feed(&mut ed, b"\x05", &NoAssist);
    assert_eq!(out, b"aXcd");
    // Right arrow at the end does nothing (no bell in this dialect).
    let (out, _) = feed(&mut ed, b"\x1b[C", &NoAssist);
    assert_eq!(out, b"");
}

#[test]
fn kill_line_word_and_to_end() {
    let mut ed = editor();
    feed(&mut ed, b"show ver", &NoAssist);
    let (out, _) = feed(&mut ed, b"\x17", &NoAssist);
    assert_eq!(out, b"\x08 \x08\x08 \x08\x08 \x08");
    assert_eq!(ed.buffer(), b"show ");
    let (out, _) = feed(&mut ed, b"\x15", &NoAssist);
    assert_eq!(out, b"\x08 \x08".repeat(5));
    assert_eq!(ed.buffer(), b"");
    feed(&mut ed, b"abcdef\x02\x02\x02", &NoAssist);
    let (out, _) = feed(&mut ed, b"\x0b", &NoAssist);
    assert_eq!(out, b"   \x08\x08\x08");
    assert_eq!(ed.buffer(), b"abc");
}

#[test]
fn submit_swallows_lf_after_cr() {
    let mut ed = editor();
    let (out, o) = feed(&mut ed, b"abc\r\n", &NoAssist);
    assert_eq!(out, b"abc\r\n");
    assert_eq!(o, vec![EditOutcome::Line(b"abc".to_vec())]);
    ed.begin(b"r>");
    let (out, o) = feed(&mut ed, b"\nx\r\0", &NoAssist);
    assert_eq!(
        out, b"\r\nx\r\n",
        "a bare LF submits too; NUL after CR is swallowed"
    );
    assert_eq!(
        o,
        vec![
            EditOutcome::Line(Vec::new()),
            EditOutcome::Line(b"x".to_vec())
        ]
    );
}

#[test]
fn history_arrows() {
    let mut ed = editor();
    feed(&mut ed, b"abc\r", &NoAssist);
    ed.begin(b"r>");
    feed(&mut ed, b"def\r", &NoAssist);
    ed.begin(b"r>");
    let (out, _) = feed(&mut ed, b"\x1b[A", &NoAssist);
    assert_eq!(out, b"def");
    let (out, _) = feed(&mut ed, b"\x1b[A", &NoAssist);
    assert_eq!(out, b"\x08 \x08\x08 \x08\x08 \x08abc");
    let (out, _) = feed(&mut ed, b"\x1b[A", &NoAssist);
    assert_eq!(out, b"", "no older line, no bell configured");
    let (out, _) = feed(&mut ed, b"\x1b[B\x1b[B", &NoAssist);
    assert_eq!(
        out,
        b"\x08 \x08\x08 \x08\x08 \x08def\x08 \x08\x08 \x08\x08 \x08"
    );
    assert_eq!(ed.buffer(), b"");
    // Duplicates are not stored twice.
    feed(&mut ed, b"def\r", &NoAssist);
    assert_eq!(ed.history().count(), 2);
}

#[test]
fn completion_and_listing() {
    let mut ed = editor();
    let (out, _) = feed(&mut ed, b"sh\t", &Fixed);
    assert_eq!(out, b"show ");
    let (out, _) = feed(&mut ed, b"i\t", &Fixed);
    assert_eq!(out, b"i\r\ninterfaces  ip\r\nr>show i");
    let (out, _) = feed(&mut ed, b"x\t", &Fixed);
    assert_eq!(out, b"x\x07");
}

#[test]
fn inline_help_redraws_the_line() {
    let mut ed = editor();
    let (out, _) = feed(&mut ed, b"show ?", &Fixed);
    assert_eq!(out, b"show ?\r\n  version  System\r\nr>show ");
    assert_eq!(ed.buffer(), b"show ");
    // Where the engine has no help, `?` is an ordinary character.
    let (out, _) = feed(&mut ed, b"x?", &Fixed);
    assert_eq!(out, b"x?");
}

#[test]
fn control_characters() {
    let mut ed = editor();
    let (out, o) = feed(&mut ed, b"abc\x03", &NoAssist);
    assert_eq!(out, b"abc^C\r\n");
    assert_eq!(o, vec![EditOutcome::Interrupt]);
    ed.begin(b"r>");
    let (out, o) = feed(&mut ed, b"ab\x1a", &NoAssist);
    assert_eq!(out, b"ab^Z\r\n");
    assert_eq!(o, vec![EditOutcome::Suspend]);
    ed.begin(b"r>");
    // ^D on a non-empty line deletes forward; on an empty line it ends the session.
    let (out, o) = feed(&mut ed, b"ab\x02\x04", &NoAssist);
    assert_eq!(out, b"ab\x08 \x08");
    assert!(o.is_empty());
    let (_, o) = feed(&mut ed, b"\x15\x04", &NoAssist);
    assert_eq!(o, vec![EditOutcome::Eof]);
}

#[test]
fn unknown_escape_sequences_are_dropped_whole() {
    let mut ed = editor();
    let (out, _) = feed(&mut ed, b"a\x1b[1;5Zb\x1bOPc", &NoAssist);
    assert_eq!(out, b"abc");
    assert_eq!(ed.buffer(), b"abc");
}

#[test]
fn line_length_limit_rings_the_bell() {
    let mut ed = LineEditor::new(&spec(), 5, 10);
    ed.begin(b"r>");
    let (out, _) = feed(&mut ed, b"abcdefg", &NoAssist);
    assert_eq!(out, b"abcde\x07\x07");
    assert_eq!(ed.buffer(), b"abcde");
}

#[test]
fn secret_lines_do_not_echo_or_enter_history() {
    let mut ed = editor();
    ed.begin_secret(b"Password: ");
    let (out, o) = feed(&mut ed, b"p?\tw\r", &Fixed);
    assert_eq!(out, b"\r\n");
    assert_eq!(o, vec![EditOutcome::Line(b"p?\tw".to_vec())]);
    assert_eq!(ed.history().count(), 0);
}

fn numbered(n: usize) -> Vec<u8> {
    (1..=n)
        .flat_map(|i| format!("line {i}\n").into_bytes())
        .collect()
}

#[test]
fn pager_pages_by_terminal_height() {
    let spec = spec();
    let pspec = spec.pager.clone().expect("pager");
    let text = numbered(30);
    let mut p = Pager::new(&pspec, b"\r\n", &text, 24, 80);
    let mut out = Vec::new();
    p.start(&mut out);
    let first: Vec<u8> = (1..=23)
        .flat_map(|i| format!("line {i}\r\n").into_bytes())
        .chain(b" --More-- ".iter().copied())
        .collect();
    assert_eq!(out, first);
    assert!(p.waiting());
    // Return: one more line.
    let mut out = Vec::new();
    assert_eq!(p.key(b'\r', &mut out), PagerStep::Continued);
    let erase = pspec.erase.as_bytes().to_vec();
    let mut want = erase.clone();
    want.extend_from_slice(b"line 24\r\n --More-- ");
    assert_eq!(out, want);
    // Space: the rest.
    let mut out = Vec::new();
    assert_eq!(p.key(b' ', &mut out), PagerStep::Continued);
    let mut want = erase.clone();
    for i in 25..=30 {
        want.extend_from_slice(format!("line {i}\r\n").as_bytes());
    }
    assert_eq!(out, want);
    assert!(!p.waiting());
}

#[test]
fn pager_quits_on_other_keys_and_counts_wrapped_rows() {
    let spec = spec();
    let pspec = spec.pager.clone().expect("pager");
    let text = numbered(30);
    let mut p = Pager::new(&pspec, b"\r\n", &text, 24, 80);
    let mut out = Vec::new();
    p.start(&mut out);
    let mut out = Vec::new();
    assert_eq!(p.key(b'x', &mut out), PagerStep::Quit);
    assert_eq!(out, pspec.erase.as_bytes());
    // A 100-column line takes two rows of an 80-column terminal.
    let mut long = vec![b'x'; 100];
    long.push(b'\n');
    let text: Vec<u8> = long.repeat(12);
    let mut p = Pager::new(&pspec, b"\n", &text, 24, 80);
    let mut out = Vec::new();
    p.start(&mut out);
    assert_eq!(out.iter().filter(|b| **b == b'\n').count(), 11);
    assert!(p.waiting());
}
