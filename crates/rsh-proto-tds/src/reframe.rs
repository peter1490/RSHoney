//! Changes to a finished token stream that depend on where it is sent: in the answer to a
//! procedure, under `SET NOCOUNT ON`, before the answer to a further call, or inside a
//! transaction. A stream that does not decode is left as it is.

use crate::codec::Cursor;
use crate::codec::token::{MessageToken, Token, done_status, is_wide, tok, token_spans};
use crate::codec::types::{ColumnDef, RawValue, ValueContext, encode_value, parse_value};

/// TDS 7.3B, the version `NBCROW` came with.
const FIRST_NBC_ROW: u32 = 0x730B_0003;

/// Sets `bits` and clears `clear` in the status of the `DONE` token starting at `at`.
fn patch_status(out: &mut [u8], at: usize, bits: u16, clear: u16) {
    if let Some(status) = out.get_mut(at.saturating_add(1)..at.saturating_add(3))
        && let Ok(old) = <[u8; 2]>::try_from(&*status)
    {
        let new = (u16::from_le_bytes(old) & !clear) | bits;
        status.copy_from_slice(&new.to_le_bytes());
    }
}

/// Whether the stream is the answer to a batch: its last token is a plain `DONE`.
pub(crate) fn is_batch_answer(bytes: &[u8], version: u32) -> bool {
    token_spans(bytes, version).is_some_and(
        |s| matches!(s.last(), Some((_, Token::Done { token, .. })) if *token == tok::DONE),
    )
}

/// The first error of the stream whose number is not in `keep`, with where it starts.
pub(crate) fn first_error_outside(
    bytes: &[u8],
    version: u32,
    keep: &[i32],
) -> Option<(usize, MessageToken)> {
    token_spans(bytes, version)?
        .into_iter()
        .find_map(|(range, token)| match token {
            Token::Error(m) if !keep.contains(&m.number) => Some((range.start, m)),
            _ => None,
        })
}

/// The stream as a client of `version` can read it. A client older than TDS 7.3B does not
/// know `NBCROW`, the row that names its NULL columns in a bitmap: each becomes a `ROW` with
/// the same values, their bytes kept as they are. For bytes recorded from a newer client; a
/// stream that does not decode is left as it is.
pub(crate) fn without_null_bitmaps(bytes: Vec<u8>, version: u32) -> Vec<u8> {
    if version >= FIRST_NBC_ROW {
        return bytes;
    }
    let Some(spans) = token_spans(&bytes, version) else {
        return bytes;
    };
    let compressed = |t: &Token| matches!(t, Token::Row { token, .. } if *token == tok::NBCROW);
    if !spans.iter().any(|(_, t)| compressed(t)) {
        return bytes;
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut columns: Vec<ColumnDef> = Vec::new();
    for (range, token) in spans {
        let original = bytes.get(range).unwrap_or_default();
        match token {
            Token::ColMetadata { columns: described } => {
                columns = described.unwrap_or_default();
                out.extend_from_slice(original);
            }
            Token::Row {
                token: tok::NBCROW,
                values,
            } => match as_plain_row(original, &columns, &values) {
                Some(row) => out.extend(row),
                None => return bytes,
            },
            _ => out.extend_from_slice(original),
        }
    }
    out
}

/// One `NBCROW` token as a `ROW`.
fn as_plain_row(token: &[u8], columns: &[ColumnDef], values: &[RawValue]) -> Option<Vec<u8>> {
    // The token byte and one bit for each column.
    let body = token.get(columns.len().div_ceil(8).checked_add(1)?..)?;
    let mut read = Cursor::new(body);
    let mut row = vec![tok::ROW];
    for (column, value) in columns.iter().zip(values) {
        if value.null {
            encode_value(&column.type_info, value, ValueContext::Row, &mut row).ok()?;
        } else {
            let start = read.pos();
            parse_value(&mut read, &column.type_info, ValueContext::Row, usize::MAX).ok()?;
            row.extend_from_slice(body.get(start..read.pos())?);
        }
    }
    Some(row)
}

/// The answer to a batch as the answer of a procedure that ran it: each `DONE` becomes a
/// `DONEINPROC` with more to come. With an error outside `keep` the statement did not finish:
/// the last `DONE` becomes the `DONEPROC` and nothing may follow (`false`). Bytes that do not
/// decode are left as they are, and nothing is to follow them either.
pub(crate) fn into_procedure(bytes: &[u8], version: u32, keep: &[i32]) -> (Vec<u8>, bool) {
    let mut out = bytes.to_vec();
    let Some(spans) = token_spans(bytes, version) else {
        return (out, false);
    };
    let failed = spans
        .iter()
        .any(|(_, t)| matches!(t, Token::Error(m) if !keep.contains(&m.number)));
    let dones: Vec<usize> = spans
        .iter()
        .filter(|(_, t)| matches!(t, Token::Done { token, .. } if *token == tok::DONE))
        .map(|(r, _)| r.start)
        .collect();
    for (i, &at) in dones.iter().enumerate() {
        let last = i + 1 == dones.len();
        let (token, more) = if failed && last {
            (tok::DONEPROC, 0)
        } else {
            (tok::DONEINPROC, done_status::MORE)
        };
        if let Some(b) = out.get_mut(at) {
            *b = token;
        }
        patch_status(&mut out, at, more, 0);
    }
    (out, !failed)
}

/// The answer of a batch as that of a call by name: a final `DONE` becomes the `DONEPROC`.
/// Bytes that do not decode are left as they are.
pub(crate) fn as_call(bytes: &[u8], version: u32) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if let Some((range, Token::Done { token, .. })) =
        token_spans(bytes, version).as_ref().and_then(|s| s.last())
        && *token == tok::DONE
        && let Some(b) = out.get_mut(range.start)
    {
        *b = tok::DONEPROC;
    }
    out
}

/// The column descriptions of the first result of a stream (empty when it has none).
pub(crate) fn first_metadata(bytes: &[u8], version: u32) -> Vec<u8> {
    token_spans(bytes, version)
        .and_then(|spans| {
            spans
                .into_iter()
                .find(|(_, t)| matches!(t, Token::ColMetadata { .. }))
        })
        .and_then(|(range, _)| bytes.get(range))
        .map(<[u8]>::to_vec)
        .unwrap_or_default()
}

/// The stream as sent under `SET NOCOUNT ON`: no `DONE` says that its row count is valid, and
/// a `DONEINPROC` that had neither a count nor an error to say is left out.
pub(crate) fn without_counts(bytes: Vec<u8>, version: u32) -> Vec<u8> {
    let Some(spans) = token_spans(&bytes, version) else {
        return bytes;
    };
    let mut out = Vec::with_capacity(bytes.len());
    for (range, token) in spans {
        let start = out.len();
        let Token::Done {
            token: id, status, ..
        } = token
        else {
            out.extend_from_slice(bytes.get(range).unwrap_or_default());
            continue;
        };
        if id == tok::DONEINPROC && status & (done_status::COUNT | done_status::ERROR) == 0 {
            continue;
        }
        out.extend_from_slice(bytes.get(range).unwrap_or_default());
        if id != tok::DONEPROC {
            patch_status(&mut out, start, 0, done_status::COUNT);
        }
    }
    out
}

/// The stream with at most `max` rows in each result, and each `DONE` after a shortened
/// result counting what is left.
pub(crate) fn limit_rows(bytes: Vec<u8>, version: u32, max: u64) -> Vec<u8> {
    let Some(spans) = token_spans(&bytes, version) else {
        return bytes;
    };
    let mut out = Vec::with_capacity(bytes.len());
    let (mut rows, mut cut) = (0u64, false);
    for (range, token) in spans {
        let start = out.len();
        let done = matches!(token, Token::Done { .. });
        match token {
            Token::ColMetadata { .. } => (rows, cut) = (0, false),
            Token::Row { .. } if rows >= max => {
                cut = true;
                continue;
            }
            Token::Row { .. } => rows = rows.saturating_add(1),
            _ => {}
        }
        out.extend_from_slice(bytes.get(range).unwrap_or_default());
        if done && cut {
            // The row count follows the token, its status and its command.
            let width = if is_wide(version) { 8 } else { 4 };
            let count = rows.to_le_bytes();
            if let (Some(field), Some(count)) = (
                out.get_mut(start.saturating_add(5)..start.saturating_add(5 + width)),
                count.get(..width),
            ) {
                field.copy_from_slice(count);
            }
            cut = false;
        }
    }
    out
}

/// Marks the last `DONE` or `DONEPROC` of the stream from `from` on as not being the end of
/// the response.
pub(crate) fn mark_more(out: &mut [u8], from: usize, version: u32) {
    let last = out
        .get(from..)
        .and_then(|segment| token_spans(segment, version))
        .and_then(|spans| {
            spans.into_iter().rev().find_map(|(range, t)| match t {
                Token::Done { token, .. } if token != tok::DONEINPROC => Some(range.start),
                _ => None,
            })
        });
    if let Some(at) = last {
        patch_status(out, from.saturating_add(at), done_status::MORE, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::token::{TokenWriter, decode_stream};
    use crate::codec::types::{ColumnDef, RawValue, TypeInfo, code};

    const V74: u32 = 0x7400_0004;
    const V72: u32 = 0x7209_0002;
    const V71: u32 = 0x7100_0001;

    fn dones(bytes: &[u8], version: u32) -> Vec<(u8, u16, u64)> {
        decode_stream(bytes, version, 100)
            .tokens
            .into_iter()
            .filter_map(|t| match t {
                Token::Done {
                    token,
                    status,
                    rowcount,
                    ..
                } => Some((token, status, rowcount)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn procedure_framing_counts_and_more() {
        for version in [V71, V74] {
            let mut w = TokenWriter::new(version);
            w.done(tok::DONE, done_status::MORE, 2, 0);
            w.done(tok::DONE, done_status::COUNT, 193, 1);
            let batch = w.into_bytes();
            assert!(is_batch_answer(&batch, version));
            let (p, ran) = into_procedure(&batch, version, &[]);
            assert!(ran);
            assert_eq!(
                dones(&p, version),
                [(tok::DONEINPROC, 1, 0), (tok::DONEINPROC, 0x11, 1)]
            );
            // The first counted nothing, the second keeps its number without the flag.
            let quiet = without_counts(p, version);
            assert_eq!(dones(&quiet, version), [(tok::DONEINPROC, 1, 1)]);
            let mut out = vec![0xEE];
            let mut w = TokenWriter::new(version);
            w.done(tok::DONEPROC, 0, 224, 0);
            out.extend(w.into_bytes());
            mark_more(&mut out, 1, version);
            assert_eq!(dones(&out[1..], version), [(tok::DONEPROC, 1, 0)]);
        }
    }

    #[test]
    fn rows_are_limited_per_result() {
        for version in [V71, V74] {
            let mut w = TokenWriter::new(version);
            for _ in 0..2 {
                let columns = [ColumnDef {
                    user_type: 0,
                    flags: 0,
                    type_info: TypeInfo::Fixed { ty: code::INT4 },
                    name: "n".into(),
                    table_name: None,
                }];
                w.col_metadata(&columns).unwrap();
                for value in 0i32..3 {
                    w.row(&columns, &[RawValue::new(value.to_le_bytes().to_vec())])
                        .unwrap();
                }
                w.done(tok::DONE, done_status::MORE | done_status::COUNT, 193, 3);
            }
            let all = w.into_bytes();
            let cut = limit_rows(all.clone(), version, 2);
            assert_eq!(
                dones(&cut, version),
                [(tok::DONE, 0x11, 2), (tok::DONE, 0x11, 2)]
            );
            let rows = |bytes: &[u8]| {
                decode_stream(bytes, version, 100)
                    .tokens
                    .iter()
                    .filter(|t| matches!(t, Token::Row { .. }))
                    .count()
            };
            assert_eq!((rows(&all), rows(&cut)), (6, 4));
            assert_eq!(limit_rows(all.clone(), version, 3), all);
        }
    }

    #[test]
    fn null_bitmap_rows_reach_only_the_versions_that_know_them() {
        let column = |type_info| ColumnDef {
            user_type: 0,
            flags: 1,
            type_info,
            name: "c".into(),
            table_name: None,
        };
        let text = |ty, len| TypeInfo::ShortLen {
            ty,
            len,
            collation: Some([9, 4, 0xD0, 0, 0x34]),
        };
        let columns = [
            column(TypeInfo::ByteLen {
                ty: code::INTN,
                len: 4,
            }),
            column(text(code::NVARCHAR, 64)),
            column(text(code::NVARCHAR, u16::MAX)),
            column(TypeInfo::LongLen {
                ty: code::TEXT,
                len: 100,
                collation: Some([9, 4, 0xD0, 0, 0x34]),
            }),
        ];
        // A large value in two chunks: the conversion keeps the bytes as they are.
        let mut chunked = 4u64.to_le_bytes().to_vec();
        for chunk in [b"a\0", b"b\0"] {
            chunked.extend(2u32.to_le_bytes());
            chunked.extend_from_slice(chunk);
        }
        chunked.extend(0u32.to_le_bytes());
        let mut head = TokenWriter::new(V74);
        head.col_metadata(&columns).unwrap();
        let mut tail = TokenWriter::new(V74);
        tail.done(tok::DONE, done_status::COUNT, 193, 2);
        let (head, tail) = (head.into_bytes(), tail.into_bytes());

        // Columns 1 and 4 NULL in the first row, 2 and 3 in the second.
        let mut compressed = head.clone();
        compressed.extend([tok::NBCROW, 0b1001, 2, 0, b'x', 0]);
        compressed.extend(&chunked);
        compressed.extend([tok::NBCROW, 0b0110, 4, 7, 0, 0, 0, 0]);
        compressed.extend(&tail);

        let mut plain = head;
        plain.extend([tok::ROW, 0, 2, 0, b'x', 0]);
        plain.extend(&chunked);
        plain.push(0);
        plain.extend([tok::ROW, 4, 7, 0, 0, 0, 0xFF, 0xFF]);
        plain.extend([0xFF; 8]);
        plain.push(0);
        plain.extend(&tail);

        for version in [V72, 0x730A_0003] {
            assert_eq!(without_null_bitmaps(compressed.clone(), version), plain);
        }
        for version in [0x730B_0003, V74] {
            assert_eq!(
                without_null_bitmaps(compressed.clone(), version),
                compressed
            );
        }
        // Bytes that are no token stream are left alone.
        let cut = compressed[..compressed.len() - 20].to_vec();
        assert_eq!(without_null_bitmaps(cut.clone(), V72), cut);
    }

    #[test]
    fn bytes_that_do_not_decode_are_left_alone() {
        let junk = vec![0x42, 0x13, 0x37];
        assert!(!is_batch_answer(&junk, V74));
        assert_eq!(into_procedure(&junk, V74, &[]), (junk.clone(), false));
        assert_eq!(without_counts(junk.clone(), V74), junk);
        assert_eq!(limit_rows(junk.clone(), V74, 1), junk);
        let mut marked = junk.clone();
        mark_more(&mut marked, 0, V74);
        assert_eq!(marked, junk);
        assert!(first_metadata(&junk, V74).is_empty());
    }
}
