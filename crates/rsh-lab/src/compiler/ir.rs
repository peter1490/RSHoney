//! Instantiation of the analysis templates on one reference run (the exemplar).
//!
//! The result locates every literal byte and every field value of a response in the run's rx
//! stream, which is what the emitter turns into a route and what provenance points at.

use std::ops::Range;

use crate::analysis::model::{Analysis, MessageModel, ResponseModel, SegmentModel, TPart};
use crate::capture::view::RunView;
use crate::segment::{Framing, Protocol, SegmentOptions, segment};
use crate::template::{MPart, match_parts};

/// A literal run of bytes or a field value, located in the exemplar's rx stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartIr {
    /// Absolute range in `RunView::rx`.
    pub range: Range<usize>,
    /// Field id, or `None` for literal bytes.
    pub field: Option<String>,
}

/// One head segment (status line, header line, end of head).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegIr {
    pub key: String,
    pub parts: Vec<PartIr>,
}

/// One response message of the exemplar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsgIr {
    /// `recv` step and message index within it.
    pub step: usize,
    pub msg: usize,
    pub protocol: Protocol,
    pub framing: Framing,
    pub status: Option<SegIr>,
    /// Header lines in wire order.
    pub headers: Vec<SegIr>,
    pub eoh: Option<SegIr>,
    pub body: Vec<PartIr>,
    /// The whole message in the rx stream.
    pub range: Range<usize>,
}

impl MsgIr {
    /// Every part in wire order.
    pub fn parts(&self) -> Vec<&PartIr> {
        let mut out = Vec::new();
        for s in self.status.iter().chain(&self.headers).chain(&self.eoh) {
            out.extend(s.parts.iter());
        }
        out.extend(self.body.iter());
        out
    }

    /// Field ids in wire order.
    pub fn field_ids(&self) -> Vec<&str> {
        self.parts()
            .into_iter()
            .filter_map(|p| p.field.as_deref())
            .collect()
    }
}

/// Extends fields over the fixed bytes around them: for each `(field, before, after)` the
/// literal before the field gives up `before` and the one after it `after`, so that the field
/// covers the whole of the client's value that the response holds. An error when the bytes are
/// not there as said, or not in one literal.
pub(crate) fn widen(
    msg: &MsgIr,
    rx: &[u8],
    fields: &[(String, Vec<u8>, Vec<u8>)],
) -> Result<MsgIr, String> {
    let mut out = msg.clone();
    for (id, before, after) in fields {
        let mut found = false;
        let lists = out
            .status
            .iter_mut()
            .chain(&mut out.headers)
            .chain(&mut out.eoh)
            .map(|s| &mut s.parts)
            .chain(std::iter::once(&mut out.body));
        for parts in lists {
            let mut i = 0usize;
            while i < parts.len() {
                if parts.get(i).is_some_and(|p| p.field.as_ref() == Some(id)) {
                    stretch(parts, i, rx, before, after)
                        .ok_or_else(|| format!("field {id}: the response does not hold the rest of the client's value around it"))?;
                    found = true;
                }
                i = i.saturating_add(1);
            }
        }
        if !found {
            return Err(format!("field {id} is not in the response"));
        }
    }
    Ok(out)
}

/// Makes a field of each place in `at` (ranges of `rx`, each inside one literal).
/// Replaces what covers `range` of `rx` by one field `id`: constant pieces are cut at its
/// edges, and a field wholly inside it gives way to the new one. A field that starts before the
/// range is cut only when what it loses is a URL scheme (`http://`), which is constant text.
/// `None` when the range is not covered by one line or the body, or cuts a field otherwise.
pub(crate) fn cover(msg: &MsgIr, rx: &[u8], range: &Range<usize>, id: &str) -> Option<MsgIr> {
    let mut out = msg.clone();
    let lists = out
        .status
        .iter_mut()
        .chain(&mut out.headers)
        .chain(&mut out.eoh)
        .map(|s| &mut s.parts)
        .chain(std::iter::once(&mut out.body));
    for parts in lists {
        let overlapping: Vec<usize> = parts
            .iter()
            .enumerate()
            .filter(|(_, p)| p.range.start < range.end && range.start < p.range.end)
            .map(|(i, _)| i)
            .collect();
        let (Some(&first), Some(&last)) = (overlapping.first(), overlapping.last()) else {
            continue;
        };
        let (start, end) = (parts.get(first)?.range.start, parts.get(last)?.range.end);
        if start > range.start || end < range.end {
            return None;
        }
        let scheme =
            |from: usize| matches!(rx.get(from..range.start), Some(b"http://" | b"https://"));
        let cuts_a_field = parts.get(first..=last)?.iter().any(|p| {
            p.field.is_some()
                && (p.range.end > range.end
                    || (p.range.start < range.start && !scheme(p.range.start)))
        });
        if cuts_a_field {
            return None;
        }
        let pieces = [
            (start..range.start, None),
            (range.clone(), Some(id.to_owned())),
            (range.end..end, None),
        ];
        parts.splice(
            first..=last,
            pieces
                .into_iter()
                .filter(|(r, _)| !r.is_empty())
                .map(|(range, field)| PartIr { range, field }),
        );
        return Some(out);
    }
    None
}

pub(crate) fn split_fields(msg: &MsgIr, at: &[(Range<usize>, String)]) -> Result<MsgIr, String> {
    let mut out = msg.clone();
    for (range, id) in at {
        let mut done = false;
        let lists = out
            .status
            .iter_mut()
            .chain(&mut out.headers)
            .chain(&mut out.eoh)
            .map(|s| &mut s.parts)
            .chain(std::iter::once(&mut out.body));
        for parts in lists {
            let found = parts.iter().position(|p| {
                p.field.is_none() && p.range.start <= range.start && range.end <= p.range.end
            });
            let Some(i) = found else {
                continue;
            };
            let Some(whole) = parts.get(i).map(|p| p.range.clone()) else {
                continue;
            };
            let pieces = [
                (whole.start..range.start, None),
                (range.clone(), Some(id.clone())),
                (range.end..whole.end, None),
            ];
            parts.splice(
                i..=i,
                pieces
                    .into_iter()
                    .filter(|(r, _)| !r.is_empty())
                    .map(|(range, field)| PartIr { range, field }),
            );
            done = true;
            break;
        }
        if !done {
            return Err(format!(
                "{id}: the place of the echo is not inside one piece of the response"
            ));
        }
    }
    Ok(out)
}

/// Gives the field at `parts[i]` the `before` bytes of the literal before it and the `after`
/// bytes of the literal after it.
fn stretch(parts: &mut [PartIr], i: usize, rx: &[u8], before: &[u8], after: &[u8]) -> Option<()> {
    let field = parts.get(i)?.range.clone();
    let start = field.start.checked_sub(before.len())?;
    let end = field.end.checked_add(after.len())?;
    if rx.get(start..field.start)? != before || rx.get(field.end..end)? != after {
        return None;
    }
    if !before.is_empty() {
        let prev = parts.get_mut(i.checked_sub(1)?)?;
        if prev.field.is_some() || prev.range.end != field.start || prev.range.start > start {
            return None;
        }
        prev.range.end = start;
    }
    if !after.is_empty() {
        let next = parts.get_mut(i.checked_add(1)?)?;
        if next.field.is_some() || next.range.start != field.end || next.range.end < end {
            return None;
        }
        next.range.start = end;
    }
    parts.get_mut(i)?.range = start..end;
    Some(())
}

fn match_template(
    an: &Analysis,
    template: &[TPart],
    value: &[u8],
    base: usize,
    what: &str,
) -> Result<Vec<PartIr>, String> {
    let mut mparts = Vec::with_capacity(template.len());
    for p in template {
        match p {
            TPart::Lit(b) => mparts.push(MPart::Lit(b.as_bytes())),
            TPart::Field(id) => {
                let f = an
                    .field(id)
                    .ok_or_else(|| format!("{what}: template names unknown field {id}"))?;
                mparts.push(MPart::Slot {
                    min: f.len_min,
                    max: f.len_max,
                });
            }
        }
    }
    let spans = match_parts(&mparts, value).map_err(|e| {
        format!(
            "{what}: the exemplar does not match its template (part {}, byte {})",
            e.part, e.at
        )
    })?;
    let mut out = Vec::new();
    for (p, s) in template.iter().zip(spans) {
        let range = base.saturating_add(s.start)..base.saturating_add(s.end);
        match p {
            TPart::Lit(_) => {
                if !range.is_empty() {
                    out.push(PartIr { range, field: None });
                }
            }
            TPart::Field(id) => out.push(PartIr {
                range,
                field: Some(id.clone()),
            }),
        }
    }
    Ok(out)
}

fn seg_model<'m>(mm: &'m MessageModel, key: &str) -> Option<&'m SegmentModel> {
    mm.head.iter().find(|s| s.key == key)
}

fn check_present(s: &SegmentModel) -> Result<(), String> {
    if s.optional {
        Err(format!(
            "segment {} is absent in some reference runs; optional segments have no runtime form",
            s.key
        ))
    } else {
        Ok(())
    }
}

/// Instantiates a response model on `run`. Returns one [`MsgIr`] per message.
pub fn instantiate(
    an: &Analysis,
    model: &ResponseModel,
    run: &RunView,
) -> Result<Vec<MsgIr>, String> {
    let data = run.step_rx(model.step);
    let base = run.step_rx_range(model.step).start;
    if model.protocol == Protocol::Empty {
        return if data.is_empty() {
            Ok(Vec::new())
        } else {
            Err(format!(
                "step {}: the model is empty but the exemplar received {} bytes",
                model.step,
                data.len()
            ))
        };
    }
    let opts = SegmentOptions {
        window: model.window,
        datagrams: None,
        force_generic: model.protocol == Protocol::Generic,
        bodiless: crate::compiler::request::bodiless_in_step(run, model.step),
    };
    let seg = segment(data, &opts);
    if seg.messages.len() != model.messages.len() {
        return Err(format!(
            "step {}: the exemplar has {} messages, the model {}",
            model.step,
            seg.messages.len(),
            model.messages.len()
        ));
    }
    let slice = |r: &Range<usize>| data.get(r.clone()).unwrap_or(&[]);
    let mut out = Vec::new();
    for (i, (mm, em)) in model.messages.iter().zip(&seg.messages).enumerate() {
        let what = |k: &str| format!("step {} {k}", model.step);
        let mut start = usize::MAX;
        let mut end = 0usize;
        let mut note = |r: &Range<usize>| {
            start = start.min(r.start);
            end = end.max(r.end);
        };
        let status = match &em.status {
            Some(u) => {
                let key = format!("m{i}/status");
                let sm = seg_model(mm, &key).ok_or_else(|| format!("no model for {key}"))?;
                check_present(sm)?;
                note(&u.range);
                Some(SegIr {
                    key: key.clone(),
                    parts: match_template(
                        an,
                        &sm.template,
                        slice(&u.range),
                        base + u.range.start,
                        &what(&key),
                    )?,
                })
            }
            None => None,
        };
        let mut headers = Vec::new();
        let mut occ: std::collections::HashMap<Vec<u8>, usize> = Default::default();
        for (name, u) in &em.headers {
            let lname = name.to_ascii_lowercase();
            let c = occ.entry(lname.clone()).or_insert(0);
            let key = format!("m{i}/h/{}/{}", String::from_utf8_lossy(&lname), c);
            *c += 1;
            let sm = seg_model(mm, &key).ok_or_else(|| format!("no model for {key}"))?;
            // A header absent in some runs is part of an observed header sequence: the route
            // gets the exemplar's sequence.
            if mm.header_orders.is_empty() {
                check_present(sm)?;
            }
            note(&u.range);
            headers.push(SegIr {
                key: key.clone(),
                parts: match_template(
                    an,
                    &sm.template,
                    slice(&u.range),
                    base + u.range.start,
                    &what(&key),
                )?,
            });
        }
        let eoh = match &em.eoh {
            Some(u) => {
                let key = format!("m{i}/eoh");
                let sm = seg_model(mm, &key).ok_or_else(|| format!("no model for {key}"))?;
                check_present(sm)?;
                note(&u.range);
                Some(SegIr {
                    key: key.clone(),
                    parts: match_template(
                        an,
                        &sm.template,
                        slice(&u.range),
                        base + u.range.start,
                        &what(&key),
                    )?,
                })
            }
            None => None,
        };
        let body_start = em
            .body
            .first()
            .map(|u| u.range.start)
            .or_else(|| em.eoh.as_ref().map(|u| u.range.end))
            .unwrap_or(0);
        let body_end = em.body.last().map_or(body_start, |u| u.range.end);
        let body_range = body_start..body_end.max(body_start);
        note(&body_range);
        // The exemplar's body shape: the first observed shape its body matches (every row
        // when the body has one shape).
        let mut body = None;
        let mut first_err = None;
        for shape in mm.body_shapes() {
            let mut template = Vec::new();
            for s in &shape {
                if mm.body_variants.is_empty() {
                    check_present(s)?;
                }
                template.extend(s.template.iter().cloned());
            }
            match match_template(
                an,
                &template,
                slice(&body_range),
                base + body_range.start,
                &what(&format!("m{i}/body")),
            ) {
                Ok(b) => {
                    body = Some(b);
                    break;
                }
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        let body = match body {
            Some(b) => b,
            None => {
                return Err(
                    first_err.unwrap_or_else(|| format!("step {} m{i}/body: no shape", model.step))
                );
            }
        };
        if start == usize::MAX {
            start = body_range.start;
        }
        out.push(MsgIr {
            step: model.step,
            msg: i,
            protocol: model.protocol,
            framing: mm.framing,
            status,
            headers,
            eoh,
            body,
            range: base + start..base + end.max(start),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A message whose body is one field between two literals, over `rx`.
    fn msg(rx: &[u8], field: Range<usize>) -> MsgIr {
        let lit = |range| PartIr { range, field: None };
        MsgIr {
            step: 0,
            msg: 0,
            protocol: Protocol::Http,
            framing: Framing::CloseDelimited,
            status: None,
            headers: Vec::new(),
            eoh: None,
            body: vec![
                lit(0..field.start),
                PartIr {
                    range: field.clone(),
                    field: Some("f".into()),
                },
                lit(field.end..rx.len()),
            ],
            range: 0..rx.len(),
        }
    }

    fn ranges(m: &MsgIr) -> Vec<(Range<usize>, Option<&str>)> {
        m.body
            .iter()
            .filter(|p| !p.range.is_empty())
            .map(|p| (p.range.clone(), p.field.as_deref()))
            .collect()
    }

    #[test]
    fn a_place_takes_over_what_covers_it_unless_it_cuts_a_field() {
        let rx = b"http://name.example/docs/";
        let m = msg(rx, 7..19);
        // The whole field gives way.
        let covered = cover(&m, rx, &(7..19), "g").expect("covered");
        assert_eq!(
            ranges(&covered),
            vec![(0..7, None), (7..19, Some("g")), (19..rx.len(), None)]
        );
        // A range that contains the field and some literal around it, too.
        let wider = cover(&m, rx, &(4..21), "g").expect("covered");
        assert_eq!(
            ranges(&wider),
            vec![(0..4, None), (4..21, Some("g")), (21..rx.len(), None)]
        );
        // Part of a field, or bytes past the end, do not.
        assert!(cover(&m, rx, &(9..19), "g").is_none());
        assert!(cover(&m, rx, &(20..rx.len() + 1), "g").is_none());
        // A field that loses only its scheme is cut there.
        let url = msg(rx, 0..19);
        let cut = cover(&url, rx, &(7..19), "g").expect("covered");
        assert_eq!(
            ranges(&cut),
            vec![(0..7, None), (7..19, Some("g")), (19..rx.len(), None)]
        );
    }

    #[test]
    fn a_field_takes_the_rest_of_the_value_around_it() {
        let rx = b"no method rshlab.abc123 here";
        let m = msg(rx, 17..23);
        let wide = widen(&m, rx, &[("f".into(), b"rshlab.".to_vec(), Vec::new())]).unwrap();
        assert_eq!(
            ranges(&wide),
            vec![(0..10, None), (10..23, Some("f")), (23..28, None)]
        );
        // Bytes that are not there refuse.
        assert!(widen(&m, rx, &[("f".into(), b"other.".to_vec(), Vec::new())]).is_err());
        assert!(widen(&m, rx, &[("g".into(), Vec::new(), Vec::new())]).is_err());
    }

    #[test]
    fn a_literal_is_split_where_a_field_is_said_to_be() {
        let rx = b"user admin is unknown.";
        let m = msg(rx, 14..21);
        let split = split_fields(&m, &[(5..10, "echo".into())]).unwrap();
        assert_eq!(
            ranges(&split),
            vec![
                (0..5, None),
                (5..10, Some("echo")),
                (10..14, None),
                (14..21, Some("f")),
                (21..22, None),
            ]
        );
        // Not inside one literal.
        assert!(split_fields(&m, &[(12..16, "echo".into())]).is_err());
    }
}
