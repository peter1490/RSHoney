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
