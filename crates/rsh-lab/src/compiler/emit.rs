//! Exemplar response + generators → `ResponseSpec`, blobs and the provenance wire map.

use std::collections::HashMap;
use std::ops::Range;

use rsh_profile::spec::{
    BodySpec, ChunkedSpec, ConnectionSpec, FramingSpec, HeaderSpec, LineEndingSpec, ResponseSpec,
    SpliceSpec,
};
use rsh_profile::{ByteLit, TemplateSource, escape_template};

use crate::compiler::ir::{MsgIr, PartIr, SegIr};
use crate::compiler::provenance::SpanKind;
use crate::segment::{Framing, Protocol};
use crate::util::sha256_hex;

/// Template expression of a field (`None`: a chunk size produced by the framing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldExpr {
    pub expr: Option<String>,
    /// Class description, for provenance.
    pub class: String,
}

/// A span of the exemplar response, before offsets are assigned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    pub rx: Range<usize>,
    pub kind: SpanKind,
}

/// A blob and where its bytes come from: (offset in blob, rx range).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobOut {
    pub sha256: String,
    pub bytes: Vec<u8>,
    pub spans: Vec<(usize, Range<usize>)>,
}

/// The result of emitting one response.
#[derive(Clone, Debug, PartialEq)]
pub struct Emitted {
    pub response: ResponseSpec,
    pub blobs: Vec<BlobOut>,
    pub wire: Vec<Span>,
}

#[derive(Clone, Debug)]
enum Piece {
    Lit(Range<usize>),
    Expr(String),
}

/// Builds a template from pieces: one text template when the literals are UTF-8, otherwise
/// concatenated parts with literal byte runs.
fn template(pieces: &[Piece], rx: &[u8]) -> TemplateSource {
    let bytes = |r: &Range<usize>| rx.get(r.clone()).unwrap_or(&[]);
    let all_text = pieces.iter().all(|p| match p {
        Piece::Lit(r) => std::str::from_utf8(bytes(r)).is_ok(),
        Piece::Expr(_) => true,
    });
    if all_text {
        let mut s = String::new();
        for p in pieces {
            match p {
                Piece::Lit(r) => {
                    s.push_str(&String::from_utf8_lossy(&escape_template(bytes(r))));
                }
                Piece::Expr(e) => {
                    s.push_str("${");
                    s.push_str(e);
                    s.push('}');
                }
            }
        }
        return TemplateSource::Text(s);
    }
    let mut parts = Vec::new();
    for p in pieces {
        match p {
            Piece::Lit(r) => match std::str::from_utf8(bytes(r)) {
                Ok(t) => parts.push(TemplateSource::Text(
                    String::from_utf8_lossy(&escape_template(t.as_bytes())).into_owned(),
                )),
                Err(_) => parts.push(TemplateSource::Bytes(bytes(r).to_vec())),
            },
            Piece::Expr(e) => parts.push(TemplateSource::Text(format!("${{{e}}}"))),
        }
    }
    TemplateSource::Parts(parts)
}

struct Ctx<'a> {
    rx: &'a [u8],
    exprs: &'a HashMap<String, FieldExpr>,
    wire: Vec<Span>,
}

impl Ctx<'_> {
    fn field(&self, id: &str) -> Result<&FieldExpr, String> {
        self.exprs
            .get(id)
            .ok_or_else(|| format!("field {id} has no generator"))
    }

    /// Pieces of a part list, recording wire spans (`at` names the place of literals).
    fn pieces(
        &mut self,
        parts: &[PartIr],
        at: &str,
        allow_length: bool,
    ) -> Result<Vec<Piece>, String> {
        let mut out = Vec::new();
        for p in parts {
            match &p.field {
                None => {
                    if p.range.is_empty() {
                        continue;
                    }
                    out.push(Piece::Lit(p.range.clone()));
                    self.wire.push(Span {
                        rx: p.range.clone(),
                        kind: SpanKind::Literal { at: at.to_owned() },
                    });
                }
                Some(id) => {
                    let fe = self.field(id)?.clone();
                    let Some(expr) = fe.expr else {
                        return Err(format!("field {id}: a chunk size outside chunk framing"));
                    };
                    if !allow_length && expr == "body.length" {
                        return Err(format!(
                            "field {id}: a computed body length in a part the runtime cannot compute it for"
                        ));
                    }
                    self.wire.push(Span {
                        rx: p.range.clone(),
                        kind: SpanKind::Field {
                            field: id.clone(),
                            class: fe.class.clone(),
                            expr: expr.clone(),
                        },
                    });
                    out.push(Piece::Expr(expr));
                }
            }
        }
        Ok(out)
    }
}

/// Line ending of a head segment (bytes at the end of its last literal part).
fn eol_of(seg: &SegIr, rx: &[u8]) -> Option<&'static [u8]> {
    let last = seg.parts.last()?;
    if last.field.is_some() {
        return None;
    }
    let b = rx.get(last.range.clone())?;
    if b.ends_with(b"\r\n") {
        Some(b"\r\n")
    } else if b.ends_with(b"\n") {
        Some(b"\n")
    } else {
        None
    }
}

/// Parts of a head segment without its line ending, plus the line-ending range.
fn strip_eol(seg: &SegIr, eol: usize) -> (Vec<PartIr>, Range<usize>) {
    let mut parts = seg.parts.clone();
    let mut eol_range = 0..0;
    if let Some(last) = parts.last_mut() {
        let end = last.range.end;
        let start = end.saturating_sub(eol).max(last.range.start);
        eol_range = start..end;
        last.range.end = start;
        if last.range.is_empty() {
            parts.pop();
        }
    }
    (parts, eol_range)
}

fn body_spec(
    pieces: &[Piece],
    rx: &[u8],
    inline_max: usize,
    wire_from: usize,
    wire: &mut [Span],
    blobs: &mut Vec<BlobOut>,
) -> Option<BodySpec> {
    if pieces.is_empty() {
        return None;
    }
    let lit_len: usize = pieces
        .iter()
        .map(|p| match p {
            Piece::Lit(r) => r.len(),
            Piece::Expr(_) => 0,
        })
        .sum();
    let has_expr = pieces.iter().any(|p| matches!(p, Piece::Expr(_)));
    let all_text = pieces.iter().all(|p| match p {
        Piece::Lit(r) => std::str::from_utf8(rx.get(r.clone()).unwrap_or(&[])).is_ok(),
        Piece::Expr(_) => true,
    });
    let mark = |wire: &mut [Span], at: &str| {
        for s in wire.iter_mut().skip(wire_from) {
            if let SpanKind::Literal { at: a } = &mut s.kind
                && (a == "body" || a == "raw")
            {
                *a = format!("{a}: {at}");
            }
        }
    };
    if lit_len <= inline_max && all_text {
        if has_expr {
            mark(wire, "body text");
            return Some(BodySpec {
                text: Some(template(pieces, rx)),
                ..BodySpec::default()
            });
        }
        let mut bytes = Vec::new();
        for p in pieces {
            if let Piece::Lit(r) = p {
                bytes.extend_from_slice(rx.get(r.clone()).unwrap_or(&[]));
            }
        }
        mark(wire, "body literal");
        return Some(BodySpec {
            literal: Some(ByteLit(bytes)),
            ..BodySpec::default()
        });
    }
    let mut bytes = Vec::new();
    let mut spans = Vec::new();
    let mut splices = Vec::new();
    for p in pieces {
        match p {
            Piece::Lit(r) => {
                spans.push((bytes.len(), r.clone()));
                bytes.extend_from_slice(rx.get(r.clone()).unwrap_or(&[]));
            }
            Piece::Expr(e) => splices.push(SpliceSpec {
                at: bytes.len(),
                len: 0,
                value: TemplateSource::Text(format!("${{{e}}}")),
            }),
        }
    }
    let sha = sha256_hex(&bytes);
    mark(wire, &format!("blob {sha}"));
    blobs.push(BlobOut {
        sha256: sha.clone(),
        bytes,
        spans,
    });
    Some(BodySpec {
        blob: Some(sha),
        splices,
        ..BodySpec::default()
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Region {
    SizeLine,
    Data,
    DataEnd,
    LastChunk,
    Trailer(usize),
    Final,
}

struct Chunks {
    regions: Vec<(Range<usize>, Region)>,
    sizes: Vec<usize>,
    upper: bool,
    width: usize,
    /// Trailer lines (without CRLF), absolute rx ranges.
    trailers: Vec<Range<usize>>,
}

/// Parses the chunk framing of a body (absolute rx range `body`).
fn chunks(rx: &[u8], body: Range<usize>) -> Result<Chunks, String> {
    let mut regions = Vec::new();
    let mut sizes = Vec::new();
    let mut trailers = Vec::new();
    let mut case: Option<bool> = None;
    let mut widths: Vec<usize> = Vec::new();
    let mut p = body.start;
    let line = |p: usize| -> Result<Range<usize>, String> {
        let rest = rx.get(p..body.end).unwrap_or(&[]);
        let nl = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "chunk framing line without CRLF".to_owned())?;
        Ok(p..p + nl + 2)
    };
    loop {
        if regions.len() > 100_000 {
            return Err("too many chunks".into());
        }
        let l = line(p)?;
        let content = rx.get(l.start..l.end - 2).unwrap_or(&[]);
        if content.is_empty() || !content.iter().all(u8::is_ascii_hexdigit) {
            return Err(format!(
                "chunk-size line {:?} has an extension or is not hexadecimal; chunk extensions have no runtime form",
                String::from_utf8_lossy(content)
            ));
        }
        for &b in content {
            if b.is_ascii_alphabetic() {
                let up = b.is_ascii_uppercase();
                if case.is_some_and(|c| c != up) {
                    return Err("chunk sizes mix upper- and lower-case hex digits".into());
                }
                case = Some(up);
            }
        }
        widths.push(content.len());
        let size = usize::from_str_radix(std::str::from_utf8(content).unwrap_or("x"), 16)
            .map_err(|_| "chunk size out of range".to_owned())?;
        regions.push((l.clone(), Region::SizeLine));
        p = l.end;
        if size == 0 {
            if let Some(last) = regions.last_mut() {
                last.1 = Region::LastChunk;
            }
            loop {
                let t = line(p)?;
                if t.len() == 2 {
                    regions.push((t.clone(), Region::Final));
                    p = t.end;
                    break;
                }
                trailers.push(t.start..t.end - 2);
                regions.push((t.clone(), Region::Trailer(trailers.len() - 1)));
                p = t.end;
            }
            break;
        }
        let d_end = p
            .checked_add(size)
            .filter(|&e| e <= body.end)
            .ok_or_else(|| "chunk data beyond the body".to_owned())?;
        regions.push((p..d_end, Region::Data));
        sizes.push(size);
        p = d_end;
        if rx.get(p..p + 2) != Some(b"\r\n") {
            return Err("chunk data not followed by CRLF".into());
        }
        regions.push((p..p + 2, Region::DataEnd));
        p += 2;
    }
    if p != body.end {
        return Err("bytes after the last chunk".into());
    }
    // Width: zero-padded sizes have a common width; unpadded sizes have none.
    let padded: Vec<bool> = widths
        .iter()
        .zip(
            regions
                .iter()
                .filter(|r| matches!(r.1, Region::SizeLine | Region::LastChunk)),
        )
        .map(|(w, (r, _))| *w > 1 && rx.get(r.start) == Some(&b'0'))
        .collect();
    let width = if padded.iter().any(|&x| x) {
        let w = widths.first().copied().unwrap_or(0);
        if widths.iter().any(|&x| x != w) {
            return Err("zero-padded chunk sizes of different widths".into());
        }
        w
    } else {
        0
    };
    Ok(Chunks {
        regions,
        sizes,
        upper: case.unwrap_or(false),
        width,
        trailers,
    })
}

fn chunked_body(ctx: &mut Ctx<'_>, msg: &MsgIr) -> Result<(Vec<Piece>, ChunkedSpec), String> {
    let body = match (msg.body.first(), msg.body.last()) {
        (Some(a), Some(b)) => a.range.start..b.range.end,
        _ => return Err("chunked message without body bytes".into()),
    };
    let ch = chunks(ctx.rx, body)?;
    let mut pieces = Vec::new();
    // The first chunks that hold a generated value, and a value of the request.
    let mut holds: Option<usize> = None;
    let mut echoes: Option<usize> = None;
    for p in &msg.body {
        match &p.field {
            Some(id) => {
                let (_, region) = ch
                    .regions
                    .iter()
                    .find(|(r, _)| r.start <= p.range.start && p.range.end <= r.end)
                    .ok_or_else(|| format!("field {id} spans chunk framing"))?;
                let fe = ctx.field(id)?.clone();
                match (region, fe.expr) {
                    (Region::Data, Some(e)) if e != "body.length" => {
                        let chunk = ch
                            .regions
                            .iter()
                            .filter(|(r, k)| matches!(k, Region::Data) && r.end <= p.range.start)
                            .count();
                        holds.get_or_insert(chunk);
                        if e.starts_with("req.") {
                            echoes.get_or_insert(chunk);
                        }
                        ctx.wire.push(Span {
                            rx: p.range.clone(),
                            kind: SpanKind::Field {
                                field: id.clone(),
                                class: fe.class.clone(),
                                expr: e.clone(),
                            },
                        });
                        pieces.push(Piece::Expr(e));
                    }
                    (Region::SizeLine, None) => ctx.wire.push(Span {
                        rx: p.range.clone(),
                        kind: SpanKind::Computed {
                            what: "chunk size".into(),
                        },
                    }),
                    (r, _) => {
                        return Err(format!(
                            "field {id} in chunk region {r:?}: only data fields and chunk sizes have a runtime form"
                        ));
                    }
                }
            }
            None => {
                for (r, region) in &ch.regions {
                    let a = r.start.max(p.range.start);
                    let b = r.end.min(p.range.end);
                    if a >= b {
                        continue;
                    }
                    match region {
                        Region::Data => {
                            pieces.push(Piece::Lit(a..b));
                            ctx.wire.push(Span {
                                rx: a..b,
                                kind: SpanKind::Literal { at: "body".into() },
                            });
                        }
                        Region::Trailer(i) => {
                            let line_end = ch.trailers.get(*i).map_or(b, |t| t.end);
                            let lit_end = b.min(line_end);
                            if a < lit_end {
                                ctx.wire.push(Span {
                                    rx: a..lit_end,
                                    kind: SpanKind::Literal {
                                        at: format!("trailer {i}"),
                                    },
                                });
                            }
                            if lit_end < b {
                                ctx.wire.push(Span {
                                    rx: lit_end.max(a)..b,
                                    kind: SpanKind::Computed {
                                        what: "trailer line ending".into(),
                                    },
                                });
                            }
                        }
                        other => ctx.wire.push(Span {
                            rx: a..b,
                            kind: SpanKind::Computed {
                                what: format!("chunk framing ({other:?})"),
                            },
                        }),
                    }
                }
            }
        }
    }
    // One chunk takes what changes in length: the first that holds a value of the request,
    // else the first that holds a generated value, else the last. The others keep their
    // captured sizes, counted from the start before it and from the end after it. Which chunk
    // it is does not depend on the lengths one capture saw, so two captures of one page give
    // one rule. A second chunk whose values change in length keeps its captured size.
    let free = echoes.or(holds).unwrap_or(ch.sizes.len().saturating_sub(1));
    let spec = ChunkedSpec {
        sizes: ch.sizes.iter().take(free).copied().collect(),
        rest: 0,
        tail: ch
            .sizes
            .iter()
            .skip(free.saturating_add(1))
            .copied()
            .collect(),
        upper: ch.upper,
        width: u8::try_from(ch.width).map_err(|_| "chunk-size width above 255".to_owned())?,
        trailers: ch
            .trailers
            .iter()
            .map(|t| HeaderSpec::Raw(template(&[Piece::Lit(t.clone())], ctx.rx)))
            .collect(),
    };
    Ok((pieces, spec))
}

/// For an all-literal `Content-Length` line whose value is `body_len`: the ranges of the name
/// part (up to the digits), the digits, and the rest.
pub(crate) fn content_length_split(
    parts: &[PartIr],
    rx: &[u8],
    body_len: usize,
) -> Option<(Range<usize>, Range<usize>, Range<usize>)> {
    if parts.iter().any(|p| p.field.is_some()) {
        return None;
    }
    let start = parts.first()?.range.start;
    let end = parts.last()?.range.end;
    let line = rx.get(start..end)?;
    let colon = line.iter().position(|&b| b == b':')?;
    if !line.get(..colon)?.eq_ignore_ascii_case(b"content-length") {
        return None;
    }
    let ds = colon
        + 1
        + line
            .get(colon + 1..)?
            .iter()
            .position(|b| !matches!(b, b' ' | b'\t'))?;
    let dl = line
        .get(ds..)?
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if dl == 0 || dl > 19 {
        return None;
    }
    let v: usize = std::str::from_utf8(line.get(ds..ds + dl)?)
        .ok()?
        .parse()
        .ok()?;
    if v != body_len
        || line
            .get(ds + dl..)?
            .iter()
            .any(|b| !matches!(b, b' ' | b'\t'))
    {
        return None;
    }
    Some((
        start..start + ds,
        start + ds..start + ds + dl,
        start + ds + dl..end,
    ))
}

/// Emits the response for one exemplar message (or a silent response when `msg` is `None`).
pub fn emit(
    msg: Option<&MsgIr>,
    rx: &[u8],
    exprs: &HashMap<String, FieldExpr>,
    inline_max: usize,
    fate: ConnectionSpec,
) -> Result<Emitted, String> {
    let empty = ResponseSpec {
        status: None,
        headers: Vec::new(),
        body: None,
        framing: FramingSpec::ContentLength,
        connection: fate.clone(),
        line_ending: LineEndingSpec::Crlf,
        send_body: true,
        raw: None,
        handler: None,
        silent: false,
    };
    let Some(msg) = msg else {
        return Ok(Emitted {
            response: ResponseSpec {
                silent: true,
                ..empty
            },
            blobs: Vec::new(),
            wire: Vec::new(),
        });
    };
    let mut ctx = Ctx {
        rx,
        exprs,
        wire: Vec::new(),
    };
    let mut blobs = Vec::new();
    // Structured HTTP when the head has one line ending and the framing has a runtime form.
    let eols: Vec<Option<&[u8]>> = msg
        .status
        .iter()
        .chain(&msg.headers)
        .chain(&msg.eoh)
        .map(|s| eol_of(s, rx))
        .collect();
    let eol = eols.first().copied().flatten();
    let eoh_ok = msg.eoh.as_ref().is_some_and(|s| {
        let r =
            s.parts.first().map_or(0, |p| p.range.start)..s.parts.last().map_or(0, |p| p.range.end);
        rx.get(r).is_some_and(|b| Some(b) == eol)
    });
    // A complete head whose framing announces a body that never comes (no body byte at all):
    // the answer to HEAD. The runtime sends it with `send_body: false`.
    let head_only = msg.framing == Framing::Incomplete
        && msg.eoh.is_some()
        && msg.body.iter().all(|p| p.range.is_empty());
    let structured = msg.protocol == Protocol::Http
        && msg.status.is_some()
        && eol.is_some()
        && eols.iter().all(|e| *e == eol)
        && eoh_ok
        && (head_only
            || matches!(
                msg.framing,
                Framing::ContentLength
                    | Framing::CloseDelimited
                    | Framing::NoBody
                    | Framing::Chunked
            ));
    if !structured {
        if msg.framing == Framing::Incomplete {
            return Err("the response ends before its framing says it should (truncated or HEAD-style answer); no runtime form".into());
        }
        let mut all = Vec::new();
        for s in msg.status.iter().chain(&msg.headers).chain(&msg.eoh) {
            all.extend(s.parts.iter().cloned());
        }
        all.extend(msg.body.iter().cloned());
        let pieces = ctx.pieces(&all, "raw", false)?;
        let mut wire = ctx.wire;
        let raw = body_spec(&pieces, rx, inline_max, 0, &mut wire, &mut blobs);
        return Ok(Emitted {
            response: ResponseSpec {
                raw: Some(raw.unwrap_or(BodySpec {
                    literal: Some(ByteLit(Vec::new())),
                    ..BodySpec::default()
                })),
                ..empty
            },
            blobs,
            wire,
        });
    }
    let eol = eol.unwrap_or(b"\r\n");
    let line_ending = if eol == b"\r\n" {
        LineEndingSpec::Crlf
    } else {
        LineEndingSpec::Lf
    };
    let mut status = None;
    if let Some(s) = &msg.status {
        let (parts, er) = strip_eol(s, eol.len());
        let pieces = ctx.pieces(&parts, "status line", false)?;
        status = Some(template(&pieces, rx));
        ctx.wire.push(Span {
            rx: er,
            kind: SpanKind::Computed {
                what: "line ending".into(),
            },
        });
    }
    // A literal Content-Length equal to the body length, over a body with generated fields,
    // is computed at runtime: the fields may render to another length.
    let body_len = match (msg.body.first(), msg.body.last()) {
        (Some(a), Some(b)) => b.range.end.saturating_sub(a.range.start),
        _ => 0,
    };
    let compute_length =
        msg.framing == Framing::ContentLength && msg.body.iter().any(|p| p.field.is_some());
    let mut headers = Vec::new();
    for (i, h) in msg.headers.iter().enumerate() {
        let (parts, er) = strip_eol(h, eol.len());
        let at = format!("header {i}");
        let pieces = match compute_length
            .then(|| content_length_split(&parts, rx, body_len))
            .flatten()
        {
            Some((name, digits, rest)) => {
                let mut v = vec![Piece::Lit(name.clone()), Piece::Expr("body.length".into())];
                ctx.wire.push(Span {
                    rx: name,
                    kind: SpanKind::Literal { at: at.clone() },
                });
                ctx.wire.push(Span {
                    rx: digits,
                    kind: SpanKind::Computed {
                        what: "body length".into(),
                    },
                });
                if !rest.is_empty() {
                    v.push(Piece::Lit(rest.clone()));
                    ctx.wire.push(Span {
                        rx: rest,
                        kind: SpanKind::Literal { at: at.clone() },
                    });
                }
                v
            }
            None => ctx.pieces(&parts, &at, true)?,
        };
        headers.push(HeaderSpec::Raw(template(&pieces, rx)));
        ctx.wire.push(Span {
            rx: er,
            kind: SpanKind::Computed {
                what: "line ending".into(),
            },
        });
    }
    if let Some(e) = &msg.eoh {
        let r =
            e.parts.first().map_or(0, |p| p.range.start)..e.parts.last().map_or(0, |p| p.range.end);
        ctx.wire.push(Span {
            rx: r,
            kind: SpanKind::Computed {
                what: "end of head".into(),
            },
        });
    }
    let (framing, pieces) = match msg.framing {
        _ if head_only => (FramingSpec::ContentLength, Vec::new()),
        Framing::Chunked => {
            let (pieces, spec) = chunked_body(&mut ctx, msg)?;
            (FramingSpec::Chunked(spec), pieces)
        }
        Framing::NoBody => {
            if msg.body.iter().any(|p| !p.range.is_empty()) {
                return Err("bytes after a message that has no body".into());
            }
            (FramingSpec::None, Vec::new())
        }
        Framing::CloseDelimited => (
            FramingSpec::CloseDelimited,
            ctx.pieces(&msg.body, "body", false)?,
        ),
        _ => (
            FramingSpec::ContentLength,
            ctx.pieces(&msg.body, "body", false)?,
        ),
    };
    let wire_from = ctx
        .wire
        .iter()
        .position(|s| matches!(&s.kind, SpanKind::Literal { at } if at == "body"))
        .unwrap_or(ctx.wire.len());
    let mut wire = ctx.wire;
    let body = body_spec(&pieces, rx, inline_max, wire_from, &mut wire, &mut blobs);
    Ok(Emitted {
        response: ResponseSpec {
            status,
            headers,
            body,
            framing,
            line_ending,
            send_body: !head_only,
            ..empty
        },
        blobs,
        wire,
    })
}
