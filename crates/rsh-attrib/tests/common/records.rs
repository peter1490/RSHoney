// Turns the records of `capture/extract.py` into observations. Shared by the tool tests
// and `examples/tool_eval.rs`.

use rsh_attrib::{HttpHeader, HttpObservation, Observation};
use serde_json::Value;

/// One observation per record; `None` for record kinds that carry nothing to attribute.
pub fn observation(record: &Value) -> Option<Observation> {
    let text = |key: &str| record.get(key).and_then(Value::as_str);
    let mut obs = Observation {
        ts_ms: record.get("t_ms").and_then(Value::as_u64).unwrap_or(0),
        ..Observation::default()
    };
    match text("kind")? {
        "http" => {
            // The head is the request bytes read as latin-1: one char per byte.
            let head: Vec<u8> = text("head")?.chars().map(|c| c as u32 as u8).collect();
            let mut lines = head
                .split(|b| *b == b'\n')
                .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
            let request = lines.next()?;
            let first = request.iter().position(|b| *b == b' ')?;
            let last = request.iter().rposition(|b| *b == b' ')?;
            let mut http = HttpObservation {
                method: String::from_utf8_lossy(request.get(..first)?).into_owned(),
                target: request.get(first + 1..last).unwrap_or_default().to_vec(),
                version: Some(String::from_utf8_lossy(request.get(last + 1..)?).into_owned()),
                body_prefix: unhex(text("body").unwrap_or_default()),
                ..HttpObservation::default()
            };
            for line in lines.take_while(|l| !l.is_empty()) {
                let colon = line.iter().position(|b| *b == b':').unwrap_or(line.len());
                let name = String::from_utf8_lossy(line.get(..colon)?).into_owned();
                let value = line.get(colon + 1..).unwrap_or_default().trim_ascii();
                http.headers.push(HttpHeader::new(&name, value.to_vec()));
            }
            obs.protocol = "http".into();
            obs.http = Some(http);
        }
        "tls" => {
            obs.protocol = "tls".into();
            obs.fingerprints
                .insert("ja4".into(), text("ja4")?.to_owned());
        }
        "ssh" => {
            obs.protocol = "ssh".into();
            obs.banners = vec![text("ident")?.to_owned()];
            if let Some(h) = text("hassh") {
                obs.fingerprints.insert("hassh".into(), h.to_owned());
            }
        }
        "line" => {
            obs.protocol = "ftp".into();
            obs.commands = record
                .get("lines")?
                .as_array()?
                .iter()
                .filter_map(|l| l.as_str().map(str::to_owned))
                .collect();
        }
        _ => return None,
    }
    Some(obs)
}

fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .filter_map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}
