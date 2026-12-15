//! WASM handlers through rsh-script, behind rsh-profile's [`HandlerHost`].
//!
//! The module is loaded once under its SHA-256 (as the bundle names it); the handler entry is
//! the bundle's handler id. The guest sees the persona fact tree with the route's handler
//! configuration at `/handlers/<handler>`, the request exactly as received, the connection
//! facts and fresh deterministic inputs from the node's `Env`.

use std::collections::HashSet;
use std::sync::Arc;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_profile::{
    ChunkPlan, ConnectionDisposition, Framing, HandlerCall, HandlerError, HandlerHost,
    HandlerResponse, LineEnding, PlannedHeader,
};
use rsh_script::abi::{self, Invocation, RequestView};
use rsh_script::{HandlerOutcome, HandlerRef, HostConfig, ModuleSource, ScriptHost};
use serde_json::Value;

/// The rsh-script adapter.
pub struct ScriptHandlers {
    host: Arc<ScriptHost>,
    loaded: Mutex<HashSet<String>>,
}

impl std::fmt::Debug for ScriptHandlers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptHandlers")
            .field("loaded", &self.loaded.lock().len())
            .finish_non_exhaustive()
    }
}

impl ScriptHandlers {
    /// A host with `config`'s limits.
    pub fn new(config: HostConfig, env: Arc<dyn rsh_base::Env>) -> Result<Self, String> {
        let host = ScriptHost::new(config, env).map_err(|e| e.to_string())?;
        Ok(Self {
            host: Arc::new(host),
            loaded: Mutex::new(HashSet::new()),
        })
    }

    fn ensure_loaded(&self, sha: &str, module: &Bytes) -> Result<(), HandlerError> {
        if self.loaded.lock().contains(sha) {
            return Ok(());
        }
        self.host
            .upsert(ModuleSource::new(sha, module.to_vec()))
            .map_err(|e| HandlerError(format!("module load: {e}")))?;
        let mut l = self.loaded.lock();
        if l.len() > 256 {
            l.clear();
        }
        l.insert(sha.to_owned());
        Ok(())
    }
}

fn persona_json(
    facts: &Value,
    handler: &str,
    config: &Value,
    params: &[(String, Vec<u8>)],
) -> String {
    let mut root = match facts {
        Value::Object(m) => m.clone(),
        _ => serde_json::Map::new(),
    };
    let mut cfg = config.clone();
    if let Value::Object(m) = &mut cfg
        && !params.is_empty()
    {
        let p: serde_json::Map<String, Value> = params
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    Value::String(String::from_utf8_lossy(v).into_owned()),
                )
            })
            .collect();
        m.entry("params").or_insert(Value::Object(p));
    }
    let mut handlers = serde_json::Map::new();
    handlers.insert(handler.to_owned(), cfg);
    root.insert("handlers".to_owned(), Value::Object(handlers));
    Value::Object(root).to_string()
}

fn chunk_sizes(len: usize, size: usize) -> Vec<usize> {
    let size = size.max(1);
    let mut out = Vec::new();
    let mut left = len;
    while left > 0 && out.len() < 65_535 {
        let n = size.min(left);
        out.push(n);
        left -= n;
    }
    if left > 0 {
        out.push(left);
    }
    out
}

/// Converts a guest plan into the runtime's handler response.
pub fn to_response(plan: abi::ResponsePlan) -> HandlerResponse {
    let body = Bytes::from(plan.body);
    let framing = match plan.framing {
        abi::Framing::ContentLength => Framing::ContentLength,
        abi::Framing::Chunked { chunk_size } => Framing::Chunked(ChunkPlan {
            sizes: chunk_sizes(
                body.len(),
                usize::try_from(chunk_size).unwrap_or(usize::MAX),
            ),
            upper: false,
            width: 0,
            trailers: Vec::new(),
        }),
        // The guest's headers are written as given and the body follows them unframed.
        abi::Framing::AsIs | abi::Framing::CloseDelimited => Framing::CloseDelimited,
    };
    HandlerResponse {
        status_line: (!plan.status_line.is_empty()).then(|| Bytes::from(plan.status_line)),
        headers: plan
            .headers
            .into_iter()
            .map(|h| PlannedHeader::Pair {
                name: Bytes::from(h.name),
                separator: Bytes::from_static(b": "),
                value: Bytes::from(h.value),
            })
            .collect(),
        line_ending: LineEnding::Crlf,
        body,
        framing,
        connection: match plan.disposition {
            abi::Disposition::KeepAlive => ConnectionDisposition::KeepAlive,
            abi::Disposition::Close => ConnectionDisposition::Close,
            abi::Disposition::Reset => ConnectionDisposition::Reset,
        },
    }
}

impl HandlerHost for ScriptHandlers {
    fn call<'a>(
        &'a self,
        call: HandlerCall<'a>,
    ) -> BoxFuture<'a, Result<HandlerResponse, HandlerError>> {
        Box::pin(async move {
            self.ensure_loaded(call.module_sha256, call.module)?;
            let req = call.request;
            let invocation = Invocation {
                request: RequestView {
                    method: req.method.to_vec(),
                    target: req.target.to_vec(),
                    version: req.version.to_vec(),
                    headers: req
                        .headers
                        .iter()
                        .map(|(n, v)| abi::Header::new(n.to_vec(), v.to_vec()))
                        .collect(),
                    body: req.body.to_vec(),
                    ..RequestView::default()
                },
                connection: rsh_script::connection_facts(call.conn),
                persona_json: persona_json(call.facts, call.handler, call.config, call.params),
                state: abi::StateSnapshot::default(),
                inputs: self.host.fresh_inputs(),
            };
            let outcome = self
                .host
                .invoke_async(
                    HandlerRef::new(call.module_sha256, call.handler),
                    invocation,
                )
                .await
                .map_err(|e| HandlerError(e.to_string()))?;
            match outcome {
                HandlerOutcome::Miss => Err(HandlerError("handler declined".into())),
                HandlerOutcome::Respond(reply) => reply
                    .response
                    .map(to_response)
                    .ok_or_else(|| HandlerError("handler returned no response".into())),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handler_config_is_placed_under_handlers() {
        let facts = serde_json::json!({"host": {"name": "gw"}});
        let s = persona_json(&facts, "diag", &serde_json::json!({"mode": "ping"}), &[]);
        let v: Value = serde_json::from_str(&s).expect("json");
        assert_eq!(v["handlers"]["diag"]["mode"], "ping");
        assert_eq!(v["host"]["name"], "gw");
    }

    #[test]
    fn chunked_plan_covers_the_body() {
        let r = to_response(abi::ResponsePlan {
            status_line: b"HTTP/1.1 200 OK".to_vec(),
            headers: vec![],
            body: vec![b'x'; 10],
            framing: abi::Framing::Chunked { chunk_size: 4 },
            delay_ms: 0,
            disposition: abi::Disposition::Close,
        });
        match r.framing {
            Framing::Chunked(p) => assert_eq!(p.sizes, vec![4, 4, 2]),
            other => panic!("unexpected framing {other:?}"),
        }
        assert_eq!(r.connection, ConnectionDisposition::Close);
    }
}
