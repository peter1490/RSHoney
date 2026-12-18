//! Guest-side glue behind the exports emitted by [`export_handlers!`](crate::export_handlers).
//!
//! [`dispatch`] and [`describe`] are pure byte-in, byte-out functions, compiled on every
//! target so they can be tested natively. The `wasm_*` functions add the linear-memory
//! bookkeeping and exist only on `wasm32`. None of this uses `unsafe`: the host writes the
//! input into a buffer the guest owns (handed out by `rsh_alloc`) and reads the output from a
//! buffer the guest keeps alive until the instance is discarded.

use crate::abi::{self, Call, HandlerResult, Manifest};
use crate::{Registration, SDK_VERSION};

/// The smallest valid result envelope (a `Fail` whose reason could not be encoded) — used
/// only if encoding itself fails, which the ABI types make impossible in practice.
const FALLBACK_FAIL: &[u8] = b"RSHR\x01\x00\x02\x00";

fn encode_result_or_fallback(result: &HandlerResult) -> Vec<u8> {
    abi::encode_result(result).unwrap_or_else(|_| FALLBACK_FAIL.to_vec())
}

/// Decodes a call envelope, runs the named handler and encodes its result. Never panics on
/// malformed input: a bad envelope or an unknown handler yields a `Fail` result.
pub fn dispatch(handlers: &[Registration], input: &[u8]) -> Vec<u8> {
    let result = match abi::decode_call(input) {
        Ok(Call {
            handler,
            invocation,
        }) => match handlers.iter().find(|r| r.name == handler) {
            Some(reg) => crate::persona_cache::scoped(|| (reg.handler)(&invocation)),
            None => HandlerResult::fail(format!("unknown handler {handler:?}")),
        },
        Err(e) => HandlerResult::fail(format!("bad call envelope: {e}")),
    };
    encode_result_or_fallback(&result)
}

/// Encodes the manifest of a handler table.
pub fn describe(handlers: &[Registration]) -> Vec<u8> {
    let manifest = Manifest {
        sdk_version: SDK_VERSION.to_owned(),
        handlers: handlers.iter().map(|r| r.name.to_owned()).collect(),
    };
    // An encoding failure yields an empty manifest buffer, which the host rejects at load.
    abi::encode_manifest(&manifest).unwrap_or_default()
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use std::sync::Mutex;

    use super::{FALLBACK_FAIL, Registration};
    use crate::abi;

    /// The input buffer handed out by the last `rsh_alloc`.
    static INPUT: Mutex<Option<Vec<u8>>> = Mutex::new(None);
    /// The last output, kept alive until the host has read it (the instance is then dropped).
    static OUTPUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

    fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    // On wasm32 addresses and lengths are 32 bits wide: these casts are lossless there.
    fn addr(ptr: *const u8) -> u32 {
        ptr as usize as u32
    }

    fn publish(bytes: Vec<u8>) -> i64 {
        let mut out = lock(&OUTPUT);
        *out = bytes;
        abi::pack_ptr_len(addr(out.as_ptr()), out.len() as u32)
    }

    pub fn wasm_alloc(len: i32) -> i32 {
        let Ok(len) = usize::try_from(len) else {
            return 0;
        };
        let mut buf: Vec<u8> = Vec::new();
        if buf.try_reserve_exact(len.max(1)).is_err() {
            return 0;
        }
        buf.resize(len, 0);
        let ptr = addr(buf.as_ptr()) as i32;
        *lock(&INPUT) = Some(buf);
        ptr
    }

    pub fn wasm_describe(handlers: &[Registration]) -> i64 {
        publish(super::describe(handlers))
    }

    pub fn wasm_invoke(handlers: &[Registration], ptr: i32, len: i32) -> i64 {
        let input = lock(&INPUT).take();
        let output = match input {
            Some(buf) if addr(buf.as_ptr()) == ptr as u32 && buf.len() == len as u32 as usize => {
                super::dispatch(handlers, &buf)
            }
            _ => abi::encode_result(&crate::HandlerResult::fail(
                "rsh_invoke called without a matching rsh_alloc",
            ))
            .unwrap_or_else(|_| FALLBACK_FAIL.to_vec()),
        };
        publish(output)
    }
}

#[cfg(target_arch = "wasm32")]
pub use wasm::{wasm_alloc, wasm_describe, wasm_invoke};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Invocation, Reply};
    use proptest::prelude::*;

    fn ok(_: &Invocation) -> HandlerResult {
        Reply::new().route("r").into()
    }

    const TABLE: &[Registration] = &[Registration {
        name: "ok",
        handler: ok,
    }];

    #[test]
    fn fallback_is_a_valid_fail() {
        assert_eq!(
            abi::decode_result(FALLBACK_FAIL).unwrap(),
            HandlerResult::fail("")
        );
    }

    #[test]
    fn bad_envelope_is_a_fail() {
        let out = abi::decode_result(&dispatch(TABLE, b"garbage")).unwrap();
        assert!(matches!(out, HandlerResult::Fail { .. }));
    }

    proptest! {
        #[test]
        fn dispatch_never_panics(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let out = dispatch(TABLE, &data);
            prop_assert!(abi::decode_result(&out).is_ok());
        }

        #[test]
        fn dispatch_with_valid_header_never_panics(
            data in proptest::collection::vec(any::<u8>(), 0..512)
        ) {
            let mut input = b"RSHI\x01\x00".to_vec();
            input.extend_from_slice(&data);
            let out = dispatch(TABLE, &input);
            prop_assert!(abi::decode_result(&out).is_ok());
        }
    }
}
