//! Shared test helpers: hand-written WAT modules and host construction.
#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::Arc;

use rsh_script::abi::{self, HandlerResult, Manifest};
use rsh_script::{HostConfig, ModuleSet, ModuleSource, ScriptHost};

/// Address of the manifest in test modules.
pub const MANIFEST_AT: u32 = 1024;
/// Address of canned output in test modules.
pub const OUTPUT_AT: u32 = 8192;
/// Address `rsh_alloc` hands out in test modules (memory is 2 pages).
pub const INPUT_AT: u32 = 65536;

pub fn host(config: HostConfig) -> ScriptHost {
    ScriptHost::new(config, Arc::new(rsh_base::TestEnv::default())).expect("host")
}

/// A configuration with a small fuel budget so runaway tests end fast.
pub fn fast_config() -> HostConfig {
    HostConfig {
        fuel_per_call: 20_000_000,
        timeout_ms: 2_000,
        ..HostConfig::default()
    }
}

pub fn escape(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\{b:02x}")).collect()
}

pub fn manifest(handlers: &[&str]) -> Vec<u8> {
    abi::encode_manifest(&Manifest {
        sdk_version: "wat-test".into(),
        handlers: handlers.iter().map(|h| (*h).to_owned()).collect(),
    })
    .expect("manifest")
}

pub fn packed(ptr: u32, len: usize) -> i64 {
    abi::pack_ptr_len(ptr, u32::try_from(len).expect("len"))
}

/// A module with the ABI exports. `describe` is the raw manifest envelope; `invoke_body` is
/// the body of `rsh_invoke` (params `$ptr $len`, result i64); `extra` is spliced into the
/// module (data segments, globals, helper functions, imports).
pub fn guest_wat(describe: &[u8], invoke_body: &str, extra: &str) -> String {
    format!(
        r#"(module
  {extra}
  (memory (export "memory") 2)
  (data (i32.const {MANIFEST_AT}) "{manifest}")
  (func (export "rsh_alloc") (param $n i32) (result i32) (i32.const {INPUT_AT}))
  (func (export "rsh_describe") (result i64) (i64.const {describe_packed}))
  (func (export "rsh_invoke") (param $ptr i32) (param $len i32) (result i64) {invoke_body})
)"#,
        manifest = escape(describe),
        describe_packed = packed(MANIFEST_AT, describe.len()),
    )
}

/// A module whose `rsh_invoke` returns `output` verbatim.
pub fn returning_wat(output: &[u8]) -> String {
    guest_wat(
        &manifest(&["h"]),
        &format!("(i64.const {})", packed(OUTPUT_AT, output.len())),
        &format!(r#"(data (i32.const {OUTPUT_AT}) "{}")"#, escape(output)),
    )
}

pub fn returning(result: &HandlerResult) -> String {
    returning_wat(&abi::encode_result(result).expect("encode"))
}

pub fn wasm(wat: &str) -> Vec<u8> {
    wat::parse_str(wat).expect("valid WAT")
}

/// Installs one module under id `m`.
pub fn install(host: &ScriptHost, wat: &str) -> Result<(), rsh_script::LoadError> {
    host.install(ModuleSet::new().with(ModuleSource::new("m", wasm(wat))))
        .map(|_| ())
}

/// Path of a prebuilt example handler, if `handlers/build.sh` has been run.
pub fn prebuilt(name: &str) -> Option<Vec<u8>> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../handlers/prebuilt")
        .join(format!("{name}.wasm"));
    match std::fs::read(&path) {
        Ok(bytes) => Some(bytes),
        Err(_) => {
            eprintln!(
                "SKIP: {} missing; run handlers/build.sh to build the example handlers",
                path.display()
            );
            None
        }
    }
}

pub fn persona() -> String {
    std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../handlers/fixtures/illustrative-persona.json"),
    )
    .expect("persona fixture")
}
