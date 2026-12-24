//! Arbitrary bytes against every operation of the `svcctl` and `winreg` pipes, with handles of
//! every kind open and every principal.

use std::sync::Arc;

use proptest::prelude::*;

use super::svcctl::SvcHandle;
use super::winreg::RegHandle;
use super::{HANDLE_LEN, HostCtx, Outcome, RpcCaller, RpcNote, RpcPipe};
use crate::events::{SessionKind, SessionPrincipal};
use crate::host::{MemHost, Role, SmbHost, Upload};
use crate::persona::SmbPersona;

/// The base fixture with the administration overlay's `rpc` sections.
fn persona() -> SmbPersona {
    let yaml = |s: &str| -> serde_yaml_ng::Value {
        serde_yaml_ng::from_str(s).unwrap_or_else(|e| panic!("{e}"))
    };
    let mut p: SmbPersona = serde_yaml_ng::from_str(include_str!(
        "../../tests/fixtures/illustrative-windows-file-server.yaml"
    ))
    .unwrap_or_else(|e| panic!("{e}"));
    let v = yaml(include_str!(
        "../../tests/fixtures/illustrative-admin-overlay.yaml"
    ));
    let section = |name: &str| {
        v.get("rpc")
            .and_then(|r| r.get(name))
            .cloned()
            .unwrap_or_else(|| panic!("no {name}"))
    };
    let parsed = |name: &str| serde_yaml_ng::from_value(section(name));
    p.rpc.services = Some(parsed("services").unwrap_or_else(|e| panic!("{e}")));
    p.rpc.registry =
        Some(serde_yaml_ng::from_value(section("registry")).unwrap_or_else(|e| panic!("{e}")));
    p
}

/// Words that decode far into a stub: small counts, pointers, rights and names.
fn words() -> impl Strategy<Value = Vec<u8>> {
    let word = prop_oneof![
        0u32..8,
        Just(0x0002_0000),
        Just(0x0200_0000),
        Just(0x000F_003F),
        Just(u32::MAX),
        Just(0x0041_0041),
        any::<u32>(),
    ];
    proptest::collection::vec(word, 0..96)
        .prop_map(|w| w.into_iter().flat_map(u32::to_le_bytes).collect())
}

/// One call with a manager, a service and two keys open; `lead` puts a handle first.
fn call(
    persona: &SmbPersona,
    role: Role,
    registry: bool,
    opnum: u16,
    lead: Option<usize>,
    stub: &[u8],
) -> (Outcome, Vec<RpcNote>) {
    let mut alloc = || 1u32;
    let mut n = 0u8;
    let mut rnd = |b: &mut [u8]| {
        n = n.wrapping_add(1);
        b.fill(n);
    };
    let host: Arc<dyn SmbHost> = Arc::new(MemHost::new(
        persona.rpc.services.as_ref(),
        persona.rpc.registry.as_ref(),
        persona.rpc.host_limits,
    ));
    let mut caller = RpcCaller {
        persona,
        assoc_group: &mut alloc,
        random: &mut rnd,
        home: None,
        share_uses: Vec::new(),
        kind: SessionKind::Authenticated,
        user: Some("HONEY".into()),
        host: Some(HostCtx {
            session_id: 1,
            role,
            principal: SessionPrincipal {
                kind: SessionKind::Authenticated,
                principal: Some("HONEY".into()),
                username: None,
                domain: None,
            },
            app_key: Some([7; 16]),
            host,
            uploads: vec![Upload {
                share: "ADMIN$".into(),
                path: "a.exe".into(),
                size: 1,
            }],
        }),
        now: 0,
    };
    let mut pipe = RpcPipe::new(0);
    let mut handles: Vec<[u8; HANDLE_LEN]> = Vec::new();
    if let Some(p) = &persona.rpc.services {
        for h in [
            SvcHandle::Manager { granted: u32::MAX },
            SvcHandle::Service {
                name: "Spooler".into(),
                granted: u32::MAX,
            },
        ] {
            handles.push(pipe.svc_new_handle(h, p, caller.random));
        }
    }
    if let Some(p) = &persona.rpc.registry {
        for path in ["HKLM", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa"] {
            let h = RegHandle {
                path: path.into(),
                granted: u32::MAX,
            };
            handles.push(pipe.reg_new_handle(h, p, caller.random));
        }
    }
    let mut bytes = lead
        .and_then(|i| handles.get(i % handles.len().max(1)))
        .map_or_else(Vec::new, |h| h.to_vec());
    bytes.extend_from_slice(stub);
    let mut notes = Vec::new();
    let outcome = if registry {
        pipe.winreg(opnum, &bytes, &mut caller, &mut notes)
    } else {
        pipe.svcctl(opnum, &bytes, &mut caller, &mut notes)
    };
    (outcome, notes)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    #[test]
    fn hostile_service_and_registry_calls_never_panic(
        registry in any::<bool>(),
        opnum in 0u16..70,
        lead in proptest::option::of(0usize..4),
        role in prop_oneof![Just(Role::Administrator), Just(Role::User), Just(Role::Anonymous)],
        stub in prop_oneof![words(), proptest::collection::vec(any::<u8>(), 0..600)],
    ) {
        let p = persona();
        let (outcome, notes) = call(&p, role, registry, opnum, lead, &stub);
        // Buffers a client asks for are bounded, and one call records few things.
        if let Outcome::Reply { stub: out, .. } = outcome {
            prop_assert!(out.len() <= 300 * 1024, "{}", out.len());
        }
        prop_assert!(notes.len() <= 4);
    }
}
