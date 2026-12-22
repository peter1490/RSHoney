//! Client fingerprints from the material an event carries: the TLS ClientHello (from the
//! object store), the SSH KEXINIT name-lists, the HTTP request head rebuilt from the headers.

use rsh_core::Event;
use rsh_fingerprint::{Fingerprint, FingerprintKind, Material, Registry};

/// The SSH KEXINIT payload rebuilt from the event's name-lists (cookie zeroed: HASSH ignores
/// it), if the event has them.
pub fn ssh_material(ev: &Event) -> Option<Material> {
    let k = ev.rshoney.ssh.as_ref()?.kex.as_ref()?;
    let join = |v: &Option<Vec<String>>| -> Vec<u8> {
        v.as_ref()
            .map(|l| l.join(",").into_bytes())
            .unwrap_or_default()
    };
    let lists = [
        join(&k.kex_algorithms),
        join(&k.server_host_key_algorithms),
        join(&k.encryption_client_to_server),
        join(&k.encryption_server_to_client),
        join(&k.mac_client_to_server),
        join(&k.mac_server_to_client),
        join(&k.compression_client_to_server),
        join(&k.compression_server_to_client),
        Vec::new(),
        Vec::new(),
    ];
    if lists.iter().take(8).all(Vec::is_empty) {
        return None;
    }
    let refs: [&[u8]; 10] = [
        &lists[0], &lists[1], &lists[2], &lists[3], &lists[4], &lists[5], &lists[6], &lists[7],
        &lists[8], &lists[9],
    ];
    let payload = rsh_fingerprint::ssh::build_kexinit_payload(
        &[0u8; 16],
        &refs,
        k.first_kex_follows.unwrap_or(false),
    );
    Some(Material::SshClient { bytes: payload })
}

/// The HTTP/1.x request head rebuilt from method, target, version and headers in their
/// original order and casing, if the event has headers.
pub fn http_material(ev: &Event, max_bytes: usize) -> Option<Material> {
    let headers = ev.rshoney.http.as_ref()?.request_headers.as_ref()?;
    if headers.is_empty() {
        return None;
    }
    let method = ev
        .http
        .as_ref()
        .and_then(|h| h.request.as_ref())
        .and_then(|r| r.method.as_deref())
        .unwrap_or("GET");
    let target = ev
        .rshoney
        .http
        .as_ref()
        .and_then(|h| h.raw_target.as_deref())
        .or_else(|| ev.url.as_ref().and_then(|u| u.original.as_deref()))
        .unwrap_or("/");
    let version = ev
        .http
        .as_ref()
        .and_then(|h| h.version.as_deref())
        .unwrap_or("1.1");
    let mut head = format!("{method} {target} HTTP/{version}\r\n").into_bytes();
    for h in headers {
        let name = h.name.as_deref().unwrap_or("");
        let value = h.value.as_deref().unwrap_or("");
        if name.is_empty() || name.contains(['\r', '\n', ':']) || value.contains(['\r', '\n']) {
            continue;
        }
        head.extend_from_slice(name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(b"\r\n");
        if head.len() > max_bytes {
            return None;
        }
    }
    head.extend_from_slice(b"\r\n");
    Some(Material::HttpRequest { bytes: head })
}

/// Fills ECS and `rshoney` fingerprint fields that are absent from what was computed.
pub fn fill(ev: &mut Event, fps: &[Fingerprint]) {
    for f in fps {
        match f.kind {
            FingerprintKind::Ja3 => {
                let c = ev
                    .tls
                    .get_or_insert_with(Default::default)
                    .client
                    .get_or_insert_with(Default::default);
                if c.ja3.is_none() {
                    c.ja3 = Some(f.value.clone());
                }
            }
            FingerprintKind::Ja4 => {
                let c = ev
                    .tls
                    .get_or_insert_with(Default::default)
                    .client
                    .get_or_insert_with(Default::default);
                if c.ja4.is_none() {
                    c.ja4 = Some(f.value.clone());
                }
            }
            FingerprintKind::Hassh => {
                if let Some(s) = ev.rshoney.ssh.as_mut()
                    && s.hassh.is_none()
                {
                    s.hassh = Some(f.value.clone());
                }
            }
            FingerprintKind::Ja4h => {
                if let Some(h) = ev.rshoney.http.as_mut()
                    && h.ja4h.is_none()
                {
                    h.ja4h = Some(f.value.clone());
                }
            }
            // JA4+ kinds without a schema field go to the section's unknown keys, under the
            // kind's name (`rshoney.ssh.ja4ssh`), when the section exists.
            FingerprintKind::Ja4ssh => {
                if let Some(s) = ev.rshoney.ssh.as_mut() {
                    s.extra
                        .entry(f.kind.as_str().to_owned())
                        .or_insert_with(|| serde_json::Value::String(f.value.clone()));
                }
            }
            _ => {}
        }
    }
}

/// Computes fingerprints for every material available.
pub fn compute(registry: &Registry, materials: &[Material]) -> Vec<Fingerprint> {
    let mut out = Vec::new();
    for m in materials {
        out.extend(registry.fingerprints(m));
    }
    out.truncate(32);
    out
}
