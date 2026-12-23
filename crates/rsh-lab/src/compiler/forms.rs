//! The request forms of a route (`rsh_profile::FormSpec`): the version, `Connection`, `Host`,
//! `Expect` and body of every request the route was compiled from. A request of another form is
//! not one the reference was seen to answer this way, so the route does not answer it.

use std::collections::BTreeSet;

use rsh_profile::FormSpec;

use crate::compiler::config::FormsConfig;
use crate::compiler::plan::ProbeIr;
use crate::compiler::request::ExchangeView;

/// The form of one captured request; `None` for one the engine could not parse (it has no
/// reliable version or headers: its route is told apart by the parse anomaly).
pub(crate) fn form_of(e: &ExchangeView, cfg: &FormsConfig) -> Option<FormSpec> {
    (cfg.enabled && e.parsed)
        .then(|| FormSpec::of(&e.view.version, &e.view.headers, &cfg.body_classes))
}

/// Every form of the requests `members` (probe, exchange) name, sorted. Empty (any form) when
/// forms are off or a member was not parsed.
pub(crate) fn forms_of(
    members: &[(usize, usize)],
    probes: &[ProbeIr<'_>],
    cfg: &FormsConfig,
) -> Vec<FormSpec> {
    let mut all = BTreeSet::new();
    for &(pi, k) in members {
        let Some(p) = probes.get(pi) else {
            continue;
        };
        for e in p.exchanges.iter().filter_map(|run| run.get(k)) {
            match form_of(e, cfg) {
                Some(f) => {
                    all.insert(f);
                }
                None => return Vec::new(),
            }
        }
    }
    all.into_iter().collect()
}

/// A short name of a form, for the name of a family that holds one form of several.
pub(crate) fn form_name(f: &FormSpec) -> String {
    let mut name = f
        .connection
        .as_deref()
        .map_or_else(|| "plain".to_owned(), str::to_owned);
    if f.host != rsh_profile::HostForm::Name {
        name.push_str(&format!("-host-{:?}", f.host));
    }
    if let Some(x) = &f.expect {
        name.push_str(&format!("-expect-{x}"));
    }
    match f.body {
        rsh_profile::BodyForm::None => {}
        rsh_profile::BodyForm::Length { min, .. } => name.push_str(&format!("-body{min}")),
        other => name.push_str(&format!("-body-{other:?}")),
    }
    name.chars()
        .take(48)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}
