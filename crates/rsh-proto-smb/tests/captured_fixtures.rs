//! The fixtures of the lab reference `samba-4.22.11` still load: a schema change must not leave
//! the lab candidate (`examples/lab_candidate.rs`) unable to start. This says nothing about
//! whether their values are those of the reference (see their `PROVENANCE.md`).

use std::sync::Arc;

use rsh_base::{Env, TestEnv};

#[path = "../examples/support/captured.rs"]
mod captured;

#[test]
fn the_persona_the_accounts_and_the_shares_load() {
    captured::smb_persona().expect("persona.yaml");
    captured::ntlm_persona().expect("ntlm.yaml");
    let content = captured::content().expect("content.yaml");
    assert!(!content.accounts.is_empty() && !content.shares.is_empty());
    let env: Arc<dyn Env> = Arc::new(TestEnv::default());
    captured::handler(env, None).expect("handler");
}
