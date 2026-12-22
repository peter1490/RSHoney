//! The modules of docs/05 §2, one directory each, plus the framework modules (`system`,
//! `approvals`, `assist`). Each module exposes `MODULE` (its [`ModuleInfo`]) and
//! `register(&mut Registrar)`, and owns its routes, models, ports and in-memory adapters.
//!
//! Adding or completing a module touches only its directory and, for a new module, one name
//! in the list below. See `MODULES.md`.

use crate::app::Registrar;
#[allow(unused_imports)]
use crate::contract::ModuleInfo;

pub mod shared;

macro_rules! registry {
    ($($m:ident),* $(,)?) => {
        $(pub mod $m;)*

        /// Registers every module, in order.
        pub fn register_all(r: &mut Registrar) {
            $(
                r.begin($m::MODULE);
                $m::register(r);
            )*
        }

        /// Module names, in registration order.
        pub const NAMES: &[&str] = &[$(stringify!($m)),*];
    };
}

// The registry: one name per module.
registry!(
    system,
    approvals,
    overview,
    live,
    sessions,
    actors,
    exploits,
    credentials,
    artifacts,
    honeytokens,
    fleet,
    world,
    profiles,
    detection,
    cases,
    sharing,
    reports,
    admin,
    assist,
    capabilities,
);
