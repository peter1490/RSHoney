//! Which SMB connections are clients of one server: those given the same [`CachingScope`] see
//! each other's opens (share modes, oplocks, leases), byte-range locks and changes, names
//! included. That is right only for connections that see the same files under the same names.

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use parking_lot::Mutex;
use rsh_proto_smb::CachingScope;

/// The scopes of one built surface.
pub(crate) enum Scopes {
    /// Every share is one world that all actors read and write: one scope for all.
    Surface(Arc<CachingScope>),
    /// Some share gives each actor files of its own, so only the connections of one actor
    /// are in a scope together: in a wider one, a watch would be told the names of another's
    /// files. A scope lives as long as a connection holds it.
    Actors(Mutex<HashMap<String, Weak<CachingScope>>>),
}

impl Scopes {
    /// `shared`: every share of the surface is a single world.
    pub(crate) fn new(shared: bool) -> Self {
        if shared {
            Self::Surface(Arc::new(CachingScope::new()))
        } else {
            Self::Actors(Mutex::default())
        }
    }

    /// The scope of a connection of `actor`.
    pub(crate) fn of(&self, actor: &str) -> Arc<CachingScope> {
        match self {
            Self::Surface(scope) => scope.clone(),
            Self::Actors(actors) => {
                let mut actors = actors.lock();
                if let Some(scope) = actors.get(actor).and_then(Weak::upgrade) {
                    return scope;
                }
                actors.retain(|_, scope| scope.strong_count() > 0);
                let scope = Arc::new(CachingScope::new());
                actors.insert(actor.to_owned(), Arc::downgrade(&scope));
                scope
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_worlds_keep_actors_apart_and_an_actors_connections_together() {
        let scopes = Scopes::new(false);
        let first = scopes.of("actor-a");
        assert!(Arc::ptr_eq(&first, &scopes.of("actor-a")));
        let other = scopes.of("actor-b");
        assert!(!Arc::ptr_eq(&first, &other));
        drop(first);
        drop(other);
        // Scopes of actors that left are not kept.
        let _third = scopes.of("actor-c");
        let Scopes::Actors(actors) = &scopes else {
            panic!("private worlds have a scope per actor");
        };
        assert_eq!(actors.lock().len(), 1);
    }

    #[test]
    fn one_shared_world_is_one_scope() {
        let scopes = Scopes::new(true);
        assert!(Arc::ptr_eq(&scopes.of("actor-a"), &scopes.of("actor-b")));
    }
}
