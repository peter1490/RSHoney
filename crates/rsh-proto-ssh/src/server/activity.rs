//! Persona-wide work clock: when the server last started work for a connection (a connection
//! arriving, or its first KEXINIT after the client identification). A forking server starts a
//! process at each of these points, and starts it more slowly when it has not done so for a
//! while (cold caches, idle CPU); [`crate::persona::IdleDelay`] reproduces that and needs to
//! know how long the server, not only the connection, has been idle.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use tokio::time::{Duration, Instant};

use crate::persona::SshPersona;

/// Personas tracked at most; beyond, the registry starts afresh (every server looks idle once).
const MAX_PERSONAS: usize = 4096;

/// Last connection start or first KEXINIT of any connection served with one persona.
#[derive(Debug, Default)]
pub(crate) struct Activity {
    last: Mutex<Option<Instant>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    match m.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl Activity {
    /// The clock shared by every connection served with this persona (same `Arc`).
    pub(crate) fn for_persona(persona: &Arc<SshPersona>) -> Arc<Activity> {
        static REGISTRY: OnceLock<Mutex<HashMap<usize, Arc<Activity>>>> = OnceLock::new();
        let key = Arc::as_ptr(persona) as usize;
        let mut map = lock(REGISTRY.get_or_init(Default::default));
        if map.len() >= MAX_PERSONAS && !map.contains_key(&key) {
            map.clear();
        }
        map.entry(key).or_default().clone()
    }

    /// Marks `now` as active and returns how long the server had been idle before it (`None`:
    /// never active).
    pub(crate) fn touch(&self, now: Instant) -> Option<Duration> {
        let mut last = lock(&self.last);
        let idle = last.map(|t| now.saturating_duration_since(t));
        if last.is_none_or(|t| t < now) {
            *last = Some(now);
        }
        idle
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_is_measured_across_connections_of_one_persona() {
        let persona: SshPersona = serde_yaml_ng::from_str(include_str!(
            "../../tests/fixtures/illustrative-modern.yaml"
        ))
        .expect("fixture");
        let a = Arc::new(persona.clone());
        let b = Arc::new(persona);
        let t0 = Instant::now();
        let clock = Activity::for_persona(&a);
        assert_eq!(clock.touch(t0), None);
        let same = Activity::for_persona(&a);
        assert_eq!(
            same.touch(t0 + Duration::from_millis(40)),
            Some(Duration::from_millis(40))
        );
        // An earlier instant (another connection's late report) does not move the clock back.
        assert_eq!(same.touch(t0), Some(Duration::ZERO));
        assert_eq!(
            same.touch(t0 + Duration::from_millis(50)),
            Some(Duration::from_millis(10))
        );
        assert_eq!(Activity::for_persona(&b).touch(t0), None);
    }
}
