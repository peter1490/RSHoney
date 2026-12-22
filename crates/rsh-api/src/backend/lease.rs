//! One process at a time for the background work of the API: a lease record on the state
//! store, taken and renewed by compare-and-swap on its revision. Two replicas sharing the
//! stores therefore do not do the same work at once; a replica that stops is replaced once its
//! lease runs out. The holder renews between steps and while a long one runs. A lease that ran
//! out under a holder (a suspended process) lets another in: what the lease guards must then be
//! safe to overlap, or say what is left (see [`super::retention`]).

use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;
use rsh_core::Timestamp;
use serde::{Deserialize, Serialize};

use crate::store::{Repository, StoreError};

/// The collection of the leases.
pub const LEASES: &str = "runner_lease";

/// Who holds a lease, and until when.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRecord {
    /// The process holding it (drawn at start).
    pub holder: String,
    /// Nobody else takes it before this.
    pub until: Timestamp,
}

/// One named lease, as this process sees it.
pub struct Lease {
    repo: Arc<dyn Repository<LeaseRecord>>,
    name: &'static str,
    holder: String,
    /// One change of the record at a time: a renewal and another would refuse each other.
    changing: tokio::sync::Mutex<()>,
}

impl Lease {
    /// The lease `name`, held (when held) under an identifier drawn now.
    pub fn new(repo: Arc<dyn Repository<LeaseRecord>>, name: &'static str, env: &dyn Env) -> Self {
        let id: [u8; 8] = rsh_base::random_array(env);
        Self {
            repo,
            name,
            holder: hex::encode(id),
            changing: tokio::sync::Mutex::new(()),
        }
    }

    /// Takes or renews the lease until `now + ttl`. `false`: another process holds it.
    pub async fn hold(&self, now: Timestamp, ttl: Duration) -> Result<bool, StoreError> {
        let _one = self.changing.lock().await;
        let next = LeaseRecord {
            holder: self.holder.clone(),
            until: now.checked_add(ttl).unwrap_or(now),
        };
        match self.repo.get(self.name).await? {
            None => match self.repo.insert(self.name, next).await {
                Ok(_) => Ok(true),
                Err(StoreError::AlreadyExists) => Ok(false),
                Err(e) => Err(e),
            },
            Some(cur) if cur.value.holder != self.holder && cur.value.until > now => Ok(false),
            Some(cur) => match self.repo.update(self.name, cur.revision, next).await {
                Ok(_) => Ok(true),
                Err(StoreError::Conflict { .. } | StoreError::NotFound) => Ok(false),
                Err(e) => Err(e),
            },
        }
    }

    /// Whether another process holds the lease.
    pub async fn held_by_other(&self, now: Timestamp) -> Result<bool, StoreError> {
        Ok(self
            .repo
            .get(self.name)
            .await?
            .is_some_and(|cur| cur.value.holder != self.holder && cur.value.until > now))
    }

    /// Gives the lease up, so that another process need not wait for it to run out.
    pub async fn release(&self) {
        let _one = self.changing.lock().await;
        if let Ok(Some(cur)) = self.repo.get(self.name).await
            && cur.value.holder == self.holder
            && let Err(e) = self.repo.delete(self.name, cur.revision).await
        {
            tracing::debug!(lease = self.name, error = %e, "lease not released");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MemoryRepository;
    use rsh_base::TestEnv;

    #[tokio::test]
    async fn one_holder_at_a_time_until_it_runs_out() {
        let repo: Arc<dyn Repository<LeaseRecord>> = Arc::new(MemoryRepository::new(4));
        let env = TestEnv::new(0, 1);
        let a = Lease::new(repo.clone(), "x", &env);
        let b = Lease::new(repo.clone(), "x", &env);
        let ttl = Duration::from_secs(60);
        let t0 = Timestamp::from_unix_seconds(1_000).unwrap();
        let later = Timestamp::from_unix_seconds(1_030).unwrap();
        let expired = Timestamp::from_unix_seconds(1_200).unwrap();
        assert!(a.hold(t0, ttl).await.unwrap());
        assert!(!b.hold(later, ttl).await.unwrap());
        assert!(b.held_by_other(later).await.unwrap() && !a.held_by_other(later).await.unwrap());
        assert!(!b.held_by_other(expired).await.unwrap());
        assert!(a.hold(later, ttl).await.unwrap(), "the holder renews");
        assert!(b.hold(expired, ttl).await.unwrap(), "taken over");
        assert!(!a.hold(expired, ttl).await.unwrap());
        b.release().await;
        assert!(a.hold(expired, ttl).await.unwrap());
    }
}
