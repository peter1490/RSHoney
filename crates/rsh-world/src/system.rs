//! The operating system of a lived-in host: the image it was installed from, the accounts
//! added to it, its package runs and the local mail on it. [`crate::hostfs`] renders all of
//! it as files.

use std::collections::BTreeMap;

use rsh_core::Timestamp;
use serde::{Deserialize, Serialize};

use crate::calendar::Date;
use crate::image::{ImageDescriptor, Layer};
use crate::model::{HostId, ImageId, PersonId, SystemId};

/// The image the hosts of one operating-system product were installed from, with the layers
/// their applications added.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemImage {
    /// Identifier.
    pub id: ImageId,
    /// Operating-system product.
    pub product: String,
    /// The captured system.
    pub image: ImageDescriptor,
    /// What each application product adds, for the applications hosts use.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub layers: BTreeMap<String, Layer>,
}

/// The kind of a package run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunKind {
    /// Installation of the base system.
    Install,
    /// Installation of an application (the product id of its layer).
    Add(String),
    /// An upgrade of everything installed.
    Upgrade,
}

/// One run of the package manager on a host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageRun {
    /// When.
    pub at: Timestamp,
    /// The versions published by this date are what the run installed.
    pub as_of: Date,
    /// What it did.
    pub kind: RunKind,
}

/// An account added to those of the image.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemAccount {
    /// Login name.
    pub name: String,
    /// Numeric user.
    pub uid: u32,
    /// Numeric group (its own).
    pub gid: u32,
    /// Comment field.
    pub gecos: String,
    /// Home directory.
    pub home: String,
    /// Login shell.
    pub shell: String,
    /// The person it belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<PersonId>,
    /// Password hash as `/etc/shadow` holds it: a honeytoken marker until minted, or `None`
    /// for an account without a password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
    /// Creation.
    pub created: Timestamp,
}

impl SystemAccount {
    /// Whether the account has a shell that accepts logins.
    pub fn can_log_in(&self) -> bool {
        !matches!(
            self.shell.rsplit('/').next(),
            Some("nologin" | "false") | None
        )
    }
}

/// Members of a group beyond what the image gives it, or a group of its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemGroup {
    /// Name.
    pub name: String,
    /// Numeric group when the group is new; an image group keeps its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    /// Members.
    pub members: Vec<String>,
}

/// A mail delivered by the host's own delivery agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalMail {
    /// Recipient account.
    pub account: String,
    /// Sending account.
    pub from: String,
    /// Delivery.
    pub at: Timestamp,
    /// Subject.
    pub subject: String,
    /// Plain-text body.
    pub body: String,
    /// Queue identifier the delivery agent gave it.
    pub queue_id: String,
}

/// The operating system of one lived-in host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSystem {
    /// Identifier.
    pub id: SystemId,
    /// Host.
    pub host: HostId,
    /// Image it was installed from.
    pub image: ImageId,
    /// Applications installed, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<String>,
    /// Package runs, oldest first.
    pub runs: Vec<PackageRun>,
    /// Accounts added to those of the image.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<SystemAccount>,
    /// Group memberships added.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<SystemGroup>,
    /// Local mail.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mail: Vec<LocalMail>,
}

impl HostSystem {
    /// The date whose package versions the host runs at `at`: that of the newest run then.
    pub fn as_of(&self, at: Timestamp) -> Option<Date> {
        self.runs
            .iter()
            .rfind(|r| r.at <= at)
            .or_else(|| self.runs.first())
            .map(|r| r.as_of)
    }

    /// The account called `name`.
    pub fn account(&self, name: &str) -> Option<&SystemAccount> {
        self.accounts.iter().find(|a| a.name == name)
    }

    /// The version `package` has on the system after all its runs up to `at`: that of the
    /// newest run that installed it or upgraded the system. `None` when the system does not
    /// have the package.
    pub fn version_of<'i>(
        &self,
        image: &'i SystemImage,
        package: &str,
        at: Timestamp,
    ) -> Option<&'i str> {
        let has = |l: &Layer| l.packages.iter().any(|p| p.name == package);
        let in_base = has(&image.image.base);
        let layer = self
            .layers
            .iter()
            .find(|l| image.layers.get(*l).is_some_and(has));
        if !in_base && layer.is_none() {
            return None;
        }
        // An application's run can remove packages (another mail transport, say).
        let removed = self.runs.iter().any(|r| {
            matches!(&r.kind, RunKind::Add(a) if r.at <= at
                && image.layers.get(a).is_some_and(|l| l.removed_packages.iter().any(|p| p == package)))
        });
        if removed {
            return None;
        }
        let run = self
            .runs
            .iter()
            .filter(|r| {
                r.at <= at
                    && match &r.kind {
                        RunKind::Upgrade => true,
                        RunKind::Install => in_base,
                        RunKind::Add(a) => Some(a) == layer,
                    }
            })
            .max_by_key(|r| r.at)?;
        image.image.version_at(package, run.as_of)
    }
}
