//! The generated world a decoy lives in, and what its services take from it.
//!
//! A persona names a world (`world.id`, or a `world:<id>/…` content root). The control plane
//! delivers that one frozen world ([`crate::catalog::Catalog::world`]) and every service of
//! the decoy takes from it what its descriptor's `world` section asks for, so that the host
//! does not contradict itself across protocols: the same accounts, files, shell history,
//! logs, mailboxes, directory entries and principals. Values the descriptor writes itself keep
//! priority over world content.
//!
//! A descriptor names what it takes in `roots` ([`DecoyWorld::select`]): a content root of
//! the persona (`finance`, `mailboxes`, `shell`, `log-auth`), every content root of a
//! collection (`file_trees`, `mailboxes`, `shells`, `log_streams`), or a world-level
//! collection (`directory`, `principals`). A root that does not exist fails the build, so
//! `--check` reports it.

pub mod content;
pub mod directory;
pub mod files;
pub mod logs;
pub mod mail;
pub mod principals;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rsh_core::persona::Persona;
use rsh_world::World;
use rsh_world::model::{
    FileTree, HostId, LogStream, Mailbox, Person, ShellState, TokenKind, TreeKind,
};

use super::Catalog;

/// Most roots one `world` section names.
pub const MAX_ROOTS: usize = 64;
/// Planted values shorter than this are not searched for (they would match by accident).
const MIN_PLANTED_LEN: usize = 6;
/// The marker a generated world keeps where a honeytoken slot was never given a value.
const UNFILLED_MARKER: &str = "{{token:";

/// A collection of a world, as `world:<id>/<collection>/<entity>` content roots name them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Collection {
    /// Shares, home directories and web roots.
    FileTrees,
    /// Mailboxes and their messages.
    Mailboxes,
    /// Shell histories and the files in home directories.
    Shells,
    /// Log streams.
    LogStreams,
    /// Directory entries (world level: no content root).
    Directory,
    /// Kerberos principals (world level: no content root).
    Principals,
}

impl Collection {
    /// The name used in content root sources and in `roots`.
    pub fn name(self) -> &'static str {
        match self {
            Self::FileTrees => "file_trees",
            Self::Mailboxes => "mailboxes",
            Self::Shells => "shells",
            Self::LogStreams => "log_streams",
            Self::Directory => "directory",
            Self::Principals => "principals",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        [
            Self::FileTrees,
            Self::Mailboxes,
            Self::Shells,
            Self::LogStreams,
            Self::Directory,
            Self::Principals,
        ]
        .into_iter()
        .find(|c| c.name() == name)
    }

    /// Whether content roots of a persona name entities of it.
    fn has_roots(self) -> bool {
        !matches!(self, Self::Directory | Self::Principals)
    }
}

/// A honeytoken value planted in world content.
#[derive(Clone, PartialEq, Eq)]
pub struct Planted {
    /// The value as it stands in the content.
    pub value: String,
    /// The minter's reference (the honeytoken identifier).
    pub id: String,
    /// The honeytoken kind, as manifests spell it.
    pub kind: &'static str,
}

impl std::fmt::Debug for Planted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The value is a credential.
        f.debug_struct("Planted")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// What a service's `roots` select.
#[derive(Debug, Default)]
pub struct Selection<'w> {
    /// File trees, in the order selected.
    pub trees: Vec<&'w FileTree>,
    /// Mailboxes.
    pub mailboxes: Vec<&'w Mailbox>,
    /// Shell states.
    pub shells: Vec<&'w ShellState>,
    /// Log streams.
    pub logs: Vec<&'w LogStream>,
    /// The directory entries were selected.
    pub directory: bool,
    /// The principals were selected.
    pub principals: bool,
}

/// The world of one decoy.
pub struct DecoyWorld {
    world: Arc<World>,
    persona: Arc<Persona>,
    host: Option<HostId>,
    planted: Vec<Planted>,
}

impl std::fmt::Debug for DecoyWorld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecoyWorld")
            .field("world", &self.world.meta.id)
            .field("persona", &self.persona.persona)
            .field("host", &self.host)
            .field("planted", &self.planted.len())
            .finish()
    }
}

/// `world:<id>/<collection>/<entity>`.
fn parse_source(source: &str) -> Option<(&str, &str, &str)> {
    let rest = source.strip_prefix("world:")?;
    let (id, rest) = rest.split_once('/')?;
    let (collection, entity) = rest.split_once('/')?;
    Some((id, collection, entity))
}

/// The id of the world `persona` names (`world.id`, else its first `world:` content root).
pub fn world_id(persona: &Persona) -> Option<String> {
    if let Some(w) = &persona.world {
        return Some(w.id.clone());
    }
    persona
        .content_roots
        .iter()
        .find_map(|r| parse_source(&r.source).map(|(id, _, _)| id.to_owned()))
}

/// The host of `world` the persona stands for: its `world_host` fact, else the host of the
/// same FQDN or host name.
pub fn host_of<'w>(world: &'w World, persona: &Persona) -> Option<&'w rsh_world::model::Host> {
    if let Some(id) = persona.facts.get("world_host").and_then(|v| v.as_str())
        && let Some(h) = world.hosts.iter().find(|h| h.id.as_str() == id)
    {
        return Some(h);
    }
    let fqdn = persona.fqdn();
    world
        .hosts
        .iter()
        .find(|h| h.fqdn.eq_ignore_ascii_case(&fqdn))
        .or_else(|| {
            world
                .hosts
                .iter()
                .find(|h| h.hostname.eq_ignore_ascii_case(&persona.host.hostname))
        })
}

impl DecoyWorld {
    /// The world `persona` names, as `catalog` holds it.
    pub fn open(persona: &Arc<Persona>, catalog: &Catalog) -> Result<Self, String> {
        let name = persona.persona.clone();
        let id = world_id(persona).ok_or_else(|| {
            format!(
                "persona {name} names no world (`world.id`, or a `world:<id>/…` content root), \
                 but a service takes content from one"
            )
        })?;
        let world = catalog.world(&id).ok_or_else(|| {
            format!(
                "persona {name} names world `{id}`, which this node does not hold (a world is \
                 delivered by the control plane for a persona whose content roots name it)"
            )
        })?;
        Ok(Self::new(world, persona.clone()))
    }

    /// The world `world` seen by `persona`.
    pub fn new(world: Arc<World>, persona: Arc<Persona>) -> Self {
        let host = host_of(&world, &persona).map(|h| h.id.clone());
        let mut planted: Vec<Planted> = world
            .tokens
            .placements
            .iter()
            .filter(|p| p.value.len() >= MIN_PLANTED_LEN)
            .map(|p| Planted {
                value: p.value.clone(),
                id: p.token_ref.clone(),
                kind: kind_of(p.kind),
            })
            .collect();
        // The longest value first: a value may hold another.
        planted.sort_by(|a, b| b.value.len().cmp(&a.value.len()).then(a.id.cmp(&b.id)));
        Self {
            world,
            persona,
            host,
            planted,
        }
    }

    /// The world.
    pub fn world(&self) -> &World {
        &self.world
    }

    /// The persona.
    pub fn persona(&self) -> &Persona {
        &self.persona
    }

    /// The world host the persona stands for.
    pub fn host(&self) -> Option<&HostId> {
        self.host.as_ref()
    }

    /// The honeytoken each honey account's password is: account name (lower case) → token id.
    pub fn password_tokens(&self) -> BTreeMap<String, String> {
        self.persona
            .accounts
            .iter()
            .filter(|a| a.honey)
            .filter_map(|a| {
                let password = a.password.as_deref()?;
                let token = self.planted.iter().find(|p| p.value == password)?;
                Some((a.username.to_lowercase(), token.id.clone()))
            })
            .collect()
    }

    /// The first planted honeytoken whose value `text` holds.
    pub fn planted_in(&self, text: &str) -> Option<&Planted> {
        self.planted.iter().find(|p| text.contains(&p.value))
    }

    /// Every planted honeytoken whose value `text` holds.
    pub fn all_planted_in<'a>(&'a self, text: &'a str) -> impl Iterator<Item = &'a Planted> {
        self.planted.iter().filter(move |p| text.contains(&p.value))
    }

    /// Refuses `text` that still holds a honeytoken slot nobody gave a value: a client would
    /// be shown the generator's marker.
    pub fn check_filled(&self, text: &str, what: impl std::fmt::Display) -> Result<(), String> {
        if !text.contains(UNFILLED_MARKER) {
            return Ok(());
        }
        Err(format!(
            "world `{}`: {what} holds a honeytoken slot with no value (`{{{{token:…}}}}`): mint \
             the world's tokens before it is delivered",
            self.world.meta.id
        ))
    }

    /// The content roots of the persona that name this world, for messages.
    fn available(&self) -> String {
        let id = &self.world.meta.id;
        let mut names: Vec<&str> = self
            .persona
            .content_roots
            .iter()
            .filter(|r| parse_source(&r.source).is_some_and(|(w, _, _)| w == id))
            .map(|r| r.name.as_str())
            .collect();
        names.dedup();
        if names.is_empty() {
            return "none".into();
        }
        names.join(", ")
    }

    /// What `roots` select, of the collections `allowed`.
    pub fn select(
        &self,
        roots: &[String],
        allowed: &[Collection],
    ) -> Result<Selection<'_>, String> {
        let allowed_names = || {
            allowed
                .iter()
                .map(|c| c.name())
                .collect::<Vec<_>>()
                .join(", ")
        };
        if roots.is_empty() {
            return Err(format!(
                "world.roots is empty: name what to take (collections: {}; content roots of the \
                 persona: {})",
                allowed_names(),
                self.available()
            ));
        }
        if roots.len() > MAX_ROOTS {
            return Err(format!("world.roots: more than {MAX_ROOTS} roots"));
        }
        let mut out = Selection::default();
        let mut seen: BTreeSet<(Collection, String)> = BTreeSet::new();
        for root in roots {
            match Collection::from_name(root) {
                Some(c) => {
                    if !allowed.contains(&c) {
                        return Err(format!(
                            "world root `{root}` is not something this service serves (it takes: \
                             {})",
                            allowed_names()
                        ));
                    }
                    match c {
                        Collection::Directory => {
                            if self.world.content.directory.is_empty() {
                                return Err(format!(
                                    "world root `{root}`: world `{}` has no directory entries",
                                    self.world.meta.id
                                ));
                            }
                            out.directory = true;
                        }
                        Collection::Principals => out.principals = true,
                        c => {
                            let matching: Vec<&rsh_core::persona::ContentRoot> = self
                                .persona
                                .content_roots
                                .iter()
                                .filter(|r| {
                                    parse_source(&r.source)
                                        .is_some_and(|(_, name, _)| name == c.name())
                                })
                                .collect();
                            if matching.is_empty() {
                                return Err(format!(
                                    "world root `{root}`: persona {} has no `{}` content root \
                                     (its world content roots: {})",
                                    self.persona.persona,
                                    c.name(),
                                    self.available()
                                ));
                            }
                            for r in matching {
                                self.add_root(r, allowed, &mut out, &mut seen)?;
                            }
                        }
                    }
                }
                None => {
                    let r = self
                        .persona
                        .content_roots
                        .iter()
                        .filter(|r| r.name == *root)
                        .collect::<Vec<_>>();
                    if r.is_empty() {
                        return Err(format!(
                            "world root `{root}` is not one of persona {}'s content roots (its \
                             world content roots: {})",
                            self.persona.persona,
                            self.available()
                        ));
                    }
                    for r in r {
                        self.add_root(r, allowed, &mut out, &mut seen)?;
                    }
                }
            }
        }
        Ok(out)
    }

    fn add_root<'w>(
        &'w self,
        root: &rsh_core::persona::ContentRoot,
        allowed: &[Collection],
        out: &mut Selection<'w>,
        seen: &mut BTreeSet<(Collection, String)>,
    ) -> Result<(), String> {
        let name = &root.name;
        let (id, collection, entity) = parse_source(&root.source).ok_or_else(|| {
            format!(
                "content root `{name}` is not a world root (`world:<id>/<collection>/<entity>`)"
            )
        })?;
        let world = &self.world;
        if id != world.meta.id {
            return Err(format!(
                "content root `{name}` names world `{id}`, the persona's world is `{}`",
                world.meta.id
            ));
        }
        let c = Collection::from_name(collection)
            .filter(|c| c.has_roots())
            .ok_or_else(|| {
                format!(
                    "content root `{name}`: collection `{collection}` holds nothing a service \
                     here serves"
                )
            })?;
        if !allowed.contains(&c) {
            return Err(format!(
                "content root `{name}` is of collection `{collection}`, which this service does \
                 not serve"
            ));
        }
        let missing = || {
            format!(
                "content root `{name}` names `{collection}/{entity}`, which world `{}` does not \
                 have",
                world.meta.id
            )
        };
        // `*` is everything of the collection on the persona's host.
        let on_host = |host: &HostId| self.host.as_ref().is_none_or(|h| h == host);
        let mut count = 0usize;
        macro_rules! take {
            ($list:expr, $field:ident) => {
                for item in $list.iter() {
                    let wanted = if entity == "*" {
                        on_host(&item.host)
                    } else {
                        item.id.as_str() == entity
                    };
                    if !wanted {
                        continue;
                    }
                    count = count.saturating_add(1);
                    if seen.insert((c, item.id.as_str().to_owned())) {
                        out.$field.push(item);
                    }
                }
            };
        }
        match c {
            Collection::FileTrees => take!(world.content.file_trees, trees),
            Collection::Mailboxes => take!(world.content.mailboxes, mailboxes),
            Collection::Shells => take!(world.content.shells, shells),
            Collection::LogStreams => take!(world.content.log_streams, logs),
            Collection::Directory | Collection::Principals => {}
        }
        if count == 0 {
            return Err(missing());
        }
        Ok(())
    }

    /// The world person with account (or administration account) `account`.
    pub fn person_of(&self, account: &str) -> Option<&Person> {
        self.world.people.iter().find(|p| {
            p.account.eq_ignore_ascii_case(account)
                || p.admin_account
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(account))
        })
    }

    /// The account of person `id`.
    pub fn account_of_person(&self, id: &rsh_world::model::PersonId) -> Option<&str> {
        self.world
            .people
            .iter()
            .find(|p| &p.id == id)
            .map(|p| p.account.as_str())
    }

    /// The display name of `account`: the persona's, else the person's.
    pub fn display_name(&self, account: &str) -> Option<String> {
        self.persona
            .accounts
            .iter()
            .find(|a| a.username.eq_ignore_ascii_case(account))
            .and_then(|a| a.display_name.clone())
            .or_else(|| self.person_of(account).map(|p| p.display_name.clone()))
    }

    /// The account that owns the home tree `tree`.
    pub fn home_owner(&self, tree: &FileTree) -> Option<String> {
        (tree.kind == TreeKind::Home).then_some(())?;
        match tree.owner.as_ref() {
            Some(p) => self.account_of_person(p).map(str::to_owned),
            None => Some(tree.name.clone()),
        }
    }

    /// The numeric ids of accounts, the same for every service of a decoy: the world's
    /// accounts sorted by name, then the persona's that the world does not have.
    pub fn uids(&self, base: u32) -> Uids {
        let mut world: BTreeSet<String> = BTreeSet::new();
        for p in &self.world.people {
            world.insert(p.account.to_lowercase());
            if let Some(a) = &p.admin_account {
                world.insert(a.to_lowercase());
            }
        }
        for s in &self.world.service_accounts {
            world.insert(s.name.to_lowercase());
        }
        let own: BTreeSet<String> = self
            .persona
            .accounts
            .iter()
            .map(|a| a.username.to_lowercase())
            .filter(|n| !world.contains(n))
            .collect();
        let mut map = BTreeMap::new();
        for (i, name) in world.into_iter().chain(own).enumerate() {
            let offset = u32::try_from(i).unwrap_or(u32::MAX);
            map.insert(name, base.saturating_add(offset));
        }
        let next = base.saturating_add(u32::try_from(map.len()).unwrap_or(u32::MAX));
        Uids { map, next }
    }
}

/// The honeytoken kind of a planted value.
fn kind_of(k: TokenKind) -> &'static str {
    match k {
        TokenKind::Password | TokenKind::PasswordHash | TokenKind::SshPrivateKey => "credential",
        TokenKind::PreSharedKey | TokenKind::SnmpCommunity => "config_secret",
        TokenKind::ApiKey => "api_key",
        TokenKind::Url => "url",
        TokenKind::CanaryEmail => "document",
    }
}

/// See [`DecoyWorld::uids`].
#[derive(Debug, Clone)]
pub struct Uids {
    map: BTreeMap<String, u32>,
    next: u32,
}

impl Uids {
    /// The id of `account`; one not known gets the next free one.
    pub fn of(&mut self, account: &str) -> u32 {
        let key = account.to_lowercase();
        if let Some(id) = self.map.get(&key) {
            return *id;
        }
        let id = self.next;
        self.next = self.next.saturating_add(1);
        self.map.insert(key, id);
        id
    }
}
