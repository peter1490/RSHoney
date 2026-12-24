//! Deterministic generation of a world from a seed and a specification.
//!
//! Every step draws from its own labelled stream ([`crate::rng::Seed::stream`]), iterates
//! only over `Vec`s and `BTreeMap`s, and uses no clock: the same seed, specification, packs
//! and catalogue give a byte-identical world.

mod cms;
pub(crate) mod device;
pub(crate) mod directory;
pub(crate) mod dns;
pub(crate) mod evolve;
pub(crate) mod files;
pub(crate) mod hosts;
mod loglines;
pub(crate) mod mail;
mod org;
pub(crate) mod people;
pub(crate) mod shell;
pub(crate) mod system;

use std::collections::BTreeSet;

pub(crate) use people::ALL_DEPARTMENTS_CODE;

use rsh_core::Timestamp;

use crate::catalog::Catalog;
use crate::error::WorldError;
use crate::model::{
    Content, HostRole, Person, PersonId, SlotContext, SlotLocation, TokenKind, TokenLedger,
    TokenSlot, World,
};
use crate::packs::{CountryPack, LanguagePack, Packs, SectorTemplate};
use crate::rng::{Rng, Seed};
use crate::spec::WorldSpec;
use crate::text::{Slots, Template};

/// What generation decided that the caller may want to know (skipped roles, fallbacks).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GenerationReport {
    /// Notes, in generation order.
    pub notes: Vec<String>,
}

/// Generates a world. See the [module documentation](self).
pub fn generate(
    seed: u64,
    spec: &WorldSpec,
    packs: &Packs,
    catalog: &Catalog,
) -> Result<World, WorldError> {
    generate_with_report(seed, spec, packs, catalog).map(|(w, _)| w)
}

/// Generates a world and reports the decisions taken.
pub fn generate_with_report(
    seed: u64,
    spec: &WorldSpec,
    packs: &Packs,
    catalog: &Catalog,
) -> Result<(World, GenerationReport), WorldError> {
    spec.validate()?;
    catalog.validate()?;
    let mut ctx = Ctx::new(seed, spec, packs, catalog)?;
    let base = org::build(&mut ctx)?;
    ctx.w = Some(base.world);
    ctx.site_headcounts = base.site_headcounts;
    people::people(&mut ctx)?;
    org::partners(&mut ctx)?;
    hosts::hosts(&mut ctx)?;
    hosts::ipv6(&mut ctx)?;
    people::service_accounts(&mut ctx)?;
    people::groups(&mut ctx)?;
    hosts::certificates(&mut ctx)?;
    hosts::flows(&mut ctx)?;
    files::file_trees(&mut ctx)?;
    mail::mail(&mut ctx)?;
    cms::cms_sites(&mut ctx)?;
    device::device_configs(&mut ctx)?;
    if spec.content.network_devices {
        device::network_configs(&mut ctx)?;
    }
    shell::shells(&mut ctx)?;
    system::systems(&mut ctx)?;
    shell::logs(&mut ctx)?;
    if spec.content.directory {
        directory::directory(&mut ctx)?;
    }
    if spec.content.dns_zones {
        let zones = dns::zones(ctx.w()?, &ctx.packs.naming.dns);
        ctx.wm()?.content.dns_zones = zones;
    }
    let notes = std::mem::take(&mut ctx.notes);
    let world = ctx.into_world()?;
    Ok((world, GenerationReport { notes }))
}

/// Generation context: inputs, chosen packs and the world under construction.
pub(crate) struct Ctx<'a> {
    pub seed: Seed,
    pub spec: &'a WorldSpec,
    pub packs: &'a Packs,
    pub catalog: &'a Catalog,
    pub country: &'a CountryPack,
    pub sector: &'a SectorTemplate,
    pub lang: &'a LanguagePack,
    /// Reference time, Unix seconds.
    pub now: i64,
    pub w: Option<World>,
    pub notes: Vec<String>,
    pub site_headcounts: Vec<u32>,
    /// Every logon name in use (lower case): people, admin accounts, service accounts.
    pub accounts: BTreeSet<String>,
}

impl<'a> Ctx<'a> {
    pub fn new(
        seed: u64,
        spec: &'a WorldSpec,
        packs: &'a Packs,
        catalog: &'a Catalog,
    ) -> Result<Self, WorldError> {
        let country = packs
            .country(&spec.country)
            .ok_or_else(|| WorldError::Pack(format!("no country pack `{}`", spec.country)))?;
        let sector = packs
            .sector(&spec.sector)
            .ok_or_else(|| WorldError::Pack(format!("no sector `{}`", spec.sector)))?;
        let lang_code = spec
            .language
            .clone()
            .or_else(|| country.languages.first().cloned())
            .unwrap_or_else(|| "en".into());
        let lang = packs
            .language(&lang_code)
            .ok_or_else(|| WorldError::Pack(format!("no language pack `{lang_code}`")))?;
        Ok(Self {
            seed: Seed(seed),
            spec,
            packs,
            catalog,
            country,
            sector,
            lang,
            now: spec.reference_time.unix_seconds(),
            w: None,
            notes: Vec::new(),
            site_headcounts: Vec::new(),
            accounts: BTreeSet::new(),
        })
    }

    /// A context over an existing world (refresh), with `now` set to `now`.
    pub fn for_world(
        world: World,
        now: i64,
        packs: &'a Packs,
        catalog: &'a Catalog,
        spec: &'a WorldSpec,
    ) -> Result<Self, WorldError> {
        let mut ctx = Self::new(world.meta.seed, spec, packs, catalog)?;
        ctx.now = now;
        for p in &world.people {
            ctx.accounts.insert(p.account.to_ascii_lowercase());
            if let Some(a) = &p.admin_account {
                ctx.accounts.insert(a.to_ascii_lowercase());
            }
        }
        for s in &world.service_accounts {
            ctx.accounts.insert(s.name.to_ascii_lowercase());
        }
        ctx.w = Some(world);
        Ok(ctx)
    }

    pub fn w(&self) -> Result<&World, WorldError> {
        self.w
            .as_ref()
            .ok_or_else(|| WorldError::Generation("world not initialised".into()))
    }

    pub fn wm(&mut self) -> Result<&mut World, WorldError> {
        self.w
            .as_mut()
            .ok_or_else(|| WorldError::Generation("world not initialised".into()))
    }

    pub fn into_world(self) -> Result<World, WorldError> {
        self.w
            .ok_or_else(|| WorldError::Generation("world not initialised".into()))
    }

    pub fn stream(&self, label: &str) -> Rng {
        self.seed.stream(label)
    }

    pub fn note(&mut self, note: String) {
        self.notes.push(note);
    }

    /// Renders a template from the language pack.
    pub fn render(
        &self,
        id: &str,
        src: &str,
        slots: &Slots,
        rng: &mut Rng,
    ) -> Result<String, WorldError> {
        let t = Template::parse(src).map_err(|e| WorldError::template(id, e))?;
        t.render(slots, rng)
            .map_err(|e| WorldError::template(id, e))
    }
}

/// Timestamp from Unix seconds (saturating to the epoch on overflow, which generation never
/// produces).
pub(crate) fn ts(secs: i64) -> Timestamp {
    Timestamp::from_unix_seconds(secs).unwrap_or(Timestamp::UNIX_EPOCH)
}

/// Unix seconds of a timestamp.
pub(crate) fn secs(t: Timestamp) -> i64 {
    t.unix_seconds()
}

/// The marker written into content where a honeytoken belongs.
pub fn token_marker(slot: &crate::model::SlotId) -> String {
    format!("{{{{token:{slot}}}}}")
}

/// Registers a new honeytoken slot and returns its marker.
pub(crate) fn new_slot(
    tokens: &mut TokenLedger,
    kind: TokenKind,
    location: SlotLocation,
    context: SlotContext,
    created: i64,
) -> (crate::model::SlotId, String) {
    let n = crate::model::next_number(tokens.slots.iter().map(|s| s.id.number()));
    let id = crate::model::SlotId::new(n);
    let marker = token_marker(&id);
    tokens.slots.push(TokenSlot {
        id: id.clone(),
        kind,
        location,
        context,
        created: ts(created),
    });
    (id, marker)
}

/// The token kind a `token.<name>` template slot asks for.
pub(crate) fn token_kind_of_slot(name: &str) -> Option<TokenKind> {
    Some(match name.strip_prefix("token.")? {
        "password" => TokenKind::Password,
        "password_hash" => TokenKind::PasswordHash,
        "psk" => TokenKind::PreSharedKey,
        "snmp_community" => TokenKind::SnmpCommunity,
        "ssh_key" => TokenKind::SshPrivateKey,
        "api_key" => TokenKind::ApiKey,
        "url" => TokenKind::Url,
        "canary_email" => TokenKind::CanaryEmail,
        _ => return None,
    })
}

/// Registers a slot for every `token.<kind>` slot that `src` uses and binds the slot's
/// marker in `slots`, so the rendered text carries markers that [`crate::tokens`] fills.
pub(crate) fn plant_tokens(
    tokens: &mut TokenLedger,
    id: &str,
    src: &str,
    location: &SlotLocation,
    context: &SlotContext,
    created: i64,
    slots: &mut Slots,
) -> Result<Vec<crate::model::SlotId>, WorldError> {
    let t = Template::parse(src).map_err(|e| WorldError::template(id, e))?;
    let mut planted = Vec::new();
    for name in t.slot_names() {
        if !name.starts_with("token.") {
            continue;
        }
        let kind = token_kind_of_slot(&name).ok_or_else(|| {
            WorldError::Pack(format!("template `{id}`: unknown token slot `{name}`"))
        })?;
        let (slot, marker) = new_slot(tokens, kind, location.clone(), context.clone(), created);
        slots.set(name, marker);
        planted.push(slot);
    }
    Ok(planted)
}

/// Slots describing the organisation, available to every template.
pub(crate) fn org_slots(w: &World, lang: &LanguagePack, now: i64, slots: &mut Slots) {
    let o = &w.organisation;
    let date = o.calendar.zone.local_date(now);
    slots
        .set("org.name", o.name.clone())
        .set("org.short", crate::text::capitalise(&o.short_name))
        .set("domain.public", w.domains.public.clone())
        .set("domain.mail", w.domains.mail.clone())
        .set("domain.internal", w.domains.internal.clone())
        .set("founded", o.founded.to_string())
        .set("age", (date.year - o.founded).max(1).to_string())
        .set("headcount", o.headcount.to_string())
        .set("site_count", w.sites.len().to_string())
        .set("year", date.year.to_string())
        .set("prev_year", (date.year - 1).to_string())
        .set("next_year", (date.year + 1).to_string())
        .set(
            "month",
            lang.months
                .get(usize::from(date.month.saturating_sub(1)))
                .cloned()
                .unwrap_or_default(),
        )
        .set("quarter", format!("Q{}", (date.month - 1) / 3 + 1));
    if let Some(hq) = w.sites.first() {
        slots.set("site.city", hq.city.clone());
    }
}

/// Date-dependent slots for an instant.
pub(crate) fn date_slots(w: &World, lang: &LanguagePack, at: i64, slots: &mut Slots) {
    let zone = &w.organisation.calendar.zone;
    let date = zone.local_date(at);
    let days = date.days();
    let jan1 = crate::calendar::days_from_civil(date.year, 1, 1);
    let week = (days - jan1) / 7 + 1;
    slots
        .set("year", date.year.to_string())
        .set("prev_year", (date.year - 1).to_string())
        .set("next_year", (date.year + 1).to_string())
        .set(
            "month",
            lang.months
                .get(usize::from(date.month.saturating_sub(1)))
                .cloned()
                .unwrap_or_default(),
        )
        .set("day", date.day.to_string())
        .set("week", week.to_string())
        .set("quarter", format!("Q{}", (date.month - 1) / 3 + 1));
}

/// Slots for a person under `prefix` (`from`, `to`, `person`).
pub(crate) fn person_slots(w: &World, p: &Person, prefix: &str, slots: &mut Slots) {
    let dept = w
        .departments
        .iter()
        .find(|d| d.id == p.department)
        .map(|d| d.name.clone())
        .unwrap_or_default();
    slots
        .set(format!("{prefix}.given"), p.given_name.clone())
        .set(format!("{prefix}.surname"), p.surname.clone())
        .set(format!("{prefix}.display_name"), p.display_name.clone())
        .set(format!("{prefix}.title"), p.title.clone())
        .set(format!("{prefix}.department"), dept)
        .set(format!("{prefix}.phone"), p.phone_ext.clone())
        .set(format!("{prefix}.email"), p.email.clone())
        .set(format!("{prefix}.account"), p.account.clone());
}

/// Slots for an external organisation (`partner.*`).
pub(crate) fn partner_slots(p: &crate::model::Partner, slots: &mut Slots) {
    slots
        .set("partner.name", p.name.clone())
        .set("partner.short", p.short_name.clone());
    if let Some(c) = p.contacts.first() {
        slots.set("partner.contact", c.name.clone());
    }
}

/// People active (hired and not gone) at `at`.
pub(crate) fn active_at(p: &Person, at: i64) -> bool {
    secs(p.hired) <= at && p.left.is_none_or(|l| at < secs(l))
}

/// The empty content and ledger, for the initial world.
pub(crate) fn empty_content() -> (Content, TokenLedger) {
    (Content::default(), TokenLedger::default())
}

/// Hosts of a role, decoys first, in identifier order otherwise.
pub(crate) fn hosts_of_role(w: &World, role: HostRole) -> Vec<usize> {
    let mut v: Vec<usize> = w
        .hosts
        .iter()
        .enumerate()
        .filter(|(_, h)| h.role == role)
        .map(|(i, _)| i)
        .collect();
    v.sort_by_key(|&i| w.hosts.get(i).map(|h| !h.decoy).unwrap_or(true));
    v
}

/// Person by identifier.
pub(crate) fn person<'w>(w: &'w World, id: &PersonId) -> Option<&'w Person> {
    w.people
        .get(usize::try_from(id.number()?.checked_sub(1)?).ok()?)
        .filter(|p| &p.id == id)
        .or_else(|| w.people.iter().find(|p| &p.id == id))
}
