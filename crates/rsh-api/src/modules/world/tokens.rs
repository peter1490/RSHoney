//! The honeytokens of a generated world. The builder leaves a slot wherever a secret belongs
//! (`{{token:…}}` in text, a slot identifier in device configurations). Before the world is
//! frozen [`mint`] gives every slot a value from the honeytoken minter and writes it into the
//! world, and [`record`] keeps each token in the honeytoken store with the decoys it is planted
//! on, so that a trip is attributed to them. The token of a slot has an identifier derived from
//! the world, the slot and what the slot stands for: building the same definition again finds
//! the same tokens and plants the same values. A retired token is replaced by a new one. No two
//! tokens hold the same value. The frozen world shows the values in clear, so [`withhold`]
//! registers it as built from something marked before it is stored.
//! [`link_personas`] adds the decoys that come to use a world after it was generated.

use std::collections::{BTreeMap, BTreeSet};

use rsh_core::event::HoneytokenKind;
use rsh_core::fleet::catalogue::world_of;
use rsh_core::fleet::{Decoy, LifecycleState};
use rsh_core::persona::Persona;
use rsh_core::ports::SecretBox;
use rsh_core::{DecoyId, HoneytokenId, Sha256Digest, Timestamp};
use rsh_world::model::{TokenKind as SlotKind, TokenSlot};
use rsh_world::{MintedToken, TokenMinter as SlotMinter, World, WorldError, fill_tokens};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::model::WorldDefinition;
use crate::app::Ctx;
use crate::audit::AuditEvent;
use crate::backend::objects::BuiltObject;
use crate::backend::projected::derived_uuid;
use crate::error::ApiError;
use crate::ids::{PlacementId, WorldId};
use crate::modules::credentials::honey::{HoneyCredential, HoneyCredentialStore};
use crate::modules::honeytokens::{
    Honeytoken, MintRequest, Placement, PlacementMethod, StoredHoneytoken, TOKEN_VALUE_CONTEXT,
    TokenClass, TokenDescriptor, TokenMinter, TokenState, token_value_context,
};
use crate::modules::sessions::marks::register_built;
use crate::modules::shared::repo_of;
use crate::store::{Repository, StoreError};

/// Most slots of one world.
pub const MAX_WORLD_TOKENS: usize = 20_000;
/// Most token identifiers tried for one slot. An identifier is passed over when its token is
/// retired, or when the minter gives it a value another token holds (a descriptor can have few
/// placements: two identifiers then get the same value).
const MAX_TRIES: u32 = 512;
/// Most planted tokens recorded, all worlds together.
pub const MAX_PLACES: usize = 200_000;
/// Most records scanned.
const SCAN: usize = 100_000;
/// Most token identifiers named in the audit record of a build.
const MAX_AUDITED_IDS: usize = 500;
/// A frozen world holds none of these: a client would be shown them.
const UNFILLED: &str = "{{token:";
const SYNTHETIC_HASH: &str = "$synthetic-hash$";

/// Where the token of a world slot is planted: what ties decoys to it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorldToken {
    /// The honeytoken.
    pub token: HoneytokenId,
    /// World definition.
    pub world: WorldId,
    /// Its slug.
    pub slug: String,
    /// Slot in the generated world.
    pub slot: String,
    /// Collection of the slot (`messages`, `file_trees`, `shells`…).
    pub collection: String,
    /// Entity of the collection.
    pub entity: String,
    /// Field of the entity.
    pub field: String,
    /// Mailboxes that hold the message of a slot in a message.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mailboxes: Vec<String>,
    /// World host the token is planted on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Its fully qualified name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    /// Its host name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

impl WorldToken {
    fn location(&self) -> String {
        let mut s = format!(
            "world:{}/{}/{}/{}",
            self.slug, self.collection, self.entity, self.field
        );
        if let Some(h) = &self.fqdn {
            s.push_str(" on ");
            s.push_str(h);
        }
        crate::error::clip(&s, 1000)
    }
}

/// A token to store: its record and, for a credential, the secret credential intelligence
/// hashes.
struct NewToken {
    stored: StoredHoneytoken,
    secret: String,
}

/// What [`mint`] prepared and [`record`] writes once the world is frozen.
#[derive(Default)]
pub struct Planting {
    tokens: Vec<WorldToken>,
    new: Vec<NewToken>,
}

impl Planting {
    /// Slots filled.
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    /// True when the world had no slot to fill.
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }
}

/// The values already chosen, as the builder asks for them.
struct Chosen(BTreeMap<String, MintedToken>);

impl SlotMinter for Chosen {
    fn name(&self) -> &str {
        "rshoney-honeytoken"
    }

    fn mint(&mut self, slot: &TokenSlot) -> Result<MintedToken, WorldError> {
        self.0
            .remove(slot.id.as_str())
            .ok_or_else(|| WorldError::Mint(format!("no value for {}", slot.id)))
    }
}

/// The token family of a slot, and whether only a descriptor of that family will do (a value of
/// another form in a password file or a key file gives the decoy away).
fn wanted(kind: SlotKind) -> (HoneytokenKind, TokenClass, bool) {
    use HoneytokenKind as K;
    use TokenClass as C;
    match kind {
        SlotKind::Password => (K::Credential, C::Password, false),
        SlotKind::PasswordHash => (K::ConfigSecret, C::PasswordHash, true),
        SlotKind::PreSharedKey => (K::ConfigSecret, C::PreSharedKey, false),
        SlotKind::SnmpCommunity => (K::ConfigSecret, C::CommunityString, false),
        SlotKind::SshPrivateKey => (K::ConfigSecret, C::PrivateKey, true),
        SlotKind::ApiKey => (K::ApiKey, C::ApiKey, false),
        SlotKind::Url => (K::Url, C::CanaryUrl, false),
        SlotKind::CanaryEmail => (K::DnsName, C::CanaryDns, false),
    }
}

/// The development minter (`dev-<kind>`, one per kind): nothing it mints is real, so any of its
/// descriptors stands in for a family it lacks.
fn development(all: &[TokenDescriptor]) -> bool {
    all.iter()
        .all(|d| d.id == format!("dev-{}", d.kind.as_str().replace('_', "-")))
}

/// The descriptor to mint a slot from (`None`: the kind's default).
fn descriptor(all: &[TokenDescriptor], slot: SlotKind) -> Result<Option<String>, String> {
    let (kind, class, exact) = wanted(slot);
    let mut fits: Vec<&TokenDescriptor> = all.iter().filter(|d| d.kind == kind).collect();
    fits.sort_by_key(|d| !d.default);
    if let Some(d) = fits.iter().find(|d| d.class == class) {
        return Ok(Some(d.id.clone()));
    }
    if (!exact || development(all)) && fits.iter().any(|d| d.default) {
        return Ok(None);
    }
    Err(format!(
        "the world needs a honeytoken of class `{}` (kind `{}`) and the honeytoken minter has no \
         descriptor for it: add one to the kinds file",
        class.as_str(),
        kind.as_str()
    ))
}

/// What is written into the world for a minted value. A canary address is one under the minted
/// name, so that mail to it resolves it.
fn planted(kind: SlotKind, value: &str) -> String {
    match kind {
        SlotKind::CanaryEmail => format!("contact@{value}"),
        _ => value.to_owned(),
    }
}

/// The identifier of the token of `slot`, the `n`-th after retired ones.
fn token_id(world: WorldId, slot: &TokenSlot, n: u32) -> Result<HoneytokenId, String> {
    let key = serde_json::to_string(&(
        "world-token",
        world.to_string(),
        slot.id.as_str(),
        slot.kind,
        &slot.location,
        &slot.context,
        n,
    ))
    .map_err(|_| "a token slot could not be named".to_owned())?;
    let at = slot.created.unix_seconds().saturating_mul(1000);
    HoneytokenId::from_uuid(derived_uuid(at, &key))
        .map_err(|_| "a token slot could not be named".to_owned())
}

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// The token an earlier build gave `slot` that is still in use; `earlier` holds the tokens
/// planted in that slot so far.
async fn kept(
    repo: &dyn Repository<StoredHoneytoken>,
    world: WorldId,
    slot: &TokenSlot,
    earlier: &BTreeSet<HoneytokenId>,
) -> Result<Option<(HoneytokenId, StoredHoneytoken)>, String> {
    for n in 0..MAX_TRIES {
        let id = token_id(world, slot, n)?;
        if !earlier.contains(&id) {
            continue;
        }
        if let Some(v) = repo.get(&id.to_string()).await.map_err(text)?
            && v.value.token.state != TokenState::Retired
        {
            return Ok(Some((id, v.value)));
        }
    }
    Ok(None)
}

/// Gives every unfilled slot of `world` the value of its token, minting it when the store holds
/// none, and writes the values into the world. Nothing is stored: [`record`] does that once the
/// world is frozen.
pub async fn mint(ctx: &Ctx, def: &WorldDefinition, world: &mut World) -> Result<Planting, String> {
    let filled: BTreeSet<&str> = world
        .tokens
        .placements
        .iter()
        .map(|p| p.slot.as_str())
        .collect();
    let slots: Vec<TokenSlot> = world
        .tokens
        .slots
        .iter()
        .filter(|s| !filled.contains(s.id.as_str()))
        .cloned()
        .collect();
    if slots.is_empty() {
        return Ok(Planting::default());
    }
    if slots.len() > MAX_WORLD_TOKENS {
        return Err(format!("more than {MAX_WORLD_TOKENS} honeytoken slots"));
    }
    let id = def.id.ok_or("the world definition has no identifier")?;
    let minter = ctx.port::<dyn TokenMinter>().map_err(text)?;
    let sbox = ctx.port::<dyn SecretBox>().map_err(text)?;
    let repo = ctx
        .port::<dyn Repository<StoredHoneytoken>>()
        .map_err(text)?;
    let descriptors = minter.descriptors();
    // The tokens earlier builds planted in the slots of this world.
    let places = ctx.port::<dyn Repository<WorldToken>>().map_err(text)?;
    let mut earlier: BTreeMap<String, BTreeSet<HoneytokenId>> = BTreeMap::new();
    for (_, v) in places.scan(MAX_PLACES).await.map_err(text)? {
        if v.value.world == id {
            let slot = earlier.entry(v.value.slot).or_default();
            slot.insert(v.value.token);
        }
    }
    // The values tokens hold (keyed hashes): a trip is attributed by value, so no two tokens
    // may hold the same one.
    let mut taken: BTreeSet<String> = repo
        .scan(SCAN)
        .await
        .map_err(text)?
        .into_iter()
        .map(|(_, v)| v.value.token.value_hash)
        .collect();
    let hosts: BTreeMap<&str, (&str, &str)> = world
        .hosts
        .iter()
        .map(|h| (h.id.as_str(), (h.fqdn.as_str(), h.hostname.as_str())))
        .collect();
    let mailboxes: BTreeMap<&str, Vec<String>> = world
        .content
        .messages
        .iter()
        .map(|m| {
            let held = m.deliveries.iter().map(|d| d.mailbox.to_string());
            (m.id.as_str(), held.collect())
        })
        .collect();
    let now = ctx.now();
    let me = ctx.principal().id.clone();
    let campaign = format!("world:{}", def.slug);
    let mut out = Planting::default();
    let mut values = BTreeMap::new();
    for slot in &slots {
        let (kind, _, _) = wanted(slot.kind);
        let host = slot.context.planted_on.as_ref().map(|h| h.as_str());
        let names = host.and_then(|h| hosts.get(h));
        let mut place = WorldToken {
            token: token_id(id, slot, 0)?,
            world: id,
            slug: def.slug.clone(),
            slot: slot.id.to_string(),
            collection: slot.location.collection.clone(),
            entity: slot.location.entity.clone(),
            field: slot.location.field.clone(),
            mailboxes: (slot.location.collection == "messages")
                .then(|| mailboxes.get(slot.location.entity.as_str()))
                .flatten()
                .cloned()
                .unwrap_or_default(),
            host: host.map(str::to_owned),
            fqdn: names.map(|(f, _)| (*f).to_owned()),
            hostname: names.map(|(_, h)| (*h).to_owned()),
        };
        let mut stored = match earlier.get(slot.id.as_str()) {
            Some(mine) => kept(repo.as_ref(), id, slot, mine).await?,
            None => None,
        };
        let mut minted_value = None;
        // The descriptor whose values were all held by other tokens so far.
        let mut crowded = None;
        for n in 0..MAX_TRIES {
            if stored.is_some() || minted_value.is_some() {
                break;
            }
            let token = token_id(id, slot, n)?;
            if let Some(v) = repo.get(&token.to_string()).await.map_err(text)? {
                if v.value.token.state != TokenState::Retired {
                    stored = Some((token, v.value));
                }
                continue;
            }
            let minted = minter
                .mint(&MintRequest {
                    kind,
                    descriptor: descriptor(&descriptors, slot.kind)?,
                    token_id: token,
                })
                .await
                .map_err(text)?;
            let value_hash = sbox
                .keyed_hash(TOKEN_VALUE_CONTEXT, minted.value.as_bytes())
                .await
                .map_err(|_| "the secret service is unavailable".to_owned())?;
            if !taken.insert(value_hash.clone()) {
                crowded = Some(minted.descriptor);
                tokio::task::yield_now().await;
                continue;
            }
            let sealed = sbox
                .seal(&token_value_context(token), minted.value.as_bytes())
                .await
                .map_err(|_| "the secret service is unavailable".to_owned())?;
            place.token = token;
            // The user name of a planted password is the account the world gives it to.
            let username = (kind == HoneytokenKind::Credential)
                .then(|| slot.context.account.clone())
                .flatten();
            let record = Honeytoken {
                id: token,
                name: crate::error::clip(
                    &format!("world {}: {} ({})", def.slug, slot.context.purpose, slot.id)
                        .replace(char::is_control, " "),
                    190,
                ),
                kind,
                descriptor: minted.descriptor.clone(),
                class: minted.class,
                description: Some(place.location()),
                campaign: Some(campaign.clone()),
                tags: vec![crate::error::clip(&campaign, 60)],
                state: TokenState::Active,
                username,
                value_hash,
                value_length: u32::try_from(minted.value.chars().count()).unwrap_or(u32::MAX),
                registry_id: minted.registry_id.clone(),
                minter_placement: minted.minter_placement,
                key_id: minted.key_id,
                decoys: Vec::new(),
                expires_at: None,
                created_at: now,
                created_by: me.clone(),
                updated_at: now,
                updated_by: me.clone(),
            };
            out.new.push(NewToken {
                stored: StoredHoneytoken {
                    token: record,
                    sealed_value: sealed,
                },
                secret: minted.value.clone(),
            });
            minted_value = Some(minted.value);
        }
        let value = if let Some((token, kept)) = stored {
            place.token = token;
            let bytes = sbox
                .open(&token_value_context(token), &kept.sealed_value)
                .await
                .map_err(|_| format!("the value of honeytoken {token} could not be opened"))?;
            String::from_utf8(bytes).map_err(|_| format!("honeytoken {token} is not text"))?
        } else if let Some(value) = minted_value {
            value
        } else if let Some(d) = crowded {
            return Err(format!(
                "the honeytoken descriptor `{d}` has too few placements: {MAX_TRIES} tries gave \
                 slot {} no value that another token does not hold",
                slot.id
            ));
        } else {
            return Err(format!(
                "every token of slot {} is retired ({MAX_TRIES} of them)",
                slot.id
            ));
        };
        let token = place.token;
        let value = planted(slot.kind, &value);
        // A field of a password file line.
        if slot.kind == SlotKind::PasswordHash && value.contains([':', '\n', '\r']) {
            return Err(format!(
                "the value minted for slot {} is not a password hash",
                slot.id
            ));
        }
        values.insert(
            slot.id.to_string(),
            MintedToken {
                token_ref: token.to_string(),
                value,
            },
        );
        out.tokens.push(place);
    }
    fill_tokens(world, &mut Chosen(values)).map_err(text)?;
    Ok(out)
}

/// Refuses frozen content a decoy must not serve.
pub fn check_frozen(canonical: &[u8]) -> Result<(), String> {
    let holds = |needle: &str| {
        canonical
            .windows(needle.len())
            .any(|w| w == needle.as_bytes())
    };
    if holds(SYNTHETIC_HASH) {
        return Err(format!(
            "the world holds a synthetic password-hash marker (`{SYNTHETIC_HASH}`) where a decoy \
             would show it: the honeytoken descriptor of class `password_hash` must mint real \
             password hashes"
        ));
    }
    if holds(UNFILLED) {
        return Err(format!(
            "the world still holds a honeytoken slot with no value (`{UNFILLED}…}}}}`)"
        ));
    }
    Ok(())
}

/// Registers the frozen world, which shows its tokens in clear, as built from something marked,
/// before it is stored: `downloadObject` then gives it only to who reads clear passwords, as a
/// reveal. The farm nodes get it through their own route.
pub async fn withhold(ctx: &Ctx, canonical: &[u8]) -> Result<(), String> {
    let repo = ctx.port::<dyn Repository<BuiltObject>>().map_err(text)?;
    let sha = Sha256Digest::of(canonical);
    let record = BuiltObject {
        what: "world".into(),
        reference: sha.to_hex(),
        size: u64::try_from(canonical.len()).unwrap_or(u64::MAX),
        built_at: ctx.now(),
        marked: true,
    };
    if register_built(repo.as_ref(), &sha, record).await {
        Ok(())
    } else {
        Err("the generated world could not be recorded as protected".into())
    }
}

/// Stores the tokens of a frozen world: the new ones, where each is planted, and the decoys
/// that use the world now. Recorded in the audit log first.
pub async fn record(ctx: &Ctx, def: &WorldDefinition, planting: Planting) -> Result<(), String> {
    if planting.is_empty() {
        return Ok(());
    }
    let Some(world) = def.id else {
        return Err("the world definition has no identifier".into());
    };
    let new_ids: Vec<HoneytokenId> = planting
        .new
        .iter()
        .take(MAX_AUDITED_IDS)
        .map(|n| n.stored.token.id)
        .collect();
    ctx.audit(
        AuditEvent::object("world", world)
            .action("world.honeytokens")
            .detail(json!({
                "planted": planting.tokens.len(),
                "created": planting.new.len(),
                "honeytokens": new_ids,
            })),
    )
    .await
    .map_err(text)?;
    let repo = ctx
        .port::<dyn Repository<StoredHoneytoken>>()
        .map_err(text)?;
    let places = ctx.port::<dyn Repository<WorldToken>>().map_err(text)?;
    // Where each is planted first: a token without it could never be tied to a decoy.
    for t in &planting.tokens {
        match places.insert(&t.token.to_string(), t.clone()).await {
            Ok(_) | Err(StoreError::AlreadyExists) => {}
            Err(e) => return Err(text(e)),
        }
    }
    for new in planting.new {
        let id = new.stored.token.id.to_string();
        let token = new.stored.token.clone();
        match repo.insert(&id, new.stored).await {
            Ok(_) => {}
            Err(StoreError::AlreadyExists) => match repo.get(&id).await.map_err(text)? {
                Some(k) if k.value.token.value_hash == token.value_hash => continue,
                Some(_) => {
                    return Err(
                        "another build of this world made its tokens meanwhile: generate again"
                            .into(),
                    );
                }
                // No record under this identifier: another token holds the value.
                None => {
                    return Err(format!(
                        "another honeytoken was given the value of {id} meanwhile: generate again"
                    ));
                }
            },
            Err(e) => return Err(text(e)),
        }
        register_credential(ctx, world, &token, &planting.tokens, &new.secret).await;
    }
    let personas: Vec<Persona> = repo_of::<Persona>(ctx)
        .map_err(text)?
        .scan(SCAN)
        .await
        .map_err(text)?
        .into_iter()
        .map(|(_, v)| v.value.spec)
        .filter(|p| claims(p, world, &def.slug))
        .collect();
    link(ctx, &planting.tokens, &personas).await.map_err(text)
}

/// Hands a planted password to credential intelligence, as `createHoneytoken` does, so that a
/// later use of it is recognised. The token exists whatever happens here.
async fn register_credential(
    ctx: &Ctx,
    world: WorldId,
    token: &Honeytoken,
    places: &[WorldToken],
    secret: &str,
) {
    let Some(username) = token.username.clone() else {
        return;
    };
    let Ok(store) = ctx.port::<dyn HoneyCredentialStore>() else {
        tracing::warn!(%world, token = %token.id, "no honey-credential store");
        return;
    };
    let location = places
        .iter()
        .find(|p| p.token == token.id)
        .map_or_else(|| "world".to_owned(), WorldToken::location);
    let credential = HoneyCredential {
        id: token.id.to_string(),
        username,
        domain: None,
        planted_at: location,
        planted_on: token.created_at,
        decoy_id: None,
        campaign: token.campaign.clone(),
        honeytoken_id: Some(token.id),
        uses: 0,
        partial_uses: 0,
        last_used_at: None,
        used_from: Vec::new(),
        used_on: Vec::new(),
    };
    if let Err(e) = store.register(credential, secret.as_bytes()).await {
        tracing::warn!(error = %e, token = %token.id, "credential token not registered");
    }
}

/// Whether `persona` takes content from the world `id` / `slug`.
fn claims(persona: &Persona, id: WorldId, slug: &str) -> bool {
    let names = |r: &str| r == slug || r == id.to_string();
    persona.world.as_ref().is_some_and(|w| names(&w.id))
        || persona
            .content_roots
            .iter()
            .any(|r| world_of(&r.source).is_some_and(names))
}

/// Whether a decoy of `persona` serves the token at `t`: the persona stands for the host it is
/// planted on (as the farm decides it: its `world_host` fact, else the host's names), or one of
/// its content roots names the tree, shell or mailbox that holds it.
fn serves(persona: &Persona, t: &WorldToken) -> bool {
    if !claims(persona, t.world, &t.slug) {
        return false;
    }
    let on_host = match persona.facts.get("world_host").and_then(|v| v.as_str()) {
        Some(h) => t.host.as_deref() == Some(h),
        None => {
            t.fqdn
                .as_deref()
                .is_some_and(|f| f.eq_ignore_ascii_case(&persona.fqdn()))
                || t.hostname
                    .as_deref()
                    .is_some_and(|h| h.eq_ignore_ascii_case(&persona.host.hostname))
        }
    };
    on_host
        || persona.content_roots.iter().any(|r| {
            let mut parts = r.source.splitn(3, '/').skip(1);
            let (Some(collection), Some(entity)) = (parts.next(), parts.next()) else {
                return false;
            };
            world_of(&r.source).is_some_and(|w| w == t.slug || w == t.world.to_string())
                && ((collection == t.collection && entity == t.entity)
                    || (collection == "mailboxes" && t.mailboxes.iter().any(|m| m == entity)))
        })
}

fn placement_id(token: &Honeytoken, decoy: Option<DecoyId>) -> Result<PlacementId, StoreError> {
    let key = format!(
        "world-placement/{}/{}",
        token.id,
        decoy.map(|d| d.to_string()).unwrap_or_default()
    );
    let at = token.created_at.unix_seconds().saturating_mul(1000);
    PlacementId::from_uuid(derived_uuid(at, &key))
        .map_err(|e| StoreError::Unavailable(e.to_string()))
}

async fn place(
    repo: &dyn Repository<Placement>,
    token: &Honeytoken,
    decoy: Option<DecoyId>,
    location: String,
    now: Timestamp,
) -> Result<(), StoreError> {
    let id = placement_id(token, decoy)?;
    let placement = Placement {
        id,
        token_id: token.id,
        method: PlacementMethod::Planted,
        decoy_id: decoy,
        location,
        session_id: None,
        source_ip: None,
        planted_at: now,
    };
    match repo.insert(&id.to_string(), placement).await {
        Ok(_) | Err(StoreError::AlreadyExists) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Ties each of `tokens` to the decoys (not retired) of `personas` that serve it: the token
/// names them and has a placement on each. A token no decoy serves has a placement without one.
async fn link(ctx: &Ctx, tokens: &[WorldToken], personas: &[Persona]) -> Result<(), ApiError> {
    let decoys: Vec<Decoy> = repo_of::<Decoy>(ctx)?
        .scan(SCAN)
        .await?
        .into_iter()
        .map(|(_, v)| v.value.spec)
        .filter(|d| d.lifecycle != LifecycleState::Retired)
        .collect();
    let repo = ctx.port::<dyn Repository<StoredHoneytoken>>()?;
    let places = ctx.port::<dyn Repository<Placement>>()?;
    let now = ctx.now();
    for t in tokens {
        let serving: BTreeSet<DecoyId> = personas
            .iter()
            .filter(|p| serves(p, t))
            .filter_map(|p| p.id)
            .flat_map(|id| decoys.iter().filter(move |d| d.persona == id))
            .map(|d| d.id)
            .collect();
        let key = t.token.to_string();
        let mut tried = 0;
        let token = loop {
            let Some(cur) = repo.get(&key).await? else {
                break None;
            };
            let missing: Vec<DecoyId> = serving
                .iter()
                .filter(|d| !cur.value.token.decoys.contains(d))
                .copied()
                .collect();
            if missing.is_empty() {
                break Some(cur.value.token);
            }
            let mut next = cur.value.clone();
            next.token.decoys.extend(missing);
            next.token.decoys.sort();
            next.token.updated_at = now;
            next.token.updated_by = ctx.principal().id.clone();
            match repo.update(&key, cur.revision, next).await {
                Ok(v) => break Some(v.value.token),
                Err(StoreError::Conflict { .. }) if tried < 3 => tried += 1,
                Err(e) => return Err(e.into()),
            }
        };
        let Some(token) = token else { continue };
        for d in &serving {
            place(places.as_ref(), &token, Some(*d), t.location(), now).await?;
        }
        let nowhere = placement_id(&token, None)?.to_string();
        if token.decoys.is_empty() {
            place(places.as_ref(), &token, None, t.location(), now).await?;
        } else if let Some(p) = places.get(&nowhere).await? {
            places.delete(&nowhere, p.revision).await?;
        }
    }
    Ok(())
}

/// Ties the tokens of the worlds `personas` take content from to the decoys of those personas:
/// a decoy deployed after its world was generated gets them here. A failure is logged: it never
/// holds a decoy back.
pub async fn link_personas(ctx: &Ctx, personas: &[&Persona]) {
    if let Err(e) = tie(ctx, personas).await {
        tracing::warn!(error = %e, "world honeytokens not tied to their decoys");
    }
}

async fn tie(ctx: &Ctx, personas: &[&Persona]) -> Result<(), ApiError> {
    let places = ctx.port::<dyn Repository<WorldToken>>()?;
    let tokens: Vec<WorldToken> = places
        .scan(SCAN)
        .await?
        .into_iter()
        .map(|(_, v)| v.value)
        .filter(|t| personas.iter().any(|p| claims(p, t.world, &t.slug)))
        .collect();
    if tokens.is_empty() {
        return Ok(());
    }
    let personas: Vec<Persona> = personas.iter().map(|p| (*p).clone()).collect();
    link(ctx, &tokens, &personas).await
}
