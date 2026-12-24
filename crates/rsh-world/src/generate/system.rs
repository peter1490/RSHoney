//! Operating systems of the lived-in hosts whose catalogue product carries an image: the
//! accounts added to it, the package runs and the local mail.

use std::collections::{BTreeMap, BTreeSet};

use crate::calendar::{HOUR, MINUTE};
use crate::error::WorldError;
use crate::image::{ImageDescriptor, Layer, parse_passwd};
use crate::model::{
    AdminLevel, Host, HostRole, ImageId, PersonId, SlotContext, SlotLocation, SystemId, TokenKind,
    TokenLedger, TreeKind, World,
};
use crate::system::{
    HostSystem, LocalMail, PackageRun, RunKind, SystemAccount, SystemGroup, SystemImage,
};
use crate::text::Slots;

use super::{Ctx, new_slot, person, secs, shell, ts};

/// Accounts added for mail on a mail server, at most.
const MAX_MAIL_ACCOUNTS: usize = 40;
/// Accounts added for shares on a file server, at most.
const MAX_SHARE_ACCOUNTS: usize = 30;
/// First numeric user of the accounts of people, as Debian assigns them.
const FIRST_UID: u32 = 1000;
/// First numeric group of the department groups.
const FIRST_DEPT_GID: u32 = 1200;

/// An account to create, before it has a number.
struct Wanted {
    name: String,
    person: Option<PersonId>,
    gecos: String,
    created: i64,
    login: bool,
    admin: bool,
    full_admin: bool,
}

/// Builds `content.system_images` and `content.host_systems`.
pub(super) fn systems(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let w = ctx.w()?;
    let hosts: Vec<&Host> = shell::shell_hosts(ctx, w)
        .into_iter()
        .filter(|h| {
            ctx.catalog
                .product(&h.os.product)
                .is_some_and(|p| p.image.is_some())
        })
        .collect();
    if hosts.is_empty() {
        return Ok(());
    }
    let mut images: Vec<SystemImage> = Vec::new();
    let mut systems = Vec::new();
    let mut tokens = w.tokens.clone();
    for h in hosts {
        let Some(os) = ctx.catalog.product(&h.os.product) else {
            continue;
        };
        let Some(descriptor) = &os.image else {
            continue;
        };
        let layers: Vec<(String, Layer)> = h
            .applications
            .iter()
            .filter_map(|a| {
                let p = ctx.catalog.product(&a.product)?;
                let overlay = p.overlay.clone()?;
                p.runs_on.contains(&os.id).then(|| (p.id.clone(), overlay))
            })
            .collect();
        let image = match images.iter().position(|i| i.product == os.id) {
            Some(at) => at,
            None => {
                images.push(SystemImage {
                    id: ImageId::new(u32::try_from(images.len() + 1).unwrap_or(u32::MAX)),
                    product: os.id.clone(),
                    image: descriptor.clone(),
                    layers: BTreeMap::new(),
                });
                images.len() - 1
            }
        };
        let Some(entry) = images.get_mut(image) else {
            continue;
        };
        for (id, layer) in &layers {
            entry
                .layers
                .entry(id.clone())
                .or_insert_with(|| layer.clone());
        }
        let image_id = entry.id.clone();
        let id = SystemId::new(u32::try_from(systems.len() + 1).unwrap_or(u32::MAX));
        let layer_ids: Vec<String> = layers.iter().map(|(id, _)| id.clone()).collect();
        let runs = package_runs(ctx, w, h, &layer_ids);
        // Names the captured system already has: an account of the host cannot take one.
        let taken: BTreeSet<String> = descriptor
            .base
            .users
            .iter()
            .chain(layers.iter().flat_map(|(_, l)| &l.users))
            .filter_map(|line| parse_passwd(line).map(|p| p.name.to_owned()))
            .collect();
        let wanted = wanted_accounts(ctx, w, h, &layers, &taken);
        let (accounts, groups) = number_accounts(w, h, &id, wanted, FIRST_UID, &mut tokens);
        let mail = local_mail(ctx, w, h, &accounts, "system-mail")?;
        systems.push(HostSystem {
            id,
            host: h.id.clone(),
            image: image_id,
            layers: layer_ids,
            runs,
            accounts,
            groups,
            mail,
        });
    }
    for image in &mut images {
        prune(&mut image.image, &mut image.layers);
    }
    let wm = ctx.wm()?;
    wm.content.system_images = images;
    wm.content.host_systems = systems;
    wm.tokens = tokens;
    Ok(())
}

/// Advances the captured systems of the world: the upgrade of a patch installed since
/// `from`, accounts (with their mail and groups) for the people who arrived, and the groups
/// they join. Nothing that existed is changed.
pub(crate) fn refresh_systems(
    ctx: &mut Ctx<'_>,
    from: i64,
    to: i64,
    label: &str,
) -> Result<(), WorldError> {
    let w = ctx.w()?;
    if w.content.host_systems.is_empty() {
        return Ok(());
    }
    let mut tokens = w.tokens.clone();
    let mut updated: Vec<HostSystem> = Vec::with_capacity(w.content.host_systems.len());
    for system in &w.content.host_systems {
        let mut system = system.clone();
        let host = w.hosts.iter().find(|h| h.id == system.host);
        let image = w
            .content
            .system_images
            .iter()
            .find(|i| i.id == system.image);
        let (Some(h), Some(image)) = (host, image) else {
            updated.push(system);
            continue;
        };
        let zone = &w.organisation.calendar.zone;
        if let Some(p) = &h.patch
            && secs(p.installed) > from
        {
            let at = secs(p.installed).min(to);
            system.runs.push(PackageRun {
                at: ts(at),
                as_of: zone.local_date(at),
                kind: RunKind::Upgrade,
            });
        }
        let layers: Vec<(String, Layer)> = system
            .layers
            .iter()
            .filter_map(|l| image.layers.get(l).map(|layer| (l.clone(), layer.clone())))
            .collect();
        let taken: BTreeSet<String> = image
            .image
            .base
            .users
            .iter()
            .chain(layers.iter().flat_map(|(_, l)| &l.users))
            .filter_map(|line| parse_passwd(line).map(|p| p.name.to_owned()))
            .chain(system.accounts.iter().map(|a| a.name.clone()))
            .collect();
        let mut wanted = wanted_accounts(ctx, w, h, &layers, &taken);
        for a in &mut wanted {
            a.created = a.created.max(from + MINUTE).min(to - MINUTE);
        }
        let next_uid = system
            .accounts
            .iter()
            .map(|a| a.uid)
            .max()
            .map_or(FIRST_UID, |u| u.saturating_add(1));
        if !wanted.is_empty() {
            let (accounts, groups) =
                number_accounts(w, h, &system.id, wanted, next_uid, &mut tokens);
            let mail = local_mail(ctx, w, h, &accounts, &format!("{label}:system-mail"))?;
            for group in groups {
                match system.groups.iter_mut().find(|g| g.name == group.name) {
                    Some(g) => {
                        for m in group.members {
                            if !g.members.contains(&m) {
                                g.members.push(m);
                            }
                        }
                    }
                    None => {
                        let gid = group.gid.map(|_| {
                            system
                                .groups
                                .iter()
                                .filter_map(|g| g.gid)
                                .max()
                                .map_or(FIRST_DEPT_GID, |g| g.saturating_add(1))
                        });
                        system.groups.push(SystemGroup { gid, ..group });
                    }
                }
            }
            system.accounts.extend(accounts);
            system.mail.extend(mail);
        }
        updated.push(system);
    }
    let wm = ctx.wm()?;
    wm.content.host_systems = updated;
    wm.tokens = tokens;
    Ok(())
}

/// Keeps the version history and the file lists of the packages the image and its layers
/// install.
fn prune(image: &mut ImageDescriptor, layers: &mut BTreeMap<String, Layer>) {
    let used: BTreeSet<String> = image
        .base
        .packages
        .iter()
        .chain(layers.values().flat_map(|l| &l.packages))
        .map(|p| p.name.clone())
        .collect();
    for layer in layers.values_mut().chain(std::iter::once(&mut image.base)) {
        layer.lists.retain(|name, _| used.contains(name));
    }
    let history = std::mem::take(&mut image.history);
    image.history = history
        .into_iter()
        .filter(|(name, _, _)| used.contains(name))
        .collect();
}

/// Installation, applications, then the upgrade of the recorded patch level.
pub(crate) fn package_runs(
    ctx: &Ctx<'_>,
    w: &World,
    h: &Host,
    layers: &[String],
) -> Vec<PackageRun> {
    let zone = &w.organisation.calendar.zone;
    let run = |at: i64, kind: RunKind| PackageRun {
        at: ts(at),
        as_of: zone.local_date(at),
        kind,
    };
    let now = ctx.now;
    let mut out = vec![run(secs(h.installed), RunKind::Install)];
    for a in h
        .applications
        .iter()
        .filter(|a| layers.contains(&a.product))
    {
        let first = a.first_installed.unwrap_or(a.installed);
        out.push(run(secs(first).min(now), RunKind::Add(a.product.clone())));
    }
    if let Some(p) = &h.patch {
        out.push(run(secs(p.installed).min(now), RunKind::Upgrade));
    }
    out.sort_by_key(|r| r.at);
    out
}

/// The accounts a host needs: its administrators, its local administrator, the service
/// accounts bound to it, and the people whose mail or shares it holds.
fn wanted_accounts(
    ctx: &Ctx<'_>,
    w: &World,
    h: &Host,
    layers: &[(String, Layer)],
    taken: &BTreeSet<String>,
) -> Vec<Wanted> {
    let now = ctx.now;
    let installed = secs(h.installed);
    let earliest = installed + HOUR;
    let at = |t: i64| t.max(earliest).min(now - MINUTE);
    let mut out: Vec<Wanted> = Vec::new();
    let push = |out: &mut Vec<Wanted>, a: Wanted| {
        if !out.iter().any(|x| x.name.eq_ignore_ascii_case(&a.name))
            && valid_account(&a.name)
            && !taken.contains(&a.name)
        {
            out.push(a);
        }
    };
    for r in w.admin_relations.iter().filter(|r| r.host == h.id) {
        let Some(p) = person(w, &r.person).filter(|p| !p.disabled) else {
            continue;
        };
        push(
            &mut out,
            Wanted {
                name: p.admin_account.clone().unwrap_or_else(|| p.account.clone()),
                person: Some(p.id.clone()),
                gecos: p.display_name.clone(),
                created: at(secs(r.since)),
                login: true,
                admin: true,
                full_admin: r.level == AdminLevel::Full,
            },
        );
    }
    if let Some(local) = &h.local_admin {
        push(
            &mut out,
            Wanted {
                name: local.clone(),
                person: None,
                gecos: String::new(),
                created: earliest,
                login: true,
                admin: true,
                full_admin: true,
            },
        );
    }
    // Mail servers: the people whose mailboxes the host holds.
    if h.role == HostRole::MailServer {
        for m in w
            .content
            .mailboxes
            .iter()
            .filter(|m| m.host == h.id)
            .take(MAX_MAIL_ACCOUNTS)
        {
            let Some(p) = person(w, &m.owner).filter(|p| !p.disabled) else {
                continue;
            };
            push(
                &mut out,
                Wanted {
                    name: p.account.clone(),
                    person: Some(p.id.clone()),
                    gecos: p.display_name.clone(),
                    created: at(secs(m.created)),
                    login: false,
                    admin: false,
                    full_admin: false,
                },
            );
        }
    }
    // File servers: the members of the departments whose shares the host holds.
    if layers.iter().any(|(id, _)| id == "samba") {
        let depts: BTreeSet<_> = w
            .content
            .file_trees
            .iter()
            .filter(|t| t.host == h.id && t.kind == TreeKind::Share)
            .filter_map(|t| t.department.clone())
            .collect();
        for p in w
            .people
            .iter()
            .filter(|p| depts.contains(&p.department) && !p.disabled && p.left.is_none())
            .take(MAX_SHARE_ACCOUNTS)
        {
            push(
                &mut out,
                Wanted {
                    name: p.account.clone(),
                    person: Some(p.id.clone()),
                    gecos: p.display_name.clone(),
                    created: at(secs(p.account_created)),
                    login: false,
                    admin: false,
                    full_admin: false,
                },
            );
        }
    }
    out
}

/// Names Debian accepts for a login account.
pub(crate) fn valid_account(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= 32
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'))
}

/// Numbers the accounts in creation order, gives them their groups and passwords.
fn number_accounts(
    w: &World,
    h: &Host,
    system: &SystemId,
    mut wanted: Vec<Wanted>,
    first_uid: u32,
    tokens: &mut TokenLedger,
) -> (Vec<SystemAccount>, Vec<SystemGroup>) {
    wanted.sort_by(|a, b| (a.created, &a.name).cmp(&(b.created, &b.name)));
    let mut accounts = Vec::new();
    let mut sudo = Vec::new();
    let mut adm = Vec::new();
    for (i, a) in wanted.iter().enumerate() {
        let uid = first_uid.saturating_add(u32::try_from(i).unwrap_or(u32::MAX));
        if a.full_admin {
            sudo.push(a.name.clone());
        }
        if a.admin {
            adm.push(a.name.clone());
        }
        let password_hash = a.login.then(|| {
            let location = SlotLocation {
                collection: "host_systems".into(),
                entity: system.to_string(),
                field: format!("accounts[{}].password_hash", a.name),
            };
            let context = SlotContext {
                planted_on: Some(h.id.clone()),
                target_host: Some(h.id.clone()),
                service: Some("shadow".into()),
                account: Some(a.name.clone()),
                person: a.person.clone(),
                purpose: "password hash in /etc/shadow".into(),
            };
            new_slot(
                tokens,
                TokenKind::PasswordHash,
                location,
                context,
                a.created,
            )
            .1
        });
        accounts.push(SystemAccount {
            name: a.name.clone(),
            uid,
            gid: uid,
            gecos: a.gecos.replace([':', ',', '\n'], " "),
            home: format!("/home/{}", a.name),
            shell: if a.login {
                "/bin/bash".into()
            } else {
                "/usr/sbin/nologin".into()
            },
            person: a.person.clone(),
            password_hash,
            created: ts(a.created),
        });
    }
    let mut groups = Vec::new();
    for (name, members) in [("sudo", sudo), ("adm", adm)] {
        if !members.is_empty() {
            groups.push(SystemGroup {
                name: name.into(),
                gid: None,
                members,
            });
        }
    }
    // A group per department that owns a share here, for the share's permissions.
    let mut depts: Vec<_> = w
        .content
        .file_trees
        .iter()
        .filter(|t| t.host == h.id && t.kind == TreeKind::Share)
        .filter_map(|t| t.department.clone())
        .collect();
    depts.sort();
    depts.dedup();
    let mut gid = FIRST_DEPT_GID;
    for dept in depts {
        let Some(d) = w.departments.iter().find(|d| d.id == dept) else {
            continue;
        };
        let name = group_name(&d.name);
        if name.is_empty() || groups.iter().any(|g| g.name == name) {
            continue;
        }
        let members = accounts
            .iter()
            .filter(|a| {
                a.person
                    .as_ref()
                    .and_then(|id| person(w, id))
                    .is_some_and(|p| p.department == dept)
            })
            .map(|a| a.name.clone())
            .collect();
        groups.push(SystemGroup {
            name,
            gid: Some(gid),
            members,
        });
        gid += 1;
    }
    (accounts, groups)
}

/// A Debian group name made from a department name.
pub(crate) fn group_name(name: &str) -> String {
    let mut s: String = crate::text::slug(name).chars().take(28).collect();
    s = s.trim_matches('-').to_owned();
    if !s.starts_with(|c: char| c.is_ascii_lowercase()) {
        s = format!("dept-{s}");
    }
    s.trim_end_matches('-').to_owned()
}

/// A queue identifier as the delivery agent writes them: eleven hexadecimal digits.
fn queue_id(rng: &mut crate::rng::Rng) -> String {
    (0..11)
        .map(|_| {
            char::from_digit(rng.range_u32(0, 15), 16)
                .unwrap_or('0')
                .to_ascii_uppercase()
        })
        .collect()
}

/// One message at account creation for every account, from the first administrator.
pub(crate) fn local_mail(
    ctx: &Ctx<'_>,
    w: &World,
    h: &Host,
    accounts: &[SystemAccount],
    label: &str,
) -> Result<Vec<LocalMail>, WorldError> {
    let pack = &ctx.lang.system_mail;
    if pack.welcome_subject.is_empty() || pack.welcome_body.is_empty() {
        return Ok(Vec::new());
    }
    let mut rng = ctx.stream(&format!("{label}:{}", h.id));
    let admin = w
        .admin_relations
        .iter()
        .filter(|r| r.host == h.id)
        .find_map(|r| person(w, &r.person));
    let mut out = Vec::new();
    for a in accounts {
        let at = (secs(a.created) + rng.range_i64(30, 600)).min(ctx.now - 1);
        let mut slots = Slots::new();
        slots
            .set("account", a.name.clone())
            .set("host.fqdn", h.fqdn.clone())
            .set(
                "person.name",
                admin.map_or_else(|| "root".to_owned(), |p| p.display_name.clone()),
            );
        out.push(LocalMail {
            account: a.name.clone(),
            from: "root".into(),
            at: ts(at),
            subject: ctx.render(
                "system.welcome.subject",
                &pack.welcome_subject,
                &slots,
                &mut rng,
            )?,
            body: ctx.render("system.welcome.body", &pack.welcome_body, &slots, &mut rng)?,
            queue_id: queue_id(&mut rng),
        });
    }
    Ok(out)
}
