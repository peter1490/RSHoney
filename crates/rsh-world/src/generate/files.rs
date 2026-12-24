//! Document trees: departmental shares on file servers and home directories, with notes that
//! carry honeytoken slots.

use std::collections::{BTreeMap, BTreeSet};

use crate::calendar::{DAY, HOUR, MINUTE};
use crate::error::WorldError;
use crate::model::{
    Department, EntryKind, FileEntry, FileTree, Host, HostRole, Person, PersonId, SlotContext,
    SlotLocation, TextOrigin, TokenLedger, TreeId, TreeKind, World, next_number,
};
use crate::packs::{FileTemplate, NoteTemplate};
use crate::rng::Rng;
use crate::text::Slots;

use super::{Ctx, active_at, date_slots, evolve, hosts_of_role, org_slots, plant_tokens, secs, ts};

/// Characters that may not appear in a path component.
fn clean_component(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '-',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.').trim();
    if trimmed.is_empty() {
        "untitled".into()
    } else {
        trimmed.chars().take(120).collect()
    }
}

/// Cleans a relative folder path rendered from a template (keeps `/` separators).
fn clean_folder(s: &str) -> String {
    s.split('/')
        .filter(|c| !c.trim().is_empty())
        .map(clean_component)
        .collect::<Vec<_>>()
        .join("/")
}

/// Builds the entries of a tree from files; folders are derived from the file paths.
struct TreeBuilder {
    files: BTreeMap<String, FileEntry>,
    dirs: BTreeMap<String, (i64, i64, Option<crate::model::PersonId>)>,
    created: i64,
    /// Paths the tree already has, which a new note must not take.
    reserved: BTreeSet<String>,
}

impl TreeBuilder {
    fn new(created: i64) -> Self {
        Self {
            files: BTreeMap::new(),
            dirs: BTreeMap::new(),
            created,
            reserved: BTreeSet::new(),
        }
    }

    /// Records that something was created in `path` at `at`. A folder belongs to the
    /// owner of its earliest content, so it never predates its owner.
    fn add_dir(&mut self, path: &str, at: i64, owner: Option<&crate::model::PersonId>) {
        let mut prefix = String::new();
        for comp in path.split('/').filter(|c| !c.is_empty()) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(comp);
            let e = self
                .dirs
                .entry(prefix.clone())
                .or_insert((at, at, owner.cloned()));
            if at < e.0 {
                e.2 = owner.cloned();
            }
            e.0 = e.0.min(at);
            e.1 = e.1.max(at);
        }
    }

    /// Adds a file, renaming on collision; returns the final path.
    fn add_file(&mut self, folder: &str, name: &str, ext: &str, mut entry: FileEntry) -> String {
        let base = clean_component(name);
        let mut k = 1;
        let path = loop {
            let file = if k == 1 {
                format!("{base}.{ext}")
            } else {
                format!("{base} ({k}).{ext}")
            };
            let path = if folder.is_empty() {
                file
            } else {
                format!("{folder}/{file}")
            };
            if !self.files.contains_key(&path) && !self.dirs.contains_key(&path) {
                break path;
            }
            k += 1;
        };
        if !folder.is_empty() {
            // A folder is modified when a file in it is created.
            self.add_dir(folder, secs(entry.created), entry.owner.as_ref());
        }
        entry.path = path.clone();
        self.files.insert(path.clone(), entry);
        path
    }

    fn finish(self) -> Vec<FileEntry> {
        let mut out: Vec<FileEntry> = self
            .dirs
            .into_iter()
            .map(|(path, (c, m, owner))| FileEntry {
                path,
                kind: EntryKind::Dir,
                size: 0,
                mime: None,
                created: ts(c.max(self.created)),
                modified: ts(m.max(c).max(self.created)),
                owner,
                text: None,
                origin: None,
            })
            .chain(self.files.into_values())
            .collect();
        out.sort_by(|a, b| a.path.cmp(&b.path));
        out
    }
}

/// A file descriptor with a size drawn from the file-type pack.
fn file_entry(
    ctx: &Ctx<'_>,
    rng: &mut Rng,
    ext: &str,
    created: i64,
    modified: i64,
    owner: Option<&Person>,
) -> FileEntry {
    let (mime, size) = match ctx.packs.file_type(ext) {
        Some(ft) => (
            ft.mime.clone(),
            rng.log_spread(ft.median, ft.spread_permille),
        ),
        None => (
            "application/octet-stream".to_owned(),
            rng.log_spread(40_000, 800),
        ),
    };
    FileEntry {
        path: String::new(),
        kind: EntryKind::File,
        size: size.max(1),
        mime: Some(mime),
        created: ts(created),
        modified: ts(modified),
        owner: owner.map(|p| p.id.clone()),
        text: None,
        origin: None,
    }
}

/// Creation and modification instants for a document created in `[from, to]`.
fn doc_times(w: &World, rng: &mut Rng, from: i64, to: i64) -> Option<(i64, i64)> {
    let cal = &w.organisation.calendar;
    let created = cal.sample_working_instant(rng, from, to)?;
    let modified = if rng.chance(450) {
        created + rng.range_i64(1, 90) * MINUTE
    } else {
        cal.working_after(rng, created, HOUR, 6 * DAY, to)
            .unwrap_or(created + rng.range_i64(1, 30) * MINUTE)
    };
    Some((created, modified.min(to).max(created)))
}

/// Slots shared by document names.
fn name_slots(
    ctx: &Ctx<'_>,
    w: &World,
    rng: &mut Rng,
    at: i64,
    site_city: &str,
    dept: &Department,
) -> Slots {
    let mut slots = Slots::new();
    org_slots(w, ctx.lang, ctx.now, &mut slots);
    date_slots(w, ctx.lang, at, &mut slots);
    slots
        .set("site.city", site_city.to_owned())
        .set("dept", dept.code.clone())
        .set("dept.name", dept.name.clone())
        .set("n", rng.range_u32(1, 6).to_string())
        .set("count", rng.range_u32(120, 9800).to_string())
        .set(
            "project",
            rng.pick(&ctx.sector.projects).cloned().unwrap_or_default(),
        );
    if let Some(p) = rng.pick(&w.partners) {
        super::partner_slots(p, &mut slots);
    }
    slots
}

pub(super) fn file_trees(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let w = ctx.w()?;
    let servers = hosts_of_role(w, HostRole::FileServer);
    if servers.is_empty() {
        ctx.note("file trees skipped: the world has no file server".into());
        return Ok(());
    }
    let now = ctx.now;
    let max_files = usize::try_from(ctx.spec.limits.max_files).unwrap_or(usize::MAX);
    let mut tokens = w.tokens.clone();
    let mut trees: Vec<FileTree> = Vec::new();
    let mut total = 0usize;
    let docs = &ctx.lang.documents;
    let it_dept = w.departments.iter().find(|d| d.it).map(|d| d.id.clone());

    // Departmental shares.
    for (d_index, dept) in w.departments.iter().enumerate() {
        let host_idx = servers.get(d_index % servers.len()).copied().unwrap_or(0);
        let Some(host) = w.hosts.get(host_idx) else {
            continue;
        };
        let mut rng = ctx.stream(&format!("share:{}", dept.id));
        let members: Vec<&Person> = w
            .people
            .iter()
            .filter(|p| p.department == dept.id)
            .collect();
        let from = secs(host.installed) + rng.range_i64(1, 10) * DAY;
        if from >= now - DAY {
            continue;
        }
        let mut tb = TreeBuilder::new(from);
        for f in &docs.common_folders {
            tb.add_dir(&clean_folder(f), from, None);
        }
        let topics: Vec<&crate::packs::TopicDocuments> = dept
            .topics
            .iter()
            .filter_map(|t| docs.topics.get(t))
            .collect();
        let target = i64::from(ctx.spec.content.files_per_share);
        let count = rng.range_i64(target * 7 / 10, target * 13 / 10).max(0);
        for _ in 0..count {
            if total >= max_files {
                return Err(WorldError::Limit(format!(
                    "files exceed max_files {max_files}"
                )));
            }
            let Some(topic) = rng.pick(&topics) else {
                break;
            };
            let Some(tpl) = rng.pick(&topic.files) else {
                continue;
            };
            let Some((created, modified)) = doc_times(w, &mut rng, from, now - HOUR) else {
                continue;
            };
            let active: Vec<&&Person> = members.iter().filter(|p| active_at(p, created)).collect();
            let owner = rng.pick(&active).map(|p| **p);
            let city = owner
                .and_then(|o| w.sites.iter().find(|s| s.id == o.site))
                .or_else(|| w.sites.first())
                .map(|s| s.city.clone())
                .unwrap_or_default();
            let slots = name_slots(ctx, w, &mut rng, created, &city, dept);
            let folder = match rng.pick(&topic.folders) {
                Some(f) => clean_folder(&ctx.render("document_folder", f, &slots, &mut rng)?),
                None => String::new(),
            };
            let name = ctx.render("document_name", &tpl.name, &slots, &mut rng)?;
            let entry = file_entry(ctx, &mut rng, &tpl.ext, created, modified, owner);
            tb.add_file(&folder, &name, &tpl.ext, entry);
            total += 1;
        }
        // Notes with honeytokens on the IT share.
        let tree_id = TreeId::new(u32::try_from(trees.len() + 1).unwrap_or(u32::MAX));
        if Some(&dept.id) == it_dept.as_ref() {
            for note in docs.notes.iter().filter(|n| n.place == "it_share") {
                plant_note(
                    ctx,
                    w,
                    &mut rng,
                    &mut tokens,
                    &mut tb,
                    &tree_id,
                    host,
                    note,
                    None,
                    from,
                )?;
            }
        }
        let entries = tb.finish();
        trees.push(FileTree {
            id: tree_id,
            kind: TreeKind::Share,
            name: dept.name.clone(),
            host: host.id.clone(),
            owner: dept.head.clone(),
            department: Some(dept.id.clone()),
            entries,
        });
    }

    // Home directories: privileged IT staff first, then a sample of everyone else.
    let Some(home_host) = servers.first().and_then(|&i| w.hosts.get(i)) else {
        return Ok(());
    };
    let mut hrng = ctx.stream("homes");
    let active: Vec<&Person> = w.people.iter().filter(|p| !p.disabled).collect();
    let mut chosen: Vec<&Person> = active
        .iter()
        .filter(|p| p.privileges.server_admin || p.privileges.network_admin)
        .copied()
        .collect();
    let mut rest: Vec<&Person> = active
        .iter()
        .filter(|p| !(p.privileges.server_admin || p.privileges.network_admin))
        .copied()
        .collect();
    hrng.shuffle(&mut rest);
    let want = usize::try_from(ctx.spec.content.home_directories).unwrap_or(0);
    chosen.truncate(want);
    let extra = want.saturating_sub(chosen.len());
    chosen.extend(rest.into_iter().take(extra));
    chosen.sort_by(|a, b| a.id.cmp(&b.id));
    for person in chosen {
        let mut rng = ctx.stream(&format!("home:{}", person.id));
        let from =
            secs(person.account_created).max(secs(home_host.installed)) + rng.range_i64(0, 3) * DAY;
        if from >= now - DAY {
            continue;
        }
        let mut tb = TreeBuilder::new(from);
        for f in &docs.home_folders {
            tb.add_dir(&clean_folder(f), from, Some(&person.id));
        }
        let dept = w
            .departments
            .iter()
            .find(|d| d.id == person.department)
            .ok_or_else(|| WorldError::UnknownEntity {
                kind: "department",
                id: person.department.to_string(),
            })?;
        let city = w
            .sites
            .iter()
            .find(|s| s.id == person.site)
            .map(|s| s.city.clone())
            .unwrap_or_default();
        let until = person.left.map_or(now - HOUR, |l| secs(l).min(now - HOUR));
        for _ in 0..rng.range_u32(4, 16) {
            if total >= max_files {
                return Err(WorldError::Limit(format!(
                    "files exceed max_files {max_files}"
                )));
            }
            let Some(tpl): Option<&FileTemplate> = rng.pick(&docs.home_files) else {
                break;
            };
            let Some((created, modified)) = doc_times(w, &mut rng, from, until) else {
                continue;
            };
            let slots = name_slots(ctx, w, &mut rng, created, &city, dept);
            let folder = rng
                .pick(&docs.home_folders)
                .map(|f| clean_folder(f))
                .unwrap_or_default();
            let name = ctx.render("home_file", &tpl.name, &slots, &mut rng)?;
            let entry = file_entry(ctx, &mut rng, &tpl.ext, created, modified, Some(person));
            tb.add_file(&folder, &name, &tpl.ext, entry);
            total += 1;
        }
        let tree_id = TreeId::new(u32::try_from(trees.len() + 1).unwrap_or(u32::MAX));
        let admin = person.privileges.server_admin || person.privileges.network_admin;
        for note in &docs.notes {
            let wanted = match note.place.as_str() {
                "home" => rng.chance(350),
                "home_admin" => admin,
                _ => false,
            };
            if wanted {
                plant_note(
                    ctx,
                    w,
                    &mut rng,
                    &mut tokens,
                    &mut tb,
                    &tree_id,
                    home_host,
                    note,
                    Some(person),
                    from,
                )?;
            }
        }
        trees.push(FileTree {
            id: tree_id,
            kind: TreeKind::Home,
            name: person.account.clone(),
            host: home_host.id.clone(),
            owner: Some(person.id.clone()),
            department: Some(person.department.clone()),
            entries: tb.finish(),
        });
    }
    let wm = ctx.wm()?;
    wm.content.file_trees = trees;
    wm.tokens = tokens;
    Ok(())
}

/// Writes a note (a small text file with honeytoken slots) into a tree.
#[allow(clippy::too_many_arguments)]
fn plant_note(
    ctx: &Ctx<'_>,
    w: &World,
    rng: &mut Rng,
    tokens: &mut TokenLedger,
    tb: &mut TreeBuilder,
    tree: &TreeId,
    host: &Host,
    note: &NoteTemplate,
    owner: Option<&Person>,
    from: i64,
) -> Result<(), WorldError> {
    let now = ctx.now;
    let target = match note.target_role {
        Some(role) => match hosts_of_role(w, role).first().and_then(|&i| w.hosts.get(i)) {
            Some(h) => Some(h),
            None => return Ok(()),
        },
        None => None,
    };
    let from = target.map_or(from, |t| from.max(secs(t.installed) + DAY));
    let Some((created, modified)) = doc_times(w, rng, from, now - HOUR) else {
        return Ok(());
    };
    let admins: Vec<&Person> = w
        .people
        .iter()
        .filter(|p| {
            active_at(p, created) && (p.privileges.server_admin || p.privileges.network_admin)
        })
        .collect();
    // An administrator who worked here when the note was written.
    let author = owner.or_else(|| rng.pick(&admins).copied());
    let mut slots = Slots::new();
    org_slots(w, ctx.lang, now, &mut slots);
    date_slots(w, ctx.lang, created, &mut slots);
    let mut account = None;
    if let Some(t) = target {
        slots
            .set("target.hostname", t.hostname.clone())
            .set("target.fqdn", t.fqdn.clone())
            .set(
                "target.ip",
                t.addresses
                    .first()
                    .map(|a| a.ip.to_string())
                    .unwrap_or_default(),
            );
        let svc = w
            .service_accounts
            .iter()
            .find(|s| s.host.as_ref() == Some(&t.id));
        let name = match (svc, &t.local_admin) {
            (Some(s), _) => s.name.clone(),
            (None, Some(l)) => l.clone(),
            (None, None) => format!("{}-{}", t.hostname.to_ascii_lowercase(), "ops"),
        };
        slots.set("account", name.clone());
        account = Some(name);
    }
    let contact = admins
        .iter()
        .find(|p| Some(p.id.clone()) != author.map(|a| a.id.clone()))
        .or_else(|| admins.first())
        .copied();
    if let Some(c) = contact {
        slots.set("person.display_name", c.display_name.clone());
    }
    let name_slots = slots.clone();
    let name = ctx.render(&note.id, &note.name, &name_slots, rng)?;
    let file_name = clean_component(&name);
    let (stem, ext) = match file_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s.to_owned(), e.to_owned()),
        _ => (file_name.clone(), "txt".to_owned()),
    };
    let folder = match note.place.as_str() {
        "it_share" => "Documentation".to_owned(),
        _ => ctx
            .lang
            .documents
            .home_folders
            .first()
            .map(|f| clean_folder(f))
            .unwrap_or_default(),
    };
    let path_of = |stem: &str| {
        if folder.is_empty() {
            format!("{stem}.{ext}")
        } else {
            format!("{folder}/{stem}.{ext}")
        }
    };
    // A second note of a kind gets the name a desktop would give it.
    let mut stem = stem;
    if tb.reserved.contains(&path_of(&stem)) {
        let Some(free) = (2..100)
            .map(|k| format!("{stem} ({k})"))
            .find(|s| !tb.reserved.contains(&path_of(s)))
        else {
            return Ok(());
        };
        stem = free;
    }
    let entity_path = path_of(&stem);
    let location = SlotLocation {
        collection: "file_trees".into(),
        entity: tree.to_string(),
        field: format!("entries[{entity_path}].text"),
    };
    let context = SlotContext {
        planted_on: Some(host.id.clone()),
        target_host: target.map(|t| t.id.clone()),
        service: None,
        account,
        person: author.map(|a| a.id.clone()),
        purpose: format!("note `{}`", note.id),
    };
    if tb.files.contains_key(&entity_path) {
        return Ok(());
    }
    plant_tokens(
        tokens, &note.id, &note.text, &location, &context, created, &mut slots,
    )?;
    let text = ctx.render(&note.id, &note.text, &slots, rng)?;
    let mut entry = file_entry(ctx, rng, &ext, created, modified, author);
    entry.size = u64::try_from(text.len()).unwrap_or(u64::MAX);
    entry.mime = Some(
        ctx.packs
            .file_type(&ext)
            .map_or_else(|| "text/plain".to_owned(), |f| f.mime.clone()),
    );
    entry.text = Some(text);
    entry.origin = Some(TextOrigin::Template {
        pack: ctx.lang.language.clone(),
        id: note.id.clone(),
    });
    tb.add_file(&folder, &stem, &ext, entry);
    Ok(())
}

/// Every file of the world by file name, for attachment references.
pub(crate) fn files_by_name(w: &World) -> BTreeMap<String, (TreeId, String)> {
    let mut m = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for t in &w.content.file_trees {
        for e in t.entries.iter().filter(|e| e.kind == EntryKind::File) {
            let name = e.path.rsplit('/').next().unwrap_or(&e.path).to_owned();
            if seen.insert(name.clone()) {
                m.insert(name, (t.id.clone(), e.path.clone()));
            }
        }
    }
    m
}

/// A home directory for each person hired in the window, when the world has home
/// directories at all: the usual folders, made with the account, and the first few files
/// written since the person started.
pub(crate) fn hire_homes(
    ctx: &mut Ctx<'_>,
    hired: &[PersonId],
    to: i64,
    label: &str,
) -> Result<(), WorldError> {
    let w = ctx.w()?;
    if ctx.spec.content.home_directories == 0 {
        return Ok(());
    }
    // The server that holds the other home directories.
    let host = w
        .content
        .file_trees
        .iter()
        .find(|t| t.kind == TreeKind::Home)
        .and_then(|t| w.hosts.iter().find(|h| h.id == t.host))
        .or_else(|| {
            hosts_of_role(w, HostRole::FileServer)
                .first()
                .and_then(|&i| w.hosts.get(i))
        });
    let Some(host) = host else {
        return Ok(());
    };
    let max_files = usize::try_from(ctx.spec.limits.max_files).unwrap_or(usize::MAX);
    let mut total: usize = w.content.file_trees.iter().map(|t| t.entries.len()).sum();
    let docs = &ctx.lang.documents;
    let mut next_id = next_number(w.content.file_trees.iter().map(|t| t.id.number()));
    let mut trees = Vec::new();
    let owners: std::collections::BTreeSet<&PersonId> = w
        .content
        .file_trees
        .iter()
        .filter(|t| t.kind == TreeKind::Home)
        .filter_map(|t| t.owner.as_ref())
        .collect();
    let key = |p: &Person| p.privileges.server_admin || p.privileges.network_admin;
    let share = evolve::Share::among_veterans(w, hired, |p| owners.contains(&p.id), key);
    for pid in hired {
        let Some(person) = w.people.iter().find(|x| &x.id == pid) else {
            continue;
        };
        let Some(dept) = w.departments.iter().find(|d| d.id == person.department) else {
            continue;
        };
        let mut rng = ctx.stream(&format!("{label}:home:{pid}"));
        if !share.draw(&mut rng, key(person)) {
            continue;
        }
        let earliest = secs(person.account_created).max(secs(host.installed));
        let from = (earliest + rng.range_i64(1, 240) * MINUTE)
            .min(to - MINUTE)
            .max(earliest);
        if from >= to {
            continue;
        }
        let mut tb = TreeBuilder::new(from);
        for f in &docs.home_folders {
            tb.add_dir(&clean_folder(f), from, Some(&person.id));
        }
        let city = w
            .sites
            .iter()
            .find(|s| s.id == person.site)
            .map(|s| s.city.clone())
            .unwrap_or_default();
        let lo = from.max(secs(person.hired));
        let hi = to - HOUR;
        if lo < hi {
            for _ in 0..rng.range_u32(1, 4) {
                if total >= max_files {
                    return Err(WorldError::Limit(format!(
                        "files exceed max_files {max_files}"
                    )));
                }
                let Some(tpl): Option<&FileTemplate> = rng.pick(&docs.home_files) else {
                    break;
                };
                let Some((created, modified)) = doc_times(w, &mut rng, lo, hi) else {
                    continue;
                };
                let slots = name_slots(ctx, w, &mut rng, created, &city, dept);
                let folder = rng
                    .pick(&docs.home_folders)
                    .map(|f| clean_folder(f))
                    .unwrap_or_default();
                let name = ctx.render("home_file", &tpl.name, &slots, &mut rng)?;
                let entry = file_entry(ctx, &mut rng, &tpl.ext, created, modified, Some(person));
                tb.add_file(&folder, &name, &tpl.ext, entry);
                total += 1;
            }
        }
        trees.push(FileTree {
            id: TreeId::new(next_id),
            kind: TreeKind::Home,
            name: person.account.clone(),
            host: host.id.clone(),
            owner: Some(person.id.clone()),
            department: Some(person.department.clone()),
            entries: tb.finish(),
        });
        next_id += 1;
    }
    ctx.wm()?.content.file_trees.extend(trees);
    Ok(())
}

/// Adds the documents a department writes between `from` and `to` to its existing share, at
/// the rate the share was filled at, and returns the number added. Existing entries are kept
/// as they are; only the modification times of the folders that receive a file move forward.
pub(crate) fn add_documents(
    ctx: &mut Ctx<'_>,
    from: i64,
    to: i64,
    label: &str,
) -> Result<usize, WorldError> {
    let w = ctx.w()?;
    let max_files = usize::try_from(ctx.spec.limits.max_files).unwrap_or(usize::MAX);
    let mut total: usize = w.content.file_trees.iter().map(|t| t.entries.len()).sum();
    let docs = &ctx.lang.documents;
    let target = i64::from(ctx.spec.content.files_per_share);
    let lo = from + MINUTE;
    let hi = to - HOUR;
    if hi <= lo || target == 0 {
        return Ok(0);
    }
    let mut updates: Vec<(usize, Vec<FileEntry>)> = Vec::new();
    let mut added = 0usize;
    for (t_index, tree) in w.content.file_trees.iter().enumerate() {
        if tree.kind != TreeKind::Share {
            continue;
        }
        let Some(dept) = tree
            .department
            .as_ref()
            .and_then(|d| w.departments.iter().find(|x| &x.id == d))
        else {
            continue;
        };
        let mut rng = ctx.stream(&format!("{label}:share:{}", tree.id));
        let started = tree
            .entries
            .iter()
            .map(|e| secs(e.created))
            .min()
            .unwrap_or(from);
        let lifetime = (from - started).max(30 * DAY);
        // Expected count over the window, in thousandths, at the share's historical rate.
        let expected = i128::from(target) * 1000 * i128::from(hi - lo) / i128::from(lifetime);
        let expected = i64::try_from(expected.clamp(0, 1_000_000_000)).unwrap_or(0);
        let mut count = expected / 1000;
        if rng.chance(u32::try_from(expected % 1000).unwrap_or(0)) {
            count += 1;
        }
        if count == 0 {
            continue;
        }
        let topics: Vec<&crate::packs::TopicDocuments> = dept
            .topics
            .iter()
            .filter_map(|t| docs.topics.get(t))
            .collect();
        let members: Vec<&Person> = w
            .people
            .iter()
            .filter(|p| p.department == dept.id)
            .collect();
        let mut entries = tree.entries.clone();
        let mut paths: BTreeSet<String> = entries.iter().map(|e| e.path.clone()).collect();
        for _ in 0..count {
            if total >= max_files {
                return Err(WorldError::Limit(format!(
                    "files exceed max_files {max_files}"
                )));
            }
            let Some(topic) = rng.pick(&topics) else {
                break;
            };
            let Some(tpl) = rng.pick(&topic.files) else {
                continue;
            };
            let Some((created, modified)) = doc_times(w, &mut rng, lo, hi) else {
                continue;
            };
            let active: Vec<&&Person> = members
                .iter()
                .filter(|p| active_at(p, created) && secs(p.account_created) <= created)
                .collect();
            let owner = rng.pick(&active).map(|p| **p);
            let city = owner
                .and_then(|o| w.sites.iter().find(|s| s.id == o.site))
                .or_else(|| w.sites.first())
                .map(|s| s.city.clone())
                .unwrap_or_default();
            let slots = name_slots(ctx, w, &mut rng, created, &city, dept);
            let mut folder = match rng.pick(&topic.folders) {
                Some(f) => clean_folder(&ctx.render("document_folder", f, &slots, &mut rng)?),
                None => String::new(),
            };
            // A folder whose path is taken by a file elsewhere in the share: the share's root.
            let mut prefix = String::new();
            for comp in folder.split('/').filter(|c| !c.is_empty()) {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(comp);
                if entries
                    .iter()
                    .any(|e| e.path == prefix && e.kind != EntryKind::Dir)
                {
                    folder.clear();
                    break;
                }
            }
            let name =
                clean_component(&ctx.render("document_name", &tpl.name, &slots, &mut rng)?);
            let entry = file_entry(ctx, &mut rng, &tpl.ext, created, modified, owner);
            total += append_entry(
                &mut entries,
                &mut paths,
                &folder,
                &name,
                &tpl.ext,
                entry,
                created,
                owner,
            );
            added += 1;
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        updates.push((t_index, entries));
    }
    let wm = ctx.wm()?;
    for (i, entries) in updates {
        if let Some(t) = wm.content.file_trees.get_mut(i) {
            t.entries = entries;
        }
    }
    Ok(added)
}

/// Adds a file to the entries of an existing tree under a free name, with the folders on its
/// way; returns the number of entries added.
#[allow(clippy::too_many_arguments)]
fn append_entry(
    entries: &mut Vec<FileEntry>,
    paths: &mut BTreeSet<String>,
    folder: &str,
    name: &str,
    ext: &str,
    mut entry: FileEntry,
    created: i64,
    owner: Option<&Person>,
) -> usize {
    // A free path: renamed like a desktop does on collision.
    let mut k = 1;
    let path = loop {
        let file = if k == 1 {
            format!("{name}.{ext}")
        } else {
            format!("{name} ({k}).{ext}")
        };
        let path = if folder.is_empty() {
            file
        } else {
            format!("{folder}/{file}")
        };
        if !paths.contains(&path) {
            break path;
        }
        k += 1;
    };
    // Folders on the way: new ones are created now, existing ones are modified now.
    let mut added = 0;
    let mut prefix = String::new();
    for comp in folder.split('/').filter(|c| !c.is_empty()) {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(comp);
        match entries.iter_mut().find(|e| e.path == prefix) {
            Some(e) if e.kind == EntryKind::Dir => {
                if secs(e.modified) < created {
                    e.modified = ts(created);
                }
            }
            Some(_) => {}
            None => {
                paths.insert(prefix.clone());
                entries.push(FileEntry {
                    path: prefix.clone(),
                    kind: EntryKind::Dir,
                    size: 0,
                    mime: None,
                    created: ts(created),
                    modified: ts(created),
                    owner: owner.map(|p| p.id.clone()),
                    text: None,
                    origin: None,
                });
                added += 1;
            }
        }
    }
    entry.path = path.clone();
    paths.insert(path);
    entries.push(entry);
    added + 1
}

/// Home directories keep filling at the rate they were filled, and the IT team keeps writing
/// notes on its share. Returns the number of files added.
pub(crate) fn grow_homes(
    ctx: &mut Ctx<'_>,
    from: i64,
    to: i64,
    label: &str,
) -> Result<usize, WorldError> {
    let w = ctx.w()?;
    let max_files = usize::try_from(ctx.spec.limits.max_files).unwrap_or(usize::MAX);
    let mut total: usize = w.content.file_trees.iter().map(|t| t.entries.len()).sum();
    let docs = &ctx.lang.documents;
    let lo = from + MINUTE;
    let hi = to - HOUR;
    if hi <= lo || ctx.spec.content.files_per_share == 0 {
        return Ok(0);
    }
    let it_dept = w.departments.iter().find(|d| d.it).map(|d| d.id.clone());
    let mut tokens = w.tokens.clone();
    let mut updates: Vec<(usize, Vec<FileEntry>)> = Vec::new();
    let mut added = 0usize;
    for (t_index, tree) in w.content.file_trees.iter().enumerate() {
        let it_share =
            tree.kind == TreeKind::Share && tree.department.is_some() && tree.department == it_dept;
        let owner = match tree.kind {
            TreeKind::Home => tree
                .owner
                .as_ref()
                .and_then(|id| w.people.iter().find(|p| &p.id == id)),
            _ => None,
        };
        let active_owner = owner.filter(|p| !p.disabled && p.left.is_none());
        if active_owner.is_none() && !it_share {
            continue;
        }
        let mut rng = ctx.stream(&format!("{label}:growth:{}", tree.id));
        let mut entries = tree.entries.clone();
        let mut paths: BTreeSet<String> = entries.iter().map(|e| e.path.clone()).collect();
        let before = entries.len();
        if let Some(person) = active_owner {
            let started = tree
                .entries
                .iter()
                .map(|e| secs(e.created))
                .min()
                .unwrap_or(from);
            let lifetime = (from - started).max(30 * DAY);
            let files = tree
                .entries
                .iter()
                .filter(|e| e.kind == EntryKind::File)
                .count();
            let files = i128::try_from(files).unwrap_or(0).max(1);
            let expected = files * 1000 * i128::from(hi - lo) / i128::from(lifetime);
            let expected = i64::try_from(expected.clamp(0, 8_000)).unwrap_or(0);
            let mut count = expected / 1000;
            if rng.chance(u32::try_from(expected % 1000).unwrap_or(0)) {
                count += 1;
            }
            let city = w
                .sites
                .iter()
                .find(|s| s.id == person.site)
                .map(|s| s.city.clone())
                .unwrap_or_default();
            let Some(dept) = w.departments.iter().find(|d| d.id == person.department) else {
                continue;
            };
            for _ in 0..count {
                if total >= max_files {
                    break;
                }
                let Some(tpl): Option<&FileTemplate> = rng.pick(&docs.home_files) else {
                    break;
                };
                let Some((created, modified)) = doc_times(w, &mut rng, lo, hi) else {
                    continue;
                };
                let slots = name_slots(ctx, w, &mut rng, created, &city, dept);
                let folder = rng
                    .pick(&docs.home_folders)
                    .map(|f| clean_folder(f))
                    .unwrap_or_default();
                let name =
                    clean_component(&ctx.render("home_file", &tpl.name, &slots, &mut rng)?);
                let entry = file_entry(ctx, &mut rng, &tpl.ext, created, modified, Some(person));
                total += append_entry(
                    &mut entries,
                    &mut paths,
                    &folder,
                    &name,
                    &tpl.ext,
                    entry,
                    created,
                    Some(person),
                );
                added += 1;
            }
        }
        // A new note about one time in two months.
        let permille = u32::try_from(((hi - lo) * 500 / (60 * DAY)).clamp(0, 900)).unwrap_or(0);
        if it_share
            && rng.chance(permille)
            && total < max_files
            && let Some(host) = w.hosts.iter().find(|h| h.id == tree.host)
        {
            let notes: Vec<&NoteTemplate> = docs
                .notes
                .iter()
                .filter(|n| n.place == "it_share")
                .collect();
            if let Some(note) = rng.pick(&notes).copied() {
                let mut tb = TreeBuilder::new(lo);
                tb.reserved = paths.clone();
                plant_note(
                    ctx,
                    w,
                    &mut rng,
                    &mut tokens,
                    &mut tb,
                    &tree.id,
                    host,
                    note,
                    None,
                    lo,
                )?;
                for new in tb.finish() {
                    // The folder of the note is there already.
                    if paths.contains(&new.path) {
                        continue;
                    }
                    if new.kind == EntryKind::File {
                        added += 1;
                    }
                    paths.insert(new.path.clone());
                    total += 1;
                    entries.push(new);
                }
            }
        }
        if entries.len() == before {
            continue;
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        updates.push((t_index, entries));
    }
    let wm = ctx.wm()?;
    for (i, entries) in updates {
        if let Some(t) = wm.content.file_trees.get_mut(i) {
            t.entries = entries;
        }
    }
    wm.tokens = tokens;
    Ok(added)
}
