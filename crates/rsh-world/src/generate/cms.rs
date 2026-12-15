//! The public CMS site: users, posts, pages, comments and plugins.

use crate::calendar::{DAY, HOUR, MINUTE};
use crate::catalog::CmsMaterial;
use crate::error::WorldError;
use crate::model::{
    CmsComment, CmsId, CmsPlugin, CmsPost, CmsSite, CmsUser, Host, HostRole, Person, TextOrigin,
};
use crate::text::{Slots, slug};

use super::{Ctx, active_at, date_slots, org_slots, partner_slots, person, secs, ts};

/// The CMS material of the first product on the host that has some.
fn material<'c>(ctx: &'c Ctx<'_>, h: &Host) -> Option<(&'c str, &'c CmsMaterial)> {
    h.applications
        .iter()
        .chain(std::iter::once(&h.os))
        .filter_map(|s| ctx.catalog.product(&s.product))
        .find_map(|p| p.cms.as_ref().map(|m| (p.id.as_str(), m)))
}

pub(super) fn cms_sites(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let w = ctx.w()?;
    let now = ctx.now;
    let lang = ctx.lang;
    let mut sites = Vec::new();
    let mut notes = Vec::new();
    for h in w.hosts.iter().filter(|h| h.role == HostRole::Cms) {
        let Some((product, mat)) = material(ctx, h) else {
            notes.push(format!(
                "no CMS site on {}: its products carry no CMS material in the catalogue",
                h.hostname
            ));
            continue;
        };
        let mut rng = ctx.stream(&format!("cms:{}", h.id));
        let cal = &w.organisation.calendar;
        let launched = secs(h.installed) + rng.range_i64(2, 20) * DAY;
        if launched >= now - DAY {
            continue;
        }
        // Users: marketing staff as editors, one IT administrator, the executive head.
        let roles = &mat.roles;
        let admin_role = roles
            .first()
            .cloned()
            .unwrap_or_else(|| "administrator".into());
        let editor_role = roles.get(1).cloned().unwrap_or_else(|| admin_role.clone());
        let author_role = roles.get(2).cloned().unwrap_or_else(|| editor_role.clone());
        let mut users: Vec<CmsUser> = Vec::new();
        let add_user =
            |users: &mut Vec<CmsUser>, p: &Person, role: &str, rng: &mut crate::rng::Rng| {
                if users.iter().any(|u| u.person.as_ref() == Some(&p.id)) {
                    return;
                }
                let registered =
                    launched.max(secs(p.account_created)) + rng.range_i64(0, 72) * HOUR;
                users.push(CmsUser {
                    login: p.account.to_ascii_lowercase(),
                    person: Some(p.id.clone()),
                    display_name: p.display_name.clone(),
                    email: p.email.clone(),
                    role: role.to_owned(),
                    registered: ts(registered.min(now - HOUR)),
                });
            };
        let admins: Vec<&Person> = w
            .admin_relations
            .iter()
            .filter(|r| r.host == h.id)
            .filter_map(|r| person(w, &r.person))
            .collect();
        let it_admin = admins.first().copied().or_else(|| {
            w.people
                .iter()
                .find(|p| p.privileges.server_admin && !p.disabled)
        });
        if let Some(a) = it_admin {
            add_user(&mut users, a, &admin_role, &mut rng);
        }
        let marketing: Vec<&Person> = w
            .departments
            .iter()
            .filter(|d| d.topics.iter().any(|t| t == "marketing"))
            .flat_map(|d| w.people.iter().filter(move |p| p.department == d.id))
            .collect();
        for (i, p) in marketing.iter().take(4).enumerate() {
            add_user(
                &mut users,
                p,
                if i == 0 { &editor_role } else { &author_role },
                &mut rng,
            );
        }
        let exec_head = w
            .departments
            .iter()
            .find(|d| d.code == "EXE" || d.key == "executive")
            .and_then(|d| d.head.as_ref())
            .and_then(|id| person(w, id));
        if users.len() < 2
            && let Some(e) = exec_head
        {
            add_user(&mut users, e, &author_role, &mut rng);
        }
        users.sort_by(|a, b| a.registered.cmp(&b.registered).then(a.login.cmp(&b.login)));
        let authors: Vec<CmsUser> = users.clone();

        let mut base = Slots::new();
        org_slots(w, lang, now, &mut base);
        if let Some(e) = exec_head {
            base.set("person.display_name", e.display_name.clone());
        }
        let host_name = h
            .public_names
            .first()
            .cloned()
            .unwrap_or_else(|| h.fqdn.clone());
        let tagline = match rng.pick(&lang.cms.taglines) {
            Some(t) => ctx.render("cms.tagline", t, &base, &mut rng)?,
            None => String::new(),
        };
        let mut posts: Vec<CmsPost> = Vec::new();
        let commenter_domains: Vec<String> = ctx
            .packs
            .reserved
            .example_suffixes
            .iter()
            .filter(|s| s.contains('.'))
            .cloned()
            .collect();
        // Pages, published at launch.
        for (i, page) in lang.cms.pages.iter().enumerate() {
            let author = authors.first();
            let from = author.map_or(launched, |a| secs(a.registered).max(launched));
            let at = cal
                .sample_working_instant(&mut rng, from, from + 5 * DAY)
                .unwrap_or(from)
                .min(now - HOUR);
            let mut slots = base.clone();
            date_slots(w, lang, at, &mut slots);
            posts.push(CmsPost {
                number: u32::try_from(i + 1).unwrap_or(u32::MAX),
                page: true,
                slug: page.slug.clone().unwrap_or_else(|| slug(&page.title)),
                title: ctx.render(&page.id, &page.title, &slots, &mut rng)?,
                body: ctx.render(&page.id, &page.body, &slots, &mut rng)?,
                author: author.map(|a| a.login.clone()).unwrap_or_default(),
                published: ts(at),
                modified: ts(cal
                    .working_after(&mut rng, at, DAY, 200 * DAY, now - HOUR)
                    .unwrap_or(at)),
                public: true,
                categories: Vec::new(),
                comments: Vec::new(),
                origin: TextOrigin::Template {
                    pack: lang.language.clone(),
                    id: page.id.clone(),
                },
            });
        }
        // Posts, spread over the site's life, newest last.
        let count = ctx.spec.content.cms_posts;
        let mut times: Vec<i64> = (0..count)
            .filter_map(|_| {
                cal.sample_working_instant(&mut rng, launched + 7 * DAY, now - 6 * HOUR)
            })
            .collect();
        times.sort_unstable();
        for at in times {
            let Some(tpl) = rng.pick(&lang.cms.posts) else {
                break;
            };
            let candidates: Vec<&CmsUser> = authors
                .iter()
                .filter(|u| secs(u.registered) <= at)
                .collect();
            let Some(author) = rng.pick(&candidates).copied() else {
                continue;
            };
            if let Some(p) = author.person.as_ref().and_then(|id| person(w, id))
                && !active_at(p, at)
            {
                continue;
            }
            let mut slots = base.clone();
            date_slots(w, lang, at, &mut slots);
            slots
                .set(
                    "project",
                    rng.pick(&ctx.sector.projects).cloned().unwrap_or_default(),
                )
                .set("percent", rng.range_u32(10, 40).to_string())
                .set("count", rng.range_u32(20, 900).to_string())
                .set(
                    "site.city",
                    rng.pick(&w.sites)
                        .map(|s| s.city.clone())
                        .unwrap_or_default(),
                );
            if let Some(p) = rng.pick(&w.partners) {
                partner_slots(p, &mut slots);
            }
            let title = ctx.render(&tpl.id, &tpl.title, &slots, &mut rng)?;
            let body = ctx.render(&tpl.id, &tpl.body, &slots, &mut rng)?;
            let number = u32::try_from(posts.len() + 1).unwrap_or(u32::MAX);
            let mut post_slug = tpl.slug.clone().unwrap_or_else(|| slug(&title));
            if posts.iter().any(|p| p.slug == post_slug) {
                post_slug = format!("{post_slug}-{number}");
            }
            let mut comments = Vec::new();
            let mut last = at;
            for _ in 0..rng.range_u32(0, 3) {
                let Some(text) = rng.pick(&lang.cms.comments) else {
                    break;
                };
                let when = last + rng.range_i64(30, 72 * 60) * MINUTE;
                if when >= now - HOUR {
                    break;
                }
                last = when;
                let given = rng
                    .pick(&ctx.country.given_names)
                    .cloned()
                    .unwrap_or_default();
                let surname = rng.pick(&ctx.country.surnames).cloned().unwrap_or_default();
                let domain = rng
                    .pick(&commenter_domains)
                    .cloned()
                    .unwrap_or_else(|| "example.net".into());
                comments.push(CmsComment {
                    author_name: format!("{given} {}.", surname.chars().next().unwrap_or('X')),
                    author_email: format!(
                        "{}.{}@{domain}",
                        crate::text::alnum_lower(&given),
                        crate::text::alnum_lower(&surname)
                    ),
                    person: None,
                    body: text.clone(),
                    date: ts(when),
                    approved: rng.chance(850),
                });
            }
            let mut cats = Vec::new();
            if let Some(c) = rng.pick(&lang.cms.categories) {
                cats.push(c.clone());
            }
            let modified = if rng.chance(300) {
                cal.working_after(&mut rng, at, HOUR, 3 * DAY, now - HOUR)
                    .unwrap_or(at)
            } else {
                at
            };
            posts.push(CmsPost {
                number,
                page: false,
                slug: post_slug,
                title,
                body,
                author: author.login.clone(),
                published: ts(at),
                modified: ts(modified),
                public: rng.chance(950),
                categories: cats,
                comments,
                origin: TextOrigin::Template {
                    pack: lang.language.clone(),
                    id: tpl.id.clone(),
                },
            });
        }
        // Plugins: a sample of the catalogue's, each at a release published before the
        // reference time and updated in a maintenance window after it.
        let mut plugins = Vec::new();
        let k = rng.range_u32(1, u32::try_from(mat.plugins.len()).unwrap_or(0).max(1));
        let mut picks = rng.sample_indices(mat.plugins.len(), usize::try_from(k).unwrap_or(0));
        picks.sort_unstable();
        for i in picks {
            let Some(pd) = mat.plugins.get(i) else {
                continue;
            };
            let lag = rng.range_i64(5, 120) * DAY;
            let release = pd
                .releases
                .iter()
                .rfind(|r| {
                    r.released.midnight_utc() + lag <= now && r.released.midnight_utc() <= now
                })
                .or_else(|| {
                    pd.releases
                        .iter()
                        .find(|r| r.released.midnight_utc() <= now)
                });
            let Some(release) = release else {
                continue;
            };
            let updated = cal
                .maintenance_after(
                    &mut rng,
                    (release.released.midnight_utc() + lag).max(launched),
                    0,
                )
                .min(now - HOUR)
                .max(launched.min(now - HOUR));
            plugins.push(CmsPlugin {
                slug: pd.slug.clone(),
                name: pd.name.clone(),
                version: release.version.clone(),
                active: rng.chance(850),
                updated: ts(updated),
            });
        }
        sites.push(CmsSite {
            id: CmsId::new(u32::try_from(sites.len() + 1).unwrap_or(u32::MAX)),
            host: h.id.clone(),
            product: product.to_owned(),
            base_url: format!("https://{host_name}{}", mat.base_path),
            title: w.organisation.name.clone(),
            tagline,
            language: lang.language.clone(),
            users,
            posts,
            categories: lang.cms.categories.clone(),
            plugins,
        });
    }
    for n in notes {
        ctx.note(n);
    }
    ctx.wm()?.content.cms_sites = sites;
    Ok(())
}
