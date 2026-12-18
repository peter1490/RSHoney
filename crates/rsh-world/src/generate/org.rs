//! Organisation, calendar, domains, sites, naming convention, address plan, departments.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use crate::calendar::{DAY, Date, WorkCalendar};
use crate::error::WorldError;
use crate::model::{
    AddressPlan, Department, DeptId, Domains, FORMAT_VERSION, Organisation, Site, SiteId, SiteKind,
    Subnet, SubnetId, World, WorldMeta, Zone,
};
use crate::net::Ipv4Net;
use crate::packs::{AddressLayout, SubnetSlot};
use crate::text::{Slots, alnum_lower, ascii_fold};

use super::{Ctx, empty_content, ts};

pub(super) struct Base {
    pub world: World,
    pub site_headcounts: Vec<u32>,
}

pub(super) fn build(ctx: &mut Ctx<'_>) -> Result<Base, WorldError> {
    let mut rng = ctx.stream("organisation");
    let now = ctx.now;
    let lang = ctx.lang.language.clone();
    let ref_date = Date::from_days(now.div_euclid(DAY));

    // --- Organisation -----------------------------------------------------------------------
    let founded = ref_date.year - rng.range_i64(8, 60);
    let round15 = |m: i64| m - m.rem_euclid(15);
    let c = ctx.country;
    let calendar = WorkCalendar {
        zone: c.zone.clone(),
        working_days: c.working_days.clone(),
        day_start_minutes: round15(rng.range_i64(c.day_start_minutes[0], c.day_start_minutes[1])),
        day_end_minutes: round15(rng.range_i64(c.day_end_minutes[0], c.day_end_minutes[1])),
        holidays: c.holidays.clone(),
        maintenance_start_minutes: c.maintenance_minutes[0],
        maintenance_end_minutes: c.maintenance_minutes[1],
    };
    let (name, short_name, legal_form) = match &ctx.spec.organisation_name {
        Some(n) => {
            let first = n.split_whitespace().next().unwrap_or(n);
            let mut short = alnum_lower(first);
            short.truncate(12);
            if short.is_empty() {
                short = "org".into();
            }
            (n.clone(), short, None)
        }
        None => {
            let root = rng
                .pick(&ctx.sector.name_roots)
                .cloned()
                .unwrap_or_else(|| "Orvane".into());
            let words = ctx
                .sector
                .name_words
                .get(&lang)
                .or_else(|| ctx.sector.name_words.values().next());
            let word = words.and_then(|w| rng.pick(w)).cloned();
            let name = match word {
                Some(w) if lang == "fr" && rng.chance(500) => format!("{w} {root}"),
                Some(w) => format!("{root} {w}"),
                None => root.clone(),
            };
            let legal = rng.pick(&c.legal_forms).cloned();
            let mut short = alnum_lower(&root);
            short.truncate(12);
            (name, short, legal)
        }
    };
    let password_max_age_days = rng
        .pick(&ctx.packs.naming.password_max_age_days)
        .copied()
        .unwrap_or(90);
    let organisation = Organisation {
        name,
        short_name: short_name.clone(),
        legal_form,
        sector: ctx.spec.sector.clone(),
        country: ctx.spec.country.clone(),
        languages: vec![lang.clone()],
        headcount: ctx.spec.people,
        founded,
        calendar,
        password_max_age_days,
    };

    // --- Domains -----------------------------------------------------------------------------
    let operator_supplied = !ctx.spec.domains.is_empty();
    let public = match ctx.spec.domains.first() {
        Some(d) => d.trim_end_matches('.').to_ascii_lowercase(),
        None => {
            let suffix = ctx
                .packs
                .reserved
                .example_suffixes
                .first()
                .cloned()
                .unwrap_or_else(|| "example".into());
            format!("{short_name}.{suffix}")
        }
    };
    let label_template = rng
        .pick(&ctx.packs.naming.internal_domain_labels)
        .cloned()
        .unwrap_or_else(|| "corp".into());
    let label = alnum_lower(&label_template.replace("{short}", &short_name));
    // `{short}` under a public domain that already starts with the short name would read
    // `acme.acme.example`; organisations that name their domain after themselves do so at the
    // top, so fall back to a plain label then.
    let first_public = public.split('.').next().unwrap_or_default().to_owned();
    let label = if label.is_empty() || label == first_public {
        "corp".into()
    } else {
        label
    };
    let internal = format!("{label}.{public}");
    let netbios: String = label.to_ascii_uppercase().chars().take(15).collect();
    let domains = Domains {
        public: public.clone(),
        mail: public.clone(),
        internal: internal.clone(),
        netbios,
        forest: internal,
        subdomains: Vec::new(),
        operator_supplied,
    };

    // --- Sites ---------------------------------------------------------------------------------
    let people = ctx.spec.people;
    let site_count = ctx
        .spec
        .sites
        .unwrap_or_else(|| {
            let (lo, hi) = match people {
                0..150 => (1, 1),
                150..600 => (2, 3),
                600..2000 => (3, 5),
                _ => (5, 8),
            };
            rng.range_u32(lo, hi)
        })
        .min(ctx.spec.limits.max_sites)
        .min(u32::try_from(c.cities.len()).unwrap_or(u32::MAX))
        .max(1);
    let site_count = usize::try_from(site_count).unwrap_or(1);
    let mut cities: Vec<String> = Vec::new();
    let hq_city = if rng.chance(600) {
        c.cities.first().cloned()
    } else {
        rng.pick(c.cities.get(..c.cities.len().min(4)).unwrap_or(&c.cities))
            .cloned()
    }
    .unwrap_or_else(|| "Capital".into());
    cities.push(hq_city);
    let mut others: Vec<&String> = c.cities.iter().filter(|x| !cities.contains(x)).collect();
    rng.shuffle(&mut others);
    for city in others.into_iter().take(site_count.saturating_sub(1)) {
        cities.push(city.clone());
    }
    let naming = match &ctx.spec.naming {
        Some(n) => n.clone(),
        None => rng
            .pick(&ctx.packs.naming.conventions)
            .cloned()
            .ok_or_else(|| WorldError::Pack("no naming convention".into()))?,
    };
    let code_len = usize::from(naming.site_code_len.clamp(2, 6));
    let mut codes = BTreeSet::new();
    let founded_ts = Date::new(founded, 1, 1)
        .map(Date::midnight_utc)
        .unwrap_or(0);
    let mut sites = Vec::new();
    for (i, city) in cities.iter().enumerate() {
        let code = site_code(city, code_len, &codes);
        codes.insert(code.clone());
        let opened = if i == 0 {
            organisation
                .calendar
                .sample_working_instant(&mut rng, founded_ts, founded_ts + 200 * DAY)
                .unwrap_or(founded_ts)
        } else {
            let from = founded_ts + 365 * DAY;
            let to = (now - 400 * DAY).max(from);
            organisation
                .calendar
                .sample_working_instant(&mut rng, from, to)
                .unwrap_or(from)
        };
        sites.push(Site {
            id: SiteId::new(u32::try_from(i + 1).unwrap_or(u32::MAX)),
            code,
            city: city.clone(),
            kind: if i == 0 {
                SiteKind::Headquarters
            } else {
                SiteKind::Branch
            },
            opened: ts(opened),
            phone_prefix: (i + 1).to_string(),
        });
    }
    // Headcount per site: the headquarters takes the larger share.
    let mut headcounts = vec![0u32; sites.len()];
    if sites.len() > 1 {
        let total_people = u64::from(people);
        let hq_share = u64::from(rng.range_u32(45, 70));
        let rest = total_people - total_people * hq_share / 100;
        let weights: Vec<u64> = (1..sites.len())
            .map(|_| u64::from(rng.range_u32(2, 10)))
            .collect();
        let total: u64 = weights.iter().sum::<u64>().max(1);
        for (i, w) in weights.iter().enumerate() {
            if let Some(slot) = headcounts.get_mut(i + 1) {
                *slot = u32::try_from(rest * w / total).unwrap_or(0);
            }
        }
    }
    let assigned: u32 = headcounts.iter().skip(1).sum();
    if let Some(hq) = headcounts.first_mut() {
        *hq = people.saturating_sub(assigned);
    }

    // --- Address plan -------------------------------------------------------------------------
    let plan = address_plan(ctx, &mut rng, &sites, &headcounts)?;

    // --- Departments --------------------------------------------------------------------------
    let mut departments = Vec::new();
    for (i, t) in ctx
        .packs
        .sectors
        .common_departments
        .iter()
        .chain(&ctx.sector.departments)
        .enumerate()
    {
        let name = t
            .names
            .get(&lang)
            .or_else(|| t.names.get("en"))
            .or_else(|| t.names.values().next())
            .cloned()
            .unwrap_or_else(|| t.key.clone());
        departments.push(Department {
            id: DeptId::new(u32::try_from(i + 1).unwrap_or(u32::MAX)),
            key: t.key.clone(),
            name,
            code: t.code.clone(),
            head: None,
            topics: t.topics.clone(),
            it: t.it,
        });
    }

    let (content, tokens) = empty_content();
    let world = World {
        meta: WorldMeta {
            format: FORMAT_VERSION,
            id: ctx.spec.id.clone(),
            seed: ctx.seed.0,
            spec: ctx.spec.clone(),
            created: ctx.spec.reference_time,
            reference_time: ctx.spec.reference_time,
            refreshes: Vec::new(),
        },
        organisation,
        domains,
        address_plan: plan,
        naming,
        sites,
        partners: Vec::new(),
        departments,
        people: Vec::new(),
        groups: Vec::new(),
        service_accounts: Vec::new(),
        hosts: Vec::new(),
        certificates: Vec::new(),
        admin_relations: Vec::new(),
        flows: Vec::new(),
        content,
        tokens,
        imported: Vec::new(),
    };
    Ok(Base {
        world,
        site_headcounts: headcounts,
    })
}

/// A site code from a city name, unique among `taken`.
fn site_code(city: &str, len: usize, taken: &BTreeSet<String>) -> String {
    let letters: Vec<char> = ascii_fold(city)
        .chars()
        .filter(char::is_ascii_alphabetic)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let first = letters.first().copied().unwrap_or('X');
    let candidate: String = letters.iter().take(len).collect();
    if candidate.len() == len && !taken.contains(&candidate) {
        return candidate;
    }
    // First letter plus later letters.
    for i in 1..letters.len() {
        for j in i + 1..letters.len() {
            let mut c = String::new();
            c.push(first);
            for &ch in letters.iter().skip(i).take(1).chain(letters.iter().skip(j)) {
                if c.len() == len {
                    break;
                }
                c.push(ch);
            }
            if c.len() == len && !taken.contains(&c) {
                return c;
            }
        }
    }
    for n in 1..1000u32 {
        let mut c: String = letters.iter().take(len.saturating_sub(1)).collect();
        c.push_str(&n.to_string());
        c.truncate(len.max(2));
        if !taken.contains(&c) {
            return c;
        }
    }
    format!("{first}{}", taken.len())
}

fn address_plan(
    ctx: &Ctx<'_>,
    rng: &mut crate::rng::Rng,
    sites: &[Site],
    headcounts: &[u32],
) -> Result<AddressPlan, WorldError> {
    let people = ctx.spec.people;
    let supernet = match ctx.spec.private_supernet {
        Some(n) => n,
        None => {
            let options = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];
            let pick = if people > 300 || sites.len() > 4 {
                options[0]
            } else {
                options[rng.index(options.len())]
            };
            pick.parse::<Ipv4Net>()
                .map_err(|e| WorldError::Generation(e.to_string()))?
        }
    };
    let largest_site = headcounts.iter().copied().max().unwrap_or(0);
    // Users need one address per person plus printers and spares.
    let need = u64::from(largest_site) * 13 / 10 + 40;
    let eligible: Vec<&AddressLayout> = ctx
        .packs
        .naming
        .address_layouts
        .iter()
        .filter(|l| {
            l.site_prefix >= supernet.prefix()
                && (1u64 << (l.site_prefix - supernet.prefix())) > sites.len() as u64
                && (1u64 << (32 - u32::from(l.users_min_prefix))) - 2 >= need
        })
        .collect();
    let layout = rng.pick(&eligible).copied().ok_or_else(|| {
        WorldError::AddressSpace(format!(
            "no address layout fits {} sites of up to {largest_site} people in {supernet}",
            sites.len()
        ))
    })?;
    let blocks = 1u64 << (layout.site_prefix - supernet.prefix());
    let start = rng.below(blocks - sites.len() as u64).max(1);
    let gateway_last = rng.chance(300);
    let mut subnets = Vec::new();
    let mut next_id = 1u32;
    let mut push = |site: &Site,
                    zone: Zone,
                    network: Ipv4Net,
                    vlan: u16,
                    subnets: &mut Vec<Subnet>,
                    rng: &mut crate::rng::Rng|
     -> Result<(), WorldError> {
        let gateway = if gateway_last && zone != Zone::Public {
            network.nth(network.size().saturating_sub(2))
        } else {
            network.nth(1)
        }
        .ok_or_else(|| WorldError::AddressSpace(format!("{network} has no gateway")))?;
        let mut slots = Slots::new();
        slots.set("site.city", site.city.clone());
        let description = match ctx.lang.subnet_descriptions.get(&zone) {
            Some(t) => ctx.render("subnet_description", t, &slots, rng)?,
            None => format!("{} {}", site.city, zone.as_str()),
        };
        subnets.push(Subnet {
            id: SubnetId::new(next_id),
            site: site.id.clone(),
            zone,
            vlan,
            network,
            gateway,
            description,
            network6: None,
        });
        next_id += 1;
        Ok(())
    };
    for (i, site) in sites.iter().enumerate() {
        let block = supernet
            .subnet(layout.site_prefix, start + i as u64)
            .ok_or_else(|| WorldError::AddressSpace("site block outside the supernet".into()))?;
        let slot_net = |slot: &SubnetSlot, prefix: u8| -> Result<Ipv4Net, WorldError> {
            let per = 1u64 << (24 - u32::from(prefix.min(24)));
            let index = u64::from(slot.index) / per.max(1);
            block
                .subnet(prefix, index)
                .ok_or_else(|| WorldError::AddressSpace(format!("layout `{}`", layout.id)))
        };
        let count = headcounts.get(i).copied().unwrap_or(0);
        let users_need = u64::from(count) * 13 / 10 + 40;
        let mut users_prefix = 24u8;
        while users_prefix > layout.users_min_prefix
            && (1u64 << (32 - u32::from(users_prefix))) - 2 < users_need
        {
            users_prefix -= 1;
        }
        let servers = slot_net(&layout.servers, layout.servers.prefix.unwrap_or(24))?;
        push(
            site,
            Zone::Servers,
            servers,
            layout.servers.vlan,
            &mut subnets,
            rng,
        )?;
        let users = slot_net(&layout.users, users_prefix)?;
        push(
            site,
            Zone::Users,
            users,
            layout.users.vlan,
            &mut subnets,
            rng,
        )?;
        let mgmt = slot_net(&layout.management, layout.management.prefix.unwrap_or(24))?;
        push(
            site,
            Zone::Management,
            mgmt,
            layout.management.vlan,
            &mut subnets,
            rng,
        )?;
        if i == 0 {
            let dmz = slot_net(&layout.dmz, layout.dmz.prefix.unwrap_or(24))?;
            push(site, Zone::Dmz, dmz, layout.dmz.vlan, &mut subnets, rng)?;
        }
        let guest = slot_net(&layout.guest, layout.guest.prefix.unwrap_or(24))?;
        push(
            site,
            Zone::Guest,
            guest,
            layout.guest.vlan,
            &mut subnets,
            rng,
        )?;
    }
    let public_ranges = if ctx.spec.public_ranges.is_empty() {
        // Documentation range (RFC 5737): never routed, flagged by the checker as a test world.
        vec![
            Ipv4Net::new(Ipv4Addr::new(203, 0, 113, 0), 24)
                .ok_or_else(|| WorldError::Generation("documentation range".into()))?,
        ]
    } else {
        ctx.spec.public_ranges.clone()
    };
    if let Some(hq) = sites.first() {
        for range in &public_ranges {
            push(hq, Zone::Public, *range, 0, &mut subnets, rng)?;
        }
    }
    Ok(AddressPlan {
        public_ranges,
        private_supernet: supernet,
        subnets,
        prefix6: None,
        public_prefix6: None,
    })
}

/// External organisations: suppliers, customers and partners, named from the country's
/// surnames and the sector pack's partner words, with operator-supplied or reserved domains.
pub(super) fn partners(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    use crate::model::{ExternalContact, Partner, PartnerId};
    let mut rng = ctx.stream("partners");
    let w = ctx.w()?;
    let n = usize::try_from((6 + w.organisation.headcount / 150).min(40)).unwrap_or(6);
    let words: Vec<String> = ctx
        .packs
        .sectors
        .partner_words
        .get(&ctx.lang.language)
        .or_else(|| ctx.packs.sectors.partner_words.values().next())
        .cloned()
        .unwrap_or_default();
    if words.is_empty() || ctx.country.surnames.is_empty() {
        return Err(WorldError::Pack(
            "partner words or surnames are empty".into(),
        ));
    }
    let suffix = ctx
        .packs
        .reserved
        .example_suffixes
        .first()
        .cloned()
        .unwrap_or_else(|| "example".into());
    let mut names = BTreeSet::new();
    names.insert(alnum_lower(&w.organisation.short_name));
    let mut domains = BTreeSet::new();
    domains.insert(w.domains.public.clone());
    domains.insert(w.domains.mail.clone());
    let relations = ["supplier", "supplier", "customer", "partner"];
    let mut partners = Vec::new();
    for i in 0..n {
        let mut short = String::new();
        for attempt in 0..64u32 {
            let surname = rng.pick(&ctx.country.surnames).cloned().unwrap_or_default();
            let word = rng.pick(&words).cloned().unwrap_or_default();
            let candidate = if attempt < 48 {
                format!("{surname} {word}")
            } else {
                format!("{surname} {word} {}", attempt - 47)
            };
            if names.insert(alnum_lower(&candidate)) {
                short = candidate;
                break;
            }
        }
        if short.is_empty() {
            return Err(WorldError::Generation("no partner name left".into()));
        }
        let legal = rng.pick(&ctx.country.legal_forms).cloned();
        let name = match legal {
            Some(l) => format!("{short} {l}"),
            None => short.clone(),
        };
        let mut domain = match ctx.spec.external_domains.get(i) {
            Some(d) => d.to_ascii_lowercase(),
            None => {
                let label: String = alnum_lower(&short).chars().take(30).collect();
                format!("{label}.{suffix}")
            }
        };
        let mut k = 2;
        while !domains.insert(domain.clone()) {
            let label: String = alnum_lower(&short).chars().take(28).collect();
            domain = format!("{label}{k}.{suffix}");
            k += 1;
        }
        let contacts = (0..rng.range_u32(1, 3))
            .map(|_| {
                let given = rng
                    .pick(&ctx.country.given_names)
                    .cloned()
                    .unwrap_or_default();
                let surname = rng.pick(&ctx.country.surnames).cloned().unwrap_or_default();
                let local = format!("{}.{}", alnum_lower(&given), alnum_lower(&surname));
                ExternalContact {
                    name: format!("{given} {surname}"),
                    address: format!("{local}@{domain}"),
                }
            })
            .collect();
        partners.push(Partner {
            id: PartnerId::new(u32::try_from(i + 1).unwrap_or(u32::MAX)),
            name,
            short_name: short,
            relation: rng
                .pick(&relations)
                .copied()
                .unwrap_or("supplier")
                .to_owned(),
            domain,
            contacts,
        });
    }
    ctx.wm()?.partners = partners;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_codes_are_unique() {
        let mut taken = BTreeSet::new();
        let a = site_code("Paris", 3, &taken);
        taken.insert(a.clone());
        let b = site_code("Parme", 3, &taken);
        assert_eq!(a, "PAR");
        assert_ne!(a, b);
        assert_eq!(b.len(), 3);
        assert_eq!(site_code("Île", 3, &BTreeSet::new()), "ILE");
    }
}
