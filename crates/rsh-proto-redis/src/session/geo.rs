//! Geospatial commands (`data_types.geo`): positions kept as the scores of a sorted set, and
//! searches around a point.

use std::sync::atomic::Ordering;

use bytes::Bytes;

use super::server::Prop;
use super::{Done, KErr, Reply, Session, arg, bulk, count, int, null, parse_int, upper};
use crate::data_types::GeoSpec;
use crate::geohash::{self, LAT_MAX, LON_MAX, Shape};
use crate::keyspace::{Slot, Stored};
use crate::persona::ReplySpec;
use crate::resp::Value;
use crate::values::{Score, ZSet, format_score, parse_score};

/// Which command a search is.
#[derive(Clone, Copy, PartialEq)]
enum Form {
    Radius,
    ByMember,
    Search,
    SearchStore,
}

#[derive(Clone, Copy, PartialEq)]
enum Sort {
    None,
    Ascending,
    Descending,
}

/// A parsed search.
struct Search {
    centre: (f64, f64),
    shape: Shape,
    /// Metres in the unit of the request.
    unit: f64,
    with_distance: bool,
    with_hash: bool,
    with_position: bool,
    sort: Sort,
    count: usize,
    any: bool,
    store: Option<Bytes>,
    store_distance: bool,
}

/// One member found.
struct Point {
    member: Bytes,
    position: (f64, f64),
    metres: f64,
    score: f64,
}

/// A distance as the reference writes it: four decimals, the scaled value rounded to the
/// even neighbour on a tie.
fn four_decimals(v: f64) -> String {
    let scaled = (v * 10_000.0).round_ties_even();
    #[allow(clippy::cast_possible_truncation)]
    let n = scaled as i64;
    let sign = if n < 0 { "-" } else { "" };
    let n = n.unsigned_abs();
    format!("{sign}{}.{:04}", n / 10_000, n % 10_000)
}

fn position_value(position: (f64, f64)) -> Value {
    Value::Array(vec![
        Value::Double(format_score(position.0)),
        Value::Double(format_score(position.1)),
    ])
}

/// The members of the set inside the search, box by box, and how many were looked at.
fn find(z: &ZSet, search: &Search) -> (Vec<Point>, usize) {
    let limit = if search.any { search.count } else { 0 };
    let full = |found: &Vec<Point>| limit != 0 && found.len() >= limit;
    let mut found = Vec::new();
    let mut looked = 0usize;
    for (from, to) in geohash::ranges(search.centre, search.shape) {
        if full(&found) {
            break;
        }
        for (member, score) in z.within(from, to) {
            looked = looked.saturating_add(1);
            let position = geohash::position(score);
            if let Some(metres) = search.shape.distance_to(search.centre, position) {
                found.push(Point {
                    member: member.clone(),
                    position,
                    metres,
                    score,
                });
                if full(&found) {
                    break;
                }
            }
        }
    }
    (found, looked)
}

impl Session {
    fn geo_err(&mut self, spec: &ReplySpec, canon: &str, args: &[Bytes]) -> Done {
        Done::reply(self.err(spec, canon, args))
    }

    /// The geospatial commands; `None`: without the persona's block.
    pub(super) fn geo_cmd(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        let p = self.p.clone();
        let spec = p.data_types.geo.as_deref()?;
        Some(match canon {
            "geoadd" => self.geoadd(spec, canon, args),
            "geopos" | "geohash" => self.geo_members(canon, args),
            "geodist" => self.geodist(spec, canon, args),
            _ => {
                let form = match canon {
                    "georadius" | "georadius_ro" => Form::Radius,
                    "georadiusbymember" | "georadiusbymember_ro" => Form::ByMember,
                    "geosearch" => Form::Search,
                    "geosearchstore" => Form::SearchStore,
                    _ => return None,
                };
                self.geosearch(spec, form, canon, args)
            }
        })
    }

    /// Longitude and latitude at `at`, or the error to answer.
    fn geo_position(
        &mut self,
        spec: &GeoSpec,
        canon: &str,
        args: &[Bytes],
        at: usize,
    ) -> Result<(f64, f64), Done> {
        let number = |i: usize| parse_score(arg(args, i));
        let (Some(lon), Some(lat)) = (number(at), number(at.saturating_add(1))) else {
            return Err(self.geo_err(&spec.not_float, canon, args));
        };
        if !(-LON_MAX..=LON_MAX).contains(&lon) || !(-LAT_MAX..=LAT_MAX).contains(&lat) {
            let vars = vec![
                ("longitude", format!("{lon:.6}")),
                ("latitude", format!("{lat:.6}")),
            ];
            return Err(Done::reply(self.err_with(
                &spec.invalid_position,
                canon,
                args,
                vars,
            )));
        }
        Ok((lon, lat))
    }

    fn geoadd(&mut self, spec: &GeoSpec, canon: &str, args: &[Bytes]) -> Done {
        let p = self.p.clone();
        let (mut nx, mut xx, mut ch) = (false, false, false);
        let mut first = 2;
        while first < args.len() {
            match upper(arg(args, first)).as_str() {
                "NX" => nx = true,
                "XX" => xx = true,
                "CH" => ch = true,
                _ => break,
            }
            first += 1;
        }
        let rest = args.get(first..).unwrap_or(&[]);
        if !rest.len().is_multiple_of(3) || (nx && xx) {
            return self.geo_err(&p.errors.syntax, canon, args);
        }
        let mut entries = Vec::new();
        for i in (first..args.len()).step_by(3) {
            match self.geo_position(spec, canon, args, i) {
                Ok((lon, lat)) => {
                    let member = args.get(i.saturating_add(2)).cloned().unwrap_or_default();
                    entries.push((geohash::score(lon, lat), member));
                }
                Err(d) => return d,
            }
        }
        // The same as `ZADD` of the scores, which is what replicas get.
        let key = arg(args, 1).to_vec();
        let grow = entries
            .iter()
            .map(|(_, m)| m.len().saturating_add(16))
            .sum();
        let mut sent = vec![Bytes::from_static(b"ZADD"), Bytes::copy_from_slice(&key)];
        sent.extend(args.get(2..first).unwrap_or(&[]).iter().cloned());
        for (score, m) in &entries {
            sent.push(Bytes::from(format_score(*score)));
            sent.push(m.clone());
        }
        let r = self.zupdate(&key, grow, true, |z, d| {
            let (mut added, mut updated) = (0usize, 0usize);
            for (score, m) in entries {
                let old = z.score(&m);
                if (nx && old.is_some()) || (xx && old.is_none()) {
                    continue;
                }
                let Some(new) = Score::new(score) else {
                    continue;
                };
                match old {
                    None => {
                        d.added = d.added.saturating_add(m.len().saturating_add(16));
                        z.insert(m, new);
                        added += 1;
                    }
                    Some(old) if Score::new(old) != Some(new) => {
                        let size = m.len().saturating_add(16);
                        d.added = d.added.saturating_add(size);
                        d.removed = d.removed.saturating_add(size);
                        z.insert(m, new);
                        updated += 1;
                    }
                    Some(_) => {}
                }
            }
            (added, updated)
        });
        match r {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok(r) => {
                let (added, updated) = r.unwrap_or((0, 0));
                self.prop = if added + updated == 0 {
                    Prop::Nothing
                } else {
                    Prop::Instead(vec![sent])
                };
                Done::reply(count(if ch { added + updated } else { added }))
            }
        }
    }

    /// `GEOPOS` and `GEOHASH`: one answer per member.
    fn geo_members(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let members = args.get(2..).unwrap_or(&[]).to_vec();
        let hash = canon == "geohash";
        let r = self.zpeek(arg(args, 1), |z| {
            members
                .iter()
                .map(|m| match z.and_then(|z| z.score(m)) {
                    Some(s) if hash => Value::Bulk(Bytes::from(geohash::text(s))),
                    Some(s) => position_value(geohash::position(s)),
                    None if hash => Value::Null,
                    None => Value::NullArray,
                })
                .collect::<Vec<_>>()
        });
        match r {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok(v) => Done::reply(Reply::V(Value::Array(v))),
        }
    }

    fn geo_unit(
        &mut self,
        spec: &GeoSpec,
        canon: &str,
        args: &[Bytes],
        at: usize,
    ) -> Result<f64, Done> {
        match upper(arg(args, at)).as_str() {
            "M" => Ok(1.0),
            "KM" => Ok(1000.0),
            "FT" => Ok(0.3048),
            "MI" => Ok(1609.34),
            _ => Err(self.geo_err(&spec.unit, canon, args)),
        }
    }

    fn geodist(&mut self, spec: &GeoSpec, canon: &str, args: &[Bytes]) -> Done {
        let unit = match args.len() {
            0..=4 => 1.0,
            5 => match self.geo_unit(spec, canon, args, 4) {
                Ok(u) => u,
                Err(d) => return d,
            },
            _ => return self.geo_err(&self.p.errors.syntax.clone(), canon, args),
        };
        let (a, b) = (arg(args, 2).to_vec(), arg(args, 3).to_vec());
        let r = self.zpeek(arg(args, 1), |z| {
            let z = z?;
            let (a, b) = (z.score(&a)?, z.score(&b)?);
            let (a, b) = (geohash::position(a), geohash::position(b));
            Some(geohash::distance(a.0, a.1, b.0, b.1) / unit)
        });
        match r {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok(None) => Done::reply(null()),
            Ok(Some(d)) => Done::reply(bulk(Bytes::from(four_decimals(d)))),
        }
    }

    /// The radius and unit at `at`.
    fn geo_radius(
        &mut self,
        spec: &GeoSpec,
        canon: &str,
        args: &[Bytes],
        at: usize,
    ) -> Result<(Shape, f64), Done> {
        let Some(radius) = parse_score(arg(args, at)) else {
            return Err(self.geo_err(&spec.radius_not_number, canon, args));
        };
        if radius < 0.0 {
            return Err(self.geo_err(&spec.negative_radius, canon, args));
        }
        let unit = self.geo_unit(spec, canon, args, at.saturating_add(1))?;
        Ok((Shape::Circle(radius * unit), unit))
    }

    /// The width, height and unit at `at`.
    fn geo_box(
        &mut self,
        spec: &GeoSpec,
        canon: &str,
        args: &[Bytes],
        at: usize,
    ) -> Result<(Shape, f64), Done> {
        let Some(width) = parse_score(arg(args, at)) else {
            return Err(self.geo_err(&spec.width_not_number, canon, args));
        };
        let Some(height) = parse_score(arg(args, at.saturating_add(1))) else {
            return Err(self.geo_err(&spec.height_not_number, canon, args));
        };
        if width < 0.0 || height < 0.0 {
            return Err(self.geo_err(&spec.negative_box, canon, args));
        }
        let unit = self.geo_unit(spec, canon, args, at.saturating_add(2))?;
        let shape = Shape::Rectangle {
            width: width * unit,
            height: height * unit,
        };
        Ok((shape, unit))
    }

    /// The position of the member a search starts from.
    fn geo_from_member(
        &mut self,
        spec: &GeoSpec,
        canon: &str,
        args: &[Bytes],
        at: usize,
    ) -> Result<(f64, f64), Done> {
        let member = arg(args, at).to_vec();
        match self.zpeek(arg(args, 1 + usize::from(canon == "geosearchstore")), |z| {
            z.and_then(|z| z.score(&member))
        }) {
            Err(e) => Err(Done::reply(self.kerr(e, canon, args))),
            Ok(Some(s)) => Ok(geohash::position(s)),
            Ok(None) => Err(self.geo_err(&spec.no_member, canon, args)),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn geo_parse(
        &mut self,
        spec: &GeoSpec,
        form: Form,
        canon: &str,
        args: &[Bytes],
        exists: bool,
    ) -> Result<Search, Done> {
        let p = self.p.clone();
        let mut s = Search {
            centre: (0.0, 0.0),
            shape: Shape::Circle(0.0),
            unit: 1.0,
            with_distance: false,
            with_hash: false,
            with_position: false,
            sort: Sort::None,
            count: 0,
            any: false,
            store: None,
            store_distance: false,
        };
        let geosearch = matches!(form, Form::Search | Form::SearchStore);
        let no_store = canon.ends_with("_ro");
        let base = match form {
            Form::Radius => {
                s.centre = self.geo_position(spec, canon, args, 2)?;
                (s.shape, s.unit) = self.geo_radius(spec, canon, args, 4)?;
                6
            }
            Form::ByMember => {
                // A key that does not exist: neither the member nor the radius is read.
                if exists {
                    s.centre = self.geo_from_member(spec, canon, args, 2)?;
                    (s.shape, s.unit) = self.geo_radius(spec, canon, args, 3)?;
                }
                5
            }
            Form::Search => 2,
            Form::SearchStore => {
                s.store = args.get(1).cloned();
                3
            }
        };
        let (mut from_member, mut from_point, mut by_radius, mut by_box) =
            (false, false, false, false);
        let mut i = base;
        while i < args.len() {
            // Arguments after this one.
            let after = args.len() - i - 1;
            match upper(arg(args, i)).as_str() {
                "WITHDIST" => s.with_distance = true,
                "WITHHASH" => s.with_hash = true,
                "WITHCOORD" => s.with_position = true,
                "ANY" => s.any = true,
                "ASC" => s.sort = Sort::Ascending,
                "DESC" => s.sort = Sort::Descending,
                "COUNT" if after >= 1 => {
                    let Some(n) = parse_int(arg(args, i + 1)) else {
                        return Err(self.not_int(canon, args));
                    };
                    if n <= 0 {
                        return Err(self.geo_err(&spec.count_zero, canon, args));
                    }
                    s.count = usize::try_from(n).unwrap_or(usize::MAX);
                    i += 1;
                }
                word @ ("STORE" | "STOREDIST") if after >= 1 && !no_store && !geosearch => {
                    s.store = args.get(i + 1).cloned();
                    s.store_distance = word == "STOREDIST";
                    i += 1;
                }
                "STOREDIST" if form == Form::SearchStore => s.store_distance = true,
                "FROMMEMBER" if after >= 1 && geosearch && !from_point => {
                    if exists {
                        s.centre = self.geo_from_member(spec, canon, args, i + 1)?;
                    }
                    from_member = true;
                    i += 1;
                }
                "FROMLONLAT" if after >= 2 && geosearch && !from_member => {
                    s.centre = self.geo_position(spec, canon, args, i + 1)?;
                    from_point = true;
                    i += 2;
                }
                "BYRADIUS" if after >= 2 && geosearch && !by_box => {
                    (s.shape, s.unit) = self.geo_radius(spec, canon, args, i + 1)?;
                    by_radius = true;
                    i += 2;
                }
                "BYBOX" if after >= 3 && geosearch && !by_radius => {
                    (s.shape, s.unit) = self.geo_box(spec, canon, args, i + 1)?;
                    by_box = true;
                    i += 3;
                }
                _ => return Err(self.geo_err(&p.errors.syntax, canon, args)),
            }
            i += 1;
        }
        if s.store.is_some() && (s.with_distance || s.with_hash || s.with_position) {
            let e = if form == Form::SearchStore {
                &spec.searchstore_with
            } else {
                &spec.store_with
            };
            return Err(self.geo_err(e, canon, args));
        }
        if geosearch {
            let as_sent = vec![(
                "command",
                String::from_utf8_lossy(arg(args, 0)).into_owned(),
            )];
            if !(from_member || from_point) {
                let e = self.err_with(&spec.from_exactly_one, canon, args, as_sent);
                return Err(Done::reply(e));
            }
            if !(by_radius || by_box) {
                let e = self.err_with(&spec.by_exactly_one, canon, args, as_sent);
                return Err(Done::reply(e));
            }
        }
        if s.any && s.count == 0 {
            return Err(self.geo_err(&spec.any_without_count, canon, args));
        }
        // A count without an order asks for the nearest, unless any will do.
        if s.count != 0 && s.sort == Sort::None && !s.any {
            s.sort = Sort::Ascending;
        }
        Ok(s)
    }

    fn geosearch(&mut self, spec: &GeoSpec, form: Form, canon: &str, args: &[Bytes]) -> Done {
        let source = arg(args, if form == Form::SearchStore { 2 } else { 1 }).to_vec();
        let exists = match self.zpeek(&source, |z| z.is_some()) {
            Ok(e) => e,
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
        };
        let search = match self.geo_parse(spec, form, canon, args, exists) {
            Ok(s) => s,
            Err(d) => return d,
        };
        let db = self.db;
        if !exists {
            return match &search.store {
                Some(key) => {
                    let had = self.view(|v| v.del(db, key));
                    match had {
                        Ok(had) => {
                            if !had {
                                self.prop = Prop::Nothing;
                            }
                            Done::reply(int(0))
                        }
                        Err(_) => Done::reply(self.kerr(KErr::Full, canon, args)),
                    }
                }
                None => Done::reply(Reply::V(Value::Array(Vec::new()))),
            };
        }
        let (mut points, looked) = self
            .zpeek(&source, |z| z.map(|z| find(z, &search)))
            .ok()
            .flatten()
            .unwrap_or_default();
        self.worked.fetch_add(looked, Ordering::Relaxed);
        let by_distance = |a: &Point, b: &Point| a.metres.total_cmp(&b.metres);
        match search.sort {
            Sort::None => {}
            Sort::Ascending => points.sort_by(by_distance),
            Sort::Descending => points.sort_by(|a, b| by_distance(b, a)),
        }
        if search.count != 0 {
            points.truncate(search.count);
        }
        match search.store.clone() {
            None => Done::reply(self.geo_reply(&search, points)),
            Some(key) => self.geo_store(&search, &key, points, canon, args),
        }
    }

    fn geo_reply(&self, search: &Search, points: Vec<Point>) -> Reply {
        let options = search.with_distance || search.with_hash || search.with_position;
        let items = points
            .into_iter()
            .map(|p| {
                let member = Value::Bulk(p.member);
                if !options {
                    return member;
                }
                let mut row = vec![member];
                if search.with_distance {
                    let d = four_decimals(p.metres / search.unit);
                    row.push(Value::Bulk(Bytes::from(d)));
                }
                if search.with_hash {
                    #[allow(clippy::cast_possible_truncation)]
                    let h = p.score as i64;
                    row.push(Value::Integer(h));
                }
                if search.with_position {
                    row.push(position_value(p.position));
                }
                Value::Array(row)
            })
            .collect();
        Reply::V(Value::Array(items))
    }

    /// `STORE`, `STOREDIST` and `GEOSEARCHSTORE`: the result replaces whatever `key` held.
    fn geo_store(
        &mut self,
        search: &Search,
        key: &[u8],
        points: Vec<Point>,
        canon: &str,
        args: &[Bytes],
    ) -> Done {
        let n = points.len();
        let mut z = ZSet::default();
        for p in points {
            let score = if search.store_distance {
                p.metres / search.unit
            } else {
                p.score
            };
            if let Some(score) = Score::new(score) {
                z.insert(p.member, score);
            }
        }
        let db = self.db;
        let stored = self.view(|v| {
            if z.is_empty() {
                v.del(db, key)
            } else {
                let slot = Slot {
                    data: Stored::ZSet(z),
                    expire_at_ms: None,
                };
                v.set_slot(db, key, slot).map(|()| true)
            }
        });
        match stored {
            Ok(changed) => {
                if !changed {
                    self.prop = Prop::Nothing;
                }
                Done::reply(count(n))
            }
            Err(_) => Done::reply(self.kerr(KErr::Full, canon, args)),
        }
    }
}
