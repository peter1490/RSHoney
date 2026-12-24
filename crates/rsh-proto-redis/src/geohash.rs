//! The geohash arithmetic of the geospatial commands: a position as the 52-bit interleaved
//! score of a sorted set, great-circle distances, and the boxes a search scans, in the
//! order it scans them (which is the order of an unsorted reply).

/// Longitude and latitude a position may have.
pub(crate) const LON_MAX: f64 = 180.0;
/// Latitude of the edge of the Web Mercator square.
pub(crate) const LAT_MAX: f64 = 85.051_128_78;

/// Steps of a score: 26 bits for each coordinate.
pub(crate) const STEPS: u8 = 26;

const EARTH_RADIUS_M: f64 = 6_372_797.560_856;
const MERCATOR_MAX: f64 = 20_037_726.37;
const EVEN: u64 = 0x5555_5555_5555_5555;
const ODD: u64 = 0xaaaa_aaaa_aaaa_aaaa;

#[derive(Clone, Copy, Debug)]
struct Span {
    min: f64,
    max: f64,
}

const LON: Span = Span {
    min: -LON_MAX,
    max: LON_MAX,
};
const LAT: Span = Span {
    min: -LAT_MAX,
    max: LAT_MAX,
};
/// The latitudes of the standard geohash, which `GEOHASH` answers in.
const WORLD_LAT: Span = Span {
    min: -90.0,
    max: 90.0,
};

/// A box: `step` bits of latitude (even) and longitude (odd).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cell {
    bits: u64,
    step: u8,
}

struct Area {
    lon: Span,
    lat: Span,
}

fn spread(v: u32) -> u64 {
    let mut x = u64::from(v);
    x = (x | (x << 16)) & 0x0000_FFFF_0000_FFFF;
    x = (x | (x << 8)) & 0x00FF_00FF_00FF_00FF;
    x = (x | (x << 4)) & 0x0F0F_0F0F_0F0F_0F0F;
    x = (x | (x << 2)) & 0x3333_3333_3333_3333;
    (x | (x << 1)) & EVEN
}

fn squeeze(v: u64) -> u32 {
    let mut x = v & EVEN;
    x = (x | (x >> 1)) & 0x3333_3333_3333_3333;
    x = (x | (x >> 2)) & 0x0F0F_0F0F_0F0F_0F0F;
    x = (x | (x >> 4)) & 0x00FF_00FF_00FF_00FF;
    x = (x | (x >> 8)) & 0x0000_FFFF_0000_FFFF;
    x = (x | (x >> 16)) & 0x0000_0000_FFFF_FFFF;
    u32::try_from(x).unwrap_or(u32::MAX)
}

fn scale(step: u8) -> f64 {
    f64::from(1u32 << step.min(31))
}

fn encode_in(lon_span: Span, lat_span: Span, lon: f64, lat: f64, step: u8) -> Cell {
    let offset = |v: f64, s: Span| ((v - s.min) / (s.max - s.min)) * scale(step);
    // A coordinate on the upper edge gets the first number past the last box, as the
    // reference has it.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let (y, x) = (offset(lat, lat_span) as u32, offset(lon, lon_span) as u32);
    Cell {
        bits: spread(y) | (spread(x) << 1),
        step,
    }
}

fn decode(cell: Cell) -> Area {
    let ilat = f64::from(squeeze(cell.bits));
    let ilon = f64::from(squeeze(cell.bits >> 1));
    let step = scale(cell.step);
    let part = |i: f64, s: Span| Span {
        min: s.min + (i / step) * (s.max - s.min),
        max: s.min + ((i + 1.0) / step) * (s.max - s.min),
    };
    Area {
        lon: part(ilon, LON),
        lat: part(ilat, LAT),
    }
}

/// The score of a position. The position is inside [`LON_MAX`] and [`LAT_MAX`].
pub(crate) fn score(lon: f64, lat: f64) -> f64 {
    let bits = encode_in(LON, LAT, lon, lat, STEPS).bits;
    #[allow(clippy::cast_precision_loss)]
    let v = bits as f64;
    v
}

/// The position of a score: the middle of its box. A score that is no geohash (a sorted
/// set built with `ZADD`) still reads as some position.
pub(crate) fn position(score: f64) -> (f64, f64) {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bits = score as u64;
    let area = decode(Cell { bits, step: STEPS });
    (
        ((area.lon.min + area.lon.max) / 2.0).clamp(-LON_MAX, LON_MAX),
        ((area.lat.min + area.lat.max) / 2.0).clamp(-LAT_MAX, LAT_MAX),
    )
}

/// The eleven characters `GEOHASH` answers for a score.
pub(crate) fn text(score: f64) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789bcdefghjkmnpqrstuvwxyz";
    let (lon, lat) = position(score);
    let bits = encode_in(LON, WORLD_LAT, lon, lat, STEPS).bits;
    (1..=11u32)
        .map(|i| {
            // 52 bits make ten characters and two bits; the eleventh is always the first.
            let index = 52u32
                .checked_sub(i * 5)
                .map_or(0, |shift| (bits >> shift) & 0x1F);
            let c = usize::try_from(index)
                .ok()
                .and_then(|i| ALPHABET.get(i).copied())
                .unwrap_or(b'0');
            char::from(c)
        })
        .collect()
}

fn radians(degrees: f64) -> f64 {
    degrees * (std::f64::consts::PI / 180.0)
}

fn degrees(radians: f64) -> f64 {
    radians / (std::f64::consts::PI / 180.0)
}

fn latitude_distance(lat1: f64, lat2: f64) -> f64 {
    EARTH_RADIUS_M * (radians(lat2) - radians(lat1)).abs()
}

/// Metres between two positions (haversine).
pub(crate) fn distance(lon1: f64, lat1: f64, lon2: f64, lat2: f64) -> f64 {
    let v = libm::sin((radians(lon2) - radians(lon1)) / 2.0);
    if v == 0.0 {
        return latitude_distance(lat1, lat2);
    }
    let (a, b) = (radians(lat1), radians(lat2));
    let u = libm::sin((b - a) / 2.0);
    let h = u * u + libm::cos(a) * libm::cos(b) * v * v;
    2.0 * EARTH_RADIUS_M * libm::asin(h.sqrt())
}

/// The shape of a search, in metres, around a centre.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Shape {
    Circle(f64),
    Rectangle { width: f64, height: f64 },
}

impl Shape {
    /// The distance from the centre to a position inside the shape.
    pub(crate) fn distance_to(self, centre: (f64, f64), at: (f64, f64)) -> Option<f64> {
        match self {
            Self::Circle(radius) => {
                let d = distance(centre.0, centre.1, at.0, at.1);
                (d <= radius).then_some(d)
            }
            Self::Rectangle { width, height } => {
                if latitude_distance(at.1, centre.1) > height / 2.0
                    || distance(at.0, at.1, centre.0, at.1) > width / 2.0
                {
                    return None;
                }
                Some(distance(centre.0, centre.1, at.0, at.1))
            }
        }
    }

    /// The radius of the circle that holds the shape, and its half width and height.
    fn extent(self) -> (f64, f64, f64) {
        match self {
            Self::Circle(radius) => (radius, radius, radius),
            Self::Rectangle { width, height } => (
                ((width / 2.0).powi(2) + (height / 2.0).powi(2)).sqrt(),
                width / 2.0,
                height / 2.0,
            ),
        }
    }
}

/// The finest step whose boxes still cover a search of this radius.
fn step_of(mut range: f64, lat: f64) -> u8 {
    if range == 0.0 {
        return STEPS;
    }
    let mut step = 1i32;
    while range < MERCATOR_MAX && step < 64 {
        range *= 2.0;
        step += 1;
    }
    step -= 2;
    // Wider boxes towards the poles.
    if !(-66.0..=66.0).contains(&lat) {
        step -= 1;
    }
    if !(-80.0..=80.0).contains(&lat) {
        step -= 1;
    }
    u8::try_from(step.clamp(1, i32::from(STEPS))).unwrap_or(STEPS)
}

/// The box `dx` east and `dy` north of `cell`, wrapping around.
fn moved(cell: Cell, dx: i8, dy: i8) -> Cell {
    let shift = 64u32.saturating_sub(u32::from(cell.step) * 2);
    let mut x = cell.bits & ODD;
    let mut y = cell.bits & EVEN;
    let step = |value: u64, other: u64, mask: u64, up: bool| {
        let fill = other.checked_shr(shift).unwrap_or(0);
        let next = if up {
            value.wrapping_add(fill.wrapping_add(1))
        } else {
            (value | fill).wrapping_sub(fill.wrapping_add(1))
        };
        next & mask.checked_shr(shift).unwrap_or(0)
    };
    if dx != 0 {
        x = step(x, EVEN, ODD, dx > 0);
    }
    if dy != 0 {
        y = step(y, ODD, EVEN, dy > 0);
    }
    Cell {
        bits: x | y,
        step: cell.step,
    }
}

/// The score ranges `[from, to)` a search scans, in order.
pub(crate) fn ranges(centre: (f64, f64), shape: Shape) -> Vec<(f64, f64)> {
    let (lon, lat) = centre;
    let (radius, half_width, half_height) = shape.extent();
    let lat_delta = degrees(half_height / EARTH_RADIUS_M);
    let top = degrees(half_width / EARTH_RADIUS_M / libm::cos(radians(lat + lat_delta)));
    let bottom = degrees(half_width / EARTH_RADIUS_M / libm::cos(radians(lat - lat_delta)));
    let lon_delta = if lat < 0.0 { bottom } else { top };
    let (min_lon, max_lon) = (lon - lon_delta, lon + lon_delta);
    let (min_lat, max_lat) = (lat - lat_delta, lat + lat_delta);

    let mut step = step_of(radius, lat);
    let mut hash = encode_in(LON, LAT, lon, lat, step);
    let mut area = decode(hash);
    let north = decode(moved(hash, 0, 1)).lat.max;
    let south = decode(moved(hash, 0, -1)).lat.min;
    let east = decode(moved(hash, 1, 0)).lon.max;
    let west = decode(moved(hash, -1, 0)).lon.min;
    // Coarser boxes when a neighbour stops inside the bounds of the search (at the edge of
    // the map the neighbour is on the other side of it, which counts).
    let short = north < max_lat || south > min_lat || east < max_lon || west > min_lon;
    if step > 1 && short {
        step -= 1;
        hash = encode_in(LON, LAT, lon, lat, step);
        area = decode(hash);
    }

    // The centre, then north, south, east, west and the corners.
    const AROUND: [(i8, i8); 9] = [
        (0, 0),
        (0, 1),
        (0, -1),
        (1, 0),
        (-1, 0),
        (1, 1),
        (-1, 1),
        (1, -1),
        (-1, -1),
    ];
    let boxes: Vec<Option<Cell>> = AROUND
        .iter()
        .map(|&(dx, dy)| {
            // Neighbours the area of the search does not reach are not scanned.
            let useless = step >= 2
                && (dy < 0 && area.lat.min < min_lat
                    || dy > 0 && area.lat.max > max_lat
                    || dx < 0 && area.lon.min < min_lon
                    || dx > 0 && area.lon.max > max_lon);
            (!useless).then(|| moved(hash, dx, dy))
        })
        .collect();

    let mut out = Vec::new();
    // A box equal to the one scanned before it is skipped (large radii wrap around); the
    // centre never counts as the one before.
    let mut last: Option<(usize, Cell)> = None;
    for (i, cell) in boxes.into_iter().enumerate() {
        let Some(cell) = cell else { continue };
        if last.is_some_and(|(at, before)| at != 0 && before == cell) {
            continue;
        }
        let shift = 52u32.saturating_sub(u32::from(cell.step) * 2);
        #[allow(clippy::cast_precision_loss)]
        let bound = |bits: u64| (bits << shift) as f64;
        out.push((bound(cell.bits), bound(cell.bits.saturating_add(1))));
        last = Some((i, cell));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn positions_of_the_reference() {
        // Captured from redis 8.12.2 (tests/fixtures/captured-redis-8.12.2/s19).
        let palermo = score(13.361_389, 38.115_556);
        assert_eq!(palermo, 3_479_099_956_230_698.0);
        assert_eq!(
            position(palermo),
            (13.361_389_338_970_184, 38.115_556_395_496_3)
        );
        assert_eq!(text(palermo), "sqc8b49rny0");
    }

    proptest! {
        #[test]
        fn a_position_comes_back(lon in -180.0f64..=180.0, lat in -LAT_MAX..=LAT_MAX) {
            let (x, y) = position(score(lon, lat));
            prop_assert!((x - lon).abs() < 1e-5 || (x - lon).abs() > 359.0, "{x} {lon}");
            prop_assert!((y - lat).abs() < 1e-5, "{y} {lat}");
            prop_assert_eq!(text(score(lon, lat)).len(), 11);
        }

        #[test]
        fn any_score_and_shape_do_not_panic(
            a in any::<f64>(),
            lon in -180.0f64..=180.0,
            lat in -LAT_MAX..=LAT_MAX,
            size in 0.0f64..1e300,
        ) {
            let _ = position(a);
            let _ = text(a);
            for shape in [Shape::Circle(size), Shape::Rectangle { width: size, height: a.abs() }] {
                let r = ranges((lon, lat), shape);
                prop_assert!(r.len() <= 9);
                let _ = shape.distance_to((lon, lat), (lat, lon));
            }
        }

        /// What a circle holds is in one of the ranges scanned for it.
        #[test]
        fn the_ranges_cover_a_circle(
            lon in -10.0f64..10.0,
            lat in -60.0f64..60.0,
            dlon in -0.5f64..0.5,
            dlat in -0.5f64..0.5,
            radius in 100.0f64..80_000.0,
        ) {
            let shape = Shape::Circle(radius);
            let at = (lon + dlon, lat + dlat);
            if shape.distance_to((lon, lat), at).is_some() {
                let s = score(at.0, at.1);
                let r = ranges((lon, lat), shape);
                prop_assert!(r.iter().any(|&(a, b)| s >= a && s < b), "{at:?} {radius}");
            }
        }
    }
}
