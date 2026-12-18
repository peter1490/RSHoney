//! MaxMind-format database lookups and hot reload, on tiny generated databases.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{MV, MmdbBuilder, asn_record, city_record, ip, map, s, write_atomic};
use rsh_enrich::ListClass;
use rsh_enrich::mmdb::{AsnFields, ClassField, FieldPath, GeoFields, MmdbConfig, MmdbDatabase};

fn geo_config(path: &std::path::Path) -> MmdbConfig {
    MmdbConfig {
        name: "test-city".into(),
        path: path.to_owned(),
        max_bytes: 1 << 20,
        verify_on_load: true,
        geo: Some(GeoFields::default()),
        asn: None,
        classes: vec![],
    }
}

fn city_db(country: &str, epoch: u64) -> Vec<u8> {
    let mut b = MmdbBuilder::new("Test-City", epoch);
    b.insert(
        "203.0.113.0/24",
        city_record(country, "NH", "Amsterdam", 52.37, 4.89, 20),
    );
    b.insert(
        "2001:db8:1::/48",
        city_record("DE", "BE", "Berlin", 52.52, 13.40, 100),
    );
    b.build()
}

#[test]
fn city_lookup_v4_v6_and_mapped() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("city.mmdb");
    std::fs::write(&path, city_db("NL", 1_765_000_000)).expect("write");
    let db = MmdbDatabase::open(geo_config(&path)).expect("open");

    let info = db.info();
    assert_eq!(info.database_type, "Test-City");
    assert_eq!(info.build_time.unix_timestamp(), 1_765_000_000);

    let rec = db
        .lookup(ip("203.0.113.57"))
        .expect("lookup")
        .expect("record");
    let geo = rec.geo.expect("geo");
    assert_eq!(geo.country_iso.as_deref(), Some("NL"));
    assert_eq!(geo.country_name.as_deref(), Some("Country NL"));
    assert_eq!(geo.region_iso.as_deref(), Some("NH"));
    assert_eq!(geo.region_name.as_deref(), Some("Region NH"));
    assert_eq!(geo.city.as_deref(), Some("Amsterdam"));
    assert_eq!(geo.latitude, Some(52.37));
    assert_eq!(geo.longitude, Some(4.89));
    assert_eq!(geo.accuracy_radius_km, Some(20));
    assert_eq!(rec.network, Some("203.0.113.0/24".parse().expect("net")));

    let mapped = db
        .lookup(ip("::ffff:203.0.113.1"))
        .expect("lookup")
        .expect("record");
    assert_eq!(
        mapped.geo.and_then(|g| g.city).as_deref(),
        Some("Amsterdam")
    );

    let v6 = db
        .lookup(ip("2001:db8:1::42"))
        .expect("lookup")
        .expect("record");
    assert_eq!(v6.geo.and_then(|g| g.country_iso).as_deref(), Some("DE"));
    assert_eq!(v6.network, Some("2001:db8:1::/48".parse().expect("net")));

    assert!(db.lookup(ip("198.51.100.1")).expect("lookup").is_none());
    assert!(db.lookup(ip("2001:db8:2::1")).expect("lookup").is_none());
}

#[test]
fn asn_and_class_fields() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("asn.mmdb");
    let mut b = MmdbBuilder::new("Test-ASN-Plus", 1_765_000_000);
    b.insert(
        "198.51.100.0/24",
        map(vec![
            ("autonomous_system_number", MV::U32(64500)),
            ("autonomous_system_organization", s("Example Hosting")),
            ("connection_type", s("Cellular")),
            ("is_anonymous_vpn", MV::Bool(true)),
            ("is_tor_exit_node", MV::Bool(false)),
        ]),
    );
    b.insert("192.0.2.0/25", asn_record(64501, "Example Access"));
    std::fs::write(&path, b.build()).expect("write");
    let db = MmdbDatabase::open(MmdbConfig {
        name: "test-asn".into(),
        path: path.clone(),
        max_bytes: 1 << 20,
        verify_on_load: true,
        geo: Some(GeoFields::default()),
        asn: Some(AsnFields::default()),
        classes: vec![
            ClassField {
                path: FieldPath::parse("/connection_type").expect("path"),
                equals: Some(serde_json::json!("Cellular")),
                class: ListClass::Mobile,
            },
            ClassField {
                path: FieldPath::parse("/is_anonymous_vpn").expect("path"),
                equals: None,
                class: ListClass::Vpn,
            },
            ClassField {
                path: FieldPath::parse("/is_tor_exit_node").expect("path"),
                equals: None,
                class: ListClass::Tor,
            },
        ],
    })
    .expect("open");
    let rec = db
        .lookup(ip("198.51.100.200"))
        .expect("lookup")
        .expect("record");
    let owner = rec.owner.expect("owner");
    assert_eq!(owner.asn, Some(64500));
    assert_eq!(owner.organisation.as_deref(), Some("Example Hosting"));
    assert_eq!(owner.prefix, Some("198.51.100.0/24".parse().expect("net")));
    assert!(rec.geo.is_none(), "no geography fields in this record");
    let classes: Vec<ListClass> = rec.classes.iter().map(|(c, _)| *c).collect();
    assert_eq!(classes, vec![ListClass::Mobile, ListClass::Vpn]);

    let other = db.lookup(ip("192.0.2.1")).expect("lookup").expect("record");
    assert_eq!(other.owner.and_then(|o| o.asn), Some(64501));
    assert!(other.classes.is_empty());
    assert!(db.lookup(ip("192.0.2.200")).expect("lookup").is_none());
}

#[test]
fn hot_reload_swaps_content_and_keeps_old_on_corruption() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("city.mmdb");
    write_atomic(&path, &city_db("NL", 1_765_000_000));
    let db = MmdbDatabase::open(geo_config(&path)).expect("open");
    let country = |db: &MmdbDatabase| {
        db.lookup(ip("203.0.113.9"))
            .expect("lookup")
            .and_then(|r| r.geo)
            .and_then(|g| g.country_iso)
    };
    assert_eq!(country(&db).as_deref(), Some("NL"));
    assert!(!db.reload_if_changed().expect("unchanged"));

    // A new build with a different size (longer country code) is picked up.
    write_atomic(&path, &city_db("BEL", 1_766_000_000));
    assert!(db.reload_if_changed().expect("changed"));
    assert_eq!(country(&db).as_deref(), Some("BEL"));
    assert_eq!(db.info().build_time.unix_timestamp(), 1_766_000_000);
    assert!(!db.reload_if_changed().expect("unchanged"));

    // A corrupt file is refused; the previous content stays in use.
    write_atomic(
        &path,
        b"definitely not a MaxMind database, but long enough to differ",
    );
    assert!(db.reload_if_changed().is_err());
    assert_eq!(country(&db).as_deref(), Some("BEL"));

    // A file over the size limit is refused too.
    let mut cfg = geo_config(&path);
    cfg.max_bytes = 10;
    assert!(MmdbDatabase::open(cfg).is_err());
}

#[tokio::test]
async fn watcher_reloads_in_background() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("city.mmdb");
    write_atomic(&path, &city_db("NL", 1_765_000_000));
    let db = Arc::new(MmdbDatabase::open(geo_config(&path)).expect("open"));
    let task = db.spawn_watcher(Duration::from_millis(20));
    write_atomic(&path, &city_db("FRA", 1_767_000_000));
    let mut seen = None;
    for _ in 0..200 {
        seen = db
            .lookup(ip("203.0.113.9"))
            .expect("lookup")
            .and_then(|r| r.geo)
            .and_then(|g| g.country_iso);
        if seen.as_deref() == Some("FRA") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    task.abort();
    assert_eq!(seen.as_deref(), Some("FRA"));
}

#[test]
fn custom_field_paths_and_config_serde() {
    let yaml = r#"
name: vendor-geo
path: /var/lib/rshoney/geo.mmdb
geo:
  country_iso: /cc
  city: null
classes:
  - path: /hosting
    class: hosting
"#;
    let cfg: MmdbConfig = serde_yaml_ng::from_str(yaml).expect("yaml");
    let geo = cfg.geo.expect("geo");
    assert_eq!(geo.country_iso.as_ref().map(|p| p.as_str()), Some("/cc"));
    assert!(geo.city.is_none());
    // Fields not mentioned keep the GeoIP2 defaults.
    assert_eq!(
        geo.latitude.as_ref().map(|p| p.as_str()),
        Some("/location/latitude")
    );
    assert_eq!(cfg.classes[0].class, ListClass::Hosting);
    assert_eq!(cfg.max_bytes, 1024 * 1024 * 1024);
    assert!(
        serde_yaml_ng::from_str::<MmdbConfig>("name: x\npath: /x\ngeo:\n  city: nope\n").is_err()
    );
}
