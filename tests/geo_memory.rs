use std::path::Path;

use skyward_core::alloc::allocated_bytes;
use skyward_core::geo::GeoData;
use skyward_core::rules::mrs::parse_mrs;
use skyward_core::rules::provider::{Behavior, RuleProvider};

fn retained_bytes(database: impl Sized) -> u64 {
    let before = allocated_bytes();
    drop(database);
    before - allocated_bytes()
}

#[test]
#[ignore = "requires the pinned Android assets and an isolated allocation counter"]
fn bundled_geo_memory() {
    let geo = GeoData::load(Path::new(".app-geo/assets/data"));
    assert_eq!(geo.geoip.len(), 260);
    assert!(geo.mmdb.is_loaded() && geo.asn.is_loaded());
    eprintln!("Bundled GeoSite categories loaded: {}", geo.geosite.len());
    for address in ["8.8.8.8", "2001:4860:4860::8888"] {
        let ip = address.parse().unwrap();
        assert!(geo.geoip.contains("us", ip));
        assert_eq!(geo.geoip.lookup(ip).as_deref(), Some("GOOGLE"));
    }

    let geoip = retained_bytes(geo.geoip);
    let mmdb = retained_bytes(geo.mmdb);
    let asn = retained_bytes(geo.asn);
    eprintln!("Retained heap bytes: GEOIP.dat={geoip} GEOIP.metadb={mmdb} ASN.mmdb={asn}");
    assert!(geoip < 11 * 1024 * 1024, "GeoIP retained {geoip} bytes");
    assert!(mmdb < 10 * 1024 * 1024, "Meta retained {mmdb} bytes");

    let fixtures = Path::new(".heap-fixtures");
    let site = GeoData::load(fixtures).geosite;
    assert_eq!(site.len(), 1417);
    assert!(site.matches("google", "www.google.com"));
    let geosite = retained_bytes(site);
    eprintln!("Valid GeoSite retained heap bytes: {geosite}");
    assert!(geosite < 6 * 1024 * 1024);

    for (file, behavior) in [("domain.mrs", Behavior::Domain), ("ip.mrs", Behavior::IpCidr)] {
        let raw = std::fs::read(fixtures.join(file)).unwrap();
        let entries = parse_mrs(&raw, behavior).unwrap();
        let provider = RuleProvider::from_entries(file.into(), behavior, entries);
        let count = provider.len();
        assert!(count > 1000);
        let bytes = retained_bytes(provider);
        eprintln!("{file} entries={count} retained heap bytes={bytes}");
        let (expected, limit) = if file == "domain.mrs" { (220354, 6 * 1024 * 1024) } else { (3677, 200 * 1024) };
        assert_eq!(count, expected);
        assert!(bytes < limit);
    }
}
