//! Protobuf routing databases and MMDB country, location and ASN lookups.

use std::borrow::Cow;
use std::fs;
use std::mem::{size_of, size_of_val};
use std::net::IpAddr;
use std::path::Path;
use std::sync::RwLock;

pub mod maintenance;
mod mmdb;

pub use mmdb::MmdbDatabase;

use ipnet::IpNet;
use regex::Regex;
use crate::common::domains::Domains;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainType {
    Plain,
    Regex,
    Domain,
    Full,
}

#[derive(Debug, Default)]
pub struct GeoIpDatabase {
    entries: RwLock<Vec<GeoIpEntry>>,
}

#[derive(Debug)]
struct GeoIpEntry {
    code: String,
    v4: Box<[(u32, u32)]>,
    v6: Box<[(u128, u128)]>,
}

impl GeoIpEntry {
    fn contains(&self, ip: IpAddr) -> bool {
        fn in_ranges<T: Ord + Copy>(ranges: &[(T, T)], ip: T) -> bool {
            let index = ranges.partition_point(|&(_, end)| end < ip);
            ranges.get(index).is_some_and(|&(start, _)| start <= ip)
        }

        match ip {
            IpAddr::V4(addr) => in_ranges(&self.v4, u32::from(addr)),
            IpAddr::V6(addr) => in_ranges(&self.v6, u128::from(addr)),
        }
    }
}

fn merge_ranges<T: Ord + Copy + Into<u128>>(mut ranges: Vec<(T, T)>) -> Box<[(T, T)]> {
    ranges.sort_unstable();
    ranges.dedup_by(|next, prev| {
        if next.0.into() > prev.1.into().saturating_add(1) {
            return false;
        }
        prev.1 = prev.1.max(next.1);
        true
    });
    ranges.into_boxed_slice()
}

impl GeoIpDatabase {
    pub(crate) fn heap_bytes(&self) -> usize {
        let entries = self.entries.read().unwrap_or_else(|e| e.into_inner());
        entries.capacity() * size_of::<GeoIpEntry>() + entries.iter().map(|e| {
            e.code.capacity() + size_of_val(&*e.v4) + size_of_val(&*e.v6)
        }).sum::<usize>()
    }

    pub fn len(&self) -> usize {
        self.entries.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The country an IP belongs to, if the database covers it
    /// (the RCX exit vote; Go reads the same verdict from mmdb).
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let entries = self.entries.read().unwrap_or_else(|e| e.into_inner());
        entries
            .iter()
            .find(|entry| entry.contains(ip))
            .map(|entry| entry.code.to_uppercase())
    }

    pub fn contains(&self, country: &str, ip: IpAddr) -> bool {
        let entries = self.entries.read().unwrap_or_else(|e| e.into_inner());
        entries
            .iter()
            .any(|entry| entry.code.eq_ignore_ascii_case(country) && entry.contains(ip))
    }
}

#[derive(Debug, Default)]
pub struct GeoSiteDatabase {
    entries: RwLock<Vec<GeoSiteEntry>>,
}

#[derive(Debug)]
struct GeoSiteEntry {
    code: String,
    exact: Domains,
    suffix: Domains,
    regex: Box<[String]>,
    regex_bytes: usize,
}

impl GeoSiteDatabase {
    pub(crate) fn heap_bytes(&self) -> usize {
        let entries = self.entries.read().unwrap_or_else(|e| e.into_inner());
        entries.capacity() * size_of::<GeoSiteEntry>() + entries.iter().map(|e| {
            e.code.capacity() + e.exact.heap_bytes() + e.suffix.heap_bytes() + e.regex_bytes
        }).sum::<usize>()
    }

    pub fn len(&self) -> usize {
        self.entries.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn matches(&self, country: &str, domain: &str) -> bool {
        let domain = domain.to_ascii_lowercase();
        self.entries.read().unwrap_or_else(|e| e.into_inner()).iter().any(|entry| {
            entry.code.eq_ignore_ascii_case(country) && (
                entry.exact.contains(&domain) || entry.suffix.contains(&domain)
                || entry.suffix.matches_subdomain(&domain)
                || entry.regex.iter().any(|value| Regex::new(value).is_ok_and(|re| re.is_match(&domain)))
            )
        })
    }
}

#[derive(Debug, Default)]
pub struct GeoData {
    pub geoip: GeoIpDatabase,
    pub geosite: GeoSiteDatabase,
    pub mmdb: MmdbDatabase,
    pub asn: MmdbDatabase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Resource { GeoIp, GeoSite, Mmdb, Asn }

impl Resource {
    const ALL: [Self; 4] = [Self::GeoIp, Self::GeoSite, Self::Mmdb, Self::Asn];

    pub(crate) fn parse(name: &str) -> Result<Self, String> {
        match name.to_ascii_uppercase().as_str() {
            "GEOIP" => Ok(Self::GeoIp),
            "GEOSITE" => Ok(Self::GeoSite),
            "MMDB" => Ok(Self::Mmdb),
            "ASN" => Ok(Self::Asn),
            _ => Err(format!("unsupported geo resource: {}", name)),
        }
    }

    fn name(self) -> &'static str {
        match self { Self::GeoIp => "GEOIP", Self::GeoSite => "GEOSITE", Self::Mmdb => "MMDB", Self::Asn => "ASN" }
    }

    fn file(self) -> &'static str {
        match self { Self::GeoIp => "geoip.dat", Self::GeoSite => "geosite.dat", Self::Mmdb => "geoip.metadb", Self::Asn => "GeoLite2-ASN.mmdb" }
    }

    fn legacy_file(self) -> &'static str {
        match self { Self::GeoIp => "GEOIP.dat", Self::GeoSite => "GEOSITE.dat", Self::Mmdb => "GEOIP.metadb", Self::Asn => "ASN.mmdb" }
    }

    fn path(self, dir: &Path) -> std::path::PathBuf {
        let legacy = dir.join(self.legacy_file());
        let current = dir.join(self.file());
        if current.is_file() || !legacy.is_file() { current } else { legacy }
    }

    fn loaded(self, geo: &GeoData) -> bool {
        match self { Self::GeoIp => !geo.geoip.is_empty(), Self::GeoSite => !geo.geosite.is_empty(), Self::Mmdb => geo.mmdb.is_loaded(), Self::Asn => geo.asn.is_loaded() }
    }

    fn decode(self, bytes: Cow<'_, [u8]>) -> Result<GeoData, String> {
        let mut geo = GeoData::default();
        match self {
            Self::GeoIp => geo.geoip = parse_geoip_list(&bytes)?,
            Self::GeoSite => geo.geosite = parse_geosite_list(&bytes)?,
            Self::Mmdb => geo.mmdb = MmdbDatabase::decode(bytes.into_owned(), false)?,
            Self::Asn => geo.asn = MmdbDatabase::decode(bytes.into_owned(), true)?,
        }
        if !self.loaded(&geo) { return Err(format!("empty {} database", self.name())); }
        Ok(geo)
    }

    fn install(self, dir: &Path, bytes: &[u8], geo: &GeoData) -> Result<(), String> {
        use std::io::Write;
        let decoded = self.decode(Cow::Borrowed(bytes))?;
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let path = self.path(dir);
        let temporary = dir.join(format!(".{}.{}.download", self.file(), rand::random::<u64>()));
        let result = (|| -> std::io::Result<()> {
            let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&temporary)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, path)
        })();
        if let Err(error) = result {
            let _ = fs::remove_file(&temporary);
            return Err(error.to_string());
        }
        match self {
            Self::GeoIp => *geo.geoip.entries.write().unwrap_or_else(|e| e.into_inner()) = decoded.geoip.entries.into_inner().unwrap_or_else(|e| e.into_inner()),
            Self::GeoSite => *geo.geosite.entries.write().unwrap_or_else(|e| e.into_inner()) = decoded.geosite.entries.into_inner().unwrap_or_else(|e| e.into_inner()),
            Self::Mmdb => geo.mmdb.replace(decoded.mmdb),
            Self::Asn => geo.asn.replace(decoded.asn),
        }
        Ok(())
    }
}

impl GeoData {
    /// Missing databases are filled by maintenance after the VPN is ready.
    pub fn load(dir: &Path) -> Self {
        Self::load_from(&[dir])
    }

    /// Load from the first directory that contains each file. mihomo keeps the
    /// GeoX files in the core home dir, which is not necessarily the config
    /// file's parent, so callers pass both as candidates.
    pub fn load_from(dirs: &[&Path]) -> Self {
        let mut data = Self::default();
        let read = |resource: Resource| -> Option<GeoData> {
            for dir in dirs {
                for name in [resource.file(), resource.legacy_file()] {
                    if let Ok(bytes) = fs::read(dir.join(&name)) {
                        match resource.decode(Cow::Owned(bytes)) {
                            Ok(geo) => {
                                tracing::info!("loaded {} from {}", name, dir.display());
                                return Some(geo);
                            }
                            Err(error) => tracing::warn!("failed to parse {}: {}", name, error),
                        }
                    }
                }
            }
            None
        };
        if let Some(geo) = read(Resource::GeoIp) {
            data.geoip = geo.geoip;
        }
        if let Some(geo) = read(Resource::GeoSite) {
            data.geosite = geo.geosite;
        }
        if let Some(geo) = read(Resource::Mmdb) {
            data.mmdb = geo.mmdb;
        }
        if let Some(geo) = read(Resource::Asn) {
            data.asn = geo.asn;
        }
        data
    }

    pub fn lookup(&self, ip: IpAddr) -> serde_json::Value {
        let country = self.mmdb.lookup(ip);
        let asn = self.asn.lookup(ip);
        let code = country_code(&country).or_else(|| self.geoip.lookup(ip));
        serde_json::json!({
            "ip": ip.to_string(),
            "country-code": code,
            "region": country.pointer("/subdivisions/0/names/zh-CN").or_else(|| country.pointer("/subdivisions/0/names/en")),
            "city": country.pointer("/city/names/zh-CN").or_else(|| country.pointer("/city/names/en")),
            "latitude": country.pointer("/location/latitude"),
            "longitude": country.pointer("/location/longitude"),
            "organization": asn.get("autonomous_system_organization"),
            "asn": asn.get("autonomous_system_number"),
        })
    }

    pub fn geoip_is_lan(ip: IpAddr) -> bool {
        const LAN_V4: [&str; 5] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"];
        const LAN_V6: [&str; 3] = ["fc00::/7", "fe80::/10", "::1/128"];
        let ranges = match ip {
            IpAddr::V4(_) => LAN_V4.as_slice(),
            IpAddr::V6(_) => LAN_V6.as_slice(),
        };
        ranges.iter().filter_map(|s| IpNet::from_str(s).ok()).any(|n| n.contains(&ip))
    }
}

fn country_code(value: &serde_json::Value) -> Option<String> {
    value.pointer("/country/iso_code").and_then(|v| v.as_str())
        .or_else(|| value.as_str())
        .or_else(|| value.as_array()?.iter().filter_map(|v| v.as_str())
            .find(|code| code.len() == 2 && code.bytes().all(|c| c.is_ascii_alphabetic())))
        .filter(|code| code.len() == 2 && code.bytes().all(|c| c.is_ascii_alphabetic()))
        .map(str::to_ascii_uppercase)
}

// --- minimal protobuf wire reader -------------------------------------------------

use std::str::FromStr;

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn varint(&mut self) -> Result<u64, String> {
        let mut value = 0u64;
        let mut shift = 0;
        loop {
            let byte = *self.data.get(self.pos).ok_or("truncated varint")?;
            self.pos += 1;
            if shift == 63 && byte > 1 { return Err("varint overflow".into()); }
            value |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
            if shift > 63 {
                return Err("varint too long".into());
            }
        }
    }

    fn bytes(&mut self) -> Result<&'a [u8], String> {
        let len = usize::try_from(self.varint()?).map_err(|_| "length overflow")?;
        let end = self.pos.checked_add(len).ok_or("length overflow")?;
        let slice = self.data.get(self.pos..end).ok_or("truncated bytes field")?;
        self.pos = end;
        Ok(slice)
    }

    fn string(&mut self) -> Result<String, String> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| "invalid utf-8".into())
    }

    fn done(&self) -> bool {
        self.pos >= self.data.len()
    }
}

enum Field<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
}

fn next_field<'a>(r: &mut Reader<'a>) -> Result<Option<(u32, Field<'a>)>, String> {
    while !r.done() {
        let tag = r.varint()?;
        let number = u32::try_from(tag >> 3).map_err(|_| "invalid protobuf field")?;
        if number == 0 || number > 0x1fff_ffff {
            return Err("invalid protobuf field".into());
        }
        let skip = match tag & 0x07 {
            0 => return Ok(Some((number, Field::Varint(r.varint()?)))),
            2 => return Ok(Some((number, Field::Bytes(r.bytes()?)))),
            1 => 8,
            5 => 4,
            _ => return Err(format!("unsupported protobuf wire type {}", tag & 0x07)),
        };
        r.pos = r.pos.checked_add(skip).filter(|&end| end <= r.data.len())
            .ok_or("truncated fixed-width protobuf field")?;
    }
    Ok(None)
}

fn parse_geoip_list(data: &[u8]) -> Result<GeoIpDatabase, String> {
    let mut r = Reader::new(data);
    let mut db = GeoIpDatabase::default();
    while let Some((number, field)) = next_field(&mut r)? {
        if number == 1 {
            if let Field::Bytes(bytes) = field {
                db.entries.get_mut().unwrap().push(parse_geoip(bytes)?);
            }
        }
    }
    Ok(db)
}

fn parse_geoip(data: &[u8]) -> Result<GeoIpEntry, String> {
    let mut r = Reader::new(data);
    let mut code = String::new();
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    while let Some((number, field)) = next_field(&mut r)? {
        match (number, field) {
            (1, Field::Bytes(bytes)) => code = String::from_utf8_lossy(bytes).into_owned(),
            (2, Field::Bytes(bytes)) => match parse_cidr(bytes)? {
                IpNet::V4(net) => v4.push((u32::from(net.network()), u32::from(net.broadcast()))),
                IpNet::V6(net) => v6.push((u128::from(net.network()), u128::from(net.broadcast()))),
            },
            _ => {}
        }
    }
    if code.is_empty() || (v4.is_empty() && v6.is_empty()) {
        return Err("empty GeoIP entry".into());
    }
    Ok(GeoIpEntry {
        code,
        v4: merge_ranges(v4),
        v6: merge_ranges(v6),
    })
}

fn parse_cidr(data: &[u8]) -> Result<IpNet, String> {
    let mut r = Reader::new(data);
    let mut ip_bytes: &[u8] = &[];
    let mut prefix = 0u64;
    while let Some((number, field)) = next_field(&mut r)? {
        match (number, field) {
            (1, Field::Bytes(bytes)) => ip_bytes = bytes,
            (2, Field::Varint(v)) => prefix = v,
            _ => {}
        }
    }
    let ip = match ip_bytes.len() {
        4 => {
            let mut octets = [0u8; 4];
            octets.copy_from_slice(ip_bytes);
            IpAddr::V4(octets.into())
        }
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(ip_bytes);
            IpAddr::V6(octets.into())
        }
        _ => return Err(format!("invalid IP length {}", ip_bytes.len())),
    };
    let prefix = u8::try_from(prefix).map_err(|_| "invalid CIDR prefix")?;
    IpNet::new(ip, prefix).map_err(|_| "invalid CIDR prefix".into())
}

fn parse_geosite_list(data: &[u8]) -> Result<GeoSiteDatabase, String> {
    let mut r = Reader::new(data);
    let mut db = GeoSiteDatabase::default();
    while let Some((number, field)) = next_field(&mut r)? {
        if number == 1 {
            if let Field::Bytes(bytes) = field {
                db.entries.get_mut().unwrap().push(parse_geosite(bytes)?);
            }
        }
    }
    Ok(db)
}

fn parse_geosite(data: &[u8]) -> Result<GeoSiteEntry, String> {
    let mut r = Reader::new(data);
    let mut country = String::new();
    let mut exact = Vec::new();
    let mut suffix = Vec::new();
    let mut regex = Vec::new();
    while let Some((number, field)) = next_field(&mut r)? {
        match (number, field) {
            (1, Field::Bytes(bytes)) => {
                country = String::from_utf8_lossy(bytes).into_owned();
            }
            (2, Field::Bytes(bytes)) => {
                let (kind, mut value) = parse_domain(bytes)?;
                if kind != DomainType::Regex {
                    value.make_ascii_lowercase();
                }
                match kind {
                    DomainType::Plain | DomainType::Full => exact.push(value),
                    DomainType::Domain => suffix.push(value),
                    DomainType::Regex => regex.push(value),
                }
            }
            _ => {}
        }
    }
    if country.is_empty() || (exact.is_empty() && suffix.is_empty() && regex.is_empty()) {
        return Err("empty GeoSite entry".into());
    }
    Ok(GeoSiteEntry {
        code: country,
        exact: Domains::new(exact),
        suffix: Domains::new(suffix),
        regex_bytes: size_of_val(regex.as_slice()) + regex.iter().map(String::capacity).sum::<usize>(),
        regex: regex.into_boxed_slice(),
    })
}

fn parse_domain(data: &[u8]) -> Result<(DomainType, String), String> {
    let mut r = Reader::new(data);
    let mut kind = DomainType::Plain;
    let mut value = String::new();
    while let Some((number, field)) = next_field(&mut r)? {
        match (number, field) {
            (1, Field::Varint(v)) => {
                kind = match v {
                    1 => DomainType::Regex,
                    2 => DomainType::Domain,
                    3 => DomainType::Full,
                    _ => DomainType::Plain,
                };
            }
            (2, Field::Bytes(bytes)) => value = String::from_utf8_lossy(bytes).into_owned(),
            _ => {}
        }
    }
    Ok((kind, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    const COUNTRY: &[u8] = include_bytes!("../../tests/fixtures/maxmind/GeoIP2-Country-Test.mmdb");
    const CITY: &[u8] = include_bytes!("../../tests/fixtures/maxmind/GeoIP2-City-Test.mmdb");
    const ASN: &[u8] = include_bytes!("../../tests/fixtures/maxmind/GeoLite2-ASN-Test.mmdb");

    #[test]
    fn meta_country_records_accept_strings_and_country_arrays() {
        for (record, code) in [
            (serde_json::json!("cn"), Some("CN")),
            (serde_json::json!(["us", "google"]), Some("US")),
            (serde_json::json!(["cloudflare", "au"]), Some("AU")),
            (serde_json::json!({"country": {"iso_code": "GB"}}), Some("GB")),
            (serde_json::json!(["private", "cloudflare"]), None),
            (serde_json::Value::Null, None),
        ] {
            assert_eq!(country_code(&record).as_deref(), code);
        }
    }

    #[test]
    fn bundled_country_and_asn_load_without_routing_databases() {
        let dir = std::env::temp_dir().join(format!("skyward-mmdb-{}", rand::random::<u64>()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("GEOIP.metadb"), COUNTRY).unwrap();
        fs::write(dir.join("ASN.mmdb"), ASN).unwrap();
        let geo = GeoData::load(&dir);
        assert!(geo.geoip.is_empty() && geo.geosite.is_empty());
        let record = geo.lookup("89.160.20.128".parse().unwrap());
        assert_eq!(record["country-code"], "SE");
        assert_eq!(record["asn"], 29518);
        assert_eq!(record["organization"], "Bredband2 AB");
        assert_eq!(geo.lookup("::ffff:89.160.20.128".parse().unwrap())["asn"], 29518);
        assert_eq!(geo.lookup("2001:218::".parse().unwrap())["country-code"], "JP");
        assert_eq!(geo.lookup("2001:1700::".parse().unwrap())["asn"], 6730);
        assert!(geo.lookup("127.0.0.1".parse().unwrap())["country-code"].is_null());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mmdb_hot_updates_preserve_valid_files_and_reject_wrong_types() {
        let dir = std::env::temp_dir().join(format!("skyward-mmdb-update-{}", rand::random::<u64>()));
        let geo = GeoData::default();
        Resource::Mmdb.install(&dir, COUNTRY, &geo).unwrap();
        Resource::Asn.install(&dir, ASN, &geo).unwrap();
        for (resource, bytes, wrong) in [(Resource::Mmdb, COUNTRY, ASN), (Resource::Asn, ASN, CITY)] {
            for invalid in [b"".as_slice(), b"invalid database".as_slice(), &bytes[..bytes.len()/2], wrong] {
                assert!(resource.install(&dir, invalid, &geo).is_err());
                assert_eq!(fs::read(resource.path(&dir)).unwrap(), bytes);
            }
        }
        assert_eq!(geo.lookup("89.160.20.128".parse().unwrap())["asn"], 29518);
        Resource::Mmdb.install(&dir, CITY, &geo).unwrap();
        let record = geo.lookup("81.2.69.142".parse().unwrap());
        assert_eq!(record["region"], "英格兰");
        assert_eq!(record["city"], "伦敦");
        assert_eq!(record["latitude"], 51.5142);
        assert_eq!(GeoData::load(&dir).lookup("81.2.69.142".parse().unwrap()), record);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn loads_uppercase_app_assets_on_case_sensitive_filesystems() {
        let dir = std::env::temp_dir().join(format!("skyward-geo-{}", rand::random::<u64>()));
        fs::create_dir_all(&dir).unwrap();
        let mut domain = field_varint(1, 2);
        domain.extend_from_slice(&field_bytes(2, b"example.com"));
        let mut site = field_bytes(1, b"test");
        site.extend_from_slice(&field_bytes(2, &domain));
        fs::write(dir.join("GEOSITE.dat"), field_bytes(1, &site)).unwrap();
        assert!(GeoData::load(&dir).geosite.matches("test", "www.example.com"));
        fs::remove_dir_all(dir).unwrap();
    }

    fn varint(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                return out;
            }
        }
    }

    fn field_bytes(number: u32, bytes: &[u8]) -> Vec<u8> {
        let mut out = varint(((number as u64) << 3) | 2);
        out.extend_from_slice(&varint(bytes.len() as u64));
        out.extend_from_slice(bytes);
        out
    }

    fn field_varint(number: u32, value: u64) -> Vec<u8> {
        let mut out = varint(((number as u64) << 3) | 0);
        out.extend_from_slice(&varint(value));
        out
    }

    fn site_bytes(domain: &str) -> Vec<u8> {
        let mut entry = field_varint(1, 2);
        entry.extend_from_slice(&field_bytes(2, domain.as_bytes()));
        let mut site = field_bytes(1, b"test");
        site.extend_from_slice(&field_bytes(2, &entry));
        field_bytes(1, &site)
    }

    #[test]
    fn invalid_updates_preserve_cached_and_live_databases() {
        let dir = std::env::temp_dir().join(format!("skyward-geo-update-{}", rand::random::<u64>()));
        let geo = GeoData::default();
        let previous = site_bytes("old.example");
        Resource::GeoSite.install(&dir, &previous, &geo).unwrap();
        for invalid in [Vec::new(), vec![0xff], vec![0x0a, 0x05, 1]] {
            assert!(Resource::GeoSite.install(&dir, &invalid, &geo).is_err());
            assert_eq!(fs::read(dir.join("geosite.dat")).unwrap(), previous);
            assert!(geo.geosite.matches("test", "old.example"));
        }
        Resource::GeoSite.install(&dir, &site_bytes("new.example"), &geo).unwrap();
        assert!(!geo.geosite.matches("test", "old.example"));
        assert!(geo.geosite.matches("test", "www.new.example"));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn corrupt_lowercase_cache_does_not_hide_valid_legacy_data() {
        let dir = std::env::temp_dir().join(format!("skyward-geo-legacy-{}", rand::random::<u64>()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("geosite.dat"), [0xff]).unwrap();
        fs::write(dir.join("GEOSITE.dat"), site_bytes("cached.example")).unwrap();
        assert!(GeoData::load(&dir).geosite.matches("test", "cached.example"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_truncated_fields_and_out_of_range_prefixes() {
        assert!(parse_geoip_list(&[0x09, 0]).is_err());
        assert!(parse_geosite_list(&[0x0d, 0]).is_err());
        assert!(parse_geoip_list(&[0, 0]).is_err());
        let mut fixed = Vec::new();
        for _ in 0..20_000 { fixed.extend_from_slice(&[0x15, 0, 0, 0, 0]); }
        assert!(parse_geoip_list(&fixed).unwrap().is_empty());
        for (length, prefix) in [(3, 24), (4, 33), (16, 129), (4, 256), (16, u64::MAX)] {
            let mut cidr = field_bytes(1, &[0; 16][..length]);
            cidr.extend_from_slice(&field_varint(2, prefix));
            assert!(parse_cidr(&cidr).is_err());
        }
    }

    #[tokio::test]
    async fn missing_geo_blocks_dependent_routes_until_hot_install() {
        use crate::common::{TargetAddr, TrafficStats};
        let dir = std::env::temp_dir().join(format!("skyward-geo-routing-{}", rand::random::<u64>()));
        let config = crate::config::Config::from_str("rules: ['DOMAIN,local.example,DIRECT', 'GEOSITE,test,DIRECT', 'MATCH,REJECT']").unwrap();
        let engine = crate::tunnel::Engine::new(config, std::sync::Arc::new(TrafficStats::default()), &dir).await;
        let local = TargetAddr::Domain("local.example".into(), 443);
        let target = TargetAddr::Domain("www.ready.example".into(), 443);
        assert_eq!(engine.decide(&local).await, "DIRECT");
        assert_eq!(engine.decide(&target).await, "REJECT");
        Resource::GeoSite.install(&dir, &site_bytes("ready.example"), &engine.geo).unwrap();
        assert_eq!(engine.decide(&target).await, "DIRECT");
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn geo_rules_in_classical_providers_cannot_fall_through() {
        use crate::common::{TargetAddr, TrafficStats};
        let dir = std::env::temp_dir().join(format!("skyward-geo-provider-{}", rand::random::<u64>()));
        let config = crate::config::Config::from_str("rule-providers:\n  geo: {type: inline, behavior: classical, payload: ['GEOSITE,test']}\nrules: ['RULE-SET,geo,DIRECT', 'MATCH,DIRECT']").unwrap();
        let engine = crate::tunnel::Engine::new(config, std::sync::Arc::new(TrafficStats::default()), &dir).await;
        let target = TargetAddr::Domain("www.ready.example".into(), 443);
        assert_eq!(engine.decide(&target).await, "REJECT");
        Resource::GeoSite.install(&dir, &site_bytes("ready.example"), &engine.geo).unwrap();
        assert_eq!(engine.decide(&target).await, "DIRECT");
        fs::remove_dir_all(dir).unwrap();
    }

    fn geoip_bytes(code: &str, nets: &[IpNet]) -> Vec<u8> {
        let mut entry = field_bytes(1, code.as_bytes());
        for net in nets {
            let mut cidr = match net.addr() {
                IpAddr::V4(ip) => field_bytes(1, &ip.octets()),
                IpAddr::V6(ip) => field_bytes(1, &ip.octets()),
            };
            cidr.extend(field_varint(2, net.prefix_len().into()));
            entry.extend(field_bytes(2, &cidr));
        }
        field_bytes(1, &entry)
    }

    #[test]
    fn geoip_ranges_preserve_cidr_membership_and_first_match_order() {
        let nets: Vec<IpNet> = [
            "192.0.2.128/26", "192.0.2.5/25", "192.0.2.64/28", "192.0.2.193/32",
            "2001:db8::4/126", "2001:db8::1/126", "2001:db8::2/128",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "ffff::/16",
        ].iter().map(|s| s.parse().unwrap()).collect();
        let mut list = geoip_bytes("first", &nets);
        list.extend(geoip_bytes("other", &["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()]));
        let db = parse_geoip_list(&list).unwrap();
        let ips = (0..=255u8).flat_map(|i| [
            IpAddr::from([192, 0, 2, i]),
            IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(i)]),
        ]);
        let boundaries = [
            "0.0.0.0", "255.255.255.255", "::", "::ffff:192.0.2.1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ];
        for ip in ips.chain(boundaries.map(|s| s.parse::<IpAddr>().unwrap())) {
            let matches = nets.iter().any(|net| net.contains(&ip));
            assert_eq!(db.contains("FiRsT", ip), matches, "{ip}");
            assert!(db.contains("other", ip), "{ip}");
            assert_eq!(db.lookup(ip).as_deref(), Some(if matches { "FIRST" } else { "OTHER" }), "{ip}");
        }
    }

    #[test]
    fn geoip_hot_update_replaces_ranges_only_after_validation() {
        let dir = std::env::temp_dir().join(format!("skyward-geoip-{}", rand::random::<u64>()));
        let geo = GeoData::default();
        let old = geoip_bytes("test", &["1.2.3.0/24".parse().unwrap()]);
        let new = geoip_bytes("test", &["2001:db8::/32".parse().unwrap()]);
        let v4 = "1.2.3.4".parse().unwrap();
        let v6 = "2001:db8::1".parse().unwrap();
        Resource::GeoIp.install(&dir, &old, &geo).unwrap();
        assert!(Resource::GeoIp.install(&dir, &new[..new.len() - 1], &geo).is_err());
        assert_eq!(fs::read(dir.join("geoip.dat")).unwrap(), old);
        assert!(geo.geoip.contains("test", v4));
        Resource::GeoIp.install(&dir, &new, &geo).unwrap();
        assert_eq!(geo.geoip.lookup(v4), None);
        assert!(geo.geoip.contains("test", v6));
        assert!(GeoData::load(&dir).geoip.contains("test", v6));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn decodes_geosite_list() {
        // Domain { type: Domain(2), value: "example.com" }
        let mut domain = field_varint(1, 2);
        domain.extend_from_slice(&field_bytes(2, b"example.com"));
        let mut site = field_bytes(1, b"category");
        site.extend_from_slice(&field_bytes(2, &domain));
        let list = field_bytes(1, &site);

        let db = parse_geosite_list(&list).unwrap();
        assert!(db.matches("category", "example.com"));
        assert!(db.matches("category", "cdn.example.com"));
        assert!(!db.matches("category", "notexample.com"));
    }

    #[test]
    fn lan_ranges() {
        assert!(GeoData::geoip_is_lan("192.168.1.1".parse().unwrap()));
        assert!(GeoData::geoip_is_lan("10.0.0.1".parse().unwrap()));
        assert!(!GeoData::geoip_is_lan("8.8.8.8".parse().unwrap()));
    }
}
