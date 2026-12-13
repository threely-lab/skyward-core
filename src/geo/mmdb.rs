use std::net::IpAddr;
use std::sync::RwLock;

#[derive(Debug, Default)]
pub struct MmdbDatabase {
    reader: RwLock<Option<(maxminddb::Reader<Vec<u8>>, usize)>>,
}

impl MmdbDatabase {
    pub(crate) fn heap_bytes(&self) -> usize {
        self.reader.read().unwrap_or_else(|e| e.into_inner()).as_ref().map_or(0, |(_, bytes)| *bytes)
    }

    pub fn is_loaded(&self) -> bool {
        self.reader
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    pub(super) fn decode(mut bytes: Vec<u8>, asn: bool) -> Result<Self, String> {
        let reader = maxminddb::Reader::from_source(bytes.as_slice()).map_err(|e| e.to_string())?;
        let kind = reader.metadata().database_type.to_ascii_lowercase();
        if reader.metadata().node_count == 0
            || if asn {
                !kind.contains("asn")
            } else {
                !kind.contains("country") && !kind.contains("city") && !kind.contains("meta")
            }
        {
            return Err(format!(
                "unexpected MMDB database type: {}",
                reader.metadata().database_type
            ));
        }
        if kind.starts_with("meta-") && reader.metadata().description.is_empty() {
            // Meta omits descriptive metadata. Fill only that field in memory so
            // verify() still checks the complete tree, pointers and data section.
            let marker = b"\xab\xcd\xefMaxMind.com";
            let start = bytes
                .windows(marker.len())
                .rposition(|v| v == marker)
                .ok_or("missing MMDB metadata")?
                + marker.len();
            let empty = b"\x4bdescription\xe0";
            let offset = bytes[start..]
                .windows(empty.len())
                .position(|v| v == empty)
                .ok_or("unsupported Meta description encoding")?
                + start
                + empty.len()
                - 1;
            let description = b"\xe1\x42en\x44Meta";
            bytes.reserve_exact(description.len() - 1);
            bytes.splice(offset..=offset, description.iter().copied());
        }
        let capacity = bytes.capacity();
        let reader = maxminddb::Reader::from_source(bytes).map_err(|e| e.to_string())?;
        reader.verify().map_err(|e| e.to_string())?;
        Ok(Self {
            reader: RwLock::new(Some((reader, capacity))),
        })
    }

    pub(super) fn replace(&self, next: Self) {
        *self.reader.write().unwrap_or_else(|e| e.into_inner()) =
            next.reader.into_inner().unwrap_or_else(|e| e.into_inner());
    }

    pub fn lookup(&self, ip: IpAddr) -> serde_json::Value {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            _ => ip,
        };
        self.reader
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|(reader, _)| {
                reader
                    .lookup(ip)
                    .ok()?
                    .decode::<serde_json::Value>()
                    .ok()
                    .flatten()
            })
            .unwrap_or(serde_json::Value::Null)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(record: &[u8]) -> Vec<u8> {
        fn string(value: &str) -> Vec<u8> {
            let mut bytes = vec![0x40 | value.len() as u8];
            bytes.extend_from_slice(value.as_bytes());
            bytes
        }
        let mut bytes = vec![0, 0, 17, 0, 0, 17];
        bytes.extend_from_slice(&[0; 16]);
        bytes.extend_from_slice(record);
        bytes.extend_from_slice(b"\xab\xcd\xefMaxMind.com\xe9");
        for (key, value) in [
            ("binary_format_major_version", vec![0xa1, 2]),
            ("binary_format_minor_version", vec![0xa0]),
            ("build_epoch", vec![1, 2, 1]),
            ("database_type", string("Meta-geoip0")),
            ("description", vec![0xe0]),
            ("ip_version", vec![0xa1, 4]),
            ("languages", vec![0, 4]),
            ("node_count", vec![0xc1, 1]),
            ("record_size", vec![0xa1, 24]),
        ] {
            bytes.extend(string(key));
            bytes.extend(value);
        }
        bytes
    }

    #[test]
    fn meta_without_description_loads_strings_and_arrays_but_rejects_corrupt_data() {
        for (record, expected) in [
            (b"\x42cn".as_slice(), serde_json::json!("cn")),
            (
                b"\x02\x04\x42us\x46google".as_slice(),
                serde_json::json!(["us", "google"]),
            ),
        ] {
            let database = meta(record);
            let reader = MmdbDatabase::decode(database.clone(), false).unwrap();
            assert_eq!(reader.lookup("8.8.8.8".parse().unwrap()), expected);
            assert!(MmdbDatabase::decode(database, true).is_err());
        }
        assert!(MmdbDatabase::decode(meta(&[0xff]), false).is_err());
        let mut invalid_pointer = meta(b"\x42cn");
        invalid_pointer[5] = 255;
        assert!(MmdbDatabase::decode(invalid_pointer, false).is_err());
    }
}
