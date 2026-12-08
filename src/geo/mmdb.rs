use std::net::IpAddr;
use std::sync::RwLock;

#[derive(Debug, Default)]
pub struct MmdbDatabase {
    reader: RwLock<Option<maxminddb::Reader<Vec<u8>>>>,
}

impl MmdbDatabase {
    pub fn is_loaded(&self) -> bool {
        self.reader
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    pub(super) fn decode(bytes: &[u8], asn: bool) -> Result<Self, String> {
        let reader = maxminddb::Reader::from_source(bytes.to_vec()).map_err(|e| e.to_string())?;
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
        reader.verify().map_err(|e| e.to_string())?;
        Ok(Self {
            reader: RwLock::new(Some(reader)),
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
            .and_then(|reader| {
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
