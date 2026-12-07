use ipnet::IpNet;
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Settings {
    pub enable: bool,
    pub device: String,
    pub mtu: usize,
    pub auto_route: bool,
    #[serde(deserialize_with = "networks")]
    pub route_address: Vec<IpNet>,
    #[serde(deserialize_with = "networks")]
    pub route_exclude_address: Vec<IpNet>,
    #[serde(deserialize_with = "networks")]
    pub inet4_address: Vec<IpNet>,
    #[serde(deserialize_with = "networks")]
    pub inet6_address: Vec<IpNet>,
    #[serde(skip)]
    pub ipv6: bool,
}

fn networks<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<IpNet>, D::Error> {
    Vec::<String>::deserialize(deserializer)?.iter()
        .map(|text| text.parse().map_err(serde::de::Error::custom)).collect()
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: false,
            device: "Skyward".into(),
            mtu: 1500,
            auto_route: true,
            route_address: Vec::new(),
            route_exclude_address: Vec::new(),
            inet4_address: vec!["198.18.0.1/30".parse().unwrap()],
            inet6_address: vec!["fdfe:dcba:9876::1/126".parse().unwrap()],
            ipv6: false,
        }
    }
}

impl Settings {
    pub fn from_config(config: &serde_json::Value) -> Result<Self, String> {
        let mut settings: Self = config.get("tun").cloned()
            .map(serde_json::from_value).transpose().map_err(|e| format!("TUN config: {e}"))?
            .unwrap_or_default();
        settings.ipv6 = config.get("ipv6").and_then(serde_json::Value::as_bool).unwrap_or(false);
        if settings.device.is_empty() { settings.device = "Skyward".into(); }
        if settings.device.contains('\0') || settings.device.encode_utf16().count() > 128 {
            return Err("TUN device name must contain 1 to 128 characters".into());
        }
        if !(576..=65535).contains(&settings.mtu) || (settings.ipv6 && settings.mtu < 1280) {
            return Err("TUN MTU must be 576..65535 (at least 1280 for IPv6)".into());
        }
        if settings.inet4_address.iter().any(|ip| !ip.addr().is_ipv4())
            || settings.inet6_address.iter().any(|ip| !ip.addr().is_ipv6()) {
            return Err("TUN interface addresses use the wrong IP family".into());
        }
        Ok(settings)
    }

    pub fn addresses(&self) -> Vec<IpNet> {
        let mut addresses = self.inet4_address.clone();
        if self.ipv6 { addresses.extend(&self.inet6_address); }
        addresses
    }

    pub fn routes(&self) -> Vec<IpNet> {
        let mut routes = if !self.auto_route {
            Vec::new()
        } else if self.route_address.is_empty() {
            let mut defaults = vec!["0.0.0.0/1".parse().unwrap(), "128.0.0.0/1".parse().unwrap()];
            if self.ipv6 { defaults.extend(["::/1".parse::<IpNet>().unwrap(), "8000::/1".parse::<IpNet>().unwrap()]); }
            defaults
        } else {
            self.route_address.iter().filter(|ip| self.ipv6 || ip.addr().is_ipv4()).copied().collect()
        };
        for exclude in &self.route_exclude_address {
            routes = routes.into_iter().flat_map(|route| subtract(route, *exclude)).collect();
        }
        // The resolver must remain reachable even with custom or excluded routes.
        routes.push("198.18.0.2/32".parse().unwrap());
        routes.sort();
        routes.dedup();
        routes
    }
}

fn subtract(route: IpNet, exclude: IpNet) -> Vec<IpNet> {
    if exclude.contains(&route.addr()) && exclude.prefix_len() <= route.prefix_len() {
        return Vec::new();
    }
    if !route.contains(&exclude.addr()) { return vec![route]; }
    route.subnets(route.prefix_len() + 1).unwrap()
        .flat_map(|child| subtract(child, exclude)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use serde_json::json;

    #[test]
    fn default_routes_capture_both_ipv4_halves_without_replacing_the_gateway() {
        let settings = Settings::from_config(&json!({"tun": {"enable": true}})).unwrap();
        let routes = settings.routes();
        assert!(routes.contains(&"0.0.0.0/1".parse().unwrap()));
        assert!(routes.contains(&"128.0.0.0/1".parse().unwrap()));
        assert!(!routes.contains(&"0.0.0.0/0".parse().unwrap()));
        assert!(routes.iter().all(|ip| ip.addr().is_ipv4()));
    }

    #[test]
    fn private_exclusions_and_ipv6_are_applied_to_custom_routes() {
        let settings = Settings::from_config(&json!({"ipv6": true, "tun": {
            "route-address": ["0.0.0.0/0", "::/0"],
            "route-exclude-address": ["10.0.0.0/8", "192.168.0.0/16", "fc00::/7"]
        }})).unwrap();
        let routes = settings.routes();
        for text in ["10.1.2.3", "192.168.1.1", "fd00::1"] {
            assert!(!routes.iter().any(|route| route.contains(&text.parse::<IpAddr>().unwrap())));
        }
        for text in ["1.1.1.1", "8.8.8.8", "2001:4860:4860::8888", "198.18.0.2"] {
            assert!(routes.iter().any(|route| route.contains(&text.parse::<IpAddr>().unwrap())));
        }
    }

    #[test]
    fn disabled_auto_route_keeps_only_the_tunnel_dns_route() {
        let settings = Settings::from_config(&json!({"tun": {"auto-route": false}})).unwrap();
        assert_eq!(settings.routes(), vec!["198.18.0.2/32".parse::<IpNet>().unwrap()]);
    }

    #[test]
    fn invalid_options_fail_before_changing_the_network() {
        for config in [json!({"tun": {"mtu": 1}}), json!({"tun": {"device": "a\u{0000}b"}}),
            json!({"ipv6": true, "tun": {"mtu": 1000}}),
            json!({"tun": {"inet4-address": ["fd00::1/64"]}})] {
            assert!(Settings::from_config(&config).is_err());
        }
    }
}
