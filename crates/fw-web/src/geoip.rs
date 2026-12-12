//! Pure-Rust, zero-network-at-runtime, O(log n) IP-to-Country lookup engine.
//!
//! Resolution order:
//! 1. Special ranges: Loopback (`LO`) and RFC1918 / ULA / Link-Local (`LAN`).
//! 2. Optional offline sorted IPv4 range database loaded once at startup from
//!    `FWGUARD_GEOIP_DB` or `/usr/share/fwguard/geoip-country.tsv` (`start_u32\tend_u32\tCC`).
//! 3. Built-in fallback prefix table for offline tests, previews, and fresh installs.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::OnceLock;

use crate::i18n::Locale;

const DEFAULT_GEOIP_PATHS: &[&str] = &[
    "/usr/share/fwguard/geoip-country.tsv",
    "/var/lib/fwguard/geoip-country.tsv",
];

/// Compact sorted `(start_ipv4, end_ipv4, iso_alpha2)` range table.
struct GeoDb {
    ranges: Vec<(u32, u32, [u8; 2])>,
}

impl GeoDb {
    fn load() -> Self {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(env_path) = std::env::var("FWGUARD_GEOIP_DB") {
            if !env_path.trim().is_empty() {
                candidates.push(PathBuf::from(env_path));
            }
        }
        for p in DEFAULT_GEOIP_PATHS {
            candidates.push(PathBuf::from(p));
        }

        for path in candidates {
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if !meta.file_type().is_symlink() && meta.is_file() {
                    if let Ok(text) = fs::read_to_string(&path) {
                        let ranges = parse_tsv_ranges(&text);
                        if !ranges.is_empty() {
                            return Self { ranges };
                        }
                    }
                }
            }
        }

        Self { ranges: Vec::new() }
    }

    fn lookup_v4(&self, ip: u32) -> Option<[u8; 2]> {
        if self.ranges.is_empty() {
            return None;
        }
        let idx = self.ranges.partition_point(|&(start, _, _)| start <= ip);
        if idx == 0 {
            return None;
        }
        let (start, end, cc) = self.ranges[idx - 1];
        if ip >= start && ip <= end {
            Some(cc)
        } else {
            None
        }
    }
}

fn parse_tsv_ranges(text: &str) -> Vec<(u32, u32, [u8; 2])> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = if line.contains('\t') {
            line.split('\t').collect()
        } else {
            line.split(',').collect()
        };
        if parts.len() < 3 {
            continue;
        }
        let Ok(start) = parts[0].trim().parse::<u32>() else {
            continue;
        };
        let Ok(end) = parts[1].trim().parse::<u32>() else {
            continue;
        };
        let cc_bytes = parts[2].trim().as_bytes();
        if cc_bytes.len() == 2
            && cc_bytes[0].is_ascii_alphabetic()
            && cc_bytes[1].is_ascii_alphabetic()
        {
            out.push((
                start,
                end,
                [
                    cc_bytes[0].to_ascii_uppercase(),
                    cc_bytes[1].to_ascii_uppercase(),
                ],
            ));
        }
    }
    out.sort_unstable_by_key(|&(start, _, _)| start);
    out
}

fn global_db() -> &'static GeoDb {
    static DB: OnceLock<GeoDb> = OnceLock::new();
    DB.get_or_init(GeoDb::load)
}

/// Resolved GeoIP country code (`"US"`, `"DE"`, `"IR"`, `"LAN"`, `"LO"`, `"ZZ"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeoInfo {
    pub code: &'static str,
}

/// Look up the ISO-3166-1 alpha-2 country code (or `"LAN"`/`"LO"`/`"ZZ"`) for an IP string.
pub fn lookup_country(ip_str: &str) -> GeoInfo {
    let clean = ip_str.trim().trim_start_matches('[').trim_end_matches(']');
    let Ok(ip) = clean.parse::<IpAddr>() else {
        return GeoInfo { code: "ZZ" };
    };
    let v4 = match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                mapped
            } else {
                return classify_v6(v6);
            }
        }
    };

    if v4.is_loopback() {
        return GeoInfo { code: "LO" };
    }
    if v4.is_private() || v4.is_link_local() || is_cgnat(v4) {
        return GeoInfo { code: "LAN" };
    }

    let n = u32::from(v4);
    if let Some(cc) = global_db().lookup_v4(n) {
        return GeoInfo {
            code: intern_country_code(cc),
        };
    }

    // Built-in fallback prefix table for offline tests/previews and common ranges.
    GeoInfo {
        code: fallback_v4_country(v4),
    }
}

fn is_cgnat(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (o[1] & 0b1100_0000) == 64
}

fn classify_v6(v6: Ipv6Addr) -> GeoInfo {
    if v6.is_loopback() {
        return GeoInfo { code: "LO" };
    }
    let seg0 = v6.segments()[0];
    if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 {
        return GeoInfo { code: "LAN" };
    }
    GeoInfo { code: "ZZ" }
}

/// Curated fallback prefixes for deterministic tests & previews when no TSV DB is installed.
fn fallback_v4_country(v4: Ipv4Addr) -> &'static str {
    let o = v4.octets();
    match (o[0], o[1]) {
        // Test/documentation ranges used in preview fixtures
        (203, 0) => "RU",
        (198, 51) => "CN",
        (192, 0) => "US",
        // Common European / US / Asian / Iranian blocks
        (2, 25) => "GB",
        (5, 226) | (5, 23) | (5, 52) | (5, 112..=127) | (37, 255) | (91, 98..=99) => "IR",
        (35, _) | (34, _) | (69, _) | (162, _) | (216, _) | (8, 8) | (1, 1) => "US",
        (43, _) => "SG",
        (45, 95) | (185, 220) | (194, 88) => "DE",
        (193, 176) | (185, 100..=109) => "NL",
        (213, 134) => "DE",
        (139, 170) | (148, 59) => "US",
        (103, _) => "SG",
        (114, _) | (116, _) | (118, _) | (221, _) => "CN",
        (77, _) | (79, _) | (85, _) | (95, _) => "RU",
        (78, _) | (88, _) => "TR",
        _ => "ZZ",
    }
}

/// Map a 2-letter ASCII country code into a static lifetime string slice.
pub fn intern_country_code(cc: [u8; 2]) -> &'static str {
    match &cc {
        b"US" => "US",
        b"DE" => "DE",
        b"NL" => "NL",
        b"GB" => "GB",
        b"FR" => "FR",
        b"CN" => "CN",
        b"RU" => "RU",
        b"IR" => "IR",
        b"TR" => "TR",
        b"UA" => "UA",
        b"PL" => "PL",
        b"SE" => "SE",
        b"FI" => "FI",
        b"NO" => "NO",
        b"CH" => "CH",
        b"IT" => "IT",
        b"ES" => "ES",
        b"BE" => "BE",
        b"AT" => "AT",
        b"CZ" => "CZ",
        b"RO" => "RO",
        b"BG" => "BG",
        b"IE" => "IE",
        b"DK" => "DK",
        b"CA" => "CA",
        b"BR" => "BR",
        b"MX" => "MX",
        b"AR" => "AR",
        b"IN" => "IN",
        b"SG" => "SG",
        b"JP" => "JP",
        b"KR" => "KR",
        b"VN" => "VN",
        b"ID" => "ID",
        b"TW" => "TW",
        b"HK" => "HK",
        b"AU" => "AU",
        b"AE" => "AE",
        b"SA" => "SA",
        b"IL" => "IL",
        b"ZA" => "ZA",
        b"LT" => "LT",
        b"LV" => "LV",
        b"EE" => "EE",
        b"MD" => "MD",
        b"BY" => "BY",
        b"KZ" => "KZ",
        b"HU" => "HU",
        b"GR" => "GR",
        b"PT" => "PT",
        b"MY" => "MY",
        b"TH" => "TH",
        b"PH" => "PH",
        b"CL" => "CL",
        b"CO" => "CO",
        b"SC" => "SC",
        b"PA" => "PA",
        b"LU" => "LU",
        b"SK" => "SK",
        b"RS" => "RS",
        b"HR" => "HR",
        b"SI" => "SI",
        b"NZ" => "NZ",
        b"PK" => "PK",
        b"BD" => "BD",
        b"EG" => "EG",
        b"MA" => "MA",
        b"NG" => "NG",
        b"KE" => "KE",
        b"IQ" => "IQ",
        b"AZ" => "AZ",
        b"AM" => "AM",
        b"GE" => "GE",
        b"UZ" => "UZ",
        b"QA" => "QA",
        b"KW" => "KW",
        b"OM" => "OM",
        b"BH" => "BH",
        b"JO" => "JO",
        b"LB" => "LB",
        _ => "ZZ",
    }
}

/// Localized country name for tooltips and filter dropdowns.
pub fn country_name(code: &str, locale: Locale) -> &'static str {
    match locale {
        Locale::En => match code {
            "US" => "United States",
            "DE" => "Germany",
            "NL" => "Netherlands",
            "GB" => "United Kingdom",
            "FR" => "France",
            "CN" => "China",
            "RU" => "Russia",
            "IR" => "Iran",
            "TR" => "Turkey",
            "UA" => "Ukraine",
            "PL" => "Poland",
            "SE" => "Sweden",
            "FI" => "Finland",
            "NO" => "Norway",
            "CH" => "Switzerland",
            "IT" => "Italy",
            "ES" => "Spain",
            "BE" => "Belgium",
            "AT" => "Austria",
            "CZ" => "Czechia",
            "RO" => "Romania",
            "BG" => "Bulgaria",
            "IE" => "Ireland",
            "DK" => "Denmark",
            "CA" => "Canada",
            "BR" => "Brazil",
            "MX" => "Mexico",
            "AR" => "Argentina",
            "IN" => "India",
            "SG" => "Singapore",
            "JP" => "Japan",
            "KR" => "South Korea",
            "VN" => "Vietnam",
            "ID" => "Indonesia",
            "TW" => "Taiwan",
            "HK" => "Hong Kong",
            "AU" => "Australia",
            "AE" => "United Arab Emirates",
            "SA" => "Saudi Arabia",
            "IL" => "Israel",
            "ZA" => "South Africa",
            "LT" => "Lithuania",
            "LV" => "Latvia",
            "EE" => "Estonia",
            "MD" => "Moldova",
            "BY" => "Belarus",
            "KZ" => "Kazakhstan",
            "HU" => "Hungary",
            "GR" => "Greece",
            "PT" => "Portugal",
            "MY" => "Malaysia",
            "TH" => "Thailand",
            "PH" => "Philippines",
            "CL" => "Chile",
            "CO" => "Colombia",
            "SC" => "Seychelles",
            "PA" => "Panama",
            "LU" => "Luxembourg",
            "SK" => "Slovakia",
            "RS" => "Serbia",
            "HR" => "Croatia",
            "SI" => "Slovenia",
            "NZ" => "New Zealand",
            "PK" => "Pakistan",
            "BD" => "Bangladesh",
            "EG" => "Egypt",
            "MA" => "Morocco",
            "NG" => "Nigeria",
            "KE" => "Kenya",
            "IQ" => "Iraq",
            "AZ" => "Azerbaijan",
            "AM" => "Armenia",
            "GE" => "Georgia",
            "UZ" => "Uzbekistan",
            "QA" => "Qatar",
            "KW" => "Kuwait",
            "OM" => "Oman",
            "BH" => "Bahrain",
            "JO" => "Jordan",
            "LB" => "Lebanon",
            "LAN" => "Private LAN",
            "LO" => "Localhost",
            _ => "Unknown",
        },
    }
}

/// Well-known port service hint for quick operator scanning.
pub fn port_service_hint(port: u16) -> Option<&'static str> {
    match port {
        20 | 21 => Some("FTP"),
        22 => Some("SSH"),
        23 => Some("Telnet"),
        25 | 465 | 587 => Some("SMTP"),
        53 => Some("DNS"),
        80 | 8080 => Some("HTTP"),
        110 | 995 => Some("POP3"),
        123 => Some("NTP"),
        143 | 993 => Some("IMAP"),
        443 | 8443 => Some("HTTPS"),
        445 => Some("SMB"),
        1433 => Some("MSSQL"),
        3306 => Some("MySQL"),
        3389 => Some("RDP"),
        5432 => Some("Postgres"),
        5900 => Some("VNC"),
        6379 => Some("Redis"),
        8448 => Some("FWGuard"),
        9631 => Some("SSH"),
        27017 => Some("MongoDB"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_special_and_fallback_ips_without_network() {
        assert_eq!(lookup_country("127.0.0.1").code, "LO");
        assert_eq!(lookup_country("10.0.0.5").code, "LAN");
        assert_eq!(lookup_country("192.168.1.10").code, "LAN");
        assert_eq!(lookup_country("185.220.101.4").code, "DE");
        assert_eq!(lookup_country("35.203.210.34").code, "US");
        assert_eq!(lookup_country("203.0.113.45").code, "RU");
        assert_eq!(country_name("DE", Locale::En), "Germany");
    }

    #[test]
    fn parses_tsv_and_csv_range_db_and_binary_searches() {
        let sample = "# comment\n16777216\t16777471\tAU\n134744064,134744319,US\n";
        let db = GeoDb {
            ranges: parse_tsv_ranges(sample),
        };
        assert_eq!(
            db.lookup_v4(u32::from(Ipv4Addr::new(1, 0, 0, 5))),
            Some(*b"AU")
        );
        assert_eq!(
            db.lookup_v4(u32::from(Ipv4Addr::new(8, 8, 8, 8))),
            Some(*b"US")
        );
        assert_eq!(db.lookup_v4(u32::from(Ipv4Addr::new(9, 9, 9, 9))), None);
    }
}
