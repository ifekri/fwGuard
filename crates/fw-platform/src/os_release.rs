//! `/etc/os-release` parsing and distro family classification.

use std::collections::BTreeMap;

use fw_core::error::FwError;
use serde::{Deserialize, Serialize};

/// Supported distro families for Phase 0/1 classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DistroFamily {
    /// Ubuntu.
    Ubuntu,
    /// Debian.
    Debian,
    /// Any other distribution.
    Other,
}

impl DistroFamily {
    /// Whether this family is a declared v1 target.
    pub const fn is_target(self) -> bool {
        matches!(self, Self::Ubuntu | Self::Debian)
    }
}

/// Parsed operating-system identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsRelease {
    /// `ID` field.
    pub id: String,
    /// `VERSION_ID` field, empty when absent.
    pub version_id: String,
    /// `PRETTY_NAME` field, falling back to `NAME` or the id.
    pub pretty_name: String,
    /// `ID_LIKE` tokens.
    pub id_like: Vec<String>,
}

impl OsRelease {
    /// Unknown identity used when the file is absent or malformed.
    pub fn unknown() -> Self {
        Self {
            id: "unknown".to_owned(),
            version_id: String::new(),
            pretty_name: "Unknown Linux".to_owned(),
            id_like: Vec::new(),
        }
    }

    /// Classify the distro family.
    pub fn family(&self) -> DistroFamily {
        match self.id.as_str() {
            "ubuntu" => DistroFamily::Ubuntu,
            "debian" => DistroFamily::Debian,
            _ if self.id_like.iter().any(|value| value == "ubuntu") => DistroFamily::Ubuntu,
            _ if self.id_like.iter().any(|value| value == "debian") => DistroFamily::Debian,
            _ => DistroFamily::Other,
        }
    }
}

/// Parse the `os-release` format.
pub fn parse_os_release(text: &str) -> Result<OsRelease, FwError> {
    let mut values: BTreeMap<String, String> = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            continue;
        }
        let value = unquote(value.trim())?;
        values.insert(key.to_owned(), value);
    }
    let id = values
        .get("ID")
        .cloned()
        .ok_or_else(|| FwError::invalid("os-release", "ID is missing"))?;
    if id.is_empty() || id.len() > 64 {
        return Err(FwError::invalid("os-release", "ID is empty or too long"));
    }
    let version_id = values.get("VERSION_ID").cloned().unwrap_or_default();
    let pretty_name = values
        .get("PRETTY_NAME")
        .or_else(|| values.get("NAME"))
        .cloned()
        .unwrap_or_else(|| id.clone());
    let id_like = values
        .get("ID_LIKE")
        .map(|value| {
            value
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Ok(OsRelease {
        id,
        version_id,
        pretty_name,
        id_like,
    })
}

fn unquote(value: &str) -> Result<String, FwError> {
    if value.len() >= 2 {
        let bytes = value.as_bytes();
        if (bytes[0] == b'"' && bytes[value.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[value.len() - 1] == b'\'')
        {
            let inner = &value[1..value.len() - 1];
            let mut out = String::with_capacity(inner.len());
            let mut chars = inner.chars();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    match chars.next() {
                        Some('n' | 'r' | 't') => {
                            return Err(FwError::invalid(
                                "os-release",
                                "value contains an escaped control character",
                            ));
                        }
                        Some(other) if other.is_control() => {
                            return Err(FwError::invalid(
                                "os-release",
                                "value contains a control character",
                            ));
                        }
                        Some(other) => out.push(other),
                        None => out.push('\\'),
                    }
                } else if ch.is_control() {
                    return Err(FwError::invalid(
                        "os-release",
                        "value contains a control character",
                    ));
                } else {
                    out.push(ch);
                }
            }
            return Ok(out);
        }
    }
    if value.chars().any(char::is_control) {
        return Err(FwError::invalid(
            "os-release",
            "value contains a control character",
        ));
    }
    Ok(value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ubuntu() {
        let os = parse_os_release(
            r#"PRETTY_NAME="Ubuntu 24.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
ID=ubuntu
ID_LIKE=debian
"#,
        )
        .expect("parse");
        assert_eq!(os.id, "ubuntu");
        assert_eq!(os.version_id, "24.04");
        assert_eq!(os.family(), DistroFamily::Ubuntu);
        assert!(os.family().is_target());
    }

    #[test]
    fn parses_debian_and_id_like() {
        let os = parse_os_release("ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n").expect("parse");
        assert_eq!(os.family(), DistroFamily::Ubuntu);
    }

    #[test]
    fn unknown_distro_is_other() {
        let os = parse_os_release("ID=alpine\n").expect("parse");
        assert_eq!(os.family(), DistroFamily::Other);
    }

    #[test]
    fn missing_id_is_rejected() {
        assert!(parse_os_release("NAME=\"No id\"\n").is_err());
    }

    #[test]
    fn control_characters_are_rejected() {
        assert!(parse_os_release("ID=\"bad\u{1b}\"\n").is_err());
        assert!(parse_os_release("ID=\"bad\\nvalue\"\n").is_err());
    }

    #[test]
    fn comments_and_blank_lines_are_ignored() {
        let os = parse_os_release("# comment\n\nID=debian\nVERSION_ID=12\n").expect("parse");
        assert_eq!(os.version_id, "12");
    }
}
