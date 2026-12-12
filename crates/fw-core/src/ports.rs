//! Typed TCP/UDP port ranges and bounded port sets.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, FwError};

/// Maximum number of ranges accepted in one port set.
pub const MAX_PORT_RANGES: usize = 32;

/// Inclusive TCP/UDP port range. Port 0 is never valid policy input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    /// Build a validated inclusive range.
    pub fn new(start: u16, end: u16) -> Result<Self, FwError> {
        if start == 0 {
            return Err(FwError::invalid("port", "port must be between 1 and 65535"));
        }
        if end == 0 {
            return Err(FwError::invalid("port", "port must be between 1 and 65535"));
        }
        if start > end {
            return Err(FwError::invalid(
                "port",
                "range start must not be greater than range end",
            ));
        }
        Ok(Self { start, end })
    }

    /// First port.
    pub const fn start(self) -> u16 {
        self.start
    }

    /// Last port.
    pub const fn end(self) -> u16 {
        self.end
    }

    /// Whether the range contains `port`.
    pub const fn contains(self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }

    /// Whether the range is a single port.
    pub const fn is_single(self) -> bool {
        self.start == self.end
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_single() {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

impl FromStr for PortRange {
    type Err = FwError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(FwError::invalid("port", "port must not be empty"));
        }
        match trimmed.split_once('-') {
            Some((start, end)) => {
                let start = parse_port(start)?;
                let end = parse_port(end)?;
                Self::new(start, end)
            }
            None => {
                let port = parse_port(trimmed)?;
                Self::new(port, port)
            }
        }
    }
}

fn parse_port(value: &str) -> Result<u16, FwError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(FwError::invalid("port", "port must be a decimal integer"));
    }
    trimmed
        .parse::<u16>()
        .map_err(|_| FwError::invalid("port", "port must be between 1 and 65535"))
}

/// Sorted, disjoint set of port ranges.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortSet {
    ranges: Vec<PortRange>,
}

impl PortSet {
    /// Build a canonical set by sorting and merging overlapping or adjacent ranges.
    pub fn from_ranges(mut ranges: Vec<PortRange>) -> Result<Self, FwError> {
        if ranges.len() > MAX_PORT_RANGES {
            return Err(FwError::invalid(
                "ports",
                format!("at most {MAX_PORT_RANGES} port ranges are allowed"),
            ));
        }
        ranges.sort_by_key(|range| (range.start, range.end));
        let mut merged: Vec<PortRange> = Vec::with_capacity(ranges.len());
        for range in ranges {
            match merged.last_mut() {
                Some(previous) if range.start <= previous.end.saturating_add(1) => {
                    previous.end = previous.end.max(range.end);
                }
                _ => merged.push(range),
            }
        }
        Ok(Self { ranges: merged })
    }

    /// Parse a comma-separated list such as `80,443,8000-8080`.
    pub fn parse_list(value: &str) -> Result<Self, FwError> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        let mut ranges = Vec::new();
        for part in trimmed.split(',') {
            if part.trim().is_empty() {
                return Err(FwError::invalid("ports", "empty entry in port list"));
            }
            ranges.push(part.parse::<PortRange>()?);
        }
        Self::from_ranges(ranges)
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Borrow the canonical ranges.
    pub fn ranges(&self) -> &[PortRange] {
        &self.ranges
    }

    /// Whether any range contains `port`.
    pub fn contains(&self, port: u16) -> bool {
        self.ranges.iter().any(|range| range.contains(port))
    }

    /// Canonical textual form.
    pub fn canonical(&self) -> String {
        self.ranges
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    }
}

impl fmt::Display for PortSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical())
    }
}

impl FromStr for PortSet {
    type Err = FwError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse_list(value)
    }
}

/// Reject a port list on protocols that do not carry ports.
pub fn require_ports_supported(has_ports: bool, ports: &PortSet) -> Result<(), FwError> {
    if has_ports || ports.is_empty() {
        return Ok(());
    }
    Err(FwError::new(
        ErrorCode::InvalidArgument,
        "ports are not valid for the selected protocol",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_and_range() {
        assert_eq!("443".parse::<PortRange>().expect("single").start(), 443);
        let range = "8000-8080".parse::<PortRange>().expect("range");
        assert_eq!((range.start(), range.end()), (8000, 8080));
    }

    #[test]
    fn rejects_zero_out_of_range_and_reversed() {
        for value in ["0", "65536", "9000-8000", "-1", "abc", "80-"] {
            assert!(value.parse::<PortRange>().is_err(), "should reject {value}");
        }
    }

    #[test]
    fn merges_overlapping_and_adjacent_ranges() {
        let set = PortSet::parse_list("8000-8080,8081,80,443,79").expect("set");
        assert_eq!(set.canonical(), "79-80,443,8000-8081");
    }

    #[test]
    fn contains_checks_all_ranges() {
        let set = PortSet::parse_list("22,80,443,8000-8100").expect("set");
        assert!(set.contains(22));
        assert!(set.contains(8050));
        assert!(!set.contains(8080 + 1000));
    }

    #[test]
    fn empty_list_is_valid_and_empty() {
        let set = PortSet::parse_list("  ").expect("empty");
        assert!(set.is_empty());
    }

    #[test]
    fn rejects_empty_entry_in_list() {
        assert!(PortSet::parse_list("80,,443").is_err());
    }

    #[test]
    fn rejects_too_many_ranges() {
        let list = (0..40)
            .map(|index| format!("{}", 1000 + index * 2))
            .collect::<Vec<_>>()
            .join(",");
        assert!(PortSet::parse_list(&list).is_err());
    }

    #[test]
    fn ports_rejected_for_portless_protocol() {
        let set = PortSet::parse_list("80").expect("set");
        assert!(require_ports_supported(false, &set).is_err());
        assert!(require_ports_supported(false, &PortSet::default()).is_ok());
        assert!(require_ports_supported(true, &set).is_ok());
    }
}
