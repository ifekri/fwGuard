//! Typed IPv4/IPv6 address, CIDR and inclusive-range handling.
//!
//! Addresses are normalized on entry: an IPv4-mapped IPv6 address becomes its
//! IPv4 form, host bits are cleared, and a range becomes the smallest exact set
//! of disjoint CIDR blocks. No free-form address string is ever handed to a
//! command or to the nftables compiler.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, FwError};

/// Maximum number of CIDR blocks accepted for one range.
///
/// The minimal exact cover of an address range never exceeds twice the address
/// width; 512 leaves room for a generous future caller while bounding memory.
pub const MAX_RANGE_CIDRS: usize = 512;

/// Address family of a typed address value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AddressFamily {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl AddressFamily {
    /// Family of an address.
    pub const fn of(addr: IpAddr) -> Self {
        match addr {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }

    /// Width in bits.
    pub const fn bits(self) -> u8 {
        match self {
            Self::V4 => 32,
            Self::V6 => 128,
        }
    }

    /// Short machine token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V4 => "v4",
            Self::V6 => "v6",
        }
    }
}

impl fmt::Display for AddressFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A canonical network: host bits are always cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IpNetValue {
    addr: IpAddr,
    prefix: u8,
}

impl IpNetValue {
    /// Build a network, clearing host bits and validating the prefix length.
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self, FwError> {
        let addr = normalize_mapped(addr);
        let bits = AddressFamily::of(addr).bits();
        if prefix > bits {
            return Err(FwError::invalid(
                "prefix",
                format!("prefix must be between 0 and {bits}"),
            ));
        }
        Ok(Self {
            addr: mask(addr, prefix),
            prefix,
        })
    }

    /// A single host network (`/32` or `/128`).
    pub fn host(addr: IpAddr) -> Self {
        let addr = normalize_mapped(addr);
        let prefix = AddressFamily::of(addr).bits();
        Self { addr, prefix }
    }

    /// Network address with host bits cleared.
    pub const fn network(self) -> IpAddr {
        self.addr
    }

    /// Prefix length.
    pub const fn prefix(self) -> u8 {
        self.prefix
    }

    /// Address family.
    pub const fn family(self) -> AddressFamily {
        AddressFamily::of(self.addr)
    }

    /// Whether the network contains `candidate`.
    pub fn contains(self, candidate: IpAddr) -> bool {
        let candidate = normalize_mapped(candidate);
        if AddressFamily::of(candidate) != self.family() {
            return false;
        }
        mask(candidate, self.prefix) == self.addr
    }

    /// Whether the network is a single host.
    pub const fn is_host(self) -> bool {
        self.prefix == self.family().bits()
    }

    /// Canonical textual form, always including the prefix length.
    pub fn canonical(self) -> String {
        format!("{}/{}", self.addr, self.prefix)
    }
}

impl fmt::Display for IpNetValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_host() {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

impl FromStr for IpNetValue {
    type Err = FwError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_cidr(value)
    }
}

/// Inclusive address range with both endpoints in the same family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IpRange {
    start: IpAddr,
    end: IpAddr,
}

impl IpRange {
    /// Build a range, rejecting mixed families and reversed endpoints.
    pub fn new(start: IpAddr, end: IpAddr) -> Result<Self, FwError> {
        let start = normalize_mapped(start);
        let end = normalize_mapped(end);
        if AddressFamily::of(start) != AddressFamily::of(end) {
            return Err(FwError::invalid(
                "range",
                "both endpoints must belong to the same address family",
            ));
        }
        if address_cmp(start, end).is_gt() {
            return Err(FwError::invalid(
                "range",
                "range start must not be greater than range end",
            ));
        }
        Ok(Self { start, end })
    }

    /// First address.
    pub const fn start(self) -> IpAddr {
        self.start
    }

    /// Last address.
    pub const fn end(self) -> IpAddr {
        self.end
    }

    /// Address family.
    pub const fn family(self) -> AddressFamily {
        AddressFamily::of(self.start)
    }

    /// Number of addresses in the range as a `u128` (valid for both families).
    ///
    /// For the full IPv6 space (`::` through `ffff:...:ffff`, which contains
    /// `2^128` addresses), this saturates at `u128::MAX` instead of overflowing.
    pub fn len(self) -> u128 {
        match (self.start, self.end) {
            (IpAddr::V4(start), IpAddr::V4(end)) => {
                u128::from(u32::from(end) - u32::from(start)) + 1
            }
            (IpAddr::V6(start), IpAddr::V6(end)) => {
                (u128::from(end) - u128::from(start)).saturating_add(1)
            }
            _ => 0,
        }
    }

    /// Whether the range is empty.
    ///
    /// A validated range always contains at least one address, so this exists for
    /// API completeness and for defensive checks on unvalidated input.
    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    /// Expand to the smallest exact set of disjoint CIDR blocks.
    pub fn to_cidrs(self) -> Result<Vec<IpNetValue>, FwError> {
        match (self.start, self.end) {
            (IpAddr::V4(start), IpAddr::V4(end)) => cidrs_v4(start, end),
            (IpAddr::V6(start), IpAddr::V6(end)) => cidrs_v6(start, end),
            _ => Err(FwError::new(
                ErrorCode::InternalError,
                "mixed-family range escaped validation",
            )),
        }
    }
}

impl fmt::Display for IpRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.start, self.end)
    }
}

impl FromStr for IpRange {
    type Err = FwError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (left, right) = value.split_once('-').ok_or_else(|| {
            FwError::invalid("range", "expected an inclusive start-end address range")
        })?;
        let start = parse_ip(left)?;
        let end = parse_ip(right)?;
        Self::new(start, end)
    }
}

/// Parse one address, accepting bracketed IPv6 and normalizing IPv4-mapped IPv6.
pub fn parse_ip(value: &str) -> Result<IpAddr, FwError> {
    Ok(normalize_mapped(parse_ip_raw(value)?))
}

fn parse_ip_raw(value: &str) -> Result<IpAddr, FwError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(FwError::invalid("address", "address must not be empty"));
    }
    if trimmed.contains('%') {
        return Err(FwError::invalid(
            "address",
            "IPv6 zone identifiers are not accepted in policy input",
        ));
    }
    let candidate = strip_brackets(trimmed);
    IpAddr::from_str(candidate)
        .map_err(|_| FwError::invalid("address", "not a valid IPv4 or IPv6 address"))
}

/// Parse a CIDR block or a bare host address.
pub fn parse_cidr(value: &str) -> Result<IpNetValue, FwError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(FwError::invalid("cidr", "CIDR must not be empty"));
    }
    let (address_part, prefix_part) = match trimmed.rsplit_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (trimmed, None),
    };
    let address = parse_ip_raw(address_part)?;
    match prefix_part {
        None => Ok(IpNetValue::host(normalize_mapped(address))),
        Some(prefix) => {
            if prefix.is_empty() || !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(FwError::invalid(
                    "prefix",
                    "prefix must be a decimal integer",
                ));
            }
            let prefix: u8 = prefix
                .parse()
                .map_err(|_| FwError::invalid("prefix", "prefix is out of range"))?;
            // An IPv4-mapped IPv6 block is normalized to IPv4 only when the
            // prefix still describes the mapped IPv4 space.
            if let IpAddr::V6(v6) = address {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    if prefix < 96 {
                        return Err(FwError::invalid(
                            "cidr",
                            "IPv4-mapped IPv6 prefix must be at least /96",
                        ));
                    }
                    return IpNetValue::new(IpAddr::V4(v4), prefix - 96);
                }
            }
            IpNetValue::new(normalize_mapped(address), prefix)
        }
    }
}

/// Parse an address, CIDR block or inclusive range and return normalized CIDRs.
///
/// A single address or CIDR yields one element. A range yields the smallest
/// exact cover. The result is sorted and disjoint.
pub fn parse_address_value(value: &str) -> Result<Vec<IpNetValue>, FwError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(FwError::invalid(
            "address",
            "address, CIDR or range must not be empty",
        ));
    }
    if trimmed.contains('-') && !trimmed.contains('/') {
        return trimmed.parse::<IpRange>()?.to_cidrs();
    }
    Ok(vec![parse_cidr(trimmed)?])
}

fn strip_brackets(value: &str) -> &str {
    if let Some(inner) = value.strip_prefix('[') {
        if let Some(inner) = inner.strip_suffix(']') {
            return inner;
        }
    }
    value
}

/// Normalize an IPv4-mapped IPv6 address to IPv4.
pub fn normalize_mapped(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

fn mask(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => {
            let raw = u32::from(v4);
            let masked = if prefix == 0 {
                0
            } else {
                raw & (u32::MAX << (32 - prefix))
            };
            IpAddr::V4(Ipv4Addr::from(masked))
        }
        IpAddr::V6(v6) => {
            let raw = u128::from(v6);
            let masked = if prefix == 0 {
                0
            } else {
                raw & (u128::MAX << (128 - prefix))
            };
            IpAddr::V6(Ipv6Addr::from(masked))
        }
    }
}

fn address_cmp(left: IpAddr, right: IpAddr) -> std::cmp::Ordering {
    match (left, right) {
        (IpAddr::V4(left), IpAddr::V4(right)) => u32::from(left).cmp(&u32::from(right)),
        (IpAddr::V6(left), IpAddr::V6(right)) => u128::from(left).cmp(&u128::from(right)),
        _ => std::cmp::Ordering::Equal,
    }
}

fn cidrs_v4(start: Ipv4Addr, end: Ipv4Addr) -> Result<Vec<IpNetValue>, FwError> {
    let start = u64::from(u32::from(start));
    let end = u64::from(u32::from(end));
    let mut current = start;
    let mut out = Vec::new();
    loop {
        let remaining = end - current + 1;
        let alignment = if current == 0 {
            32
        } else {
            current.trailing_zeros().min(32)
        };
        let by_remaining = 63 - remaining.leading_zeros();
        let size = alignment.min(by_remaining);
        let prefix = (32 - size) as u8;
        out.push(IpNetValue::new(
            IpAddr::V4(Ipv4Addr::from(current as u32)),
            prefix,
        )?);
        if size == 32 {
            break;
        }
        current += 1u64 << size;
        if current > end {
            break;
        }
    }
    check_bounded(out)
}

fn cidrs_v6(start: Ipv6Addr, end: Ipv6Addr) -> Result<Vec<IpNetValue>, FwError> {
    let start = u128::from(start);
    let end = u128::from(end);
    if start == 0 && end == u128::MAX {
        return Ok(vec![IpNetValue::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)?]);
    }
    let mut current = start;
    let mut out = Vec::new();
    loop {
        let remaining = end - current + 1;
        let alignment = if current == 0 {
            128
        } else {
            current.trailing_zeros().min(128)
        };
        let by_remaining = 127 - remaining.leading_zeros();
        let size = alignment.min(by_remaining);
        let prefix = (128 - size) as u8;
        out.push(IpNetValue::new(
            IpAddr::V6(Ipv6Addr::from(current)),
            prefix,
        )?);
        if size == 128 {
            break;
        }
        match current.checked_add(1u128 << size) {
            Some(next) if next <= end => current = next,
            _ => break,
        }
    }
    check_bounded(out)
}

/// Coalesce overlapping and adjacent CIDR blocks of the same address family
/// into a sorted, minimal, disjoint set.
///
/// This guarantees that emitted nftables interval sets never contain
/// overlapping intervals, which older or strict nftables parsers reject.
pub fn coalesce_cidrs(networks: &[IpNetValue]) -> Vec<IpNetValue> {
    let mut v4_ranges: Vec<(u32, u32)> = Vec::new();
    let mut v6_ranges: Vec<(u128, u128)> = Vec::new();

    for net in networks {
        match net.network() {
            IpAddr::V4(addr) => {
                let start = u32::from(addr);
                let end = match net.prefix() {
                    0 => u32::MAX,
                    32 => start,
                    prefix => start | (u32::MAX >> prefix),
                };
                v4_ranges.push((start, end));
            }
            IpAddr::V6(addr) => {
                let start = u128::from(addr);
                let end = match net.prefix() {
                    0 => u128::MAX,
                    128 => start,
                    prefix => start | (u128::MAX >> prefix),
                };
                v6_ranges.push((start, end));
            }
        }
    }

    let mut out = Vec::new();

    v4_ranges.sort_unstable();
    let mut merged_v4: Vec<(u32, u32)> = Vec::new();
    for (start, end) in v4_ranges {
        match merged_v4.last_mut() {
            Some(prev) if start <= prev.1.saturating_add(1) => {
                prev.1 = prev.1.max(end);
            }
            _ => merged_v4.push((start, end)),
        }
    }
    for (start, end) in merged_v4 {
        if let Ok(cidrs) = cidrs_v4(Ipv4Addr::from(start), Ipv4Addr::from(end)) {
            out.extend(cidrs);
        }
    }

    v6_ranges.sort_unstable();
    let mut merged_v6: Vec<(u128, u128)> = Vec::new();
    for (start, end) in v6_ranges {
        match merged_v6.last_mut() {
            Some(prev) if start <= prev.1.saturating_add(1) => {
                prev.1 = prev.1.max(end);
            }
            _ => merged_v6.push((start, end)),
        }
    }
    for (start, end) in merged_v6 {
        if let Ok(cidrs) = cidrs_v6(Ipv6Addr::from(start), Ipv6Addr::from(end)) {
            out.extend(cidrs);
        }
    }

    out
}

fn check_bounded(out: Vec<IpNetValue>) -> Result<Vec<IpNetValue>, FwError> {
    if out.len() > MAX_RANGE_CIDRS {
        return Err(FwError::invalid(
            "range",
            "range produces too many CIDR blocks",
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(text: &str) -> Ipv4Addr {
        text.parse().expect("valid IPv4 literal")
    }

    fn v6(text: &str) -> Ipv6Addr {
        text.parse().expect("valid IPv6 literal")
    }

    #[test]
    fn parses_bare_and_bracketed_addresses() {
        assert_eq!(
            parse_ip("192.0.2.1").expect("v4"),
            IpAddr::V4(v4("192.0.2.1"))
        );
        assert_eq!(
            parse_ip("[2001:db8::1]").expect("v6"),
            IpAddr::V6(v6("2001:db8::1"))
        );
    }

    #[test]
    fn normalizes_ipv4_mapped_ipv6() {
        let parsed = parse_ip("::ffff:192.0.2.7").expect("mapped");
        assert_eq!(parsed, IpAddr::V4(v4("192.0.2.7")));
        assert_eq!(IpNetValue::host(parsed).family(), AddressFamily::V4);
    }

    #[test]
    fn maps_mapped_cidr_to_ipv4_prefix() {
        let net = parse_cidr("::ffff:192.0.2.0/120").expect("mapped cidr");
        assert_eq!(net.family(), AddressFamily::V4);
        assert_eq!(net.prefix(), 24);
        assert!(net.contains(IpAddr::V4(v4("192.0.2.200"))));
    }

    #[test]
    fn rejects_mapped_prefix_below_96() {
        let err = parse_cidr("::ffff:192.0.2.0/64").expect_err("must reject");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn rejects_zone_identifier() {
        let err = parse_ip("fe80::1%eth0").expect_err("must reject");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn clears_host_bits() {
        let net = parse_cidr("203.0.113.77/24").expect("cidr");
        assert_eq!(net.network(), IpAddr::V4(v4("203.0.113.0")));
        assert_eq!(net.canonical(), "203.0.113.0/24");
    }

    #[test]
    fn rejects_prefix_out_of_range() {
        assert!(parse_cidr("192.0.2.1/33").is_err());
        assert!(parse_cidr("2001:db8::/129").is_err());
        assert!(parse_cidr("192.0.2.1/+8").is_err());
    }

    #[test]
    fn full_v4_range_is_single_zero_block() {
        let range = IpRange::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::BROADCAST),
        )
        .expect("range");
        let cidrs = range.to_cidrs().expect("cidrs");
        assert_eq!(cidrs.len(), 1);
        assert_eq!(cidrs[0].prefix(), 0);
        assert_eq!(cidrs[0].family(), AddressFamily::V4);
    }

    #[test]
    fn full_v6_range_is_single_zero_block() {
        let range = IpRange::new(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::from(u128::MAX)),
        )
        .expect("range");
        let cidrs = range.to_cidrs().expect("cidrs");
        assert_eq!(cidrs.len(), 1);
        assert_eq!(cidrs[0].prefix(), 0);
    }

    #[test]
    fn range_cover_is_exact_and_minimal_for_documented_example() {
        let range = "203.0.113.4-203.0.113.28"
            .parse::<IpRange>()
            .expect("range");
        let cidrs = range.to_cidrs().expect("cidrs");
        // Every address in the range is covered.
        for last_octet in 4..=28 {
            let addr = IpAddr::V4(v4(&format!("203.0.113.{last_octet}")));
            assert!(cidrs.iter().any(|net| net.contains(addr)), "missing {addr}");
        }
        // No address immediately outside the range is covered.
        for last_octet in [3u8, 29u8] {
            let addr = IpAddr::V4(v4(&format!("203.0.113.{last_octet}")));
            assert!(!cidrs.iter().any(|net| net.contains(addr)), "extra {addr}");
        }
        // Blocks are disjoint and sorted.
        for pair in cidrs.windows(2) {
            assert!(pair[0].network() < pair[1].network());
            assert!(!pair[1].contains(pair[0].network()));
        }
    }

    #[test]
    fn single_address_range_becomes_host_route() {
        let range = IpRange::new(
            IpAddr::V4(v4("198.51.100.4")),
            IpAddr::V4(v4("198.51.100.4")),
        )
        .expect("range");
        let cidrs = range.to_cidrs().expect("cidrs");
        assert_eq!(cidrs.len(), 1);
        assert!(cidrs[0].is_host());
        assert_eq!(cidrs[0].prefix(), 32);
    }

    #[test]
    fn rejects_reversed_and_mixed_family_ranges() {
        assert!(IpRange::new(IpAddr::V4(v4("192.0.2.2")), IpAddr::V4(v4("192.0.2.1"))).is_err());
        assert!(IpRange::new(IpAddr::V4(v4("192.0.2.1")), IpAddr::V6(v6("2001:db8::1"))).is_err());
    }

    #[test]
    fn parse_address_value_accepts_all_three_forms() {
        assert_eq!(parse_address_value("192.0.2.1").expect("host").len(), 1);
        assert_eq!(parse_address_value("192.0.2.0/24").expect("cidr").len(), 1);
        assert!(!parse_address_value("192.0.2.1-192.0.2.2")
            .expect("range")
            .is_empty());
    }

    #[test]
    fn rejects_empty_and_garbage() {
        for value in ["", "   ", "not-an-address", "1.2.3.4.5", "2001:db8:::1"] {
            assert!(parse_ip(value).is_err(), "should reject {value:?}");
        }
    }

    #[test]
    fn network_contains_only_same_family() {
        let net = parse_cidr("192.0.2.0/24").expect("cidr");
        assert!(!net.contains(IpAddr::V6(v6("2001:db8::1"))));
    }

    #[test]
    fn len_is_exact_for_both_families() {
        let v4_range =
            IpRange::new(IpAddr::V4(v4("192.0.2.1")), IpAddr::V4(v4("192.0.2.10"))).expect("range");
        assert_eq!(v4_range.len(), 10);
        let v6_range = IpRange::new(IpAddr::V6(v6("2001:db8::1")), IpAddr::V6(v6("2001:db8::a")))
            .expect("range");
        assert_eq!(v6_range.len(), 10);
    }

    #[test]
    fn full_v6_range_len_does_not_overflow_and_is_not_empty() {
        let range = IpRange::new(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::from(u128::MAX)),
        )
        .expect("range");
        assert_eq!(range.len(), u128::MAX);
        assert!(!range.is_empty());
    }

    #[test]
    fn upper_half_v6_range_to_cidrs_does_not_overflow() {
        let start = Ipv6Addr::from(1u128 << 127);
        let end = Ipv6Addr::from(u128::MAX);
        let range = IpRange::new(IpAddr::V6(start), IpAddr::V6(end)).expect("range");
        let cidrs = range.to_cidrs().expect("cidrs");
        assert_eq!(cidrs.len(), 1);
        assert_eq!(cidrs[0].canonical(), "8000::/1");

        let tail = IpRange::new(
            IpAddr::V6(Ipv6Addr::from(u128::MAX - 3)),
            IpAddr::V6(Ipv6Addr::from(u128::MAX)),
        )
        .expect("tail");
        let tail_cidrs = tail.to_cidrs().expect("tail cidrs");
        assert_eq!(tail_cidrs.len(), 1);
        assert_eq!(tail_cidrs[0].prefix(), 126);
    }

    #[test]
    fn coalesce_cidrs_merges_overlapping_and_adjacent_blocks() {
        let nets = vec![
            parse_cidr("198.51.100.0/24").expect("a"),
            parse_cidr("198.51.100.10/32").expect("b"),
            parse_cidr("198.51.101.0/24").expect("c"),
            parse_cidr("2001:db8::/48").expect("d"),
            parse_cidr("2001:db8:0:1::/64").expect("e"),
        ];
        let coalesced = coalesce_cidrs(&nets);
        assert_eq!(
            coalesced
                .iter()
                .map(|net| net.canonical())
                .collect::<Vec<_>>(),
            vec!["198.51.100.0/23", "2001:db8::/48"]
        );
    }
}
