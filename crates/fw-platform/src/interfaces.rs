//! Interface inventory from `/proc/net/dev` and `ip -o addr show`.

use fw_core::addr::{parse_ip, AddressFamily, IpNetValue};
use serde::{Deserialize, Serialize};

/// One address assigned to an interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceAddress {
    /// Address family.
    pub family: AddressFamily,
    /// Assigned host address without prefix masking (e.g. `192.0.2.10`).
    pub address: String,
    /// Normalized subnet network (host bits cleared, e.g. `192.0.2.0/24`).
    pub network: String,
    /// Scope reported by `ip`, when available.
    pub scope: Option<String>,
}

/// One network interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceInfo {
    /// Interface name.
    pub name: String,
    /// Operational state, when known.
    pub operstate: Option<String>,
    /// Assigned addresses.
    pub addresses: Vec<InterfaceAddress>,
}

/// Parse interface names from `/proc/net/dev`.
pub fn parse_proc_net_dev(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in text.lines() {
        let Some((name, _)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() || name == "Inter-|" || name.starts_with("face") {
            continue;
        }
        if !names.iter().any(|existing| existing == name) {
            names.push(name.to_owned());
        }
    }
    names
}

/// Parse `ip -o addr show` output.
pub fn parse_ip_addr(text: &str) -> Vec<InterfaceInfo> {
    let mut interfaces: Vec<InterfaceInfo> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 4 {
            continue;
        }
        // Expected shape: "2: eth0    inet 192.0.2.10/24 brd ... scope global eth0"
        let Some(index_token) = tokens.first() else {
            continue;
        };
        if !index_token.ends_with(':') {
            continue;
        }
        let Some(name) = tokens.get(1) else {
            continue;
        };
        let Some(family_token) = tokens.get(2) else {
            continue;
        };
        if *family_token != "inet" && *family_token != "inet6" {
            continue;
        }
        let Some(cidr) = tokens.get(3) else {
            continue;
        };
        let Ok(network) = cidr.parse::<IpNetValue>() else {
            continue;
        };
        let host_ip_text = cidr.rsplit_once('/').map(|(addr, _)| addr).unwrap_or(cidr);
        let Ok(host_ip) = parse_ip(host_ip_text) else {
            continue;
        };
        let scope = tokens
            .iter()
            .position(|token| *token == "scope")
            .and_then(|index| tokens.get(index + 1))
            .map(|value| (*value).to_owned());
        let entry = InterfaceInfo {
            name: (*name).to_owned(),
            operstate: None,
            addresses: vec![InterfaceAddress {
                family: network.family(),
                address: host_ip.to_string(),
                network: network.canonical(),
                scope,
            }],
        };
        match interfaces
            .iter_mut()
            .find(|existing| existing.name == entry.name)
        {
            Some(existing) => existing.addresses.extend(entry.addresses),
            None => interfaces.push(entry),
        }
    }
    interfaces.sort_by(|left, right| left.name.cmp(&right.name));
    for interface in &mut interfaces {
        interface.addresses.sort_by(|left, right| {
            (left.family, &left.network).cmp(&(right.family, &right.network))
        });
    }
    interfaces
}

/// Merge interface names discovered from `/proc/net/dev` with address data.
pub fn merge_interface_names(
    names: Vec<String>,
    mut interfaces: Vec<InterfaceInfo>,
) -> Vec<InterfaceInfo> {
    for name in names {
        if !interfaces.iter().any(|interface| interface.name == name) {
            interfaces.push(InterfaceInfo {
                name,
                operstate: None,
                addresses: Vec::new(),
            });
        }
    }
    interfaces.sort_by(|left, right| left.name.cmp(&right.name));
    interfaces
}

/// Whether an interface name represents loopback or a container/bridge/virtual link.
pub fn is_virtual_bridge_or_loopback_iface(name: &str) -> bool {
    name == "lo"
        || name.starts_with("docker")
        || name.starts_with("br-")
        || name.starts_with("veth")
        || name.starts_with("virbr")
        || name.starts_with("cni")
        || name.starts_with("flannel")
        || name.starts_with("podman")
        || name.starts_with("kube")
}

/// Format a bare IPv4/IPv6 token safely for use inside an HTTP/HTTPS authority URL.
pub fn format_url_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// Rank reachable non-loopback host IP addresses in priority order for operator Web URLs:
/// public IPv4 on primary NIC -> private IPv4 on primary NIC -> global IPv6 -> container/ULA fallbacks.
pub fn rank_reachable_host_ips(interfaces: &[InterfaceInfo]) -> Vec<String> {
    use std::net::IpAddr;

    let mut ranked: Vec<(u8, String, String)> = Vec::new();
    for iface in interfaces {
        let virtual_iface = is_virtual_bridge_or_loopback_iface(&iface.name);
        for addr in &iface.addresses {
            let Ok(ip) = addr.address.parse::<IpAddr>() else {
                continue;
            };
            if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                continue;
            }
            let tier = match ip {
                IpAddr::V4(v4) => {
                    if v4.is_link_local() {
                        continue;
                    }
                    let [a, b, _, _] = v4.octets();
                    let is_cgnat = a == 100 && (64..=127).contains(&b);
                    let is_private_or_cgnat = v4.is_private() || is_cgnat;
                    if virtual_iface {
                        3
                    } else if !is_private_or_cgnat {
                        0
                    } else {
                        1
                    }
                }
                IpAddr::V6(v6) => {
                    let first = v6.segments()[0];
                    let is_link_local = (first & 0xffc0) == 0xfe80;
                    if is_link_local {
                        continue;
                    }
                    let is_ula = (first & 0xfe00) == 0xfc00;
                    if virtual_iface || is_ula {
                        3
                    } else {
                        2
                    }
                }
            };
            ranked.push((tier, iface.name.clone(), ip.to_string()));
        }
    }
    ranked.sort();
    let mut out = Vec::new();
    for (_, _, ip) in ranked {
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_dev_names() {
        let text = r#"
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0
  eth0: 200 2 0 0 0 0 0 0 200 2 0 0 0 0 0 0
"#;
        assert_eq!(parse_proc_net_dev(text), vec!["lo", "eth0"]);
    }

    #[test]
    fn parses_dual_stack_addresses_and_groups_them() {
        let text = r#"
2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0
2: eth0    inet6 2001:db8::10/64 scope global
3: lo      inet 127.0.0.1/8 scope host lo
"#;
        let interfaces = parse_ip_addr(text);
        assert_eq!(interfaces.len(), 2);
        let eth0 = interfaces
            .iter()
            .find(|interface| interface.name == "eth0")
            .expect("eth0");
        assert_eq!(eth0.addresses.len(), 2);
        assert!(eth0
            .addresses
            .iter()
            .any(|address| address.address == "192.0.2.10" && address.network == "192.0.2.0/24"));
        assert!(eth0.addresses.iter().any(
            |address| address.family == AddressFamily::V6 && address.address == "2001:db8::10"
        ));
    }

    #[test]
    fn merge_adds_interfaces_without_addresses() {
        let merged = merge_interface_names(
            vec!["eth0".to_owned(), "wg0".to_owned()],
            parse_ip_addr("2: eth0 inet 192.0.2.10/24 scope global eth0\n"),
        );
        assert_eq!(merged.len(), 2);
        assert!(merged.iter().any(|interface| interface.name == "wg0"));
    }

    #[test]
    fn malformed_lines_are_ignored() {
        assert!(parse_ip_addr("garbage\n2: eth0 inet not-a-cidr\n").is_empty());
    }

    #[test]
    fn ranks_public_ipv4_ahead_of_docker_bridges_and_ipv6() {
        let ifaces = parse_ip_addr(
            "3: lo      inet 127.0.0.1/8 scope host lo\n\
             4: br-abc  inet 172.16.2.1/24 scope global br-abc\n\
             5: docker0 inet 172.16.0.1/16 scope global docker0\n\
             2: eth0    inet 2.25.126.79/24 scope global eth0\n\
             2: eth0    inet6 2a02:4780:95:90bf::1/48 scope global\n\
             2: eth0    inet6 fe80::1/64 scope link\n",
        );
        let ranked = rank_reachable_host_ips(&ifaces);
        assert_eq!(ranked[0], "2.25.126.79");
        assert_eq!(ranked[1], "2a02:4780:95:90bf::1");
        assert!(!ranked
            .iter()
            .any(|ip| ip == "127.0.0.1" || ip.starts_with("fe80:")));
        assert_eq!(
            format_url_host("2a02:4780:95:90bf::1"),
            "[2a02:4780:95:90bf::1]"
        );
        assert_eq!(format_url_host("2.25.126.79"), "2.25.126.79");
    }
}
