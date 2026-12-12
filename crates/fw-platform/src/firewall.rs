//! Active firewall ownership and boot-loader detection.

use serde::{Deserialize, Serialize};

use crate::nft_ruleset::{NftRuleset, MANAGED_TABLE_PREFIX};
use crate::probe::ProbeSource;

/// Recognized firewall owner kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerKind {
    /// This application's managed table.
    Fwguard,
    /// UFW.
    Ufw,
    /// firewalld.
    Firewalld,
    /// An iptables-nft workflow.
    IptablesNft,
    /// The distribution nftables service.
    NftablesService,
    /// netfilter-persistent.
    NetfilterPersistent,
    /// Another nftables table owner.
    ForeignNft,
    /// A container runtime's forwarding rules.
    ContainerRuntime,
    /// An unidentified owner.
    Unknown,
}

/// A base-chain hook reported by an owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainRef {
    /// Address family.
    pub family: String,
    /// Table name.
    pub table: String,
    /// Chain name.
    pub chain: String,
    /// Hook name.
    pub hook: Option<String>,
    /// Priority text.
    pub priority: Option<String>,
}

/// One active firewall owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallOwner {
    /// Stable identifier for the owner kind and table.
    pub id: String,
    /// Owner kind.
    pub kind: OwnerKind,
    /// Whether the owner is active.
    pub active: bool,
    /// Whether the owner is this application's managed table.
    pub managed: bool,
    /// Short evidence description.
    pub evidence: String,
    /// Base chains belonging to the owner.
    pub chains: Vec<ChainRef>,
}

/// Full firewall ownership inventory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallInventory {
    /// Owners discovered.
    pub owners: Vec<FirewallOwner>,
    /// Foreign nftables tables.
    pub foreign_tables: Vec<String>,
    /// Boot-time loaders that may rewrite or flush rules.
    pub boot_loaders: Vec<String>,
    /// Whether the managed table exists.
    pub managed_table_present: bool,
}

impl FirewallInventory {
    /// Build the inventory from a parsed ruleset.
    pub fn from_ruleset(ruleset: &NftRuleset) -> Self {
        let mut owners = Vec::new();
        let mut foreign_tables = Vec::new();
        for table in &ruleset.tables {
            let managed = table.name.starts_with(MANAGED_TABLE_PREFIX);
            let kind = if managed {
                OwnerKind::Fwguard
            } else if table.name.to_ascii_lowercase().contains("docker")
                || table.name.to_ascii_lowercase().contains("podman")
            {
                OwnerKind::ContainerRuntime
            } else {
                OwnerKind::ForeignNft
            };
            let chains = ruleset
                .chains_of(&table.family, &table.name)
                .into_iter()
                .map(|chain| ChainRef {
                    family: chain.family.clone(),
                    table: chain.table.clone(),
                    chain: chain.name.clone(),
                    hook: chain.hook.clone(),
                    priority: chain.priority.clone(),
                })
                .collect::<Vec<_>>();
            if !managed {
                foreign_tables.push(format!("{} {}", table.family, table.name));
            }
            owners.push(FirewallOwner {
                id: format!("{}:{}", table.family, table.name),
                kind,
                active: true,
                managed,
                evidence: if managed {
                    "managed table present".to_owned()
                } else {
                    "foreign nftables table present".to_owned()
                },
                chains,
            });
        }
        foreign_tables.sort();
        owners.sort_by(|left, right| left.id.cmp(&right.id));
        Self {
            managed_table_present: ruleset.managed_table_present(MANAGED_TABLE_PREFIX),
            owners,
            foreign_tables,
            boot_loaders: Vec::new(),
        }
    }

    /// Add UFW when its status output reports it active.
    pub fn apply_ufw(&mut self, status: &str) {
        if status.lines().any(|line| {
            let line = line.trim().to_ascii_lowercase();
            line == "status: active" || line == "status: active (running)"
        }) {
            self.add_ufw_owner("ufw status reports active");
        }
    }

    /// Add UFW when systemd reports `ufw.service` active (useful when `ufw status`
    /// cannot run due to non-root privileges).
    pub fn apply_ufw_service(&mut self, active: bool) {
        if active {
            self.add_ufw_owner("systemd reports ufw active");
        }
    }

    fn add_ufw_owner(&mut self, evidence: &str) {
        if self.owners.iter().any(|owner| owner.kind == OwnerKind::Ufw) {
            return;
        }
        self.owners.push(FirewallOwner {
            id: "ufw".to_owned(),
            kind: OwnerKind::Ufw,
            active: true,
            managed: false,
            evidence: evidence.to_owned(),
            chains: Vec::new(),
        });
    }

    /// Add firewalld when systemd reports it active.
    pub fn apply_firewalld(&mut self, active: bool) {
        if active {
            self.owners.push(FirewallOwner {
                id: "firewalld".to_owned(),
                kind: OwnerKind::Firewalld,
                active: true,
                managed: false,
                evidence: "systemd reports firewalld active".to_owned(),
                chains: Vec::new(),
            });
        }
    }

    /// Add an iptables-nft workflow when rules exist.
    pub fn apply_iptables(&mut self, output: &str) {
        let active = output
            .lines()
            .any(|line| line.trim_start().starts_with("-A "));
        if active {
            self.owners.push(FirewallOwner {
                id: "iptables-nft".to_owned(),
                kind: OwnerKind::IptablesNft,
                active: true,
                managed: false,
                evidence: "iptables rules are present".to_owned(),
                chains: Vec::new(),
            });
        }
    }

    /// Add a distribution nftables service owner when active.
    pub fn apply_nftables_service(&mut self, active: bool) {
        if active {
            self.owners.push(FirewallOwner {
                id: "nftables.service".to_owned(),
                kind: OwnerKind::NftablesService,
                active: true,
                managed: false,
                evidence: "nftables.service is active".to_owned(),
                chains: Vec::new(),
            });
        }
    }

    /// Record boot-time loaders found on disk.
    pub fn detect_boot_loaders(&mut self, probe: &dyn ProbeSource) {
        self.detect_boot_loaders_with_nftables_enabled(probe, None);
    }

    /// Record boot-time loaders found on disk, skipping default `/etc/nftables.conf`
    /// when `nftables.service` is explicitly known to be neither active nor enabled.
    pub fn detect_boot_loaders_with_nftables_enabled(
        &mut self,
        probe: &dyn ProbeSource,
        nftables_boot_enabled: Option<bool>,
    ) {
        let nft_conf_candidates = ["/etc/nftables.conf", "/etc/sysconfig/nftables.conf"];
        if nftables_boot_enabled != Some(false) {
            for path in nft_conf_candidates {
                if probe.exists(std::path::Path::new(path)) {
                    self.boot_loaders.push(path.to_owned());
                }
            }
        }
        for path in ["/etc/iptables/rules.v4", "/etc/iptables/rules.v6"] {
            if probe.exists(std::path::Path::new(path)) {
                self.boot_loaders.push(path.to_owned());
            }
        }
        self.boot_loaders.sort();
        self.boot_loaders.dedup();
    }

    /// Number of active owners that are not this application.
    pub fn conflicting_owner_count(&self) -> usize {
        self.owners
            .iter()
            .filter(|owner| owner.active && !owner.managed)
            .count()
    }

    /// Number of foreign nftables tables.
    pub fn foreign_table_count(&self) -> usize {
        self.foreign_tables.len()
    }

    /// Whether a boot loader may rewrite the ruleset.
    pub fn boot_loader_conflict(&self) -> bool {
        !self.boot_loaders.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nft_ruleset::parse_nft_json;
    use crate::testing::FakeProbeSource;

    const RULESET: &str = r#"{"nftables":[
      {"table":{"family":"inet","name":"filter"}},
      {"chain":{"family":"inet","table":"filter","name":"INPUT","hook":"input","prio":0}},
      {"table":{"family":"inet","name":"fwguard_filter"}},
      {"chain":{"family":"inet","table":"fwguard_filter","name":"fwg_input","hook":"input","prio":-10}}
    ]}"#;

    #[test]
    fn classifies_managed_and_foreign_tables() {
        let ruleset = parse_nft_json(RULESET).expect("parse");
        let inventory = FirewallInventory::from_ruleset(&ruleset);
        assert!(inventory.managed_table_present);
        assert_eq!(inventory.foreign_table_count(), 1);
        assert_eq!(inventory.conflicting_owner_count(), 1);
        assert!(inventory
            .owners
            .iter()
            .any(|owner| owner.kind == OwnerKind::Fwguard && owner.managed));
    }

    #[test]
    fn ufw_active_is_an_owner() {
        let mut inventory = FirewallInventory::default();
        inventory.apply_ufw("Status: active\n");
        assert_eq!(inventory.conflicting_owner_count(), 1);
        assert_eq!(inventory.owners[0].kind, OwnerKind::Ufw);
    }

    #[test]
    fn ufw_inactive_is_not_an_owner() {
        let mut inventory = FirewallInventory::default();
        inventory.apply_ufw("Status: inactive\n");
        assert_eq!(inventory.conflicting_owner_count(), 0);
    }

    #[test]
    fn firewalld_and_iptables_are_detected() {
        let mut inventory = FirewallInventory::default();
        inventory.apply_firewalld(true);
        inventory.apply_iptables("*filter\n-A INPUT -j ACCEPT\n");
        assert_eq!(inventory.conflicting_owner_count(), 2);
    }

    #[test]
    fn empty_iptables_is_not_an_owner() {
        let mut inventory = FirewallInventory::default();
        inventory.apply_iptables("*filter\nCOMMIT\n");
        assert_eq!(inventory.conflicting_owner_count(), 0);
    }

    #[test]
    fn boot_loaders_are_detected_from_probe() {
        let probe = FakeProbeSource::new()
            .with_file("/etc/nftables.conf", "flush ruleset\n")
            .with_file("/etc/iptables/rules.v4", "*filter\n");
        let mut inventory = FirewallInventory::default();
        inventory.detect_boot_loaders(&probe);
        assert_eq!(inventory.boot_loaders.len(), 2);
        assert!(inventory.boot_loader_conflict());
    }
}
