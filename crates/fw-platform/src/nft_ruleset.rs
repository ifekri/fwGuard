//! Parser for `nft -j list ruleset` output.

use fw_core::error::{ErrorCode, FwError};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Managed table prefix. Kernel object names never depend on user input.
pub const MANAGED_TABLE_PREFIX: &str = "fwguard_";

/// One nftables table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftTable {
    /// Address family (`ip`, `ip6`, `inet`, `arp`, `bridge`, `netdev`).
    pub family: String,
    /// Table name.
    pub name: String,
}

/// One nftables base chain or regular chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftChain {
    /// Address family.
    pub family: String,
    /// Owning table name.
    pub table: String,
    /// Chain name.
    pub name: String,
    /// Hook name when this is a base chain.
    pub hook: Option<String>,
    /// Priority text when reported.
    pub priority: Option<String>,
    /// Chain type when reported.
    pub kind: Option<String>,
}

/// Parsed ruleset inventory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftRuleset {
    /// All tables.
    pub tables: Vec<NftTable>,
    /// All chains.
    pub chains: Vec<NftChain>,
}

impl NftRuleset {
    /// Whether the managed table is present.
    pub fn managed_table_present(&self, prefix: &str) -> bool {
        self.tables
            .iter()
            .any(|table| table.name.starts_with(prefix))
    }

    /// Tables not owned by this application.
    pub fn foreign_tables(&self, prefix: &str) -> Vec<&NftTable> {
        self.tables
            .iter()
            .filter(|table| !table.name.starts_with(prefix))
            .collect()
    }

    /// Chains belonging to a table.
    pub fn chains_of(&self, family: &str, table: &str) -> Vec<&NftChain> {
        self.chains
            .iter()
            .filter(|chain| chain.family == family && chain.table == table)
            .collect()
    }
}

/// Parse the JSON emitted by `nft -j list ruleset`.
pub fn parse_nft_json(text: &str) -> Result<NftRuleset, FwError> {
    let root: Value = serde_json::from_str(text)
        .map_err(|_| FwError::new(ErrorCode::InvalidArgument, "nft JSON is malformed"))?;
    let items = root
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            FwError::new(ErrorCode::InvalidArgument, "nft JSON has no nftables array")
        })?;
    let mut ruleset = NftRuleset::default();
    for item in items {
        if let Some(table) = item.get("table") {
            if let Some(parsed) = parse_table(table)? {
                ruleset.tables.push(parsed);
            }
        } else if let Some(chain) = item.get("chain") {
            if let Some(parsed) = parse_chain(chain)? {
                ruleset.chains.push(parsed);
            }
        }
    }
    ruleset
        .tables
        .sort_by(|left, right| (&left.family, &left.name).cmp(&(&right.family, &right.name)));
    ruleset.chains.sort_by(|left, right| {
        (&left.family, &left.table, &left.name).cmp(&(&right.family, &right.table, &right.name))
    });
    Ok(ruleset)
}

fn parse_table(value: &Value) -> Result<Option<NftTable>, FwError> {
    let Some(family) = value.get("family").and_then(Value::as_str) else {
        return Ok(None);
    };
    let Some(name) = value.get("name").and_then(Value::as_str) else {
        return Ok(None);
    };
    validate_object_name(family)?;
    validate_object_name(name)?;
    Ok(Some(NftTable {
        family: family.to_owned(),
        name: name.to_owned(),
    }))
}

fn parse_chain(value: &Value) -> Result<Option<NftChain>, FwError> {
    let Some(family) = value.get("family").and_then(Value::as_str) else {
        return Ok(None);
    };
    let Some(table) = value.get("table").and_then(Value::as_str) else {
        return Ok(None);
    };
    let Some(name) = value.get("name").and_then(Value::as_str) else {
        return Ok(None);
    };
    validate_object_name(family)?;
    validate_object_name(table)?;
    validate_object_name(name)?;
    let hook = value.get("hook").and_then(Value::as_str).map(str::to_owned);
    let priority = value.get("prio").map(|priority| match priority {
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    });
    let kind = value.get("type").and_then(Value::as_str).map(str::to_owned);
    Ok(Some(NftChain {
        family: family.to_owned(),
        table: table.to_owned(),
        name: name.to_owned(),
        hook,
        priority,
        kind,
    }))
}

fn validate_object_name(name: &str) -> Result<(), FwError> {
    if name.is_empty() || name.len() > 255 || name.chars().any(char::is_control) {
        return Err(FwError::new(
            ErrorCode::InvalidArgument,
            "nft object name is invalid",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULESET: &str = r#"{
      "nftables": [
        {"metainfo": {"version": "1.0.2", "release_name": "Lester Gooch"}},
        {"table": {"family": "inet", "name": "filter"}},
        {"chain": {"family": "inet", "table": "filter", "name": "INPUT", "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
        {"table": {"family": "inet", "name": "fwguard_filter"}},
        {"chain": {"family": "inet", "table": "fwguard_filter", "name": "fwg_input", "type": "filter", "hook": "input", "prio": -10, "policy": "accept"}}
      ]
    }"#;

    #[test]
    fn parses_tables_and_chains() {
        let ruleset = parse_nft_json(RULESET).expect("parse");
        assert_eq!(ruleset.tables.len(), 2);
        assert_eq!(ruleset.chains.len(), 2);
        assert!(ruleset.managed_table_present(MANAGED_TABLE_PREFIX));
        assert_eq!(ruleset.foreign_tables(MANAGED_TABLE_PREFIX).len(), 1);
    }

    #[test]
    fn extracts_hook_and_priority() {
        let ruleset = parse_nft_json(RULESET).expect("parse");
        let managed = ruleset
            .chains_of("inet", "fwguard_filter")
            .into_iter()
            .next()
            .expect("chain");
        assert_eq!(managed.hook.as_deref(), Some("input"));
        assert_eq!(managed.priority.as_deref(), Some("-10"));
        assert_eq!(managed.kind.as_deref(), Some("filter"));
    }

    #[test]
    fn rejects_malformed_json() {
        assert!(parse_nft_json("{not json").is_err());
        assert!(parse_nft_json("{}").is_err());
    }

    #[test]
    fn skips_entries_without_required_fields() {
        let ruleset = parse_nft_json(r#"{"nftables":[{"table":{"family":"ip"}}]}"#).expect("parse");
        assert!(ruleset.tables.is_empty());
    }

    #[test]
    fn accepts_string_priority() {
        let ruleset = parse_nft_json(
            r#"{"nftables":[{"chain":{"family":"inet","table":"t","name":"c","hook":"input","prio":"filter"}}]}"#,
        )
        .expect("parse");
        assert_eq!(ruleset.chains[0].priority.as_deref(), Some("filter"));
    }
}
