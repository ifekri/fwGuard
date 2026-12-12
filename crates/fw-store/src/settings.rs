//! Typed key/value settings persistence.
//!
//! Settings are stored as JSON text under a validated dotted key. The store does
//! not interpret values; the typed settings catalog does that. What it does
//! enforce is that a key is a bounded identifier and a value is valid JSON.

use fw_core::error::{ErrorCode, FwError};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::store::{validate_timestamp, Store};

/// Maximum length of a settings key.
pub const MAX_KEY_BYTES: usize = 128;

/// Validate a dotted settings key such as `system.mode`.
pub fn validate_key(key: &str) -> Result<(), FwError> {
    if key.is_empty() || key.len() > MAX_KEY_BYTES {
        return Err(FwError::invalid(
            "key",
            format!("setting key must be 1..{MAX_KEY_BYTES} bytes"),
        ));
    }
    let mut segments = 0;
    for segment in key.split('.') {
        if segment.is_empty() {
            return Err(FwError::invalid("key", "setting key has an empty segment"));
        }
        segments += 1;
        if !segment
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        {
            return Err(FwError::invalid(
                "key",
                "setting key segments must be lowercase letters, digits or underscores",
            ));
        }
    }
    if segments == 0 {
        return Err(FwError::invalid("key", "setting key is empty"));
    }
    Ok(())
}

/// One stored setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingRecord {
    /// Dotted key.
    pub key: String,
    /// Raw JSON value.
    pub value_json: String,
    /// Last write time.
    pub updated_at_utc: String,
}

impl Store {
    /// Write a JSON setting, replacing any previous value.
    pub fn put_setting(
        &mut self,
        key: &str,
        value_json: &str,
        updated_at_utc: &str,
    ) -> Result<(), FwError> {
        validate_key(key)?;
        validate_timestamp("updated_at_utc", updated_at_utc)?;
        if value_json.len() > 64 * 1024 {
            return Err(FwError::invalid(
                "value_json",
                "setting value exceeds the 64 KiB limit",
            ));
        }
        serde_json::from_str::<serde_json::Value>(value_json)
            .map_err(|_| FwError::invalid("value_json", "setting value must be valid JSON"))?;
        self.connection()
            .execute(
                "INSERT INTO setting (key, value_json, updated_at_utc)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET
                     value_json = excluded.value_json,
                     updated_at_utc = excluded.updated_at_utc",
                params![key, value_json, updated_at_utc],
            )
            .map_err(crate::migrations::storage_error)?;
        Ok(())
    }

    /// Read one setting.
    pub fn get_setting(&self, key: &str) -> Result<Option<SettingRecord>, FwError> {
        validate_key(key)?;
        self.connection()
            .query_row(
                "SELECT key, value_json, updated_at_utc FROM setting WHERE key = ?1",
                params![key],
                |row| {
                    Ok(SettingRecord {
                        key: row.get(0)?,
                        value_json: row.get(1)?,
                        updated_at_utc: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(crate::migrations::storage_error)
    }

    /// Read every setting, ordered by key.
    pub fn all_settings(&self) -> Result<Vec<SettingRecord>, FwError> {
        let mut statement = self
            .connection()
            .prepare("SELECT key, value_json, updated_at_utc FROM setting ORDER BY key")
            .map_err(crate::migrations::storage_error)?;
        let rows = statement
            .query_map([], |row| {
                Ok(SettingRecord {
                    key: row.get(0)?,
                    value_json: row.get(1)?,
                    updated_at_utc: row.get(2)?,
                })
            })
            .map_err(crate::migrations::storage_error)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(crate::migrations::storage_error)?);
        }
        Ok(out)
    }

    /// Deserialize a setting into a typed value.
    pub fn get_typed<T: for<'de> Deserialize<'de>>(&self, key: &str) -> Result<Option<T>, FwError> {
        let Some(record) = self.get_setting(key)? else {
            return Ok(None);
        };
        serde_json::from_str(&record.value_json)
            .map(Some)
            .map_err(|_| {
                FwError::new(
                    ErrorCode::StorageUnavailable,
                    "stored setting does not match the expected type",
                )
                .with_detail("key", key.to_owned())
            })
    }

    /// Serialize and write a typed setting.
    pub fn put_typed<T: Serialize>(
        &mut self,
        key: &str,
        value: &T,
        updated_at_utc: &str,
    ) -> Result<(), FwError> {
        let json = serde_json::to_string(value)
            .map_err(|_| FwError::new(ErrorCode::InternalError, "setting encoding failed"))?;
        self.put_setting(key, &json, updated_at_utc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_validated() {
        assert!(validate_key("system.mode").is_ok());
        assert!(validate_key("detectors.ssh.max_failures").is_ok());
        assert!(validate_key("").is_err());
        assert!(validate_key("System.mode").is_err());
        assert!(validate_key("system..mode").is_err());
        assert!(validate_key("system.mode!").is_err());
        assert!(validate_key(&"a".repeat(MAX_KEY_BYTES + 1)).is_err());
    }

    #[test]
    fn setting_round_trip() {
        let mut store = Store::open_in_memory().expect("store");
        store
            .put_setting("system.mode", "\"observe\"", "2026-12-01T00:00:00Z")
            .expect("put");
        let record = store
            .get_setting("system.mode")
            .expect("get")
            .expect("present");
        assert_eq!(record.value_json, "\"observe\"");
    }

    #[test]
    fn invalid_json_is_rejected() {
        let mut store = Store::open_in_memory().expect("store");
        assert!(store
            .put_setting("system.mode", "not json", "2026-12-01T00:00:00Z")
            .is_err());
    }

    #[test]
    fn typed_round_trip() {
        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct Settings {
            mode: String,
            enabled: bool,
        }
        let mut store = Store::open_in_memory().expect("store");
        let value = Settings {
            mode: "observe".to_owned(),
            enabled: true,
        };
        store
            .put_typed("system", &value, "2026-12-01T00:00:00Z")
            .expect("put");
        let loaded: Settings = store.get_typed("system").expect("get").expect("present");
        assert_eq!(loaded, value);
    }

    #[test]
    fn missing_setting_is_none() {
        let store = Store::open_in_memory().expect("store");
        assert!(store.get_setting("system.mode").expect("get").is_none());
        assert!(store
            .get_typed::<String>("system.mode")
            .expect("get")
            .is_none());
    }

    #[test]
    fn all_settings_are_sorted() {
        let mut store = Store::open_in_memory().expect("store");
        store
            .put_setting("b.key", "1", "2026-12-01T00:00:00Z")
            .expect("b");
        store
            .put_setting("a.key", "1", "2026-12-01T00:00:00Z")
            .expect("a");
        let all = store.all_settings().expect("all");
        assert_eq!(all[0].key, "a.key");
        assert_eq!(all[1].key, "b.key");
    }

    #[test]
    fn sql_metacharacters_in_key_are_rejected_as_data() {
        let mut store = Store::open_in_memory().expect("store");
        assert!(store
            .put_setting(
                "system.mode'; DROP TABLE setting; --",
                "1",
                "2026-12-01T00:00:00Z"
            )
            .is_err());
        assert_eq!(store.all_settings().expect("all").len(), 0);
    }
}
