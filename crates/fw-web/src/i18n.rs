//! Pure-Rust Mozilla Fluent (`.ftl`) message catalog layer.
//!
//! Adding an additional locale requires ONLY:
//! 1. Adding `crates/fw-web/locales/<lang>/*.ftl` namespace files.
//! 2. Adding a variant to [`Locale`] and registering its `include_str!` files
//!    in `Locale::ftl_sources`.
//!
//! Missing keys in any future locale automatically fall back to [`Locale::En`]
//! without panicking or leaking raw message keys.

use std::collections::HashMap;

use fluent_bundle::concurrent::FluentBundle;
use fluent_bundle::{FluentArgs, FluentResource, FluentValue};
use fw_core::error::ErrorCode;
use unic_langid::LanguageIdentifier;

/// Cookie storing the user's chosen UI locale (`HttpOnly; SameSite=Strict`).
pub const LANG_COOKIE_NAME: &str = "fwg_lang";

/// Central registry of supported Web UI locales.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Locale {
    /// English (LTR, complete canonical fallback).
    En,
}

impl Locale {
    /// All active locales displayed in the interface.
    pub const ALL: &'static [Locale] = &[Locale::En];
    /// Canonical fallback locale guaranteed to define every UI message key.
    pub const FALLBACK: Locale = Locale::En;

    /// BCP 47 language tag emitted in `<html lang="...">`.
    pub const fn bcp47(self) -> &'static str {
        match self {
            Self::En => "en",
        }
    }

    /// Writing direction emitted in `<html dir="...">`.
    pub const fn dir(self) -> &'static str {
        match self {
            Self::En => "ltr",
        }
    }

    /// Native autonym shown in language selectors (no flags or emojis).
    pub const fn native_name(self) -> &'static str {
        match self {
            Self::En => "English",
        }
    }

    /// Parse a BCP 47 tag (accepting regional subtags like `en-US`).
    pub fn parse(tag: &str) -> Option<Self> {
        let primary = tag
            .trim()
            .split(['-', '_'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        match primary.as_str() {
            "en" => Some(Self::En),
            _ => None,
        }
    }

    /// Negotiate a supported locale from an HTTP `Accept-Language` header.
    pub fn from_accept_language(header: &str) -> Self {
        let mut best: Option<(f32, Locale)> = None;
        for part in header.split(',') {
            let mut segments = part.trim().split(';');
            let Some(tag) = segments.next() else {
                continue;
            };
            let Some(locale) = Self::parse(tag) else {
                continue;
            };
            let mut quality = 1.0f32;
            for param in segments {
                if let Some(q) = param.trim().strip_prefix("q=") {
                    if let Ok(parsed) = q.trim().parse::<f32>() {
                        quality = parsed.clamp(0.0, 1.0);
                    }
                }
            }
            if quality > 0.0 && best.map(|(bq, _)| quality > bq).unwrap_or(true) {
                best = Some((quality, locale));
            }
        }
        best.map(|(_, loc)| loc).unwrap_or(Self::FALLBACK)
    }

    /// Embedded modular Fluent `.ftl` namespaces for this locale.
    const fn ftl_sources(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::En => &[
                ("common", include_str!("../locales/en/common.ftl")),
                ("nav", include_str!("../locales/en/nav.ftl")),
                ("overview", include_str!("../locales/en/overview.ftl")),
                ("profiles", include_str!("../locales/en/profiles.ftl")),
                ("rules", include_str!("../locales/en/rules.ftl")),
                ("ips", include_str!("../locales/en/ips.ftl")),
                ("defense", include_str!("../locales/en/defense.ftl")),
                ("logs", include_str!("../locales/en/logs.ftl")),
                ("network", include_str!("../locales/en/network.ftl")),
                ("recovery", include_str!("../locales/en/recovery.ftl")),
                ("doctor", include_str!("../locales/en/doctor.ftl")),
                ("settings", include_str!("../locales/en/settings.ftl")),
                ("errors", include_str!("../locales/en/errors.ftl")),
            ],
        }
    }
}

/// Thread-safe loaded Fluent bundles for every registered locale.
pub struct I18n {
    bundles: HashMap<Locale, FluentBundle<FluentResource>>,
}

impl Default for I18n {
    fn default() -> Self {
        Self::load()
    }
}

impl I18n {
    /// Load and validate all embedded `.ftl` locale bundles at startup.
    pub fn load() -> Self {
        let mut bundles = HashMap::new();
        for &locale in Locale::ALL {
            let langid: LanguageIdentifier = locale
                .bcp47()
                .parse()
                .expect("registered BCP 47 tag must be valid");
            let mut bundle = FluentBundle::new_concurrent(vec![langid]);
            // Disable invisible Unicode FSI/PDI bidi marks because templates wrap
            // every technical token explicitly in `<span dir="ltr" class="bidi-isolate">`.
            bundle.set_use_isolating(false);
            for (ns, source) in locale.ftl_sources() {
                let resource =
                    FluentResource::try_new((*source).to_owned()).unwrap_or_else(|(_, errs)| {
                        panic!(
                            "invalid Fluent syntax in {}/{ns}.ftl: {errs:?}",
                            locale.bcp47()
                        )
                    });
                bundle.add_resource(resource).unwrap_or_else(|errs| {
                    panic!(
                        "duplicate Fluent key in {}/{ns}.ftl: {errs:?}",
                        locale.bcp47()
                    )
                });
            }
            bundles.insert(locale, bundle);
        }
        Self { bundles }
    }

    /// Resolve a message key without arguments, falling back strictly to `en`.
    pub fn t(&self, locale: Locale, key: &str) -> String {
        self.t_args(locale, key, &[])
    }

    /// Resolve a known translation key (returning `None` for arbitrary/unregistered keys).
    pub fn t_known(&self, locale: Locale, key: &str) -> Option<String> {
        if let Some(rendered) = self.try_format(locale, key, &[]) {
            return Some(rendered);
        }
        if locale != Locale::FALLBACK {
            return self.try_format(Locale::FALLBACK, key, &[]);
        }
        None
    }

    /// Resolve a message key with named string arguments, falling back strictly to `en`.
    pub fn t_args(&self, locale: Locale, key: &str, args: &[(&str, &str)]) -> String {
        if let Some(rendered) = self.try_format(locale, key, args) {
            return rendered;
        }
        if locale != Locale::FALLBACK {
            if let Some(rendered) = self.try_format(Locale::FALLBACK, key, args) {
                return rendered;
            }
        }
        key.to_owned()
    }

    /// Map a language-agnostic daemon [`ErrorCode`] to its localized explanation.
    pub fn error_message(&self, locale: Locale, code: ErrorCode) -> String {
        let key = match code {
            ErrorCode::InvalidArgument => "err-invalid-argument",
            ErrorCode::AuthRequired => "err-auth-required",
            ErrorCode::Forbidden => "err-forbidden",
            ErrorCode::UnsupportedOs => "err-unsupported-os",
            ErrorCode::UnsupportedCapability => "err-unsupported-capability",
            ErrorCode::ExternalFirewallOwnerActive => "err-external-firewall-owner-active",
            ErrorCode::PolicyConflict => "err-policy-conflict",
            ErrorCode::StaleRevision => "err-stale-revision",
            ErrorCode::RecoveryNotArmed => "err-recovery-not-armed",
            ErrorCode::ApplyFailed => "err-apply-failed",
            ErrorCode::VerificationFailed => "err-verification-failed",
            ErrorCode::TransactionExpired => "err-transaction-expired",
            ErrorCode::Timeout => "err-internal-error",
            ErrorCode::RateLimited => "err-rate-limited",
            ErrorCode::StorageUnavailable => "err-storage-unavailable",
            ErrorCode::FeatureNotAvailable => "err-feature-not-available",
            ErrorCode::NotFound => "err-not-found",
            ErrorCode::IdempotencyConflict => "err-idempotency-conflict",
            ErrorCode::MessageTooLarge => "err-invalid-argument",
            ErrorCode::UnsupportedApiVersion | ErrorCode::InternalError => "err-internal-error",
        };
        self.t(locale, key)
    }

    /// Map a language-agnostic block reason code (`ssh_brute_force`, etc.) to localized copy.
    pub fn block_reason(&self, locale: Locale, reason_code: &str) -> String {
        match reason_code {
            "ssh_brute_force" => self.t(locale, "reason-ssh-brute-force"),
            "ssh_invalid_user_flood" => self.t(locale, "reason-ssh-invalid-user-flood"),
            "ssh_repeat_offender" => self.t(locale, "reason-ssh-repeat-offender"),
            other => other.to_owned(),
        }
    }

    fn try_format(&self, locale: Locale, key: &str, args: &[(&str, &str)]) -> Option<String> {
        let bundle = self.bundles.get(&locale)?;
        let msg = bundle.get_message(key)?;
        let pattern = msg.value()?;
        let mut fluent_args = FluentArgs::new();
        for (k, v) in args {
            fluent_args.set(*k, FluentValue::from(*v));
        }
        let mut errors = Vec::new();
        let value = bundle.format_pattern(
            pattern,
            if args.is_empty() {
                None
            } else {
                Some(&fluent_args)
            },
            &mut errors,
        );
        Some(value.into_owned())
    }
}

/// Detect whether any character in `text` falls inside Unicode emoji blocks.
pub fn contains_emoji(text: &str) -> bool {
    text.chars().any(|ch| {
        let cp = ch as u32;
        matches!(
            cp,
            0x1F300..=0x1FAFF | 0x2600..=0x27BF | 0xFE0F | 0x1F1E6..=0x1F1FF
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_locales_parse_and_contain_zero_emojis() {
        let i18n = I18n::load();
        for &locale in Locale::ALL {
            for (ns, source) in locale.ftl_sources() {
                assert!(
                    !contains_emoji(source),
                    "emoji found in locale {}/{ns}.ftl",
                    locale.bcp47()
                );
            }
            assert_ne!(i18n.t(locale, "overview-title"), "overview-title");
            assert_ne!(i18n.t(locale, "nav-profiles"), "nav-profiles");
        }
    }

    #[test]
    fn every_en_key_formats_and_missing_key_falls_back_cleanly() {
        let i18n = I18n::load();
        for (ns, source) in Locale::En.ftl_sources() {
            for line in source.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some((key, _)) = line.split_once('=') {
                    let key = key.trim();
                    assert!(
                        i18n.try_format(Locale::En, key, &[]).is_some(),
                        "failed to format key `{key}` in {ns}.ftl"
                    );
                }
            }
        }
        // Unknown key never panics.
        assert_eq!(i18n.t(Locale::En, "nonexistent-key"), "nonexistent-key");
    }

    #[test]
    fn accept_language_negotiates_bcp47_and_falls_back_to_en() {
        assert_eq!(Locale::from_accept_language("en-GB,en;q=0.9"), Locale::En);
        assert_eq!(Locale::from_accept_language("de-DE,de;q=0.9"), Locale::En);
        assert_eq!(Locale::from_accept_language("en-US;q=0.9"), Locale::En);
    }

    #[test]
    fn variable_interpolation_works() {
        let i18n = I18n::load();
        assert_eq!(
            i18n.t_args(Locale::En, "status-revision", &[("rev", "7")]),
            "Revision 7"
        );
    }
}
