//! Pure-Rust Mantine 10 UI component primitives (zero JavaScript, zero inline styles).
//!
//! Enforces Mantine design invariants consistently across all 9 console views:
//! - One `filled` primary action per view; all secondary actions use `default`.
//! - Zero `light` or `subtle` tinted variants anywhere.
//! - Status pills are uniform `Badge`s (`dot`, `outline`, or `filled`).
//! - Category icons use `ThemeIcon variant="default"`; checklist marks use solid
//!   high-contrast circular `ThemeIcon`s.
//! - User identities render with an initials `Avatar`.
//! - Required form labels carry a red asterisk; optional fields carry no marker.
//! - Empty panels use a structured `EmptyState` with a `ThemeIcon`.

use crate::icons::svg;
use crate::templates::escape_html;

/// Semantic color tone mapped to Mantine theme tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Primary,
    Success,
    Warning,
    Danger,
}

impl Tone {
    const fn class_suffix(self) -> &'static str {
        match self {
            Self::Neutral => "neutral",
            Self::Primary => "primary",
            Self::Success => "success",
            Self::Warning => "warning",
            Self::Danger => "danger",
        }
    }
}

/// Mantine `ThemeIcon variant="default"` — bordered rounded tile with a semantic icon.
pub fn theme_icon(icon_name: &str, tone: Tone) -> String {
    format!(
        r#"<span class="m-theme-icon m-tone-{}">{}</span>"#,
        tone.class_suffix(),
        svg(icon_name)
    )
}

/// Mantine circular status `ThemeIcon` (solid semantic fill + white outline glyph,
/// guaranteeing contrast in both white Light mode and Mantine Dark mode).
pub fn status_mark(ok: bool) -> String {
    if ok {
        format!(
            r#"<span class="m-status-mark m-status-ok" aria-hidden="true">{}</span>"#,
            svg("check")
        )
    } else {
        format!(
            r#"<span class="m-status-mark m-status-warn" aria-hidden="true">{}</span>"#,
            svg("alert-triangle")
        )
    }
}

/// Mantine `Badge variant="dot"` — neutral bordered pill with a colored indicator dot.
pub fn badge_dot(label: &str, tone: Tone) -> String {
    format!(
        r#"<span class="m-badge m-badge-dot"><span class="m-dot m-dot-{}"></span><span>{}</span></span>"#,
        tone.class_suffix(),
        escape_html(label)
    )
}

/// Mantine `Badge variant="dot"` allowing pre-escaped inner HTML (e.g. BiDi `tech()` spans).
pub fn badge_dot_html(inner_html: &str, tone: Tone) -> String {
    format!(
        r#"<span class="m-badge m-badge-dot"><span class="m-dot m-dot-{}"></span><span>{}</span></span>"#,
        tone.class_suffix(),
        inner_html
    )
}

/// Mantine `Badge variant="outline"` — crisp bordered status badge.
pub fn badge_outline(label: &str, tone: Tone) -> String {
    format!(
        r#"<span class="m-badge m-badge-outline m-tone-{}">{}</span>"#,
        tone.class_suffix(),
        escape_html(label)
    )
}

/// Mantine `Badge variant="filled"` — high-emphasis primary/status badge.
pub fn badge_filled(label: &str, tone: Tone) -> String {
    format!(
        r#"<span class="m-badge m-badge-filled m-fill-{}">{}</span>"#,
        tone.class_suffix(),
        escape_html(label)
    )
}

/// Mantine initials `Avatar` for user menus and identity headers.
pub fn avatar_initials(username: &str) -> String {
    let initials: String = username
        .trim()
        .chars()
        .filter(|c| c.is_alphanumeric())
        .take(2)
        .collect::<String>()
        .to_ascii_uppercase();
    let shown = if initials.is_empty() {
        "AD".to_owned()
    } else {
        initials
    };
    format!(
        r#"<span class="m-avatar mono" aria-hidden="true">{}</span>"#,
        escape_html(&shown)
    )
}

/// Mantine `Divider` between sections or summary groups.
pub fn divider() -> &'static str {
    r#"<hr class="m-divider">"#
}

/// Mantine `EmptyState` — crisp bordered/centered placeholder with a `ThemeIcon`.
pub fn empty_state(icon_name: &str, message: &str) -> String {
    format!(
        r#"<div class="m-empty">{}<p class="m-empty-text">{}</p></div>"#,
        theme_icon(icon_name, Tone::Neutral),
        escape_html(message)
    )
}

/// Mantine `Stat` card (`Paper withBorder` + label + `ThemeIcon` + bright value + small hint).
pub fn stat_card(
    label: &str,
    value_html: &str,
    hint: &str,
    icon_name: &str,
    tone: Tone,
    compact: bool,
) -> String {
    let cls = if compact {
        "m-paper m-stat m-stat-compact"
    } else {
        "m-paper m-stat"
    };
    format!(
        r#"<article class="{cls}">
  <div class="m-stat-head">
    <span class="m-stat-label">{lbl}</span>
    {ti}
  </div>
  <div class="m-stat-value">{value_html}</div>
  <div class="m-stat-hint">{hint_esc}</div>
</article>"#,
        lbl = escape_html(label),
        ti = theme_icon(icon_name, tone),
        hint_esc = escape_html(hint),
    )
}

/// Mantine form label with red required asterisk (`withAsterisk`) and zero optional markers.
pub fn field_label(for_id: &str, label: &str, required: bool) -> String {
    if required {
        format!(
            r#"<label class="m-label" for="{id}">{lbl}<span class="m-asterisk" aria-hidden="true"> *</span></label>"#,
            id = escape_html(for_id),
            lbl = escape_html(label),
        )
    } else {
        format!(
            r#"<label class="m-label" for="{id}">{lbl}</label>"#,
            id = escape_html(for_id),
            lbl = escape_html(label),
        )
    }
}

/// Mantine `DataList` key/value row with end-aligned trailing value and tabular numerals.
pub fn data_row(label: &str, value_html: &str) -> String {
    format!(
        r#"<div class="m-datalist-row"><span class="m-datalist-key">{}</span><span class="m-datalist-val">{}</span></div>"#,
        escape_html(label),
        value_html,
    )
}
