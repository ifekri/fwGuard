//! Pure-Rust, strictly HTML-escaped, BiDi-safe SSR page templates.
//!
//! Invariants:
//! - Every dynamic string passes through [`escape_html`] (zero XSS surface).
//! - Every technical firewall value (IPv4/IPv6, CIDR, port, protocol, SHA-256,
//!   UUID, timestamp, CLI command) renders via [`tech`] inside
//!   `<span dir="ltr" class="bidi-isolate mono">`.
//! - Every visible UI label resolves through [`I18n`] (zero hardcoded strings).
//! - Zero emojis, zero inline `<script>`, zero inline `style=""` attributes.
//! - Language switcher (dropdown), theme toggle (compact icon button), and
//!   account menu live cleanly in the top header bar — keeping the sidebar
//!   dedicated strictly to navigation.

use std::sync::OnceLock;

use serde_json::Value;

use crate::i18n::{I18n, Locale};
use crate::icons::{brand_logo_color, brand_logo_themed_mono, svg};
use crate::routes::{GLOBAL_CSS, LIVE_LOGS_JS};
use crate::ui::{self, Tone};

/// Cache-busting stylesheet URL derived from the embedded `global.css` SHA-256 digest
/// so browsers always pick up CSS updates immediately after any binary upgrade.
pub fn stylesheet_href() -> &'static str {
    static HREF: OnceLock<String> = OnceLock::new();
    HREF.get_or_init(|| {
        let digest = fw_core::hash::sha256_hex(GLOBAL_CSS.as_bytes());
        format!("/assets/global.css?v={}", &digest[..12])
    })
}

/// Cache-busting URL for the strict-CSP SSE updater script used exclusively on `/logs`.
pub fn live_logs_script_href() -> &'static str {
    static HREF: OnceLock<String> = OnceLock::new();
    HREF.get_or_init(|| {
        let digest = fw_core::hash::sha256_hex(LIVE_LOGS_JS.as_bytes());
        format!("/assets/live-logs.js?v={}", &digest[..12])
    })
}

/// Strict HTML entity escaper for all dynamic values and translated strings.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Render a technical firewall value (IP, CIDR, port, hash, UUID, UTC timestamp)
/// inside an isolated LTR monospace span so RTL layouts never scramble syntax.
pub fn tech(value: &str) -> String {
    format!(
        r#"<span dir="ltr" class="bidi-isolate mono">{}</span>"#,
        escape_html(value)
    )
}

/// Shared layout context rendered around every authenticated page.
pub struct PageContext<'a> {
    pub i18n: &'a I18n,
    pub locale: Locale,
    pub dark: bool,
    pub tls_enabled: bool,
    pub active_path: &'a str,
    pub page_title_key: &'a str,
    pub auto_refresh_secs: Option<u64>,
    pub extra_script_href: Option<&'a str>,
    pub csrf_token: &'a str,
    pub username: &'a str,
    pub status_data: &'a Value,
    pub flash_ok: Option<&'a str>,
    pub flash_err: Option<&'a str>,
}

/// Render the centered login page at its secret 8-char path with top-corner
/// language dropdown & compact theme icon button.
pub fn render_login_page(
    i18n: &I18n,
    locale: Locale,
    dark: bool,
    enrolled: bool,
    login_slug: &str,
    error_key: Option<&str>,
) -> String {
    let html_class = if dark { "dark" } else { "" };
    let slug_esc = escape_html(login_slug);
    let title = escape_html(&i18n.t(locale, "login-title"));
    let app_name = escape_html(&i18n.t(locale, "app-name"));
    let tagline = escape_html(&i18n.t(locale, "app-tagline"));
    let subtitle = escape_html(&i18n.t(locale, "login-subtitle"));

    let alert = if let Some(msg) = error_key.and_then(|key| i18n.t_known(locale, key)) {
        format!(
            r#"<div class="banner banner-danger"><div class="banner-body">{}<span>{}</span></div></div>"#,
            svg("alert-triangle"),
            escape_html(&msg)
        )
    } else if !enrolled {
        format!(
            r#"<div class="banner banner-warning"><div class="banner-body">{}<div class="stack-sm"><span>{}</span>{}</div></div></div>"#,
            svg("alert-triangle"),
            escape_html(&i18n.t(locale, "login-not-enrolled")),
            tech("fwguard-web enroll --username admin --password-stdin")
        )
    } else {
        String::new()
    };

    let lang_dropdown = if Locale::ALL.len() > 1 {
        let lang_items = Locale::ALL
            .iter()
            .map(|&loc| {
                let active = if loc == locale { " active" } else { "" };
                let check = if loc == locale { svg("check") } else { "" };
                format!(
                    r#"<a class="hdr-menu-item{active}" href="/{slug_esc}?lang={code}"><span>{name}</span>{check}</a>"#,
                    code = loc.bcp47(),
                    name = escape_html(loc.native_name()),
                )
            })
            .collect::<Vec<_>>()
            .join("");
        let lang_lbl = escape_html(&i18n.t(locale, "header-language-label"));
        let lang_upper = locale.bcp47().to_ascii_uppercase();
        format!(
            r#"<details class="hdr-dropdown">
      <summary aria-label="{lang_lbl}">{globe}<span class="mono">{lang_upper}</span>{chev}</summary>
      <div class="hdr-menu" role="menu">{lang_items}</div>
    </details>"#,
            globe = svg("globe"),
            chev = svg("chevron-down"),
        )
    } else {
        String::new()
    };

    let next_theme = if dark { "light" } else { "dark" };
    let theme_icon = if dark { svg("sun") } else { svg("moon") };
    let theme_lbl = escape_html(&i18n.t(locale, "header-theme-toggle"));

    format!(
        r#"<!DOCTYPE html>
<html lang="{lang}" dir="{dir}" class="{html_class}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title} — {app_name}</title>
  <link rel="icon" type="image/svg+xml" href="/assets/logo-color.svg">
  <link rel="stylesheet" href="{css_href}">
</head>
<body>
  <div class="auth-topbar">
    {lang_dropdown}
    <a class="hdr-icon-btn" href="/{slug_esc}?theme={next_theme}" title="{theme_lbl}" aria-label="{theme_lbl}">{theme_icon}</a>
  </div>
  <main class="auth-shell">
    <div class="brand">
      <span class="brand-mark brand-mark-hero">{brand_logo}</span>
      <div>
        <div class="brand-title">{app_name}</div>
        <span class="brand-sub">{tagline}</span>
      </div>
    </div>
    <section class="card auth-card">
      <div>
        <h1 class="page-title">{title}</h1>
        <p class="page-subtitle">{subtitle}</p>
      </div>
      {alert}
      <form method="post" action="/{slug_esc}" class="stack-sm">
        <div class="field">
          {lbl_user_html}
          <input class="input" id="username" name="username" type="text" placeholder="{lbl_user}" autocomplete="username" required>
        </div>
        <div class="field">
          {lbl_pass_html}
          <input class="input" id="password" name="password" type="password" placeholder="••••••••••••" autocomplete="current-password" required>
        </div>
        <button class="btn btn-primary btn-block" type="submit">{lock}<span>{lbl_submit}</span></button>
      </form>
    </section>
  </main>
</body>
</html>"#,
        lang = locale.bcp47(),
        dir = locale.dir(),
        css_href = stylesheet_href(),
        brand_logo = brand_logo_color(),
        lock = svg("lock"),
        lbl_user_html = ui::field_label("username", &i18n.t(locale, "login-username"), true),
        lbl_pass_html = ui::field_label("password", &i18n.t(locale, "login-password"), true),
        lbl_user = escape_html(&i18n.t(locale, "login-username")),
        lbl_submit = escape_html(&i18n.t(locale, "login-submit")),
    )
}

/// Wrap page body inside the clean sidebar + sticky header (with language dropdown,
/// compact theme icon toggle, and account dropdown) + pending recovery banner.
pub fn render_shell(ctx: &PageContext<'_>, body_html: &str) -> String {
    let i18n = ctx.i18n;
    let loc = ctx.locale;
    let html_class = if ctx.dark { "dark" } else { "" };
    let title = escape_html(&i18n.t(loc, ctx.page_title_key));
    let app_name = escape_html(&i18n.t(loc, "app-name"));
    let tagline = escape_html(&i18n.t(loc, "app-tagline"));

    let mode = ctx.status_data["mode"].as_str().unwrap_or("observe");
    let revision = ctx.status_data["revision"]
        .as_u64()
        .unwrap_or(0)
        .to_string();
    let (mode_key, mode_tone) = match mode {
        "enforcing" => ("status-mode-enforcing", Tone::Success),
        "maintenance" => ("status-mode-maintenance", Tone::Warning),
        _ => ("status-mode-observe", Tone::Primary),
    };

    let recovery = &ctx.status_data["recovery"];
    let is_pending = recovery["state"].as_str() == Some("applied_pending");
    let refresh_meta = if is_pending {
        r#"<meta http-equiv="refresh" content="5">"#.to_owned()
    } else if let Some(secs) = ctx.auto_refresh_secs {
        format!(r#"<meta http-equiv="refresh" content="{secs}">"#)
    } else {
        String::new()
    };

    let pending_banner = if is_pending {
        let tx_id = recovery["transaction_id"].as_str().unwrap_or("");
        let sha = recovery["candidate_artifact_sha256"].as_str().unwrap_or("");
        let deadline = recovery["deadline_utc"].as_str().unwrap_or("");
        format!(
            r#"<section class="banner banner-warning" role="alert">
  <div class="banner-body">
    {icon}
    <div class="stack-sm">
      <strong>{ptitle}</strong>
      <span>{pbody}</span>
      <div class="row-wrap muted">
        <span>{lbl_deadline}: {deadline_tech}</span>
        <span>{lbl_tx}: {tx_tech}</span>
      </div>
    </div>
  </div>
  <div class="banner-actions">
    <form method="post" action="/recovery/confirm">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <input type="hidden" name="transaction_id" value="{tx_esc}">
      <input type="hidden" name="candidate_sha256" value="{sha_esc}">
      <button class="btn btn-primary" type="submit">{ok_icon}<span>{confirm_lbl}</span></button>
    </form>
    <form method="post" action="/recovery/rollback">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <button class="btn btn-destructive" type="submit">{rb_icon}<span>{rb_lbl}</span></button>
    </form>
  </div>
</section>"#,
            icon = svg("alert-triangle"),
            ptitle = escape_html(&i18n.t(loc, "banner-pending-title")),
            pbody = escape_html(&i18n.t(loc, "banner-pending-body")),
            lbl_deadline = escape_html(&i18n.t(loc, "banner-deadline")),
            deadline_tech = tech(deadline),
            lbl_tx = escape_html(&i18n.t(loc, "banner-transaction")),
            tx_tech = tech(tx_id),
            csrf = escape_html(ctx.csrf_token),
            tx_esc = escape_html(tx_id),
            sha_esc = escape_html(sha),
            ok_icon = svg("check-circle"),
            confirm_lbl = escape_html(&i18n.t(loc, "action-confirm")),
            rb_icon = svg("rotate-ccw"),
            rb_lbl = escape_html(&i18n.t(loc, "action-rollback")),
        )
    } else {
        String::new()
    };

    let flash_html = match (ctx.flash_ok, ctx.flash_err) {
        (Some(msg), _) => format!(
            r#"<div class="banner banner-success"><div class="banner-body">{}<span>{}</span></div></div>"#,
            svg("check-circle"),
            escape_html(msg)
        ),
        (_, Some(msg)) => format!(
            r#"<div class="banner banner-danger"><div class="banner-body">{}<span>{}</span></div></div>"#,
            svg("alert-triangle"),
            escape_html(msg)
        ),
        _ => String::new(),
    };

    let nav_item = |path: &str, icon: &str, key: &str| {
        let active = if ctx.active_path == path {
            " active"
        } else {
            ""
        };
        format!(
            r#"<a class="nav-link{active}" href="{path}">{}<span>{}</span></a>"#,
            svg(icon),
            escape_html(&i18n.t(loc, key))
        )
    };

    let lang_dropdown = if Locale::ALL.len() > 1 {
        let lang_menu_items = Locale::ALL
            .iter()
            .map(|&l| {
                let active = if l == loc { " active" } else { "" };
                let check = if l == loc { svg("check") } else { "" };
                format!(
                    r#"<form method="post" action="/preferences/locale">
  <input type="hidden" name="csrf_token" value="{csrf}">
  <input type="hidden" name="locale" value="{code}">
  <input type="hidden" name="return_to" value="{ret}">
  <button class="hdr-menu-item{active}" type="submit"><span>{label}</span>{check}</button>
</form>"#,
                    csrf = escape_html(ctx.csrf_token),
                    code = l.bcp47(),
                    ret = escape_html(ctx.active_path),
                    label = escape_html(l.native_name()),
                )
            })
            .collect::<Vec<_>>()
            .join("");
        let lang_lbl = escape_html(&i18n.t(loc, "header-language-label"));
        let lang_upper = loc.bcp47().to_ascii_uppercase();
        format!(
            r#"<details class="hdr-dropdown">
            <summary title="{lang_lbl}" aria-label="{lang_lbl}">{globe_icon}<span class="mono">{lang_upper}</span>{chev_down}</summary>
            <div class="hdr-menu" role="menu">
              <div class="hdr-menu-header">
                <div class="hdr-menu-sub">{lang_lbl}</div>
              </div>
              {lang_menu_items}
            </div>
          </details>"#,
            globe_icon = svg("globe"),
            chev_down = svg("chevron-down"),
        )
    } else {
        String::new()
    };

    let ssh_ports = ctx.status_data["host"]["ssh"]["config"]["ports"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_u64)
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(",")
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "22".to_owned());

    let tls_pill = if ctx.tls_enabled {
        ui::badge_dot(&i18n.t(loc, "header-tls-badge"), Tone::Success)
    } else {
        String::new()
    };
    let mode_pill = ui::badge_dot(&i18n.t(loc, mode_key), mode_tone);
    let rev_pill = ui::badge_dot(
        &i18n.t_args(loc, "status-revision", &[("rev", &revision)]),
        Tone::Neutral,
    );
    let ssh_pill = ui::badge_dot_html(
        &format!(
            "{}: {}",
            escape_html(&i18n.t(loc, "status-ssh-protected")),
            tech(&ssh_ports)
        ),
        Tone::Success,
    );
    let rec_pill = ui::badge_dot(
        &i18n.t(
            loc,
            if is_pending {
                "status-recovery-pending"
            } else {
                "status-recovery-ready"
            },
        ),
        if is_pending {
            Tone::Warning
        } else {
            Tone::Success
        },
    );
    let user_avatar = ui::avatar_initials(ctx.username);

    let dot_cls = if is_pending {
        "status-dot status-dot-warn"
    } else {
        "status-dot"
    };

    let is_bento = ctx.active_path == "/";
    let is_logs = ctx.active_path == "/logs";
    let lock_viewport =
        (is_bento || is_logs) && !is_pending && ctx.flash_ok.is_none() && ctx.flash_err.is_none();
    let shell_cls = if lock_viewport {
        "app-shell viewport-locked"
    } else {
        "app-shell"
    };
    let main_cls = if is_bento {
        "content content-bento"
    } else if is_logs {
        "content content-logs"
    } else {
        "content"
    };
    let extra_script_tag = match ctx.extra_script_href {
        Some(href) => format!(r#"<script src="{}" defer></script>"#, escape_html(href)),
        None => String::new(),
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="{lang}" dir="{dir}" class="{html_class}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  {refresh_meta}
  <title>{title} — {app_name}</title>
  <link rel="icon" type="image/svg+xml" href="/assets/logo-color.svg">
  <link rel="stylesheet" href="{css_href}">
</head>
<body>
  <div class="{shell_cls}">
    <aside class="sidebar">
      <a class="brand" href="/">
        <span class="brand-mark">{brand_logo}</span>
        <div>
          <div class="brand-title">{app_name}</div>
          <span class="brand-sub">{tagline}</span>
        </div>
      </a>

      <nav class="nav-group" aria-label="{sec_prot}">
        <div class="nav-label">{sec_prot}</div>
        {n_overview}
        {n_profiles}
        {n_rules}
        {n_ips}
      </nav>

      <nav class="nav-group" aria-label="{sec_sec}">
        <div class="nav-label">{sec_sec}</div>
        {n_logs}
        {n_defense}
        {n_network}
      </nav>

      <nav class="nav-group" aria-label="{sec_ops}">
        <div class="nav-label">{sec_ops}</div>
        {n_recovery}
        {n_doctor}
        {n_settings}
      </nav>

      <div class="sidebar-footer">
        <div class="sidebar-engine">
          <div class="row-wrap">{engine_logo}<span>{engine_lbl}</span></div>
          <div class="row-wrap"><span class="{dot_cls}"></span>{ver_tech}</div>
        </div>
      </div>
    </aside>

    <div class="main-column">
      <header class="status-strip">
        <div class="status-pills">
          {mode_pill}
          {rev_pill}
          {ssh_pill}
          {tls_pill}
        </div>

        <div class="hdr-actions">
          {rec_pill}
          <span class="hdr-divider" aria-hidden="true"></span>
          {lang_dropdown}
          <form method="post" action="/preferences/theme">
            <input type="hidden" name="csrf_token" value="{csrf}">
            <input type="hidden" name="theme" value="{next_theme}">
            <input type="hidden" name="return_to" value="{ret}">
            <button class="hdr-icon-btn" type="submit" title="{theme_toggle_lbl}" aria-label="{theme_toggle_lbl}">{theme_icon}</button>
          </form>

          <details class="hdr-dropdown">
            <summary title="{acct_lbl}" aria-label="{acct_lbl}">{user_avatar}<span>{user_esc}</span>{chev_down}</summary>
            <div class="hdr-menu" role="menu">
              <div class="hdr-menu-header">
                <div class="hdr-menu-title">{user_esc}</div>
                <div class="hdr-menu-sub">{role_lbl}</div>
              </div>
              <a class="hdr-menu-item" href="/settings"><span>{settings_lbl}</span>{settings_icon}</a>
              <form method="post" action="/logout">
                <input type="hidden" name="csrf_token" value="{csrf}">
                <button class="hdr-menu-item hdr-menu-item-danger" type="submit"><span>{logout_lbl}</span>{logout_icon}</button>
              </form>
            </div>
          </details>
        </div>
      </header>

      <main class="{main_cls}">
        {pending_banner}
        {flash_html}
        {body_html}
      </main>
    </div>
  </div>
  {extra_script_tag}
</body>
</html>"#,
        lang = loc.bcp47(),
        dir = loc.dir(),
        css_href = stylesheet_href(),
        brand_logo = brand_logo_color(),
        engine_logo = brand_logo_themed_mono(),
        sec_prot = escape_html(&i18n.t(loc, "nav-section-protection")),
        sec_sec = escape_html(&i18n.t(loc, "nav-section-security")),
        sec_ops = escape_html(&i18n.t(loc, "nav-section-operations")),
        n_overview = nav_item("/", "layout-dashboard", "nav-overview"),
        n_profiles = nav_item("/profiles", "layers", "nav-profiles"),
        n_rules = nav_item("/rules", "list-filter", "nav-rules"),
        n_ips = nav_item("/ips", "ban", "nav-ips"),
        n_logs = nav_item("/logs", "activity", "nav-logs"),
        n_defense = nav_item("/defense", "shield-alert", "nav-defense"),
        n_network = nav_item("/network", "network", "nav-network"),
        n_recovery = nav_item("/recovery", "history", "nav-recovery"),
        n_doctor = nav_item("/doctor", "stethoscope", "nav-doctor"),
        n_settings = nav_item("/settings", "settings", "nav-settings"),
        settings_lbl = escape_html(&i18n.t(loc, "nav-settings")),
        settings_icon = svg("settings"),
        engine_lbl = escape_html(&i18n.t(loc, "sidebar-engine-label")),
        ver_tech = tech(concat!("v", env!("CARGO_PKG_VERSION"))),
        csrf = escape_html(ctx.csrf_token),
        next_theme = if ctx.dark { "light" } else { "dark" },
        ret = escape_html(ctx.active_path),
        theme_icon = if ctx.dark { svg("sun") } else { svg("moon") },
        theme_toggle_lbl = escape_html(&i18n.t(loc, "header-theme-toggle")),
        acct_lbl = escape_html(&i18n.t(loc, "header-account-label")),
        role_lbl = escape_html(&i18n.t(loc, "header-role-admin")),
        chev_down = svg("chevron-down"),
        logout_icon = svg("log-out"),
        logout_lbl = escape_html(&i18n.t(loc, "sign-out")),
        user_esc = escape_html(ctx.username),
    )
}
