//! Clean, beginner-friendly SSR view renderers for all 8 FWGuard sections.
//!
//! Every visible string comes from [`I18n`], every dynamic field passes through
//! [`escape_html`], and every IP/CIDR/port/protocol/hash/timestamp renders via
//! [`tech`] inside an isolated LTR span.

use std::collections::BTreeSet;

use chrono::Utc;
use fw_policy::presets::PresetId;
use serde_json::Value;

use crate::charts::{
    render_attack_telemetry, render_posture_ring, render_surface_breakdown_chart,
    render_top_attackers_chart, PostureSummary,
};
use crate::flags::ip_with_flag;
use crate::geoip::{country_name, lookup_country, port_service_hint};
use crate::i18n::{I18n, Locale};
use crate::icons::svg;
use crate::templates::{escape_html, tech};
use crate::ui::{self, Tone};

fn compact_utc(raw: &str) -> String {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(raw) {
        return dt.with_timezone(&Utc).format("%m-%d %H:%MZ").to_string();
    }
    raw.to_owned()
}

/// 1) Overview Dashboard (`GET /`)
#[allow(clippy::too_many_arguments)]
pub fn render_overview(
    i18n: &I18n,
    loc: Locale,
    csrf: &str,
    tls_enabled: bool,
    status: &Value,
    active_bans: &[Value],
    events: &[Value],
    traffic_entries: &[Value],
) -> String {
    let mode = status["mode"].as_str().unwrap_or("observe");
    let default_input = status["default_input"]
        .as_str()
        .unwrap_or("preserve_existing");
    let revision = status["revision"].as_u64().unwrap_or(0);
    let mode_text = match mode {
        "enforcing" => i18n.t(loc, "status-mode-enforcing"),
        "maintenance" => i18n.t(loc, "status-mode-maintenance"),
        _ => i18n.t(loc, "status-mode-observe"),
    };
    let rules_count = status["rules_count"].as_u64().unwrap_or(0);
    let ip_entries_count = status["ip_entries_count"].as_u64().unwrap_or(0);
    let bans_count = status["active_bans_count"].as_u64().unwrap_or(0);
    let listeners_count = status["host"]["listeners"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(0);
    let is_pending = status["recovery"]["state"].as_str() == Some("applied_pending");
    let watchdog_text = i18n.t(
        loc,
        if is_pending {
            "status-recovery-pending"
        } else {
            "status-recovery-ready"
        },
    );

    // 1) Security Posture Score + Host Health Summary (Hero Right 4 cols)
    let posture = PostureSummary::evaluate(status, tls_enabled);
    let posture_ring = render_posture_ring(posture.score);
    let (grade_key, grade_tone) = if posture.score >= 80 {
        ("overview-posture-grade-high", Tone::Success)
    } else if posture.score >= 55 {
        ("overview-posture-grade-medium", Tone::Primary)
    } else {
        ("overview-posture-grade-low", Tone::Danger)
    };
    let grade_badge = ui::badge_outline(&i18n.t(loc, grade_key), grade_tone);
    let passed_str = posture.passed_checks().to_string();
    let checks_fraction = ui::badge_dot(
        &i18n.t_args(
            loc,
            "overview-posture-checks-passed",
            &[("passed", &passed_str), ("total", "5")],
        ),
        grade_tone,
    );
    let check_row = |ok: bool, key: &str| {
        format!(
            r#"<li class="checklist-item">{}<span>{}</span></li>"#,
            ui::status_mark(ok),
            escape_html(&i18n.t(loc, key))
        )
    };
    let posture_checks = [
        check_row(
            posture.non_default_ssh_port,
            "overview-posture-check-ssh-port",
        ),
        check_row(posture.ssh_shield_enabled, "overview-posture-check-shield"),
        check_row(posture.recovery_ready, "overview-posture-check-recovery"),
        check_row(posture.tls_enabled, "overview-posture-check-tls"),
        check_row(
            posture.enforcing_or_active_fw,
            "overview-posture-check-enforce",
        ),
    ]
    .join("");

    // 2) 24-Hour Dual-Series Attack & Firewall Telemetry (Hero Left 8 cols)
    let telemetry = render_attack_telemetry(events, traffic_entries, Utc::now());
    let avg_per_hr = format!("{:.1}/h", (telemetry.total as f64) / 24.0);
    let telemetry_strip = format!(
        r#"<div class="telemetry-strip">
  <div class="telemetry-stat">
    <span class="telemetry-key"><span class="legend-dot dot-chart-ssh"></span><span>{lbl_ssh}</span></span>
    <span class="telemetry-val">{val_ssh}</span>
  </div>
  <div class="telemetry-stat">
    <span class="telemetry-key"><span class="legend-dot dot-chart-fw"></span><span>{lbl_fw}</span></span>
    <span class="telemetry-val">{val_fw}</span>
  </div>
  <div class="telemetry-stat">
    <span class="telemetry-key"><span class="legend-swatch-avg"></span><span>{lbl_avg}</span></span>
    <span class="telemetry-val">{val_avg}</span>
  </div>
</div>"#,
        lbl_ssh = escape_html(&i18n.t(loc, "overview-chart-metric-ssh")),
        val_ssh = tech(&telemetry.ssh_total.to_string()),
        lbl_fw = escape_html(&i18n.t(loc, "overview-chart-metric-fw")),
        val_fw = tech(&telemetry.fw_total.to_string()),
        lbl_avg = escape_html(&i18n.t(loc, "overview-chart-metric-avg")),
        val_avg = tech(&avg_per_hr),
    );
    let activity_note = if telemetry.total == 0 {
        format!(
            r#"<p class="note-sm">{}</p>"#,
            escape_html(&i18n.t(loc, "overview-chart-activity-empty"))
        )
    } else {
        String::new()
    };

    // 3) Top Attacking Sources Horizontal Bar Chart (SVG + Country Flags + Status)
    let top_attackers_html = render_top_attackers_chart(
        events,
        traffic_entries,
        active_bans,
        loc,
        &i18n.t(loc, "overview-chart-attackers-empty"),
        &i18n.t(loc, "overview-attacker-status-banned"),
        &i18n.t(loc, "overview-attacker-status-watch"),
    );

    // 4) Firewall Surface Breakdown Donut + Segmented Strip (SVG)
    let lbl_listeners = i18n.t(loc, "overview-surface-listeners");
    let lbl_rules = i18n.t(loc, "overview-surface-rules");
    let lbl_bans = i18n.t(loc, "overview-surface-bans");
    let lbl_entries = i18n.t(loc, "overview-surface-ip-entries");
    let surface_html = render_surface_breakdown_chart(
        listeners_count,
        rules_count as usize,
        bans_count as usize,
        ip_entries_count as usize,
        [&lbl_listeners, &lbl_rules, &lbl_bans, &lbl_entries],
        &i18n.t(loc, "overview-surface-total"),
    );

    let os_name = status["host"]["os"]["pretty_name"].as_str().unwrap_or("-");
    let nft_ver = status["host"]["nft"]["version"]
        .as_str()
        .map(|v| format!("v{v}"))
        .unwrap_or_else(|| i18n.t(loc, "no-data"));
    let owners: Vec<&str> = status["host"]["firewall"]["owners"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter(|o| {
                    o["active"].as_bool() == Some(true) && o["managed"].as_bool() != Some(true)
                })
                .filter_map(|o| o["id"].as_str())
                .collect()
        })
        .unwrap_or_default();
    let owners_html = if owners.is_empty() {
        escape_html(&i18n.t(loc, "overview-health-owners-none"))
    } else {
        tech(&owners.join(", "))
    };
    let ssh_ports: Vec<String> = status["host"]["ssh"]["config"]["ports"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_u64)
                .map(|p| p.to_string())
                .collect()
        })
        .unwrap_or_default();
    let ssh_html = if ssh_ports.is_empty() {
        tech("22")
    } else {
        tech(&ssh_ports.join(", "))
    };
    let detector_profile = status["detector_profile"].as_str().unwrap_or("balanced");
    let profile_pill = ui::badge_dot_html(
        &format!(
            "{}: {}",
            escape_html(&i18n.t(loc, "overview-posture-profile")),
            tech(detector_profile),
        ),
        Tone::Primary,
    );

    let bans_body = if active_bans.is_empty() {
        ui::empty_state("ban", &i18n.t(loc, "overview-recent-bans-empty"))
    } else {
        let rows = active_bans
            .iter()
            .take(5)
            .map(|ban| {
                let ip = ban["source_ip"].as_str().unwrap_or("-");
                let reason = i18n.block_reason(loc, ban["reason_code"].as_str().unwrap_or(""));
                let exp = compact_utc(ban["expires_at_utc"].as_str().unwrap_or("-"));
                format!(
                    r#"<tr><td>{}</td><td>{}</td><td>{}</td></tr>"#,
                    ip_with_flag(ip, loc),
                    ui::badge_outline(&reason, Tone::Danger),
                    tech(&exp),
                )
            })
            .collect::<Vec<_>>()
            .join("");
        format!(
            r#"<div class="table-wrap"><table class="table table-compact"><thead><tr><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>{rows}</tbody></table></div>"#,
            escape_html(&i18n.t(loc, "ips-col-address")),
            escape_html(&i18n.t(loc, "ips-col-reason")),
            escape_html(&i18n.t(loc, "ips-col-expires")),
        )
    };

    let stat_mode = ui::stat_card(
        &i18n.t(loc, "overview-kpi-mode"),
        &escape_html(&mode_text),
        &i18n.t_args(
            loc,
            "overview-kpi-mode-hint",
            &[("default_input", default_input)],
        ),
        if mode == "enforcing" {
            "shield-check"
        } else {
            "eye"
        },
        if mode == "enforcing" {
            Tone::Success
        } else {
            Tone::Primary
        },
        true,
    );
    let stat_bans = ui::stat_card(
        &i18n.t(loc, "overview-kpi-bans"),
        &tech(&bans_count.to_string()),
        &i18n.t(loc, "overview-kpi-bans-hint"),
        "ban",
        if bans_count > 0 {
            Tone::Danger
        } else {
            Tone::Neutral
        },
        true,
    );
    let stat_rules = ui::stat_card(
        &i18n.t(loc, "overview-kpi-rules"),
        &tech(&rules_count.to_string()),
        &i18n.t(loc, "overview-kpi-rules-hint"),
        "list-filter",
        Tone::Primary,
        true,
    );
    let stat_wd = ui::stat_card(
        &i18n.t(loc, "overview-kpi-watchdog"),
        &escape_html(&watchdog_text),
        &i18n.t(loc, "overview-kpi-watchdog-hint"),
        "check-circle",
        if is_pending {
            Tone::Warning
        } else {
            Tone::Success
        },
        true,
    );
    let total_pill = ui::badge_dot_html(
        &format!(
            "{}: {}",
            escape_html(&i18n.t(loc, "overview-chart-total")),
            tech(&telemetry.total.to_string())
        ),
        Tone::Primary,
    );
    let peak_pill = ui::badge_dot_html(
        &format!(
            "{}: {}",
            escape_html(&i18n.t(loc, "overview-chart-peak")),
            tech(&telemetry.peak.to_string())
        ),
        if telemetry.peak > 0 {
            Tone::Danger
        } else {
            Tone::Neutral
        },
    );
    let legend_html = format!(
        r#"<div class="chart-legend">
  <span class="chart-legend-item"><span class="legend-dot dot-chart-ssh"></span><span>{leg_ssh}</span></span>
  <span class="chart-legend-item"><span class="legend-dot dot-chart-fw"></span><span>{leg_fw}</span></span>
  <span class="chart-legend-item"><span class="legend-swatch-avg"></span><span>{leg_avg}</span></span>
</div>"#,
        leg_ssh = escape_html(&i18n.t(loc, "overview-chart-legend-ssh")),
        leg_fw = escape_html(&i18n.t(loc, "overview-chart-legend-fw")),
        leg_avg = escape_html(&i18n.t(loc, "overview-chart-legend-avg")),
    );
    let diag_cell = |key: &str, val_html: &str| {
        format!(
            r#"<div class="host-diag-cell"><span class="host-diag-key">{}</span><span class="host-diag-val">{val_html}</span></div>"#,
            escape_html(key),
        )
    };
    let host_diag_grid = format!(
        r#"<div class="host-diag-grid">{}{}{}{}</div>"#,
        diag_cell(&i18n.t(loc, "overview-health-os"), &escape_html(os_name)),
        diag_cell(&i18n.t(loc, "overview-health-nft"), &tech(&nft_ver)),
        diag_cell(&i18n.t(loc, "overview-health-owners"), &owners_html),
        diag_cell(&i18n.t(loc, "overview-health-ssh"), &ssh_html),
    );
    let activity_svg = telemetry.svg;

    format!(
        r#"<div class="bento-topbar">
  <div>
    <h1 class="bento-title">{title}</h1>
    <p class="bento-sub">{subtitle}</p>
  </div>
  <div class="bento-actions">
    <form method="post" action="/ips/add" class="quickblock-inline">
      <input type="hidden" name="csrf_token" value="{csrf_esc}">
      <input type="hidden" name="expected_revision" value="{revision}">
      <input type="hidden" name="action" value="block">
      <input type="hidden" name="ttl_seconds" value="86400">
      <input type="hidden" name="reason" value="quick_block_dashboard">
      <input class="input mono" dir="ltr" name="address" placeholder="{qb_ph}" aria-label="{qb_title}" required>
      <button class="btn btn-sm btn-danger-outline" type="submit">{ban_icon}<span>{qb_btn}</span></button>
    </form>
    <a class="btn btn-sm btn-primary" href="/profiles">{shield_icon}<span>{cta}</span></a>
  </div>
</div>

<section class="bento-kpis">
  {stat_mode}
  {stat_bans}
  {stat_rules}
  {stat_wd}
</section>

<section class="bento-row-main">
  <article class="bento-card bento-card-telemetry">
    <div class="card-header">
      <h2 class="card-title">{chart_icon}<span>{act_title}</span></h2>
      <div class="row-wrap">
        {legend_html}
        {total_pill}
        {peak_pill}
      </div>
    </div>
    {activity_svg}
    {telemetry_strip}
    {activity_note}
  </article>

  <article class="bento-card bento-card-posture">
    <div class="card-header">
      <h2 class="card-title">{shield_icon}<span>{p_title}</span></h2>
      {grade_badge}
    </div>
    <div class="posture-layout">
      <div class="posture-gauge-col">
        {posture_ring}
        {checks_fraction}
      </div>
      <ul class="checklist">{posture_checks}</ul>
    </div>
    <hr class="m-divider">
    {host_diag_grid}
    <div class="posture-footer">
      {profile_pill}
      <a class="btn btn-sm" href="/doctor">{doc_icon}<span>{nav_doc}</span></a>
    </div>
  </article>
</section>

<section class="bento-row-bottom">
  <article class="bento-card">
    <div class="card-header">
      <h2 class="card-title">{net_icon}<span>{surf_title}</span></h2>
      <a class="btn btn-sm" href="/network">{nav_net}</a>
    </div>
    <div class="bento-scroll">
      {surface_html}
    </div>
  </article>

  <article class="bento-card">
    <div class="card-header">
      <h2 class="card-title">{alert_icon}<span>{atk_title}</span></h2>
      <a class="btn btn-sm" href="/defense">{nav_def}</a>
    </div>
    <div class="bento-scroll">
      {top_attackers_html}
    </div>
  </article>

  <article class="bento-card">
    <div class="card-header">
      <h2 class="card-title">{ban_icon}<span>{recent_title}</span></h2>
      <a class="btn btn-sm" href="/ips">{nav_ips}</a>
    </div>
    <div class="bento-scroll">
      {bans_body}
    </div>
  </article>
</section>"#,
        title = escape_html(&i18n.t(loc, "overview-title")),
        subtitle = escape_html(&i18n.t(loc, "overview-subtitle")),
        shield_icon = svg("shield-check"),
        cta = escape_html(&i18n.t(loc, "overview-quickstart-cta")),
        ban_icon = svg("ban"),
        p_title = escape_html(&i18n.t(loc, "overview-posture-title")),
        chart_icon = svg("bar-chart"),
        act_title = escape_html(&i18n.t(loc, "overview-chart-activity-title")),
        alert_icon = svg("shield-alert"),
        atk_title = escape_html(&i18n.t(loc, "overview-chart-attackers-title")),
        nav_def = escape_html(&i18n.t(loc, "nav-defense")),
        net_icon = svg("network"),
        surf_title = escape_html(&i18n.t(loc, "overview-chart-surface-title")),
        nav_net = escape_html(&i18n.t(loc, "nav-network")),
        qb_title = escape_html(&i18n.t(loc, "overview-quickblock-title")),
        qb_ph = escape_html(&i18n.t(loc, "overview-quickblock-placeholder")),
        qb_btn = escape_html(&i18n.t(loc, "overview-quickblock-btn")),
        csrf_esc = escape_html(csrf),
        recent_title = escape_html(&i18n.t(loc, "overview-recent-bans-title")),
        nav_ips = escape_html(&i18n.t(loc, "nav-ips")),
        doc_icon = svg("stethoscope"),
        nav_doc = escape_html(&i18n.t(loc, "nav-doctor")),
    )
}

/// 2) Protection Profiles (`GET /profiles`)
pub fn render_profiles(
    i18n: &I18n,
    loc: Locale,
    csrf: &str,
    revision: u64,
    ssh_ports: &[u16],
    peers: &[String],
    preview_nft: Option<(&str, &str)>,
) -> String {
    let ports_text = if ssh_ports.is_empty() {
        "22".to_owned()
    } else {
        ssh_ports
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let peers_html = if peers.is_empty() {
        escape_html(&i18n.t(loc, "profiles-peers-none"))
    } else {
        tech(&peers.join(", "))
    };

    let cards = PresetId::ALL
        .iter()
        .map(|&id| {
            let meta = id.metadata();
            let (name_key, sum_key) = match id {
                PresetId::Observe => ("preset-observe-name", "preset-observe-summary"),
                PresetId::SshShield => ("preset-ssh-shield-name", "preset-ssh-shield-summary"),
                PresetId::WebServer => ("preset-web-server-name", "preset-web-server-summary"),
                PresetId::WebTlsOnly => ("preset-web-tls-only-name", "preset-web-tls-only-summary"),
                PresetId::MailServer => ("preset-mail-server-name", "preset-mail-server-summary"),
            };
            let badge_key = if id == PresetId::Observe {
                "profiles-default-preserve"
            } else {
                "profiles-default-drop"
            };
            let badge_cls = if id == PresetId::Observe {
                "badge"
            } else {
                "badge badge-primary"
            };
            format!(
                r#"<article class="card">
  <div class="card-header">
    <h2 class="card-title">{icon}<span>{name}</span></h2>
    <span class="{badge_cls}">{badge_txt}</span>
  </div>
  <p class="card-copy">{summary}</p>
  <div class="card-actions">
    <a class="btn btn-sm" href="/profiles?preview={slug}">{eye}<span>{preview_lbl}</span></a>
    <form method="post" action="/profiles/apply">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <input type="hidden" name="preset" value="{slug}">
      <input type="hidden" name="expected_revision" value="{revision}">
      <button class="btn btn-sm btn-primary" type="submit">{play}<span>{apply_lbl}</span></button>
    </form>
  </div>
</article>"#,
                icon = svg(meta.icon),
                name = escape_html(&i18n.t(loc, name_key)),
                badge_txt = escape_html(&i18n.t(loc, badge_key)),
                summary = escape_html(&i18n.t(loc, sum_key)),
                slug = id.as_str(),
                eye = svg("eye"),
                preview_lbl = escape_html(&i18n.t(loc, "profiles-preview-btn")),
                csrf = escape_html(csrf),
                play = svg("play"),
                apply_lbl = escape_html(&i18n.t(loc, "profiles-apply-btn")),
            )
        })
        .collect::<Vec<_>>()
        .join("");

    let preview_section = match preview_nft {
        Some((slug, nft)) => format!(
            r#"<section class="card">
  <div class="card-header">
    <h2 class="card-title">{eye}<span>{heading}</span></h2>
    {slug_tech}
  </div>
  <pre class="code-box mono">{nft_esc}</pre>
</section>"#,
            eye = svg("eye"),
            heading = escape_html(&i18n.t(loc, "profiles-preview-heading")),
            slug_tech = tech(slug),
            nft_esc = escape_html(nft),
        ),
        None => String::new(),
    };

    format!(
        r#"<div class="page-header">
  <div>
    <h1 class="page-title">{title}</h1>
    <p class="page-subtitle">{subtitle}</p>
  </div>
</div>

<section class="banner">
  <div class="row-wrap">
    <span class="badge badge-success">{lock}<span>{ssh_lbl}: {ports_tech}</span></span>
    <span class="badge">{shield}<span>{peers_lbl}: {peers_html}</span></span>
  </div>
</section>

<section class="grid-2">{cards}</section>
{preview_section}"#,
        title = escape_html(&i18n.t(loc, "profiles-title")),
        subtitle = escape_html(&i18n.t(loc, "profiles-subtitle")),
        lock = svg("lock"),
        ssh_lbl = escape_html(&i18n.t(loc, "profiles-ssh-detected")),
        ports_tech = tech(&ports_text),
        shield = svg("shield-check"),
        peers_lbl = escape_html(&i18n.t(loc, "profiles-peers-detected")),
    )
}

/// 3) Firewall Rules + Guided Builder + Packet Simulator (`GET /rules`)
pub fn render_rules(
    i18n: &I18n,
    loc: Locale,
    csrf: &str,
    revision: u64,
    rules: &[Value],
    explain_result: Option<&Value>,
) -> String {
    let table_html = if rules.is_empty() {
        ui::empty_state("list-filter", &i18n.t(loc, "rules-table-empty"))
    } else {
        let rows = rules
            .iter()
            .map(|r| {
                let id = r["id"].as_str().unwrap_or("");
                let tier = r["priority"].as_str().unwrap_or("-");
                let action = r["action"].as_str().unwrap_or("-");
                let proto = r["protocol"].as_str().unwrap_or("-");
                let ports = format_ports_json(&r["dst_ports"]);
                let src = format_src_json(&r["src"], &i18n.t(loc, "rules-any"));
                let comment = r["comment"].as_str().unwrap_or("-");
                let act_cls = if action == "accept" {
                    "badge badge-success"
                } else {
                    "badge badge-danger"
                };
                format!(
                    r#"<tr>
  <td>{tier_t}</td>
  <td><span class="{act_cls}">{act_t}</span></td>
  <td>{proto_t}</td>
  <td>{ports_t}</td>
  <td>{src_html}</td>
  <td>{comment_esc}</td>
  <td>
    <form method="post" action="/rules/delete">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <input type="hidden" name="rule_id" value="{id_esc}">
      <input type="hidden" name="expected_revision" value="{revision}">
      <button class="btn btn-sm btn-danger-outline" type="submit">{trash}<span>{rm_lbl}</span></button>
    </form>
  </td>
</tr>"#,
                    tier_t = tech(tier),
                    act_t = tech(action),
                    proto_t = tech(proto),
                    ports_t = tech(&ports),
                    src_html = src,
                    comment_esc = escape_html(comment),
                    csrf = escape_html(csrf),
                    id_esc = escape_html(id),
                    trash = svg("trash"),
                    rm_lbl = escape_html(&i18n.t(loc, "action-remove")),
                )
            })
            .collect::<Vec<_>>()
            .join("");

        format!(
            r#"<div class="table-wrap"><table class="table">
  <thead><tr><th>{c_tier}</th><th>{c_act}</th><th>{c_proto}</th><th>{c_ports}</th><th>{c_src}</th><th>{c_com}</th><th>{c_ctrl}</th></tr></thead>
  <tbody>{rows}</tbody>
</table></div>"#,
            c_tier = escape_html(&i18n.t(loc, "rules-col-tier")),
            c_act = escape_html(&i18n.t(loc, "rules-col-action")),
            c_proto = escape_html(&i18n.t(loc, "rules-col-proto")),
            c_ports = escape_html(&i18n.t(loc, "rules-col-ports")),
            c_src = escape_html(&i18n.t(loc, "rules-col-source")),
            c_com = escape_html(&i18n.t(loc, "rules-col-comment")),
            c_ctrl = escape_html(&i18n.t(loc, "rules-col-controls")),
        )
    };

    let explain_box = match explain_result {
        Some(res) => {
            let verdict = res["explanation"]["decision"]
                .as_str()
                .unwrap_or("no_managed_match");
            let tier = res["explanation"]["tier"].as_str().unwrap_or("-");
            let has_ext = res["external_owners"]
                .as_array()
                .map(|a| !a.is_empty())
                .unwrap_or(false);
            let caveat = if has_ext {
                i18n.t(loc, "rules-explain-caveat-external")
            } else {
                i18n.t(loc, "rules-explain-caveat-model")
            };
            format!(
                r#"<div class="banner">
  <div class="stack-sm">
    <div class="row-wrap">
      <strong>{v_lbl}:</strong> {v_tech}
      <strong>{t_lbl}:</strong> {t_tech}
    </div>
    <span class="muted">{caveat_esc}</span>
  </div>
</div>"#,
                v_lbl = escape_html(&i18n.t(loc, "rules-explain-verdict")),
                v_tech = tech(verdict),
                t_lbl = escape_html(&i18n.t(loc, "rules-explain-tier")),
                t_tech = tech(tier),
                caveat_esc = escape_html(&caveat),
            )
        }
        None => String::new(),
    };

    format!(
        r#"<div class="page-header">
  <div>
    <h1 class="page-title">{title}</h1>
    <p class="page-subtitle">{subtitle}</p>
  </div>
</div>

<section class="card">
  <h2 class="card-title">{plus}<span>{b_title}</span></h2>
  <form method="post" action="/rules/add" class="form-grid">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <input type="hidden" name="expected_revision" value="{revision}">
    <div class="field">
      <label for="proto">{f_proto}</label>
      <select class="select" id="proto" name="protocol">
        <option value="tcp">TCP</option>
        <option value="udp">UDP</option>
        <option value="icmp">ICMP</option>
        <option value="icmpv6">ICMPv6</option>
      </select>
    </div>
    <div class="field">
      <label for="ports">{f_ports}</label>
      <input class="input mono" dir="ltr" id="ports" name="dst_ports" placeholder="443 or 8000-8080">
    </div>
    <div class="field">
      <label for="src">{f_src}</label>
      <input class="input mono" dir="ltr" id="src" name="src" placeholder="203.0.113.0/24">
    </div>
    <div class="field">
      <label for="action">{f_action}</label>
      <select class="select" id="action" name="action">
        <option value="allow">{a_allow}</option>
        <option value="deny">{a_deny}</option>
        <option value="reject">{a_reject}</option>
        <option value="log_then_drop">{a_log}</option>
      </select>
    </div>
    <div class="field">
      <label for="comment">{f_comment}</label>
      <input class="input" id="comment" name="comment" maxlength="120">
    </div>
    <button class="btn btn-primary" type="submit">{plus}<span>{add_lbl}</span></button>
  </form>
</section>

<section class="card">
  <h2 class="card-title">{filter_icon}<span>{tbl_title}</span></h2>
  {table_html}
</section>

<section class="card">
  <div>
    <h2 class="card-title">{play_icon}<span>{ex_title}</span></h2>
    <p class="page-subtitle">{ex_sub}</p>
  </div>
  <form method="post" action="/rules/explain" class="form-grid">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <div class="field">
      <label for="ex_src">{ex_src}</label>
      <input class="input mono" dir="ltr" id="ex_src" name="src" value="203.0.113.45" required>
    </div>
    <div class="field">
      <label for="ex_dst">{ex_dst}</label>
      <input class="input mono" dir="ltr" id="ex_dst" name="dst" value="192.0.2.10" required>
    </div>
    <div class="field">
      <label for="ex_port">{ex_port}</label>
      <input class="input mono" dir="ltr" id="ex_port" name="port" type="number" min="1" max="65535" value="22">
    </div>
    <div class="field">
      <label for="ex_proto">{f_proto}</label>
      <select class="select" id="ex_proto" name="proto">
        <option value="tcp">TCP</option>
        <option value="udp">UDP</option>
      </select>
    </div>
    <button class="btn btn-primary" type="submit">{play_icon}<span>{ex_btn}</span></button>
  </form>
  {explain_box}
</section>"#,
        title = escape_html(&i18n.t(loc, "rules-title")),
        subtitle = escape_html(&i18n.t(loc, "rules-subtitle")),
        plus = svg("plus"),
        b_title = escape_html(&i18n.t(loc, "rules-builder-title")),
        csrf = escape_html(csrf),
        f_proto = escape_html(&i18n.t(loc, "rules-field-proto")),
        f_ports = escape_html(&i18n.t(loc, "rules-field-ports")),
        f_src = escape_html(&i18n.t(loc, "rules-field-src")),
        f_action = escape_html(&i18n.t(loc, "rules-field-action")),
        f_comment = escape_html(&i18n.t(loc, "rules-field-comment")),
        a_allow = escape_html(&i18n.t(loc, "rules-action-allow")),
        a_deny = escape_html(&i18n.t(loc, "rules-action-deny")),
        a_reject = escape_html(&i18n.t(loc, "rules-action-reject")),
        a_log = escape_html(&i18n.t(loc, "rules-action-log-drop")),
        add_lbl = escape_html(&i18n.t(loc, "action-add")),
        filter_icon = svg("list-filter"),
        tbl_title = escape_html(&i18n.t(loc, "rules-table-title")),
        play_icon = svg("play"),
        ex_title = escape_html(&i18n.t(loc, "rules-explain-title")),
        ex_sub = escape_html(&i18n.t(loc, "rules-explain-subtitle")),
        ex_src = escape_html(&i18n.t(loc, "rules-explain-src")),
        ex_dst = escape_html(&i18n.t(loc, "rules-explain-dst")),
        ex_port = escape_html(&i18n.t(loc, "rules-explain-port")),
        ex_btn = escape_html(&i18n.t(loc, "rules-explain-submit")),
    )
}

/// 4) IP Access & Temporary Bans (`GET /ips`)
pub fn render_ips(
    i18n: &I18n,
    loc: Locale,
    csrf: &str,
    revision: u64,
    tab: &str,
    entries: &[Value],
    bans: &[Value],
) -> String {
    let tab_link = |id: &str, key: &str| {
        let active = if tab == id { " active" } else { "" };
        format!(
            r#"<a class="tab{active}" href="/ips?tab={id}">{}</a>"#,
            escape_html(&i18n.t(loc, key))
        )
    };

    let mut rows = String::new();
    if tab == "all" || tab == "temp" {
        for ban in bans {
            let ip = ban["source_ip"].as_str().unwrap_or("-");
            let reason = i18n.block_reason(loc, ban["reason_code"].as_str().unwrap_or(""));
            let exp = ban["expires_at_utc"].as_str().unwrap_or("-");
            rows.push_str(&format!(
                r#"<tr>
  <td>{ip_t}</td>
  <td><span class="badge badge-danger">{act_t}</span></td>
  <td>{src_t}</td>
  <td>{reason_esc}</td>
  <td>{exp_t}</td>
  <td>
    <form method="post" action="/ips/unblock">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <input type="hidden" name="address" value="{ip_esc}">
      <input type="hidden" name="expected_revision" value="{revision}">
      <button class="btn btn-sm btn-danger-outline" type="submit">{unban_lbl}</button>
    </form>
  </td>
</tr>"#,
                ip_t = ip_with_flag(ip, loc),
                act_t = tech("temp_ban"),
                src_t = tech("detector"),
                reason_esc = escape_html(&reason),
                exp_t = tech(exp),
                csrf = escape_html(csrf),
                ip_esc = escape_html(ip),
                unban_lbl = escape_html(&i18n.t(loc, "action-unban")),
            ));
        }
    }

    for entry in entries {
        let action = entry["action"].as_str().unwrap_or("block");
        let include = match tab {
            "all" => true,
            "temp" => entry["expires_at_utc"].is_string(),
            "block" => action == "block",
            "allow" => action == "allow",
            "ignore" => action == "ignore",
            _ => true,
        };
        if !include {
            continue;
        }
        let addr = entry["network"]["addr"].as_str().unwrap_or("-");
        let prefix = entry["network"]["prefix"].as_u64().unwrap_or(32);
        let cidr = format!("{addr}/{prefix}");
        let origin = entry["source"].as_str().unwrap_or("manual");
        let raw_reason = entry["reason"].as_str().unwrap_or("-");
        let reason = i18n.block_reason(loc, raw_reason);
        let exp = entry["expires_at_utc"].as_str().unwrap_or("-");
        let badge_cls = match action {
            "allow" => "badge badge-success",
            "ignore" => "badge badge-warning",
            _ => "badge badge-danger",
        };
        rows.push_str(&format!(
            r#"<tr>
  <td>{cidr_t}</td>
  <td><span class="{badge_cls}">{act_t}</span></td>
  <td>{orig_t}</td>
  <td>{reason_esc}</td>
  <td>{exp_t}</td>
  <td>
    <form method="post" action="/ips/unblock">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <input type="hidden" name="address" value="{cidr_esc}">
      <input type="hidden" name="expected_revision" value="{revision}">
      <button class="btn btn-sm btn-danger-outline" type="submit">{rm_lbl}</button>
    </form>
  </td>
</tr>"#,
            cidr_t = tech(&cidr),
            act_t = tech(action),
            orig_t = tech(origin),
            reason_esc = escape_html(&reason),
            exp_t = tech(exp),
            csrf = escape_html(csrf),
            cidr_esc = escape_html(&cidr),
            rm_lbl = escape_html(&i18n.t(loc, "action-remove")),
        ));
    }

    let body = if rows.is_empty() {
        ui::empty_state("ban", &i18n.t(loc, "ips-empty"))
    } else {
        format!(
            r#"<div class="table-wrap"><table class="table">
  <thead><tr><th>{c_addr}</th><th>{c_act}</th><th>{c_src}</th><th>{c_rsn}</th><th>{c_exp}</th><th>{c_ctrl}</th></tr></thead>
  <tbody>{rows}</tbody>
</table></div>"#,
            c_addr = escape_html(&i18n.t(loc, "ips-col-address")),
            c_act = escape_html(&i18n.t(loc, "ips-col-action")),
            c_src = escape_html(&i18n.t(loc, "ips-col-source")),
            c_rsn = escape_html(&i18n.t(loc, "ips-col-reason")),
            c_exp = escape_html(&i18n.t(loc, "ips-col-expires")),
            c_ctrl = escape_html(&i18n.t(loc, "ips-col-controls")),
        )
    };

    format!(
        r#"<div class="page-header">
  <div>
    <h1 class="page-title">{title}</h1>
    <p class="page-subtitle">{subtitle}</p>
  </div>
</div>

<section class="card">
  <h2 class="card-title">{plus}<span>{add_title}</span></h2>
  <form method="post" action="/ips/add" class="form-grid">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <input type="hidden" name="expected_revision" value="{revision}">
    <div class="field">
      <label for="address">{f_addr}</label>
      <input class="input mono" dir="ltr" id="address" name="address" placeholder="198.51.100.0/24" required>
    </div>
    <div class="field">
      <label for="ip_action">{f_act}</label>
      <select class="select" id="ip_action" name="action">
        <option value="block">{t_block}</option>
        <option value="allow">{t_allow}</option>
        <option value="ignore">{t_ignore}</option>
      </select>
    </div>
    <div class="field">
      <label for="ttl">{f_ttl}</label>
      <select class="select" id="ttl" name="ttl_seconds">
        <option value="">{ttl_perm}</option>
        <option value="900">{ttl_15m}</option>
        <option value="3600">{ttl_1h}</option>
        <option value="86400">{ttl_24h}</option>
      </select>
    </div>
    <div class="field">
      <label for="reason">{f_rsn}</label>
      <input class="input" id="reason" name="reason" maxlength="120">
    </div>
    <button class="btn btn-primary" type="submit">{plus}<span>{add_lbl}</span></button>
  </form>
  <p class="note-sm">{ignore_note}</p>
</section>

<section class="card">
  <div class="tabs">
    {tb_all}{tb_temp}{tb_block}{tb_allow}{tb_ignore}
  </div>
  {body}
</section>"#,
        title = escape_html(&i18n.t(loc, "ips-title")),
        subtitle = escape_html(&i18n.t(loc, "ips-subtitle")),
        plus = svg("plus"),
        add_title = escape_html(&i18n.t(loc, "ips-add-title")),
        csrf = escape_html(csrf),
        f_addr = escape_html(&i18n.t(loc, "ips-field-address")),
        f_act = escape_html(&i18n.t(loc, "ips-field-action")),
        t_block = escape_html(&i18n.t(loc, "ips-tab-block")),
        t_allow = escape_html(&i18n.t(loc, "ips-tab-allow")),
        t_ignore = escape_html(&i18n.t(loc, "ips-tab-ignore")),
        f_ttl = escape_html(&i18n.t(loc, "ips-field-ttl")),
        ttl_perm = escape_html(&i18n.t(loc, "ips-ttl-perm")),
        ttl_15m = escape_html(&i18n.t(loc, "ips-ttl-15m")),
        ttl_1h = escape_html(&i18n.t(loc, "ips-ttl-1h")),
        ttl_24h = escape_html(&i18n.t(loc, "ips-ttl-24h")),
        f_rsn = escape_html(&i18n.t(loc, "ips-field-reason")),
        add_lbl = escape_html(&i18n.t(loc, "action-add")),
        ignore_note = escape_html(&i18n.t(loc, "ips-ignore-note")),
        tb_all = tab_link("all", "ips-tab-all"),
        tb_temp = tab_link("temp", "ips-tab-temp"),
        tb_block = tab_link("block", "ips-tab-block"),
        tb_allow = tab_link("allow", "ips-tab-allow"),
        tb_ignore = tab_link("ignore", "ips-tab-ignore"),
    )
}

/// 5) Attack Defense / SSH Shield (`GET /defense`)
pub fn render_defense(
    i18n: &I18n,
    loc: Locale,
    csrf: &str,
    detector: &Value,
    events: &[Value],
) -> String {
    let active_profile = detector["config"]["profile"].as_str().unwrap_or("balanced");
    let metrics = &detector["metrics"];

    let profile_cards = [
        (
            "relaxed",
            "defense-profile-relaxed-name",
            "defense-profile-relaxed-desc",
        ),
        (
            "balanced",
            "defense-profile-balanced-name",
            "defense-profile-balanced-desc",
        ),
        (
            "strict",
            "defense-profile-strict-name",
            "defense-profile-strict-desc",
        ),
    ]
    .iter()
    .map(|(slug, name_k, desc_k)| {
        let is_active = *slug == active_profile;
        let card_cls = if is_active {
            "card card-selected"
        } else {
            "card"
        };
        let footer = if is_active {
            format!(
                r#"<span class="badge badge-primary">{ok}<span>{lbl}</span></span>"#,
                ok = svg("check-circle"),
                lbl = escape_html(&i18n.t(loc, "defense-active-badge"))
            )
        } else {
            format!(
                r#"<form method="post" action="/defense/sensitivity">
  <input type="hidden" name="csrf_token" value="{csrf}">
  <input type="hidden" name="profile" value="{slug}">
  <button class="btn btn-sm" type="submit">{lbl}</button>
</form>"#,
                csrf = escape_html(csrf),
                lbl = escape_html(&i18n.t(loc, "defense-select-btn"))
            )
        };
        format!(
            r#"<article class="{card_cls}">
  <h3 class="card-title">{shield}<span>{name}</span></h3>
  <p class="card-copy">{desc}</p>
  <div class="card-actions">{footer}</div>
</article>"#,
            shield = svg("shield-alert"),
            name = escape_html(&i18n.t(loc, name_k)),
            desc = escape_html(&i18n.t(loc, desc_k)),
        )
    })
    .collect::<Vec<_>>()
    .join("");

    let events_html = if events.is_empty() {
        ui::empty_state("shield-check", &i18n.t(loc, "defense-events-empty"))
    } else {
        let rows = events
            .iter()
            .map(|e| {
                format!(
                    r#"<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>"#,
                    tech(e["occurred_at_utc"].as_str().unwrap_or("-")),
                    tech(e["source_ip"].as_str().unwrap_or("-")),
                    escape_html(e["account_hint"].as_str().unwrap_or("-")),
                    tech(e["outcome"].as_str().unwrap_or("-")),
                    tech(e["decision"].as_str().unwrap_or("-")),
                )
            })
            .collect::<Vec<_>>()
            .join("");
        format!(
            r#"<div class="table-wrap"><table class="table">
  <thead><tr><th>{c_t}</th><th>{c_ip}</th><th>{c_u}</th><th>{c_o}</th><th>{c_d}</th></tr></thead>
  <tbody>{rows}</tbody>
</table></div>"#,
            c_t = escape_html(&i18n.t(loc, "defense-col-time")),
            c_ip = escape_html(&i18n.t(loc, "defense-col-ip")),
            c_u = escape_html(&i18n.t(loc, "defense-col-user")),
            c_o = escape_html(&i18n.t(loc, "defense-col-outcome")),
            c_d = escape_html(&i18n.t(loc, "defense-col-decision")),
        )
    };

    let s1 = ui::stat_card(
        &i18n.t(loc, "defense-metrics-scanned"),
        &tech(&metrics["lines_scanned"].as_u64().unwrap_or(0).to_string()),
        "journald",
        "activity",
        Tone::Neutral,
        true,
    );
    let s2 = ui::stat_card(
        &i18n.t(loc, "defense-metrics-matched"),
        &tech(&metrics["events_matched"].as_u64().unwrap_or(0).to_string()),
        "sshd",
        "shield-alert",
        Tone::Primary,
        true,
    );
    let s3 = ui::stat_card(
        &i18n.t(loc, "defense-metrics-dedup"),
        &tech(
            &metrics["duplicates_dropped"]
                .as_u64()
                .unwrap_or(0)
                .to_string(),
        ),
        "pam/sshd",
        "layers",
        Tone::Neutral,
        true,
    );
    let s4 = ui::stat_card(
        &i18n.t(loc, "defense-metrics-exempted"),
        &tech(&metrics["exempted_events"].as_u64().unwrap_or(0).to_string()),
        "protected",
        "shield-check",
        Tone::Success,
        true,
    );

    format!(
        r#"<div class="page-header">
  <div>
    <h1 class="page-title">{title}</h1>
    <p class="page-subtitle">{subtitle}</p>
  </div>
</div>

<section class="grid-4">
  {s1}
  {s2}
  {s3}
  {s4}
</section>

<section class="stack-sm">
  <h2 class="card-title">{s_title}</h2>
  <div class="grid-3">{profile_cards}</div>
</section>

<section class="card">
  <h2 class="card-title">{act_icon}<span>{ev_title}</span></h2>
  {events_html}
</section>"#,
        title = escape_html(&i18n.t(loc, "defense-title")),
        subtitle = escape_html(&i18n.t(loc, "defense-subtitle")),
        s_title = escape_html(&i18n.t(loc, "defense-sensitivity-title")),
        act_icon = svg("activity"),
        ev_title = escape_html(&i18n.t(loc, "defense-events-title")),
    )
}

/// 6) Network Exposure (`GET /network`)
pub fn render_network(i18n: &I18n, loc: Locale, data: &Value) -> String {
    let listeners = data["listeners"].as_array().cloned().unwrap_or_default();
    let interfaces = data["interfaces"].as_array().cloned().unwrap_or_default();

    let listeners_html = if listeners.is_empty() {
        ui::empty_state("network", &i18n.t(loc, "network-listeners-empty"))
    } else {
        let rows = listeners
            .iter()
            .map(|l| {
                format!(
                    r#"<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>"#,
                    tech(l["netid"].as_str().unwrap_or("-")),
                    tech(l["address"].as_str().unwrap_or("-")),
                    tech(&l["port"].as_u64().unwrap_or(0).to_string()),
                    escape_html(l["process"].as_str().unwrap_or("-")),
                )
            })
            .collect::<Vec<_>>()
            .join("");
        format!(
            r#"<div class="table-wrap"><table class="table">
  <thead><tr><th>{c1}</th><th>{c2}</th><th>{c3}</th><th>{c4}</th></tr></thead>
  <tbody>{rows}</tbody>
</table></div>"#,
            c1 = escape_html(&i18n.t(loc, "network-col-proto")),
            c2 = escape_html(&i18n.t(loc, "network-col-bind")),
            c3 = escape_html(&i18n.t(loc, "network-col-port")),
            c4 = escape_html(&i18n.t(loc, "network-col-process")),
        )
    };

    let ifaces_html = if interfaces.is_empty() {
        ui::empty_state("network", &i18n.t(loc, "network-interfaces-empty"))
    } else {
        let rows = interfaces
            .iter()
            .map(|iface| {
                let addrs = iface["addresses"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|a| a["address"].as_str().or_else(|| a["network"].as_str()))
                            .map(tech)
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .unwrap_or_default();
                format!(
                    r#"<tr><td>{}</td><td><div class="row-wrap">{addrs}</div></td></tr>"#,
                    tech(iface["name"].as_str().unwrap_or("-")),
                )
            })
            .collect::<Vec<_>>()
            .join("");
        format!(
            r#"<div class="table-wrap"><table class="table">
  <thead><tr><th>{c1}</th><th>{c2}</th></tr></thead>
  <tbody>{rows}</tbody>
</table></div>"#,
            c1 = escape_html(&i18n.t(loc, "network-col-iface")),
            c2 = escape_html(&i18n.t(loc, "network-col-addresses")),
        )
    };

    format!(
        r#"<div class="page-header">
  <div>
    <h1 class="page-title">{title}</h1>
    <p class="page-subtitle">{subtitle}</p>
  </div>
</div>
<div class="banner"><div class="banner-body">{info}<span>{caveat}</span></div></div>
<section class="grid-2">
  <article class="card"><h2 class="card-title">{net}<span>{l_title}</span></h2>{listeners_html}</article>
  <article class="card"><h2 class="card-title">{net}<span>{i_title}</span></h2>{ifaces_html}</article>
</section>"#,
        title = escape_html(&i18n.t(loc, "network-title")),
        subtitle = escape_html(&i18n.t(loc, "network-subtitle")),
        info = svg("eye"),
        caveat = escape_html(&i18n.t(loc, "network-caveat")),
        net = svg("network"),
        l_title = escape_html(&i18n.t(loc, "network-listeners-title")),
        i_title = escape_html(&i18n.t(loc, "network-interfaces-title")),
    )
}

/// 7) Recovery & Audit Trail (`GET /recovery`)
pub fn render_recovery(i18n: &I18n, loc: Locale, status: &Value, audit: &[Value]) -> String {
    let rec = &status["recovery"];
    let state_html = if rec.is_null() {
        format!(
            r#"<p class="card-copy">{}</p>"#,
            escape_html(&i18n.t(loc, "recovery-state-idle"))
        )
    } else {
        format!(
            r#"<div class="row-wrap">
  <span class="badge">{}</span>
  <span>{}: {}</span>
  <span>{}: {}</span>
</div>"#,
            tech(rec["state"].as_str().unwrap_or("unknown")),
            escape_html(&i18n.t(loc, "banner-transaction")),
            tech(rec["transaction_id"].as_str().unwrap_or("-")),
            escape_html(&i18n.t(loc, "banner-deadline")),
            tech(rec["deadline_utc"].as_str().unwrap_or("-")),
        )
    };

    let audit_html = if audit.is_empty() {
        ui::empty_state("history", &i18n.t(loc, "recovery-audit-empty"))
    } else {
        let rows = audit
            .iter()
            .map(|rec| {
                let ev = &rec["event"];
                let rev = ev["new_revision"]
                    .as_u64()
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".to_owned());
                let detail = ev["failure_code"]
                    .as_str()
                    .or_else(|| ev["detail"].as_str())
                    .unwrap_or("-");
                format!(
                    r#"<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>"#,
                    tech(ev["at_utc"].as_str().unwrap_or("-")),
                    tech(ev["actor"].as_str().unwrap_or("-")),
                    tech(ev["method"].as_str().unwrap_or("-")),
                    tech(ev["outcome"].as_str().unwrap_or("-")),
                    tech(&rev),
                    tech(detail),
                )
            })
            .collect::<Vec<_>>()
            .join("");
        format!(
            r#"<div class="table-wrap"><table class="table">
  <thead><tr><th>{c1}</th><th>{c2}</th><th>{c3}</th><th>{c4}</th><th>{c5}</th><th>{c6}</th></tr></thead>
  <tbody>{rows}</tbody>
</table></div>"#,
            c1 = escape_html(&i18n.t(loc, "recovery-col-time")),
            c2 = escape_html(&i18n.t(loc, "recovery-col-actor")),
            c3 = escape_html(&i18n.t(loc, "recovery-col-method")),
            c4 = escape_html(&i18n.t(loc, "recovery-col-outcome")),
            c5 = escape_html(&i18n.t(loc, "recovery-col-revision")),
            c6 = escape_html(&i18n.t(loc, "recovery-col-detail")),
        )
    };

    format!(
        r#"<div class="page-header">
  <div>
    <h1 class="page-title">{title}</h1>
    <p class="page-subtitle">{subtitle}</p>
  </div>
</div>
<section class="card">
  <h2 class="card-title">{rb}<span>{st_title}</span></h2>
  {state_html}
</section>
<section class="card">
  <h2 class="card-title">{hist}<span>{au_title}</span></h2>
  {audit_html}
</section>"#,
        title = escape_html(&i18n.t(loc, "recovery-title")),
        subtitle = escape_html(&i18n.t(loc, "recovery-subtitle")),
        rb = svg("rotate-ccw"),
        st_title = escape_html(&i18n.t(loc, "recovery-state-title")),
        hist = svg("history"),
        au_title = escape_html(&i18n.t(loc, "recovery-audit-title")),
    )
}

/// 8) System Doctor (`GET /doctor`)
pub fn render_doctor(i18n: &I18n, loc: Locale, report: &Value) -> String {
    let state = report["capability"]["state"]
        .as_str()
        .unwrap_or("observe_only");
    let (v_key, v_cls) = match state {
        "supported" => ("doctor-verdict-supported", "badge badge-success"),
        "unsupported" => ("doctor-verdict-unsupported", "badge badge-danger"),
        _ => ("doctor-verdict-observe", "badge badge-warning"),
    };
    let reasons = report["capability"]["reasons"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let findings_html = if reasons.is_empty() {
        ui::empty_state("check-circle", &i18n.t(loc, "doctor-findings-empty"))
    } else {
        let rows = reasons
            .iter()
            .map(|r| {
                format!(
                    r#"<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>"#,
                    tech(r["code"].as_str().unwrap_or("-")),
                    tech(r["severity"].as_str().unwrap_or("-")),
                    escape_html(r["message"].as_str().unwrap_or("-")),
                    escape_html(r["remediation"].as_str().unwrap_or("-")),
                )
            })
            .collect::<Vec<_>>()
            .join("");
        format!(
            r#"<div class="table-wrap"><table class="table">
  <thead><tr><th>{c1}</th><th>{c2}</th><th>{c3}</th><th>{c4}</th></tr></thead>
  <tbody>{rows}</tbody>
</table></div>"#,
            c1 = escape_html(&i18n.t(loc, "doctor-col-code")),
            c2 = escape_html(&i18n.t(loc, "doctor-col-severity")),
            c3 = escape_html(&i18n.t(loc, "doctor-col-message")),
            c4 = escape_html(&i18n.t(loc, "doctor-col-fix")),
        )
    };

    format!(
        r#"<div class="page-header">
  <div>
    <h1 class="page-title">{title}</h1>
    <p class="page-subtitle">{subtitle}</p>
  </div>
  <span class="{v_cls}">{steth}<span>{v_txt}</span></span>
</div>
<section class="card">
  <h2 class="card-title">{steth}<span>{f_title}</span></h2>
  {findings_html}
</section>"#,
        title = escape_html(&i18n.t(loc, "doctor-title")),
        subtitle = escape_html(&i18n.t(loc, "doctor-subtitle")),
        steth = svg("stethoscope"),
        v_txt = escape_html(&i18n.t(loc, v_key)),
        f_title = escape_html(&i18n.t(loc, "doctor-findings-title")),
    )
}

/// 9) Panel Settings (`GET /settings`) — Secret 8-char login path, password rotation, and auto-update toggle.
pub fn render_settings(
    i18n: &I18n,
    loc: Locale,
    csrf: &str,
    login_slug: &str,
    host_display: Option<&str>,
    tls_enabled: bool,
    update_status: &Value,
) -> String {
    let path_str = format!("/{login_slug}");
    let scheme = if tls_enabled { "https" } else { "http" };
    let full_url = host_display.map(|h| format!("{scheme}://{h}/{login_slug}"));
    let url_pill = match full_url {
        Some(u) => tech(&u),
        None => tech(&path_str),
    };

    let auto_enabled = update_status["auto_update_enabled"]
        .as_bool()
        .unwrap_or(false);
    let version_str = update_status["current_version"]
        .as_str()
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    let repo_str = update_status["repository"]
        .as_str()
        .unwrap_or("ifekri/fwGuard");
    let interval_hrs = update_status["check_interval_hours"].as_u64().unwrap_or(6);
    let timer_unit = update_status["timer_unit"]
        .as_str()
        .unwrap_or("fwguard-updater.timer");
    let timer_state = update_status["timer_state"].as_str().unwrap_or("unknown");
    let last_result = update_status["last_result"].as_str();

    let (upd_badge, next_enabled_val, toggle_btn_lbl, toggle_icon) = if auto_enabled {
        (
            ui::badge_dot(&i18n.t(loc, "settings-updates-on"), Tone::Success),
            "false",
            i18n.t(loc, "settings-updates-disable-btn"),
            svg("ban"),
        )
    } else {
        (
            ui::badge_dot(&i18n.t(loc, "settings-updates-off"), Tone::Neutral),
            "true",
            i18n.t(loc, "settings-updates-enable-btn"),
            svg("check-circle"),
        )
    };
    let mut upd_rows = format!(
        "{}{}{}{}{}",
        ui::data_row(&i18n.t(loc, "settings-updates-version"), &tech(version_str)),
        ui::data_row(&i18n.t(loc, "settings-updates-status"), &upd_badge),
        ui::data_row(&i18n.t(loc, "settings-updates-repo"), &tech(repo_str)),
        ui::data_row(
            &i18n.t(loc, "settings-updates-interval"),
            &tech(&format!("{interval_hrs}h")),
        ),
        ui::data_row(
            &i18n.t(loc, "settings-updates-timer"),
            &tech(&format!("{timer_unit} ({timer_state})")),
        ),
    );
    if let Some(res) = last_result {
        upd_rows.push_str(&ui::data_row(
            &i18n.t(loc, "settings-updates-last-result"),
            &escape_html(res),
        ));
    }

    format!(
        r#"<div class="page-header">
  <div>
    <h1 class="page-title">{title}</h1>
    <p class="page-subtitle">{subtitle}</p>
  </div>
</div>

<section class="stack">
  <div class="grid-2">
    <article class="card">
      <div>
        <h2 class="card-title">{key_icon}<span>{lp_title}</span></h2>
        <p class="note-sm">{lp_sub}</p>
      </div>
      <div class="slug-preview">
        <span class="muted">{cur_lbl}:</span>
        {url_pill}
      </div>
      <form method="post" action="/settings/login-path" class="stack-sm">
        <input type="hidden" name="csrf_token" value="{csrf_esc}">
        <div class="field">
          {new_lbl_html}
          <input class="input mono" dir="ltr" id="login_slug" name="login_slug" value="{slug_esc}" minlength="8" maxlength="8" pattern="[A-Za-z0-9]{{8}}" placeholder="{ph}" required>
        </div>
        <div class="row-wrap">
          <button class="btn btn-primary" type="submit">{ok_icon}<span>{save_btn}</span></button>
        </div>
      </form>
      {div}
      <form method="post" action="/settings/login-path/rotate">
        <input type="hidden" name="csrf_token" value="{csrf_esc}">
        <button class="btn btn-sm" type="submit">{rot_icon}<span>{rot_btn}</span></button>
      </form>
    </article>

    <article class="card">
      <div>
        <h2 class="card-title">{lock_icon}<span>{pw_title}</span></h2>
        <p class="note-sm">{pw_sub}</p>
      </div>
      <form method="post" action="/settings/password" class="stack-sm">
        <input type="hidden" name="csrf_token" value="{csrf_esc}">
        <div class="field">
          {cur_pw_html}
          <input class="input" id="current_password" name="current_password" type="password" placeholder="••••••••••••" autocomplete="current-password" required>
        </div>
        <div class="field">
          {new_pw_html}
          <input class="input" id="new_password" name="new_password" type="password" placeholder="••••••••••••" minlength="10" maxlength="128" autocomplete="new-password" required>
        </div>
        <div>
          <button class="btn" type="submit">{lock_icon}<span>{pw_btn}</span></button>
        </div>
      </form>
    </article>
  </div>

  <article class="card">
    <div>
      <h2 class="card-title">{upd_icon}<span>{upd_title}</span></h2>
      <p class="note-sm">{upd_sub}</p>
    </div>
    <div class="m-datalist">{upd_rows}</div>
    <form method="post" action="/settings/auto-update">
      <input type="hidden" name="csrf_token" value="{csrf_esc}">
      <input type="hidden" name="enabled" value="{next_enabled_val}">
      <button class="btn" type="submit">{toggle_icon}<span>{toggle_btn_esc}</span></button>
    </form>
  </article>
</section>"#,
        title = escape_html(&i18n.t(loc, "settings-title")),
        subtitle = escape_html(&i18n.t(loc, "settings-subtitle")),
        key_icon = svg("key"),
        lp_title = escape_html(&i18n.t(loc, "settings-login-path-title")),
        lp_sub = escape_html(&i18n.t(loc, "settings-login-path-sub")),
        cur_lbl = escape_html(&i18n.t(loc, "settings-current-path")),
        csrf_esc = escape_html(csrf),
        new_lbl_html = ui::field_label("login_slug", &i18n.t(loc, "settings-new-path-label"), true),
        slug_esc = escape_html(login_slug),
        ph = escape_html(&i18n.t(loc, "settings-new-path-placeholder")),
        ok_icon = svg("check-circle"),
        save_btn = escape_html(&i18n.t(loc, "settings-save-path-btn")),
        div = ui::divider(),
        rot_icon = svg("refresh-cw"),
        rot_btn = escape_html(&i18n.t(loc, "settings-rotate-path-btn")),
        lock_icon = svg("lock"),
        pw_title = escape_html(&i18n.t(loc, "settings-password-title")),
        pw_sub = escape_html(&i18n.t(loc, "settings-password-sub")),
        cur_pw_html = ui::field_label(
            "current_password",
            &i18n.t(loc, "settings-current-pass"),
            true
        ),
        new_pw_html = ui::field_label("new_password", &i18n.t(loc, "settings-new-pass"), true),
        pw_btn = escape_html(&i18n.t(loc, "settings-save-pass-btn")),
        upd_icon = svg("refresh-cw"),
        upd_title = escape_html(&i18n.t(loc, "settings-updates-title")),
        upd_sub = escape_html(&i18n.t(loc, "settings-updates-sub")),
        toggle_btn_esc = escape_html(&toggle_btn_lbl),
    )
}

/// Filter, sort, and pagination parameters for `/logs` live traffic table.
pub struct LogsFilter<'a> {
    pub tab: &'a str,
    pub ip_query: &'a str,
    pub port_query: &'a str,
    pub proto_query: &'a str,
    pub country_query: &'a str,
    pub sort: &'a str,
    pub dir: &'a str,
    pub page: usize,
    pub per_page: usize,
    pub live: bool,
}

/// Server-rendered live traffic snapshot shared by both SSR `GET /logs`
/// and real-time SSE `GET /logs/stream` frames (zero duplication).
pub struct LogsSnapshot {
    pub total: usize,
    pub blocked: usize,
    pub active: usize,
    pub countries: usize,
    pub filtered_total: usize,
    pub page: usize,
    pub total_pages: usize,
    pub per_page: usize,
    pub observed_countries: BTreeSet<&'static str>,
    pub updated_utc: String,
    pub table_html: String,
}

fn normalize_logs_sort(raw: &str) -> &'static str {
    match raw {
        "source" => "source",
        "target" => "target",
        "layer" => "layer",
        "verdict" => "verdict",
        "detail" => "detail",
        _ => "time",
    }
}

fn normalize_logs_dir(raw: &str) -> &'static str {
    if raw.eq_ignore_ascii_case("asc") {
        "asc"
    } else {
        "desc"
    }
}

fn normalize_per_page(raw: usize) -> usize {
    match raw {
        20 => 20,
        25 => 25,
        50 => 50,
        100 => 100,
        _ => 25,
    }
}

fn build_logs_query(
    filter: &LogsFilter<'_>,
    sort: &str,
    dir: &str,
    page: usize,
    per_page: usize,
    include_live: bool,
) -> String {
    let mut qs = format!(
        "tab={}&sort={}&dir={}&page={}&per_page={}",
        pct_encode_query(filter.tab),
        pct_encode_query(sort),
        pct_encode_query(dir),
        page,
        per_page,
    );
    if !filter.ip_query.trim().is_empty() {
        qs.push_str("&ip=");
        qs.push_str(&pct_encode_query(filter.ip_query.trim()));
    }
    if !filter.port_query.trim().is_empty() {
        qs.push_str("&port=");
        qs.push_str(&pct_encode_query(filter.port_query.trim()));
    }
    if !filter.proto_query.trim().is_empty() {
        qs.push_str("&proto=");
        qs.push_str(&pct_encode_query(filter.proto_query.trim()));
    }
    if !filter.country_query.trim().is_empty() {
        qs.push_str("&country=");
        qs.push_str(&pct_encode_query(filter.country_query.trim()));
    }
    if include_live {
        qs.push_str("&live=");
        qs.push_str(if filter.live { "1" } else { "0" });
    }
    qs
}

fn parse_ip_sort_key(ip: &str) -> (u8, u128, String) {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => (0, u32::from(v4) as u128, String::new()),
        Ok(std::net::IpAddr::V6(v6)) => (1, u128::from(v6), String::new()),
        Err(_) => (2, 0, ip.to_ascii_lowercase()),
    }
}

/// Build the sorted, paginated traffic table + pinned pagination footer + summary metrics
/// from raw daemon entries. Newest entries appear FIRST by default (`sort=time&dir=desc`).
pub fn build_logs_snapshot(
    i18n: &I18n,
    loc: Locale,
    csrf: &str,
    revision: u64,
    entries: &[Value],
    filter: &LogsFilter<'_>,
) -> LogsSnapshot {
    let mut blocked_count = 0usize;
    let mut active_count = 0usize;
    let mut observed_countries: BTreeSet<&'static str> = BTreeSet::new();

    for entry in entries {
        let verdict = entry["verdict"].as_str().unwrap_or("");
        if verdict == "blocked" || verdict == "auth_fail" {
            blocked_count += 1;
        } else if verdict == "active" || verdict == "allowed" {
            active_count += 1;
        }
        if let Some(ip) = entry["source_ip"].as_str() {
            let cc = lookup_country(ip).code;
            if cc != "ZZ" && cc != "LO" && cc != "LAN" {
                observed_countries.insert(cc);
            }
        }
    }

    let ip_q = filter.ip_query.trim().to_ascii_lowercase();
    let port_q = filter.port_query.trim().parse::<u16>().ok();
    let proto_q = filter.proto_query.trim().to_ascii_uppercase();
    let cc_q = filter.country_query.trim().to_ascii_uppercase();

    let sort_col = normalize_logs_sort(filter.sort);
    let sort_dir = normalize_logs_dir(filter.dir);
    let per_page = normalize_per_page(filter.per_page);

    let mut filtered: Vec<(usize, &Value)> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            let verdict = e["verdict"].as_str().unwrap_or("");
            let layer = e["source_layer"].as_str().unwrap_or("");
            let tab_ok = match filter.tab {
                "blocked" => verdict == "blocked" || verdict == "auth_fail",
                "active" => verdict == "active" || verdict == "allowed",
                "ssh" => layer == "ssh_shield",
                _ => true,
            };
            if !tab_ok {
                return false;
            }
            let src_ip = e["source_ip"].as_str().unwrap_or("");
            if !ip_q.is_empty() && !src_ip.to_ascii_lowercase().contains(&ip_q) {
                return false;
            }
            if let Some(want_port) = port_q {
                let dpt = e["dest_port"].as_u64().and_then(|p| u16::try_from(p).ok());
                let spt = e["source_port"]
                    .as_u64()
                    .and_then(|p| u16::try_from(p).ok());
                if dpt != Some(want_port) && spt != Some(want_port) {
                    return false;
                }
            }
            if !proto_q.is_empty()
                && proto_q != "ALL"
                && e["protocol"].as_str().unwrap_or("").to_ascii_uppercase() != proto_q
            {
                return false;
            }
            if !cc_q.is_empty() && cc_q != "ALL" && lookup_country(src_ip).code != cc_q {
                return false;
            }
            true
        })
        .collect();

    // Deterministic sorting (default: `time` descending = newest strictly first).
    let desc = sort_dir == "desc";
    filtered.sort_by(|(idx_a, a), (idx_b, b)| {
        let ord = match sort_col {
            "source" => {
                let ip_a = a["source_ip"].as_str().unwrap_or("");
                let ip_b = b["source_ip"].as_str().unwrap_or("");
                let ka = (lookup_country(ip_a).code, parse_ip_sort_key(ip_a));
                let kb = (lookup_country(ip_b).code, parse_ip_sort_key(ip_b));
                ka.cmp(&kb)
            }
            "target" => {
                let pa = (
                    a["dest_port"].as_u64().unwrap_or(0),
                    a["protocol"].as_str().unwrap_or(""),
                );
                let pb = (
                    b["dest_port"].as_u64().unwrap_or(0),
                    b["protocol"].as_str().unwrap_or(""),
                );
                pa.cmp(&pb)
            }
            "layer" => a["source_layer"]
                .as_str()
                .unwrap_or("")
                .cmp(b["source_layer"].as_str().unwrap_or("")),
            "verdict" => a["verdict"]
                .as_str()
                .unwrap_or("")
                .cmp(b["verdict"].as_str().unwrap_or("")),
            "detail" => a["detail"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase()
                .cmp(&b["detail"].as_str().unwrap_or("").to_ascii_lowercase()),
            _ => a["at_utc"]
                .as_str()
                .unwrap_or("")
                .cmp(b["at_utc"].as_str().unwrap_or("")),
        };
        let directed = if desc { ord.reverse() } else { ord };
        directed.then_with(|| idx_a.cmp(idx_b))
    });

    let filtered_total = filtered.len();
    let total_pages = if filtered_total == 0 {
        1
    } else {
        filtered_total.div_ceil(per_page)
    };
    let current_page = filter.page.clamp(1, total_pages);
    let start_idx = (current_page - 1) * per_page;
    let end_idx = (start_idx + per_page).min(filtered_total);
    let page_slice = if start_idx < filtered_total {
        &filtered[start_idx..end_idx]
    } else {
        &[]
    };

    let sort_header = |col: &str, key: &str| {
        let is_active = sort_col == col;
        let next_dir = if is_active && sort_dir == "desc" {
            "asc"
        } else {
            "desc"
        };
        let active_cls = if is_active { " active" } else { "" };
        let aria_sort = if is_active {
            if sort_dir == "asc" {
                r#" aria-sort="ascending""#
            } else {
                r#" aria-sort="descending""#
            }
        } else {
            r#" aria-sort="none""#
        };
        let icon = if is_active {
            if sort_dir == "asc" {
                svg("arrow-up")
            } else {
                svg("arrow-down")
            }
        } else {
            svg("chevrons-up-down")
        };
        let page_qs = build_logs_query(filter, col, next_dir, 1, per_page, true);
        let stream_qs = build_logs_query(filter, col, next_dir, 1, per_page, false);
        format!(
            r#"<th{aria_sort}><a class="th-sort-btn{active_cls}" href="/logs?{page_qs}" data-stream-href="/logs/stream?{stream_qs}" title="{hint}"><span>{lbl}</span><span class="th-sort-icon">{icon}</span></a></th>"#,
            page_qs = escape_html(&page_qs),
            stream_qs = escape_html(&stream_qs),
            hint = escape_html(&i18n.t(loc, "logs-sort-hint")),
            lbl = escape_html(&i18n.t(loc, key)),
        )
    };

    let table_html = if filtered.is_empty() {
        format!(
            r#"<div class="logs-table-scroll">{}</div>"#,
            ui::empty_state("activity", &i18n.t(loc, "logs-empty"))
        )
    } else {
        let rows = page_slice
            .iter()
            .map(|(_, e)| {
                let ts_full = e["at_utc"].as_str().unwrap_or("-");
                let ts_short = ts_full
                    .split_once('T')
                    .map(|(_, t)| t.trim_end_matches('Z'))
                    .unwrap_or(ts_full);
                let src_ip = e["source_ip"].as_str().unwrap_or("-");
                let geo = lookup_country(src_ip);
                let proto = e["protocol"].as_str().unwrap_or("IP");
                let target_html = match e["dest_port"].as_u64().and_then(|p| u16::try_from(p).ok()) {
                    Some(port) => {
                        let svc = port_service_hint(port)
                            .map(|s| format!(r#" <span class="svc-tag">{s}</span>"#))
                            .unwrap_or_default();
                        format!(
                            r#"<span class="row-wrap">{}{}</span>"#,
                            tech(&format!("{proto} :{port}")),
                            svc,
                        )
                    }
                    None => tech(proto),
                };

                let layer_lbl = match e["source_layer"].as_str().unwrap_or("") {
                    "kernel_fw" => i18n.t(loc, "logs-layer-kernel"),
                    "live_socket" => i18n.t(loc, "logs-layer-socket"),
                    "ssh_shield" => i18n.t(loc, "logs-layer-ssh"),
                    other => other.to_owned(),
                };

                let (v_key, v_tone) = match e["verdict"].as_str().unwrap_or("") {
                    "blocked" => ("logs-verdict-blocked", Tone::Danger),
                    "allowed" => ("logs-verdict-allowed", Tone::Success),
                    "active" => ("logs-verdict-active", Tone::Primary),
                    "auth_fail" => ("logs-verdict-auth-fail", Tone::Warning),
                    "auth_ok" => ("logs-verdict-auth-ok", Tone::Success),
                    _ => ("logs-verdict-blocked", Tone::Neutral),
                };
                let verdict_badge = ui::badge_dot(&i18n.t(loc, v_key), v_tone);
                let detail = e["detail"].as_str().unwrap_or("-");

                let action_cell = if geo.code != "LO" && geo.code != "LAN" && src_ip != "-" {
                    format!(
                        r#"<form method="post" action="/ips/add">
  <input type="hidden" name="csrf_token" value="{csrf_esc}">
  <input type="hidden" name="expected_revision" value="{revision}">
  <input type="hidden" name="address" value="{ip_esc}">
  <input type="hidden" name="action" value="block">
  <input type="hidden" name="ttl_seconds" value="86400">
  <input type="hidden" name="reason" value="live_log_block">
  <button class="btn btn-sm btn-danger-outline" type="submit">{ban_ic}<span>{blk_lbl}</span></button>
</form>"#,
                        csrf_esc = escape_html(csrf),
                        ip_esc = escape_html(src_ip),
                        ban_ic = svg("ban"),
                        blk_lbl = escape_html(&i18n.t(loc, "logs-action-block")),
                    )
                } else {
                    String::from("—")
                };

                format!(
                    r#"<tr>
  <td title="{ts_tip}">{ts_t}</td>
  <td>{ip_flag}</td>
  <td>{target_html}</td>
  <td><span class="svc-tag">{layer_esc}</span></td>
  <td>{verdict_badge}</td>
  <td>{detail_t}</td>
  <td>{action_cell}</td>
</tr>"#,
                    ts_tip = escape_html(ts_full),
                    ts_t = tech(ts_short),
                    ip_flag = ip_with_flag(src_ip, loc),
                    layer_esc = escape_html(&layer_lbl),
                    detail_t = tech(detail),
                )
            })
            .collect::<Vec<_>>()
            .join("");

        let pg_link = |target_page: usize,
                       label_html: String,
                       extra_cls: &str,
                       aria: &str,
                       disabled: bool| {
            if disabled {
                format!(
                    r#"<span class="pg-btn disabled{extra_cls}" aria-disabled="true" aria-label="{aria_esc}">{label_html}</span>"#,
                    aria_esc = escape_html(aria),
                )
            } else {
                let page_qs =
                    build_logs_query(filter, sort_col, sort_dir, target_page, per_page, true);
                let stream_qs =
                    build_logs_query(filter, sort_col, sort_dir, target_page, per_page, false);
                format!(
                    r#"<a class="pg-btn{extra_cls}" href="/logs?{page_qs}" data-stream-href="/logs/stream?{stream_qs}" aria-label="{aria_esc}">{label_html}</a>"#,
                    page_qs = escape_html(&page_qs),
                    stream_qs = escape_html(&stream_qs),
                    aria_esc = escape_html(aria),
                )
            }
        };

        // Smart windowed page numbers: 1, ..., p-1, p, p+1, ..., total_pages
        let mut page_nums: Vec<Option<usize>> = Vec::new();
        for p in 1..=total_pages {
            let show = p == 1
                || p == total_pages
                || (p >= current_page.saturating_sub(1) && p <= current_page + 1);
            if show {
                page_nums.push(Some(p));
            } else if page_nums.last() != Some(&None) {
                page_nums.push(None);
            }
        }
        let numbered_btns = page_nums
            .into_iter()
            .map(|item| match item {
                Some(p) => {
                    let active = if p == current_page { " active" } else { "" };
                    let p_str = p.to_string();
                    pg_link(
                        p,
                        format!(r#"<span dir="ltr" class="mono">{p_str}</span>"#),
                        active,
                        &p_str,
                        false,
                    )
                }
                None => String::from(r#"<span class="pg-ellipsis">…</span>"#),
            })
            .collect::<Vec<_>>()
            .join("");

        let size_btns = [25usize, 50, 100]
            .iter()
            .map(|&sz| {
                let active = if sz == per_page { " active" } else { "" };
                let page_qs = build_logs_query(filter, sort_col, sort_dir, 1, sz, true);
                let stream_qs = build_logs_query(filter, sort_col, sort_dir, 1, sz, false);
                format!(
                    r#"<a class="pg-size-btn{active}" href="/logs?{page_qs}" data-stream-href="/logs/stream?{stream_qs}"><span dir="ltr" class="mono">{sz}</span></a>"#,
                    page_qs = escape_html(&page_qs),
                    stream_qs = escape_html(&stream_qs),
                )
            })
            .collect::<Vec<_>>()
            .join("");

        let start_disp = (start_idx + 1).to_string();
        let end_disp = end_idx.to_string();
        let total_disp = filtered_total.to_string();
        let page_disp = current_page.to_string();
        let pages_disp = total_pages.to_string();

        let summary_txt = escape_html(&i18n.t_args(
            loc,
            "logs-page-summary",
            &[
                ("start", &start_disp),
                ("end", &end_disp),
                ("total", &total_disp),
            ],
        ));
        let page_ind_txt = escape_html(&i18n.t_args(
            loc,
            "logs-page-indicator",
            &[("page", &page_disp), ("pages", &pages_disp)],
        ));

        let btn_first = pg_link(
            1,
            svg("chevrons-left").to_owned(),
            "",
            &i18n.t(loc, "logs-page-first"),
            current_page <= 1,
        );
        let btn_prev = pg_link(
            current_page.saturating_sub(1).max(1),
            svg("chevron-left").to_owned(),
            "",
            &i18n.t(loc, "logs-page-prev"),
            current_page <= 1,
        );
        let btn_next = pg_link(
            (current_page + 1).min(total_pages),
            svg("chevron-right").to_owned(),
            "",
            &i18n.t(loc, "logs-page-next"),
            current_page >= total_pages,
        );
        let btn_last = pg_link(
            total_pages,
            svg("chevrons-right").to_owned(),
            "",
            &i18n.t(loc, "logs-page-last"),
            current_page >= total_pages,
        );

        format!(
            r#"<div class="logs-table-scroll"><table class="logs-table">
  <thead><tr>{th_time}{th_source}{th_target}{th_layer}{th_verdict}{th_detail}<th>{c7}</th></tr></thead>
  <tbody>{rows}</tbody>
</table></div>
<footer class="logs-pagination">
  <div class="pg-meta">
    <span>{summary_txt}</span>
    <span class="m-badge"><span dir="ltr" class="bidi-isolate">{page_ind_txt}</span></span>
    <div class="pg-size-group"><span>{per_page_lbl}:</span>{size_btns}</div>
  </div>
  <nav class="pg-controls" aria-label="Pagination">
    {btn_first}{btn_prev}{numbered_btns}{btn_next}{btn_last}
  </nav>
</footer>"#,
            th_time = sort_header("time", "logs-col-time"),
            th_source = sort_header("source", "logs-col-source"),
            th_target = sort_header("target", "logs-col-target"),
            th_layer = sort_header("layer", "logs-col-layer"),
            th_verdict = sort_header("verdict", "logs-col-verdict"),
            th_detail = sort_header("detail", "logs-col-detail"),
            c7 = escape_html(&i18n.t(loc, "logs-col-action")),
            per_page_lbl = escape_html(&i18n.t(loc, "logs-per-page")),
        )
    };

    let countries = observed_countries.len();
    let updated_utc = Utc::now().format("%H:%M:%S UTC").to_string();
    LogsSnapshot {
        total: entries.len(),
        blocked: blocked_count,
        active: active_count,
        countries,
        filtered_total,
        page: current_page,
        total_pages,
        per_page,
        observed_countries,
        updated_utc,
        table_html,
    }
}

fn pct_encode_query(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Section 10: Live Traffic & Firewall Logs (`GET /logs`) in a strict single-frame viewport (`100dvh`)
/// with internal hover-reveal scrollbar, real-time SSE table updates, column sorting, pagination,
/// and crisp vector SVG country flags.
pub fn render_logs(
    i18n: &I18n,
    loc: Locale,
    csrf: &str,
    revision: u64,
    entries: &[Value],
    filter: &LogsFilter<'_>,
) -> String {
    let snap = build_logs_snapshot(i18n, loc, csrf, revision, entries, filter);
    let sort_col = normalize_logs_sort(filter.sort);
    let sort_dir = normalize_logs_dir(filter.dir);
    let per_page = normalize_per_page(filter.per_page);

    let live_flag = if filter.live { "1" } else { "0" };
    let tab_link = |id: &str, key: &str| {
        let active = if filter.tab == id { " active" } else { "" };
        format!(
            r#"<a class="tab{active}" href="/logs?tab={id}&sort={sort_col}&dir={sort_dir}&page=1&per_page={per_page}&live={live_flag}">{}</a>"#,
            escape_html(&i18n.t(loc, key))
        )
    };

    let cc_q = filter.country_query.trim().to_ascii_uppercase();
    let mut country_options = format!(
        r#"<option value="">{}</option>"#,
        escape_html(&i18n.t(loc, "logs-filter-any"))
    );
    for cc in &snap.observed_countries {
        let sel = if *cc == cc_q { " selected" } else { "" };
        country_options.push_str(&format!(
            r#"<option value="{cc}"{sel}>{cc} — {}</option>"#,
            escape_html(country_name(cc, loc)),
        ));
    }

    let proto_q = filter.proto_query.trim().to_ascii_uppercase();
    let proto_opt = |val: &str, label: &str| {
        let sel = if proto_q == val { " selected" } else { "" };
        format!(r#"<option value="{val}"{sel}>{label}</option>"#)
    };

    let stat_total = ui::stat_card(
        &i18n.t(loc, "logs-stat-total"),
        &format!(
            r#"<span id="logs-stat-total" dir="ltr" class="bidi-isolate mono">{}</span>"#,
            snap.total
        ),
        &i18n.t(loc, "logs-stat-total-hint"),
        "activity",
        Tone::Primary,
        true,
    );
    let stat_blocked = ui::stat_card(
        &i18n.t(loc, "logs-stat-blocked"),
        &format!(
            r#"<span id="logs-stat-blocked" dir="ltr" class="bidi-isolate mono">{}</span>"#,
            snap.blocked
        ),
        &i18n.t(loc, "logs-stat-blocked-hint"),
        "ban",
        if snap.blocked > 0 {
            Tone::Danger
        } else {
            Tone::Neutral
        },
        true,
    );
    let stat_active = ui::stat_card(
        &i18n.t(loc, "logs-stat-active"),
        &format!(
            r#"<span id="logs-stat-active" dir="ltr" class="bidi-isolate mono">{}</span>"#,
            snap.active
        ),
        &i18n.t(loc, "logs-stat-active-hint"),
        "network",
        Tone::Success,
        true,
    );
    let stat_countries = ui::stat_card(
        &i18n.t(loc, "logs-stat-countries"),
        &format!(
            r#"<span id="logs-stat-countries" dir="ltr" class="bidi-isolate mono">{}</span>"#,
            snap.countries
        ),
        &i18n.t(loc, "logs-stat-countries-hint"),
        "globe",
        Tone::Primary,
        true,
    );

    let stream_url = format!(
        "/logs/stream?{}",
        build_logs_query(filter, sort_col, sort_dir, snap.page, per_page, false)
    );

    let dot_cls = if filter.live {
        "m-dot m-dot-success live-pulse"
    } else {
        "m-dot m-dot-neutral"
    };
    let live_lbl_now = escape_html(&i18n.t(
        loc,
        if filter.live {
            "logs-live-on"
        } else {
            "logs-live-paused"
        },
    ));
    let toggle_href = format!(
        "/logs?tab={}&sort={sort_col}&dir={sort_dir}&page={}&per_page={per_page}&live={}",
        escape_html(filter.tab),
        snap.page,
        if filter.live { "0" } else { "1" }
    );
    let toggle_lbl = escape_html(&i18n.t(
        loc,
        if filter.live {
            "logs-pause-btn"
        } else {
            "logs-resume-btn"
        },
    ));
    let refresh_href = format!(
        "/logs?{}",
        escape_html(&build_logs_query(
            filter, sort_col, sort_dir, snap.page, per_page, true
        ))
    );

    format!(
        r#"<div id="live-logs-root" class="logs-root"
  data-stream-url="{stream_url_esc}"
  data-live="{live_flag}"
  data-lbl-live="{lbl_live}"
  data-lbl-paused="{lbl_paused}"
  data-lbl-reconnecting="{lbl_reconn}"
  data-btn-pause="{btn_pause}"
  data-btn-resume="{btn_resume}">
  <div class="logs-topbar">
    <div>
      <h1 class="bento-title">{title}</h1>
      <p class="bento-sub">{subtitle}</p>
    </div>
    <div class="row-wrap">
      <span class="m-badge m-badge-dot"><span id="logs-live-dot" class="{dot_cls}"></span><span id="logs-live-text">{live_lbl_now}</span></span>
      <span id="logs-updated-at" dir="ltr" class="m-badge bidi-isolate mono">{updated_esc}</span>
      <a id="logs-toggle-btn" class="btn btn-sm" href="{toggle_href}">{toggle_lbl}</a>
      <a id="logs-refresh-btn" class="btn btn-sm btn-primary" href="{refresh_href}">{ref_ic}<span>{ref_lbl}</span></a>
    </div>
  </div>

  <section class="logs-kpis">
    {stat_total}
    {stat_blocked}
    {stat_active}
    {stat_countries}
  </section>

  <section class="logs-card">
    <div class="logs-toolbar">
      <div class="logs-toolbar-row">
        <div class="tabs">
          {tb_all}{tb_blk}{tb_act}{tb_ssh}
        </div>
        <form method="get" action="/logs" class="logs-filter-inline">
          <input type="hidden" name="tab" value="{tab_esc}">
          <input type="hidden" name="sort" value="{sort_col}">
          <input type="hidden" name="dir" value="{sort_dir}">
          <input type="hidden" name="per_page" value="{per_page}">
          <input type="hidden" name="live" value="{live_flag}">
          <div class="field">
            <input class="input mono" dir="ltr" id="f_ip" name="ip" value="{ip_val}" placeholder="{f_ip_ph}" aria-label="{f_ip}">
          </div>
          <div class="field">
            <input class="input mono" dir="ltr" id="f_port" name="port" value="{port_val}" placeholder="{f_port_ph}" aria-label="{f_port}">
          </div>
          <div class="field">
            <select class="select" id="f_proto" name="proto" aria-label="{f_proto}">
              {p_any}{p_tcp}{p_udp}{p_icmp}
            </select>
          </div>
          <div class="field">
            <select class="select" id="f_country" name="country" aria-label="{f_country}">
              {country_options}
            </select>
          </div>
          <button class="btn btn-sm" type="submit">{flt_ic}<span>{f_apply}</span></button>
          <a class="btn btn-sm" href="/logs?tab={tab_esc}&sort={sort_col}&dir={sort_dir}&page=1&per_page={per_page}&live={live_flag}">{f_reset}</a>
        </form>
      </div>
    </div>
    <div id="logs-table-host" class="logs-table-host">{table_html}</div>
  </section>
</div>"#,
        stream_url_esc = escape_html(&stream_url),
        lbl_live = escape_html(&i18n.t(loc, "logs-live-on")),
        lbl_paused = escape_html(&i18n.t(loc, "logs-live-paused")),
        lbl_reconn = escape_html(&i18n.t(loc, "logs-live-reconnecting")),
        btn_pause = escape_html(&i18n.t(loc, "logs-pause-btn")),
        btn_resume = escape_html(&i18n.t(loc, "logs-resume-btn")),
        updated_esc = escape_html(&snap.updated_utc),
        title = escape_html(&i18n.t(loc, "logs-title")),
        subtitle = escape_html(&i18n.t(loc, "logs-subtitle")),
        ref_ic = svg("refresh-cw"),
        ref_lbl = escape_html(&i18n.t(loc, "logs-refresh-btn")),
        tb_all = tab_link("all", "logs-tab-all"),
        tb_blk = tab_link("blocked", "logs-tab-blocked"),
        tb_act = tab_link("active", "logs-tab-active"),
        tb_ssh = tab_link("ssh", "logs-tab-ssh"),
        tab_esc = escape_html(filter.tab),
        f_ip = escape_html(&i18n.t(loc, "logs-filter-ip")),
        f_ip_ph = escape_html(&i18n.t(loc, "logs-filter-ip-ph")),
        ip_val = escape_html(filter.ip_query),
        f_port = escape_html(&i18n.t(loc, "logs-filter-port")),
        f_port_ph = escape_html(&i18n.t(loc, "logs-filter-port-ph")),
        port_val = escape_html(filter.port_query),
        f_proto = escape_html(&i18n.t(loc, "logs-filter-proto")),
        p_any = proto_opt("", &escape_html(&i18n.t(loc, "logs-filter-any"))),
        p_tcp = proto_opt("TCP", "TCP"),
        p_udp = proto_opt("UDP", "UDP"),
        p_icmp = proto_opt("ICMP", "ICMP"),
        f_country = escape_html(&i18n.t(loc, "logs-filter-country")),
        flt_ic = svg("list-filter"),
        f_apply = escape_html(&i18n.t(loc, "logs-filter-apply")),
        f_reset = escape_html(&i18n.t(loc, "logs-filter-reset")),
        table_html = snap.table_html,
    )
}

fn format_ports_json(dst_ports: &Value) -> String {
    let Some(ranges) = dst_ports["ranges"].as_array() else {
        return "*".to_owned();
    };
    if ranges.is_empty() {
        return "*".to_owned();
    }
    ranges
        .iter()
        .filter_map(|r| {
            let s = r["start"].as_u64()?;
            let e = r["end"].as_u64()?;
            if s == e {
                Some(s.to_string())
            } else {
                Some(format!("{s}-{e}"))
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_src_json(src: &Value, any_label: &str) -> String {
    let Some(arr) = src.as_array() else {
        return escape_html(any_label);
    };
    if arr.is_empty() {
        return escape_html(any_label);
    }
    arr.iter()
        .filter_map(|n| {
            let a = n["addr"].as_str()?;
            let p = n["prefix"].as_u64()?;
            Some(tech(&format!("{a}/{p}")))
        })
        .collect::<Vec<_>>()
        .join(" ")
}
