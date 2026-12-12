//! Pure-Rust, zero-JS, CSP-safe (`style-src 'self'`) server-rendered SVG charts
//! for the FWGuard Security Overview dashboard.
//!
//! All colors inherit directly from the verbatim `global.css` `oklch` design tokens
//! via CSS classes (zero inline `style=""` attributes).

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use serde_json::Value;

use crate::flags::ip_with_flag;
use crate::i18n::Locale;
use crate::templates::escape_html;
use crate::ui;

/// Compute a 0..=100 host security posture score + individual check states.
#[derive(Debug, Clone)]
pub struct PostureSummary {
    pub score: u8,
    pub non_default_ssh_port: bool,
    pub ssh_shield_enabled: bool,
    pub recovery_ready: bool,
    pub tls_enabled: bool,
    pub enforcing_or_active_fw: bool,
}

impl PostureSummary {
    pub fn evaluate(status: &Value, tls_enabled: bool) -> Self {
        let ssh_ports: Vec<u64> = status["host"]["ssh"]["config"]["ports"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_u64).collect())
            .unwrap_or_default();
        let non_default_ssh_port = !ssh_ports.is_empty() && !ssh_ports.contains(&22);
        let ssh_shield_enabled = status["detector_profile"].is_string();
        let recovery_ready = status["recovery"]["state"].as_str() != Some("rollback_failed");
        let mode = status["mode"].as_str().unwrap_or("observe");
        let has_external_fw = status["host"]["firewall"]["owners"]
            .as_array()
            .map(|arr| arr.iter().any(|o| o["active"].as_bool() == Some(true)))
            .unwrap_or(false);
        let enforcing_or_active_fw = mode == "enforcing" || has_external_fw;

        let mut score = 0u8;
        if non_default_ssh_port {
            score += 20;
        }
        if ssh_shield_enabled {
            score += 20;
        }
        if recovery_ready {
            score += 20;
        }
        if tls_enabled {
            score += 20;
        }
        if mode == "enforcing" {
            score += 20;
        } else if has_external_fw {
            score += 12;
        }

        Self {
            score,
            non_default_ssh_port,
            ssh_shield_enabled,
            recovery_ready,
            tls_enabled,
            enforcing_or_active_fw,
        }
    }
}

/// 1) Radial Security Posture Score ring gauge (SVG, zero inline CSS).
pub fn render_posture_ring(score: u8) -> String {
    let clamped = score.min(100) as f64;
    let radius = 44.0_f64;
    let circumference = 2.0 * std::f64::consts::PI * radius;
    let filled = circumference * (clamped / 100.0);
    let tone_cls = if score >= 80 {
        "ring-arc-strong"
    } else if score >= 55 {
        "ring-arc-medium"
    } else {
        "ring-arc-low"
    };

    format!(
        r#"<div class="posture-gauge" dir="ltr">
  <svg class="posture-svg" viewBox="0 0 112 112" role="img" aria-label="{score}%">
    <circle class="ring-track" cx="56" cy="56" r="44" fill="none" stroke-width="9"/>
    <circle class="ring-arc {tone_cls}" cx="56" cy="56" r="44" fill="none" stroke-width="9" stroke-linecap="round" stroke-dasharray="{filled:.2} {circumference:.2}" transform="rotate(-90 56 56)"/>
  </svg>
  <div class="posture-center">
    <span class="posture-score mono">{score}%</span>
  </div>
</div>"#
    )
}

fn is_hostile_event(ev: &Value) -> bool {
    let outcome = ev["outcome"].as_str().unwrap_or("");
    let decision = ev["decision"].as_str().unwrap_or("");
    if outcome == "accepted_auth" || decision == "informational" {
        return false;
    }
    true
}

/// Chart 2: 24-hour hourly attack telemetry bar chart (pure SVG).
///
/// Counts hostile SSH intrusion events and blocked kernel firewall traffic
/// (never counting successful admin logins).
/// Returns `(svg_html, total_24h_events, peak_hour_count)`.
pub fn render_attack_activity_chart(
    events: &[Value],
    traffic_entries: &[Value],
    now: DateTime<Utc>,
) -> (String, usize, usize) {
    let mut buckets = [0usize; 24];
    let cutoff = now - Duration::hours(24);
    let mut total = 0usize;

    let mut tally = |ts_str: &str| {
        let Ok(dt) = DateTime::parse_from_rfc3339(ts_str) else {
            return;
        };
        let dt_utc = dt.with_timezone(&Utc);
        if dt_utc < cutoff || dt_utc > now + Duration::minutes(5) {
            return;
        }
        let hours_ago = (now - dt_utc).num_hours().clamp(0, 23) as usize;
        let idx = 23 - hours_ago;
        buckets[idx] += 1;
        total += 1;
    };

    for ev in events {
        if !is_hostile_event(ev) {
            continue;
        }
        if let Some(ts_str) = ev["occurred_at_utc"].as_str() {
            tally(ts_str);
        }
    }
    for tr in traffic_entries {
        if tr["source_layer"].as_str() == Some("kernel_fw")
            && tr["verdict"].as_str() == Some("blocked")
        {
            if let Some(ts_str) = tr["at_utc"].as_str() {
                tally(ts_str);
            }
        }
    }

    let peak = buckets.iter().copied().max().unwrap_or(0);
    let scale_max = peak.max(4) as f64;

    // SVG coordinate space: 520 x 154
    let chart_top = 14.0_f64;
    let chart_bottom = 124.0_f64;
    let chart_h = chart_bottom - chart_top;
    let left_pad = 32.0_f64;
    let right_pad = 12.0_f64;
    let plot_w = 520.0 - left_pad - right_pad;
    let step = plot_w / 24.0;
    let bar_w = (step - 5.0).max(6.0);

    let mut bars = String::new();
    for (i, &count) in buckets.iter().enumerate() {
        let x = left_pad + (i as f64) * step + 2.5;
        let ratio = (count as f64) / scale_max;
        let h = if count == 0 {
            3.0
        } else {
            (ratio * chart_h).max(7.0)
        };
        let y = chart_bottom - h;
        let cls = if count == 0 {
            "chart-bar-idle"
        } else if count == peak && peak >= 5 {
            "chart-bar-peak"
        } else {
            "chart-bar-active"
        };
        let hours_ago = 23 - i;
        let label = if hours_ago == 0 {
            "Last hour".to_owned()
        } else {
            format!("-{hours_ago}h")
        };
        bars.push_str(&format!(
            r#"<rect class="{cls}" x="{x:.1}" y="{y:.1}" width="{bar_w:.1}" height="{h:.1}" rx="3"><title>{label}: {count}</title></rect>"#
        ));
    }

    let mid_label = ((scale_max / 2.0).ceil() as usize).to_string();
    let max_label = (scale_max as usize).to_string();

    let svg = format!(
        r#"<div class="chart-wrap" dir="ltr">
  <svg class="chart-svg" viewBox="0 0 520 154" role="img" aria-label="24-hour SSH attack telemetry">
    <line class="chart-grid" x1="32" y1="14" x2="508" y2="14"/>
    <line class="chart-grid" x1="32" y1="69" x2="508" y2="69"/>
    <line class="chart-axis" x1="32" y1="124" x2="508" y2="124"/>
    <text class="chart-label" x="26" y="18" text-anchor="end">{max_label}</text>
    <text class="chart-label" x="26" y="73" text-anchor="end">{mid_label}</text>
    <text class="chart-label" x="26" y="128" text-anchor="end">0</text>
    {bars}
    <text class="chart-label" x="34" y="144" text-anchor="start">-24h</text>
    <text class="chart-label" x="153" y="144" text-anchor="middle">-18h</text>
    <text class="chart-label" x="272" y="144" text-anchor="middle">-12h</text>
    <text class="chart-label" x="391" y="144" text-anchor="middle">-6h</text>
    <text class="chart-label" x="506" y="144" text-anchor="end">Now</text>
  </svg>
</div>"#
    );

    (svg, total, peak)
}

/// 3) Top Attacking Source IPs horizontal bar chart (pure SVG bars + SVG country flags).
pub fn render_top_attackers_chart(
    events: &[Value],
    traffic_entries: &[Value],
    active_bans: &[Value],
    loc: Locale,
    empty_label: &str,
) -> String {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for ev in events {
        if !is_hostile_event(ev) {
            continue;
        }
        if let Some(ip) = ev["source_ip"].as_str() {
            *counts.entry(ip.to_owned()).or_insert(0) += 1;
        }
    }
    for tr in traffic_entries {
        if tr["source_layer"].as_str() == Some("kernel_fw")
            && tr["verdict"].as_str() == Some("blocked")
        {
            if let Some(ip) = tr["source_ip"].as_str() {
                *counts.entry(ip.to_owned()).or_insert(0) += 1;
            }
        }
    }
    for ban in active_bans {
        if let Some(ip) = ban["source_ip"].as_str() {
            let fails = ban["failure_count"].as_u64().unwrap_or(1) as usize;
            let entry = counts.entry(ip.to_owned()).or_insert(0);
            if *entry < fails {
                *entry = fails;
            }
        }
    }

    if counts.is_empty() {
        return ui::empty_state("shield-check", empty_label);
    }

    let mut ranked: Vec<(String, usize)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked.truncate(6);
    let max_val = ranked.first().map(|(_, c)| *c).unwrap_or(1).max(1) as f64;

    let rows = ranked
        .iter()
        .map(|(ip, count)| {
            let pct = ((*count as f64) / max_val * 100.0).clamp(6.0, 100.0);
            format!(
                r#"<div class="hbar-row">
  <div class="hbar-meta">
    {ip_html}
    <span class="badge badge-danger mono">{count}</span>
  </div>
  <svg class="hbar-svg" viewBox="0 0 240 8" preserveAspectRatio="none" aria-hidden="true">
    <rect class="hbar-track" x="0" y="0" width="240" height="8" rx="4"/>
    <rect class="hbar-fill-danger" x="0" y="0" width="{w:.1}" height="8" rx="4"/>
  </svg>
</div>"#,
                ip_html = ip_with_flag(ip, loc),
                w = 2.4 * pct,
            )
        })
        .collect::<Vec<_>>()
        .join("");

    format!(r#"<div class="hbar-list">{rows}</div>"#)
}

/// 4) Firewall Surface & Protection Breakdown chart (segmented SVG bar + legend metrics).
pub fn render_surface_breakdown_chart(
    listeners: usize,
    rules: usize,
    bans: usize,
    ip_entries: usize,
    labels: [&str; 4],
) -> String {
    let items = [
        (labels[0], listeners, "seg-chart-1", "dot-chart-1"),
        (labels[1], rules, "seg-primary", "dot-primary"),
        (labels[2], bans, "seg-danger", "dot-danger"),
        (labels[3], ip_entries, "seg-chart-3", "dot-chart-3"),
    ];
    let total = (listeners + rules + bans + ip_entries).max(1) as f64;
    let total_w = 320.0_f64;

    let mut x_cursor = 0.0_f64;
    let mut segs = String::new();
    for (_, val, cls, _) in &items {
        if *val == 0 {
            continue;
        }
        let w = ((*val as f64) / total * total_w)
            .max(6.0)
            .min(total_w - x_cursor);
        segs.push_str(&format!(
            r#"<rect class="{cls}" x="{x_cursor:.1}" y="0" width="{w:.1}" height="12"/>"#
        ));
        x_cursor += w;
    }
    if segs.is_empty() {
        segs.push_str(r#"<rect class="hbar-track" x="0" y="0" width="320" height="12"/>"#);
    }

    let legend = items
        .iter()
        .map(|(label, val, _, dot_cls)| {
            format!(
                r#"<div class="surface-item">
  <div class="surface-key"><span class="legend-dot {dot_cls}"></span><span>{lbl}</span></div>
  <span class="surface-val mono">{val}</span>
</div>"#,
                lbl = escape_html(label),
            )
        })
        .collect::<Vec<_>>()
        .join("");

    format!(
        r#"<div class="stack-md">
  <svg class="seg-bar-svg" viewBox="0 0 320 12" preserveAspectRatio="none" aria-hidden="true">
    <clipPath id="fwg-seg-clip"><rect x="0" y="0" width="320" height="12" rx="6"/></clipPath>
    <g clip-path="url(#fwg-seg-clip)">
      <rect class="hbar-track" x="0" y="0" width="320" height="12"/>
      {segs}
    </g>
  </svg>
  <div class="surface-grid">{legend}</div>
</div>"#
    )
}
