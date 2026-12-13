//! Pure-Rust, zero-JS, CSP-safe (`style-src 'self'`) server-rendered SVG charts
//! for the FWGuard Security Overview dashboard.
//!
//! All colors inherit directly from `global.css` `oklch` design tokens via CSS
//! classes (zero inline `style=""` attributes).

use std::collections::{BTreeMap, BTreeSet};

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

    /// Count how many of the 5 posture checks currently pass.
    pub const fn passed_checks(&self) -> u8 {
        (self.non_default_ssh_port as u8)
            + (self.ssh_shield_enabled as u8)
            + (self.recovery_ready as u8)
            + (self.tls_enabled as u8)
            + (self.enforcing_or_active_fw as u8)
    }
}

/// 1) Radial Security Posture Score ring gauge (SVG, zero inline CSS).
pub fn render_posture_ring(score: u8) -> String {
    let clamped = score.min(100) as f64;
    let radius = 46.0_f64;
    let circumference = 2.0 * std::f64::consts::PI * radius;
    let filled = circumference * (clamped / 100.0);
    let tone_cls = if score >= 80 {
        "ring-arc-strong"
    } else if score >= 55 {
        "ring-arc-medium"
    } else {
        "ring-arc-low"
    };
    let cap_attr = if score > 0 {
        r#" stroke-linecap="round""#
    } else {
        ""
    };

    format!(
        r#"<div class="posture-gauge" dir="ltr">
  <svg class="posture-svg" viewBox="0 0 128 128" role="img" aria-label="{score}%">
    <circle class="ring-ticks" cx="64" cy="64" r="56" fill="none" stroke-width="2" stroke-dasharray="1.5 13.16"/>
    <circle class="ring-track" cx="64" cy="64" r="46" fill="none" stroke-width="9"/>
    <circle class="ring-arc {tone_cls}" cx="64" cy="64" r="46" fill="none" stroke-width="9"{cap_attr} stroke-dasharray="{filled:.2} {circumference:.2}" transform="rotate(-90 64 64)"/>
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

/// Compute a clean integer grid step across 4 equal Y intervals.
fn nice_y_step(peak: usize) -> usize {
    let target = peak.max(4);
    let mut pow10 = 1usize;
    loop {
        for mult in [1usize, 2, 5] {
            let step = mult.saturating_mul(pow10);
            if step.saturating_mul(4) >= target {
                return step;
            }
        }
        pow10 = pow10.saturating_mul(10);
    }
}

/// Rendered 24-hour dual-series attack & kernel-drop chart plus aggregate counters.
#[derive(Debug, Clone)]
pub struct AttackTelemetryChart {
    pub svg: String,
    pub total: usize,
    pub peak: usize,
    pub ssh_total: usize,
    pub fw_total: usize,
}

/// Chart 2: 24-hour dual-series stacked telemetry bar chart (pure SVG).
///
/// Separates hostile SSH intrusion events (`ssh_buckets`) from kernel firewall
/// drops (`fw_buckets`), adding nice integer grid intervals, peak callout, and
/// a 24h hourly average reference line.
pub fn render_attack_telemetry(
    events: &[Value],
    traffic_entries: &[Value],
    now: DateTime<Utc>,
) -> AttackTelemetryChart {
    let mut ssh_buckets = [0usize; 24];
    let mut fw_buckets = [0usize; 24];
    let cutoff = now - Duration::hours(24);
    let mut ssh_total = 0usize;
    let mut fw_total = 0usize;

    let bucket_index = |ts_str: &str| -> Option<usize> {
        let dt = DateTime::parse_from_rfc3339(ts_str).ok()?;
        let dt_utc = dt.with_timezone(&Utc);
        if dt_utc < cutoff || dt_utc > now + Duration::minutes(5) {
            return None;
        }
        let hours_ago = (now - dt_utc).num_hours().clamp(0, 23) as usize;
        Some(23 - hours_ago)
    };

    for ev in events {
        if !is_hostile_event(ev) {
            continue;
        }
        if let Some(idx) = ev["occurred_at_utc"].as_str().and_then(bucket_index) {
            ssh_buckets[idx] += 1;
            ssh_total += 1;
        }
    }
    for tr in traffic_entries {
        if tr["source_layer"].as_str() == Some("kernel_fw")
            && tr["verdict"].as_str() == Some("blocked")
        {
            if let Some(idx) = tr["at_utc"].as_str().and_then(bucket_index) {
                fw_buckets[idx] += 1;
                fw_total += 1;
            }
        }
    }

    let total = ssh_total + fw_total;
    let mut totals = [0usize; 24];
    let mut peak = 0usize;
    let mut peak_idx = 23usize;
    for (i, slot) in totals.iter_mut().enumerate() {
        *slot = ssh_buckets[i] + fw_buckets[i];
        if *slot >= peak && *slot > 0 {
            peak = *slot;
            peak_idx = i;
        }
    }

    let step_val = nice_y_step(peak);
    let scale_max = (step_val * 4) as f64;

    // Wide SVG coordinate space: 760 x 198
    let chart_top = 18.0_f64;
    let chart_bottom = 166.0_f64;
    let chart_h = chart_bottom - chart_top;
    let left_pad = 40.0_f64;
    let right_pad = 16.0_f64;
    let plot_w = 760.0 - left_pad - right_pad;
    let col_step = plot_w / 24.0;
    let bar_w = 17.0_f64;
    let bar_offset = (col_step - bar_w) / 2.0;

    let mut grid = String::new();
    for k in 0..=4 {
        let val = k * step_val;
        let y = chart_bottom - (k as f64 / 4.0) * chart_h;
        let cls = if k == 0 { "chart-axis" } else { "chart-grid" };
        grid.push_str(&format!(
            r#"<line class="{cls}" x1="{left_pad:.1}" y1="{y:.1}" x2="744" y2="{y:.1}"/>
<text class="chart-label" x="34" y="{:.1}" text-anchor="end">{val}</text>"#,
            y + 3.5
        ));
    }

    let mut vguides = String::new();
    for hour_idx in [6usize, 12, 18] {
        let gx = left_pad + (hour_idx as f64) * col_step;
        vguides.push_str(&format!(
            r#"<line class="chart-vguide" x1="{gx:.1}" y1="{chart_top:.1}" x2="{gx:.1}" y2="{chart_bottom:.1}"/>"#
        ));
    }

    let mut bars = String::new();
    let mut trend_points = Vec::with_capacity(24);
    for i in 0..24 {
        let ssh = ssh_buckets[i];
        let fw = fw_buckets[i];
        let tot = totals[i];
        let col_x = left_pad + (i as f64) * col_step;
        let bx = col_x + bar_offset;
        let cx = col_x + col_step / 2.0;
        let hours_ago = 23 - i;
        let hour_lbl = if hours_ago == 0 {
            "Last hour".to_owned()
        } else {
            format!("-{hours_ago}h")
        };

        if tot == 0 {
            let idle_y = chart_bottom - 2.5;
            bars.push_str(&format!(
                r#"<rect class="chart-bar-idle" x="{bx:.1}" y="{idle_y:.1}" width="{bar_w:.1}" height="2.5" rx="1.2"><title>{hour_lbl}: 0</title></rect>"#
            ));
            trend_points.push(format!("{cx:.1},{chart_bottom:.1}"));
            continue;
        }

        if peak > 0 && i == peak_idx {
            bars.push_str(&format!(
                r#"<rect class="chart-peak-band" x="{col_x:.1}" y="{chart_top:.1}" width="{col_step:.1}" height="{chart_h:.1}" rx="3"/>"#
            ));
        }

        let total_h = ((tot as f64) / scale_max * chart_h).max(6.0);
        let (fw_h, ssh_h) = if fw > 0 && ssh > 0 {
            let bottom = (total_h * (fw as f64) / (tot as f64)).clamp(3.0, total_h - 3.0);
            (bottom, total_h - bottom)
        } else if fw > 0 {
            (total_h, 0.0)
        } else {
            (0.0, total_h)
        };

        let top_y = chart_bottom - total_h;
        trend_points.push(format!("{cx:.1},{top_y:.1}"));

        bars.push_str(&format!(
            r#"<g><title>{hour_lbl}: {tot} (SSH: {ssh}, Kernel FW: {fw})</title>"#
        ));
        if fw_h > 0.0 {
            let fw_y = chart_bottom - fw_h;
            bars.push_str(&format!(
                r#"<rect class="chart-bar-fw" x="{bx:.1}" y="{fw_y:.1}" width="{bar_w:.1}" height="{fw_h:.1}" rx="2"/>"#
            ));
        }
        if ssh_h > 0.0 {
            bars.push_str(&format!(
                r#"<rect class="chart-bar-ssh" x="{bx:.1}" y="{top_y:.1}" width="{bar_w:.1}" height="{ssh_h:.1}" rx="2"/>"#
            ));
        }
        if peak > 0 && i == peak_idx {
            let dot_y = (top_y - 4.0).max(10.0);
            let txt_y = (dot_y - 5.0).max(9.0);
            bars.push_str(&format!(
                r#"<circle class="chart-peak-dot" cx="{cx:.1}" cy="{dot_y:.1}" r="2.6"/><text class="chart-peak-text" x="{cx:.1}" y="{txt_y:.1}" text-anchor="middle">{tot}</text>"#
            ));
        }
        bars.push_str("</g>");
    }

    let trend_line = if peak >= 2 {
        format!(
            r#"<polyline class="chart-trend-line" fill="none" points="{}"/>"#,
            trend_points.join(" ")
        )
    } else {
        String::new()
    };

    let avg_overlay = if total >= 2 {
        let avg = (total as f64) / 24.0;
        let avg_y = chart_bottom - (avg / scale_max * chart_h).clamp(2.0, chart_h - 2.0);
        let lbl_y = (avg_y - 4.0).max(12.0);
        format!(
            r#"<line class="chart-avg-line" x1="{left_pad:.1}" y1="{avg_y:.1}" x2="744" y2="{avg_y:.1}"/>
<text class="chart-avg-label" x="742" y="{lbl_y:.1}" text-anchor="end">avg {avg:.1}</text>"#
        )
    } else {
        String::new()
    };

    let mut x_labels = String::new();
    for &(idx, text) in &[
        (0usize, "-24h"),
        (3, "-21h"),
        (6, "-18h"),
        (9, "-15h"),
        (12, "-12h"),
        (15, "-9h"),
        (18, "-6h"),
        (21, "-3h"),
        (23, "Now"),
    ] {
        let cx = left_pad + (idx as f64) * col_step + col_step / 2.0;
        let anchor = if idx == 0 {
            "start"
        } else if idx == 23 {
            "end"
        } else {
            "middle"
        };
        let x_pos = if idx == 0 {
            left_pad
        } else if idx == 23 {
            744.0
        } else {
            cx
        };
        x_labels.push_str(&format!(
            r#"<text class="chart-label" x="{x_pos:.1}" y="186" text-anchor="{anchor}">{text}</text>"#
        ));
    }

    let svg = format!(
        r#"<div class="chart-wrap" dir="ltr">
  <svg class="chart-svg" viewBox="0 0 760 198" role="img" aria-label="24-hour SSH and kernel firewall telemetry">
    {vguides}
    {grid}
    {bars}
    {trend_line}
    {avg_overlay}
    {x_labels}
  </svg>
</div>"#
    );

    AttackTelemetryChart {
        svg,
        total,
        peak,
        ssh_total,
        fw_total,
    }
}

/// Backward-compatible wrapper returning `(svg_html, total_24h, peak_hour)`.
pub fn render_attack_activity_chart(
    events: &[Value],
    traffic_entries: &[Value],
    now: DateTime<Utc>,
) -> (String, usize, usize) {
    let out = render_attack_telemetry(events, traffic_entries, now);
    (out.svg, out.total, out.peak)
}

/// 3) Top Attacking Source IPs horizontal bar chart (flags, status pill, % share).
pub fn render_top_attackers_chart(
    events: &[Value],
    traffic_entries: &[Value],
    active_bans: &[Value],
    loc: Locale,
    empty_label: &str,
    banned_label: &str,
    watch_label: &str,
) -> String {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut banned_ips: BTreeSet<String> = BTreeSet::new();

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
            banned_ips.insert(ip.to_owned());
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

    let total_hits: usize = counts.values().sum::<usize>().max(1);
    let mut ranked: Vec<(String, usize)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked.truncate(5);
    let max_val = ranked.first().map(|(_, c)| *c).unwrap_or(1).max(1) as f64;

    let rows = ranked
        .iter()
        .enumerate()
        .map(|(idx, (ip, count))| {
            let pct_bar = ((*count as f64) / max_val * 100.0).clamp(6.0, 100.0);
            let share_pct = ((*count as f64) / (total_hits as f64) * 100.0).round() as usize;
            let is_banned = banned_ips.contains(ip);
            let status_pill = if is_banned {
                ui::badge_outline(banned_label, ui::Tone::Danger)
            } else {
                ui::badge_outline(watch_label, ui::Tone::Neutral)
            };
            let fill_cls = if is_banned {
                "hbar-fill-danger"
            } else {
                "hbar-fill-watch"
            };
            let rank = idx + 1;
            format!(
                r#"<div class="hbar-row">
  <div class="hbar-meta">
    <div class="hbar-ip">
      <span class="hbar-rank mono">#{rank}</span>
      {ip_html}
    </div>
    <div class="hbar-stats">
      {status_pill}
      <span class="hbar-share mono">{share_pct}%</span>
      <span class="badge mono">{count}</span>
    </div>
  </div>
  <svg class="hbar-svg" viewBox="0 0 240 7" preserveAspectRatio="none" aria-hidden="true">
    <rect class="hbar-track" x="0" y="0" width="240" height="7" rx="3.5"/>
    <rect class="{fill_cls}" x="0" y="0" width="{w:.1}" height="7" rx="3.5"/>
  </svg>
</div>"#,
                ip_html = ip_with_flag(ip, loc),
                w = 2.4 * pct_bar,
            )
        })
        .collect::<Vec<_>>()
        .join("");

    format!(r#"<div class="hbar-list">{rows}</div>"#)
}

/// 4) Firewall Surface & Protection Breakdown chart (Donut ring + segmented bar + % shares).
pub fn render_surface_breakdown_chart(
    listeners: usize,
    rules: usize,
    bans: usize,
    ip_entries: usize,
    labels: [&str; 4],
    total_label: &str,
) -> String {
    let items = [
        (
            labels[0],
            listeners,
            "seg-surface-listeners",
            "dot-surface-listeners",
            "donut-surface-listeners",
        ),
        (
            labels[1],
            rules,
            "seg-primary",
            "dot-primary",
            "donut-primary",
        ),
        (labels[2], bans, "seg-danger", "dot-danger", "donut-danger"),
        (
            labels[3],
            ip_entries,
            "seg-surface-entries",
            "dot-surface-entries",
            "donut-surface-entries",
        ),
    ];
    let sum = listeners + rules + bans + ip_entries;
    let total_f = sum.max(1) as f64;
    let total_w = 320.0_f64;

    // Donut SVG geometry (viewBox 116 x 116, r = 42 -> C = 263.89)
    let radius = 42.0_f64;
    let circumference = 2.0 * std::f64::consts::PI * radius;
    let mut offset = 0.0_f64;
    let mut donut_arcs = String::new();
    for (lbl, val, _, _, donut_cls) in &items {
        if *val == 0 {
            continue;
        }
        let arc = ((*val as f64) / total_f) * circumference;
        donut_arcs.push_str(&format!(
            r#"<circle class="{donut_cls}" cx="58" cy="58" r="42" fill="none" stroke-width="14" stroke-dasharray="{arc:.2} {circumference:.2}" stroke-dashoffset="{neg:.2}" transform="rotate(-90 58 58)"><title>{lbl_esc}: {val}</title></circle>"#,
            neg = -offset,
            lbl_esc = escape_html(lbl),
        ));
        offset += arc;
    }

    let mut x_cursor = 0.0_f64;
    let mut segs = String::new();
    for (_, val, cls, _, _) in &items {
        if *val == 0 {
            continue;
        }
        let w = ((*val as f64) / total_f * total_w)
            .max(6.0)
            .min(total_w - x_cursor);
        segs.push_str(&format!(
            r#"<rect class="{cls}" x="{x_cursor:.1}" y="0" width="{w:.1}" height="10"/>"#
        ));
        x_cursor += w;
    }
    if segs.is_empty() {
        segs.push_str(r#"<rect class="hbar-track" x="0" y="0" width="320" height="10"/>"#);
    }

    let legend = items
        .iter()
        .map(|(label, val, _, dot_cls, _)| {
            let pct = if sum == 0 {
                0
            } else {
                ((*val as f64) / (sum as f64) * 100.0).round() as usize
            };
            format!(
                r#"<div class="surface-item">
  <div class="surface-key"><span class="legend-dot {dot_cls}"></span><span>{lbl}</span></div>
  <div class="surface-nums">
    <span class="surface-pct mono">{pct}%</span>
    <span class="surface-val mono">{val}</span>
  </div>
</div>"#,
                lbl = escape_html(label),
            )
        })
        .collect::<Vec<_>>()
        .join("");

    let total_lbl_esc = escape_html(total_label);

    format!(
        r#"<div class="surface-wrap">
  <div class="surface-layout">
    <div class="donut-gauge" dir="ltr">
      <svg class="donut-svg" viewBox="0 0 116 116" role="img" aria-label="{total_lbl_esc}: {sum}">
        <circle class="ring-track" cx="58" cy="58" r="42" fill="none" stroke-width="14"/>
        {donut_arcs}
      </svg>
      <div class="donut-center">
        <span class="donut-total mono">{sum}</span>
        <span class="donut-sub">{total_lbl_esc}</span>
      </div>
    </div>
    <div class="surface-grid">{legend}</div>
  </div>
  <svg class="seg-bar-svg" viewBox="0 0 320 10" preserveAspectRatio="none" aria-hidden="true">
    <clipPath id="fwg-seg-clip"><rect x="0" y="0" width="320" height="10" rx="5"/></clipPath>
    <g clip-path="url(#fwg-seg-clip)">
      <rect class="hbar-track" x="0" y="0" width="320" height="10"/>
      {segs}
    </g>
  </svg>
</div>"#
    )
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use serde_json::json;

    use super::*;

    #[test]
    fn nice_y_step_returns_human_intervals() {
        assert_eq!(nice_y_step(0), 1);
        assert_eq!(nice_y_step(4), 1);
        assert_eq!(nice_y_step(7), 2);
        assert_eq!(nice_y_step(18), 5);
        assert_eq!(nice_y_step(35), 10);
        assert_eq!(nice_y_step(75), 20);
        assert_eq!(nice_y_step(160), 50);
    }

    #[test]
    fn attack_telemetry_separates_ssh_and_kernel_fw_series() {
        let now = Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap();
        let events = vec![
            json!({"occurred_at_utc": "2026-06-01T11:30:00Z", "outcome": "failed_auth", "decision": "counted"}),
            json!({"occurred_at_utc": "2026-06-01T11:35:00Z", "outcome": "accepted_auth", "decision": "informational"}),
        ];
        let traffic = vec![
            json!({"source_layer": "kernel_fw", "verdict": "blocked", "at_utc": "2026-06-01T11:40:00Z"}),
            json!({"source_layer": "kernel_fw", "verdict": "blocked", "at_utc": "2026-06-01T11:45:00Z"}),
        ];
        let out = render_attack_telemetry(&events, &traffic, now);
        assert_eq!(out.ssh_total, 1);
        assert_eq!(out.fw_total, 2);
        assert_eq!(out.total, 3);
        assert_eq!(out.peak, 3);
        assert!(out.svg.contains("chart-bar-ssh"));
        assert!(out.svg.contains("chart-bar-fw"));
        assert!(out.svg.contains("chart-avg-line"));
        assert!(!out.svg.contains("style=\""));
    }

    #[test]
    fn surface_donut_renders_zero_and_nonzero_without_inline_style() {
        let empty = render_surface_breakdown_chart(
            0,
            0,
            0,
            0,
            ["Listeners", "Rules", "Bans", "Entries"],
            "Total",
        );
        assert!(empty.contains("donut-svg"));
        assert!(empty.contains("seg-bar-svg"));
        assert!(!empty.contains("style=\""));

        let populated = render_surface_breakdown_chart(
            3,
            5,
            2,
            10,
            ["Listeners", "Rules", "Bans", "Entries"],
            "Total",
        );
        assert!(populated.contains("donut-surface-listeners"));
        assert!(populated.contains("50%"));
        assert!(!populated.contains("NaN"));
    }

    #[test]
    fn top_attackers_marks_banned_vs_watched_ips() {
        let events = vec![
            json!({"source_ip": "203.0.113.10", "outcome": "failed_auth", "decision": "counted"}),
            json!({"source_ip": "198.51.100.7", "outcome": "failed_auth", "decision": "counted"}),
        ];
        let bans = vec![json!({"source_ip": "203.0.113.10", "failure_count": 6})];
        let html = render_top_attackers_chart(
            &events,
            &[],
            &bans,
            Locale::En,
            "No attackers",
            "Banned",
            "Watched",
        );
        assert!(html.contains("203.0.113.10"));
        assert!(html.contains("Banned"));
        assert!(html.contains("Watched"));
        assert!(html.contains("hbar-fill-danger"));
        assert!(html.contains("hbar-fill-watch"));
        assert!(!html.contains("style=\""));
    }
}
