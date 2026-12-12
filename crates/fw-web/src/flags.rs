//! Crisp, zero-emoji inline vector SVG country flags (20×14, rounded `rx="2"`).
//!
//! Renders razor-sharp country flags on every OS/browser (Windows, Linux, macOS,
//! Android, iOS) without external CDNs and with zero Unicode flag emojis.

use crate::geoip::{country_name, lookup_country};
use crate::i18n::Locale;
use crate::templates::{escape_html, tech};

/// Render an inline 20×14 SVG country flag for an ISO-3166-1 alpha-2 code (or `LAN`/`LO`/`ZZ`).
pub fn flag_svg(code: &str) -> &'static str {
    match code {
        "US" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#b22234"/><path d="M0 2h20M0 4h20M0 6h20M0 8h20M0 10h20M0 12h20" stroke="#fff" stroke-width="1"/><rect width="9" height="7.5" rx="1" fill="#3c3b6e"/><circle cx="2.5" cy="2.2" r="0.6" fill="#fff"/><circle cx="4.8" cy="2.2" r="0.6" fill="#fff"/><circle cx="7" cy="2.2" r="0.6" fill="#fff"/><circle cx="3.6" cy="4" r="0.6" fill="#fff"/><circle cx="6" cy="4" r="0.6" fill="#fff"/><circle cx="2.5" cy="5.7" r="0.6" fill="#fff"/><circle cx="4.8" cy="5.7" r="0.6" fill="#fff"/><circle cx="7" cy="5.7" r="0.6" fill="#fff"/></svg>"##
        }
        "DE" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ffce00"/><rect width="20" height="9.33" fill="#dd0000"/><rect width="20" height="4.67" fill="#111111"/></svg>"##
        }
        "NL" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#21468b"/><rect width="20" height="9.33" fill="#ffffff"/><rect width="20" height="4.67" fill="#ae1c28"/></svg>"##
        }
        "RU" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#d52b1e"/><rect width="20" height="9.33" fill="#0039a6"/><rect width="20" height="4.67" fill="#ffffff"/></svg>"##
        }
        "IR" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#da0000"/><rect width="20" height="9.33" fill="#ffffff"/><rect width="20" height="4.67" fill="#239f40"/><circle cx="10" cy="7" r="1.4" fill="none" stroke="#da0000" stroke-width="0.9"/></svg>"##
        }
        "CN" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#de2910"/><circle cx="4.5" cy="4.2" r="1.6" fill="#ffde00"/><circle cx="7.4" cy="2.2" r="0.55" fill="#ffde00"/><circle cx="8.3" cy="3.8" r="0.55" fill="#ffde00"/><circle cx="8.1" cy="5.6" r="0.55" fill="#ffde00"/><circle cx="7.1" cy="6.8" r="0.55" fill="#ffde00"/></svg>"##
        }
        "GB" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#012169"/><path d="M0 0l20 14M20 0L0 14" stroke="#fff" stroke-width="2.4"/><path d="M0 0l20 14M20 0L0 14" stroke="#c8102e" stroke-width="1.1"/><path d="M10 0v14M0 7h20" stroke="#fff" stroke-width="3.4"/><path d="M10 0v14M0 7h20" stroke="#c8102e" stroke-width="2"/></svg>"##
        }
        "FR" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ed2939"/><rect width="13.33" height="14" fill="#ffffff"/><rect width="6.67" height="14" fill="#002395"/></svg>"##
        }
        "IT" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ce2b37"/><rect width="13.33" height="14" fill="#ffffff"/><rect width="6.67" height="14" fill="#009246"/></svg>"##
        }
        "ES" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#aa151b"/><rect y="3.5" width="20" height="7" fill="#f1bf00"/><rect x="4" y="5.3" width="2.4" height="3.2" rx="0.5" fill="#aa151b"/></svg>"##
        }
        "TR" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#e30a17"/><circle cx="8" cy="7" r="3.2" fill="#ffffff"/><circle cx="9.1" cy="7" r="2.6" fill="#e30a17"/><circle cx="12.2" cy="7" r="1.1" fill="#ffffff"/></svg>"##
        }
        "UA" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ffd500"/><rect width="20" height="7" fill="#005bbb"/></svg>"##
        }
        "PL" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#dc143c"/><rect width="20" height="7" fill="#ffffff"/></svg>"##
        }
        "SE" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#006aa7"/><rect x="6" width="2.8" height="14" fill="#fecc00"/><rect y="5.6" width="20" height="2.8" fill="#fecc00"/></svg>"##
        }
        "FI" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ffffff"/><rect x="6" width="3" height="14" fill="#003580"/><rect y="5.5" width="20" height="3" fill="#003580"/></svg>"##
        }
        "NO" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ba0c2f"/><rect x="5.5" width="3.6" height="14" fill="#ffffff"/><rect y="5.2" width="20" height="3.6" fill="#ffffff"/><rect x="6.4" width="1.8" height="14" fill="#00205b"/><rect y="6.1" width="20" height="1.8" fill="#00205b"/></svg>"##
        }
        "DK" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#c60c30"/><rect x="6" width="2.4" height="14" fill="#ffffff"/><rect y="5.8" width="20" height="2.4" fill="#ffffff"/></svg>"##
        }
        "CH" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#d52b1e"/><rect x="8.6" y="3" width="2.8" height="8" fill="#ffffff"/><rect x="6" y="5.6" width="8" height="2.8" fill="#ffffff"/></svg>"##
        }
        "BE" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ef3340"/><rect width="13.33" height="14" fill="#fdda24"/><rect width="6.67" height="14" fill="#111111"/></svg>"##
        }
        "AT" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ed2939"/><rect y="4.67" width="20" height="4.67" fill="#ffffff"/></svg>"##
        }
        "CZ" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#d7141a"/><rect width="20" height="7" fill="#ffffff"/><polygon points="0,0 9.5,7 0,14" fill="#11457e"/></svg>"##
        }
        "RO" | "MD" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ce1126"/><rect width="13.33" height="14" fill="#fcd116"/><rect width="6.67" height="14" fill="#002b7f"/></svg>"##
        }
        "BG" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#d62612"/><rect width="20" height="9.33" fill="#00966e"/><rect width="20" height="4.67" fill="#ffffff"/></svg>"##
        }
        "IE" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ff883e"/><rect width="13.33" height="14" fill="#ffffff"/><rect width="6.67" height="14" fill="#169b62"/></svg>"##
        }
        "CA" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ff0000"/><rect x="5" width="10" height="14" fill="#ffffff"/><polygon points="10,3 11.4,6.4 13.4,6 11.6,8.4 12.2,9.8 10.5,9.4 10.5,11.2 9.5,11.2 9.5,9.4 7.8,9.8 8.4,8.4 6.6,6 8.6,6.4" fill="#ff0000"/></svg>"##
        }
        "BR" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#009b3a"/><polygon points="10,2 17.5,7 10,12 2.5,7" fill="#fedf00"/><circle cx="10" cy="7" r="2.7" fill="#002776"/><path d="M7.5 6.8c1.6-.7 3.4-.5 5 .5" stroke="#fff" stroke-width="0.7" fill="none"/></svg>"##
        }
        "MX" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ce1126"/><rect width="13.33" height="14" fill="#ffffff"/><rect width="6.67" height="14" fill="#006847"/><circle cx="10" cy="7" r="1.4" fill="#6b4226"/></svg>"##
        }
        "AR" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#74acdf"/><rect y="4.67" width="20" height="4.67" fill="#ffffff"/><circle cx="10" cy="7" r="1.4" fill="#f6b40e"/></svg>"##
        }
        "IN" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#138808"/><rect width="20" height="9.33" fill="#ffffff"/><rect width="20" height="4.67" fill="#ff9933"/><circle cx="10" cy="7" r="1.5" fill="none" stroke="#000080" stroke-width="0.75"/></svg>"##
        }
        "SG" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ffffff"/><rect width="20" height="7" fill="#ed2939"/><circle cx="5.2" cy="3.5" r="2" fill="#ffffff"/><circle cx="6" cy="3.5" r="1.6" fill="#ed2939"/><circle cx="8" cy="3.5" r="0.7" fill="#ffffff"/></svg>"##
        }
        "JP" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ffffff"/><circle cx="10" cy="7" r="3.8" fill="#bc002d"/></svg>"##
        }
        "KR" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ffffff"/><circle cx="10" cy="7" r="3.4" fill="#0047a0"/><path d="M10 3.6a3.4 3.4 0 0 1 0 6.8 1.7 1.7 0 0 1 0-3.4 1.7 1.7 0 0 0 0-3.4z" fill="#cd2e3a"/></svg>"##
        }
        "VN" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#da251d"/><polygon points="10,3.2 11.1,6.4 14.4,6.4 11.7,8.3 12.7,11.4 10,9.5 7.3,11.4 8.3,8.3 5.6,6.4 8.9,6.4" fill="#ffff00"/></svg>"##
        }
        "ID" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ffffff"/><rect width="20" height="7" fill="#ce1126"/></svg>"##
        }
        "TW" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#fe0000"/><rect width="10" height="7" fill="#000095"/><circle cx="5" cy="3.5" r="1.8" fill="#ffffff"/></svg>"##
        }
        "HK" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#de2910"/><circle cx="10" cy="7" r="2.6" fill="none" stroke="#ffffff" stroke-width="1.2" stroke-dasharray="2 1.2"/></svg>"##
        }
        "AU" | "NZ" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#00008b"/><path d="M0 0l9 6M9 0L0 6" stroke="#fff" stroke-width="1.2"/><path d="M4.5 0v6M0 3h9" stroke="#fff" stroke-width="1.8"/><path d="M4.5 0v6M0 3h9" stroke="#ff0000" stroke-width="0.9"/><circle cx="14.8" cy="4.2" r="0.8" fill="#fff"/><circle cx="16.4" cy="7" r="0.8" fill="#fff"/><circle cx="14.5" cy="10.2" r="0.9" fill="#fff"/><circle cx="5" cy="10.5" r="1.1" fill="#fff"/></svg>"##
        }
        "AE" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#000000"/><rect width="20" height="9.33" fill="#ffffff"/><rect width="20" height="4.67" fill="#00732f"/><rect width="5.2" height="14" fill="#ff0000"/></svg>"##
        }
        "SA" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#006c35"/><path d="M5 6h10M6 9.5h8" stroke="#ffffff" stroke-width="1.2" stroke-linecap="round"/></svg>"##
        }
        "IL" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ffffff"/><rect y="1.6" width="20" height="1.6" fill="#0038b8"/><rect y="10.8" width="20" height="1.6" fill="#0038b8"/><polygon points="10,4.5 12.2,8.4 7.8,8.4" fill="none" stroke="#0038b8" stroke-width="0.8"/><polygon points="10,9.5 12.2,5.6 7.8,5.6" fill="none" stroke="#0038b8" stroke-width="0.8"/></svg>"##
        }
        "ZA" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#002395"/><rect width="20" height="7" fill="#de3831"/><path d="M0 1l8 6-8 6M8 7h12" stroke="#007a4d" stroke-width="2.6" fill="none"/><polygon points="0,3 5,7 0,11" fill="#111111"/></svg>"##
        }
        "LT" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#c1272d"/><rect width="20" height="9.33" fill="#006a44"/><rect width="20" height="4.67" fill="#fdb913"/></svg>"##
        }
        "LV" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#9e3039"/><rect y="5.6" width="20" height="2.8" fill="#ffffff"/></svg>"##
        }
        "EE" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ffffff"/><rect width="20" height="9.33" fill="#111111"/><rect width="20" height="4.67" fill="#0072ce"/></svg>"##
        }
        "HU" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#477050"/><rect width="20" height="9.33" fill="#ffffff"/><rect width="20" height="4.67" fill="#ce2939"/></svg>"##
        }
        "PT" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#ff0000"/><rect width="8" height="14" fill="#006600"/><circle cx="8" cy="7" r="2.2" fill="#ffff00"/></svg>"##
        }
        "GR" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#0d5eaf"/><path d="M0 3h20M0 6h20M0 9h20M0 12h20" stroke="#fff" stroke-width="1.4"/><rect width="8" height="7.5" fill="#0d5eaf"/><path d="M4 0v7.5M0 3.75h8" stroke="#fff" stroke-width="1.5"/></svg>"##
        }
        "AZ" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#3f9c35"/><rect width="20" height="9.33" fill="#ed2939"/><rect width="20" height="4.67" fill="#00b5e2"/><circle cx="10" cy="7" r="1.4" fill="#ffffff"/></svg>"##
        }
        "LU" => {
            r##"<svg class="flag-svg" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="#00a1de"/><rect width="20" height="9.33" fill="#ffffff"/><rect width="20" height="4.67" fill="#ed2939"/></svg>"##
        }
        "LAN" | "LO" => {
            r##"<svg class="flag-svg flag-svg-neutral" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="currentColor" fill-opacity="0.14"/><rect x="4" y="3.5" width="12" height="3" rx="0.8" fill="currentColor"/><rect x="4" y="7.5" width="12" height="3" rx="0.8" fill="currentColor"/></svg>"##
        }
        _ => {
            r##"<svg class="flag-svg flag-svg-neutral" viewBox="0 0 20 14" aria-hidden="true"><rect width="20" height="14" rx="2" fill="currentColor" fill-opacity="0.12"/><circle cx="10" cy="7" r="4.3" fill="none" stroke="currentColor" stroke-width="1.1"/><path d="M5.8 7h8.4M10 2.7c1.6 1.2 1.6 7.4 0 8.6M10 2.7c-1.6 1.2-1.6 7.4 0 8.6" fill="none" stroke="currentColor" stroke-width="0.9"/></svg>"##
        }
    }
}

/// Render an isolated LTR IP address prefixed by its crisp vector SVG country flag
/// and localized tooltip (e.g. `Germany (DE)`).
pub fn ip_with_flag(ip: &str, locale: Locale) -> String {
    let geo = lookup_country(ip);
    let cname = country_name(geo.code, locale);
    let tooltip = format!("{cname} ({})", geo.code);
    let cc_badge = if geo.code == "ZZ" {
        String::new()
    } else {
        format!(r#"<span class="ip-cc mono">{}</span>"#, geo.code)
    };
    format!(
        r#"<span class="ip-flag-wrap" dir="ltr" title="{tip}">{flag}{cc_badge}{ip_html}</span>"#,
        tip = escape_html(&tooltip),
        flag = flag_svg(geo.code),
        ip_html = tech(ip),
    )
}
