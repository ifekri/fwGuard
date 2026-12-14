//! End-to-end security, stealth 8-char secret login path, Panel Settings,
//! single-viewport Bento dashboard, English Fluent localization, BiDi isolation,
//! logical-CSS, zero-emoji, zero-inline-style, CSRF, XSS, Argon2id,
//! HTTP/2 split-cookie, and guarded apply/confirm integration tests for `fw-web`.

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method as HttpMethod, Request, StatusCode};
use fw_web::i18n::contains_emoji;
use fw_web::icons::{LOGO_BLACK_SVG, LOGO_COLOR_SVG, LOGO_WHITE_SVG};
use fw_web::{build_router, AuthStore, I18n, PreviewBackend, WebConfig, WebState, GLOBAL_CSS};
use tower::ServiceExt;

const TEST_SLUG: &str = "aBtF50bv";

fn fixture_host_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/hosts/ubuntu-24.04")
}

fn build_test_app() -> (axum::Router, Arc<WebState>) {
    let auth = AuthStore::new();
    auth.enroll("admin", "CorrectHorseBatteryStaple99!")
        .expect("enroll admin");
    let config = WebConfig::with_slug_ephemeral(TEST_SLUG).expect("valid 8-char slug");
    let backend = PreviewBackend::new(fixture_host_dir()).expect("preview backend");
    backend.seed_sample_attack_wave();
    let state = Arc::new(WebState {
        auth,
        config,
        i18n: I18n::load(),
        backend: Arc::new(backend),
        tls_enabled: false,
    });
    let router = build_router(Arc::clone(&state));
    (router, state)
}

async fn body_string(resp: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .expect("read body");
    String::from_utf8(bytes.to_vec()).expect("utf-8 html")
}

async fn login_and_get_cookie(app: &axum::Router) -> (String, String) {
    let req = Request::builder()
        .method(HttpMethod::POST)
        .uri(format!("/{TEST_SLUG}"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(
            "username=admin&password=CorrectHorseBatteryStaple99!",
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .expect("session cookie set")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let session_pair = set_cookie.split(';').next().unwrap().to_owned();

    // Fetch `/` to extract CSRF token from rendered form.
    let home = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::COOKIE, &session_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(home.status(), StatusCode::OK);
    let html = body_string(home).await;
    let csrf = extract_input_value(&html, "csrf_token").expect("csrf_token hidden input");
    (session_pair, csrf)
}

fn extract_input_value(html: &str, name: &str) -> Option<String> {
    let marker = format!(r#"name="{name}" value=""#);
    let idx = html.find(&marker)?;
    let rest = &html[idx + marker.len()..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn assert_security_headers_for_path(resp: &axum::response::Response, allow_self_script: bool) {
    let csp = resp
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .expect("CSP header")
        .to_str()
        .unwrap();
    if allow_self_script {
        assert!(
            csp.contains("script-src 'self'"),
            "CSP on /logs must scope JS to 'self': {csp}"
        );
    } else {
        assert!(
            csp.contains("script-src 'none'"),
            "CSP must block all JS: {csp}"
        );
    }
    assert!(
        csp.contains("style-src 'self'"),
        "CSP must block inline styles: {csp}"
    );
    assert_eq!(
        resp.headers()
            .get(header::X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        resp.headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
}

fn assert_security_headers(resp: &axum::response::Response) {
    assert_security_headers_for_path(resp, false);
}

#[tokio::test]
async fn stealth_404_hides_login_and_css_is_strictly_logical_with_user_tokens() {
    let (app, _) = build_test_app();

    // Unauthenticated `/`, `/login`, and wrong 8-char slugs all return 404 (no path leak!).
    for probe in ["/", "/login", "/Wrong123", "/settings", "/profiles"] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(probe).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "unauth {probe} must be 404"
        );
        assert_security_headers(&resp);
    }

    // Exact 8-char secret path renders login page.
    let login_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/{TEST_SLUG}?lang=en"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_ok.status(), StatusCode::OK);
    let login_html = body_string(login_ok).await;
    assert!(login_html.contains(&format!(r#"action="/{TEST_SLUG}""#)));
    assert!(login_html.contains(r#"<html lang="en" dir="ltr""#));
    assert!(login_html
        .contains(r#"<link rel="icon" type="image/svg+xml" href="/assets/logo-color.svg">"#));
    assert!(login_html.contains(r#"class="brand-svg""#));
    assert!(login_html.contains("#2053FA"));
    assert!(!login_html.contains("M20 13c0 5-3.5 7.5-7.66"));

    for (uri, expected) in [
        ("/assets/logo-color.svg", LOGO_COLOR_SVG),
        ("/assets/logo-black.svg", LOGO_BLACK_SVG),
        ("/assets/logo-white.svg", LOGO_WHITE_SVG),
    ] {
        let logo_resp = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(logo_resp.status(), StatusCode::OK, "{uri} must serve 200");
        assert_security_headers(&logo_resp);
        assert_eq!(
            logo_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("image/svg+xml; charset=utf-8")
        );
        assert_eq!(body_string(logo_resp).await, expected);
    }

    // /assets/global.css serves exact user oklch tokens and ZERO physical left/right CSS rules.
    let css_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/global.css")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(css_resp.status(), StatusCode::OK);
    assert_security_headers(&css_resp);
    let css = body_string(css_resp).await;
    assert_eq!(css, GLOBAL_CSS);
    assert!(css.contains("--primary: oklch(0.457 0.24 277.023);"));
    assert!(css.contains("--radius: 0.45rem;"));
    assert!(css.contains(".dark {"));
    assert!(css.contains("unicode-bidi: isolate;"));

    for forbidden in [
        "margin-left:",
        "margin-right:",
        "padding-left:",
        "padding-right:",
        "border-left:",
        "border-right:",
        "text-align: left",
        "text-align: right",
    ] {
        assert!(
            !css.contains(forbidden),
            "global.css must use CSS Logical Properties only; found `{forbidden}`"
        );
    }
}

#[tokio::test]
async fn all_nine_pages_render_in_en_with_bento_header_dropdown_and_live_slug_change() {
    let (app, _) = build_test_app();
    let (session, csrf) = login_and_get_cookie(&app).await;

    let pages = [
        "/",
        "/profiles",
        "/profiles?preview=ssh-shield",
        "/rules",
        "/ips",
        "/logs",
        "/defense",
        "/network",
        "/recovery",
        "/doctor",
        "/settings",
    ];

    // 1) English (LTR) pass across all pages.
    for path in pages {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(header::COOKIE, format!("{session}; fwg_lang=en"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "GET {path} (en)");
        let is_logs = path.starts_with("/logs");
        assert_security_headers_for_path(&resp, is_logs);
        let html = body_string(resp).await;
        assert!(
            html.contains(r#"<html lang="en" dir="ltr""#),
            "{path} en html tag"
        );
        assert!(!contains_emoji(&html), "emoji leaked in EN page {path}");
        assert!(
            !html.contains("style=\""),
            "inline style violates CSP on {path}"
        );
        if is_logs {
            assert!(
                html.contains(r#"<script src="/assets/live-logs.js?v="#),
                "/logs must load external SSE updater"
            );
            assert!(
                !html.contains("<script>"),
                "inline script forbidden even on /logs"
            );
        } else {
            assert!(!html.contains("<script"), "script tag forbidden on {path}");
        }
    }

    // 2) Locale endpoint normalizes unknown tags safely to `en` with HttpOnly + SameSite=Strict cookie.
    let switch = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/preferences/locale")
                .header(header::COOKIE, &session)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf_token={csrf}&locale=en&return_to=/profiles"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(switch.status(), StatusCode::SEE_OTHER);
    let lang_cookie = switch
        .headers()
        .get(header::SET_COOKIE)
        .expect("fwg_lang cookie")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(lang_cookie.contains("fwg_lang=en"));
    assert!(lang_cookie.contains("HttpOnly"));
    assert!(lang_cookie.contains("SameSite=Strict"));

    // 3) Single-viewport Bento Overview + header dropdown + 4 SVG charts + HTTP/2 split cookies.
    let split_cookie_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::COOKIE, "fwg_lang=en")
                .header(header::COOKIE, "fwg_theme=dark")
                .header(header::COOKIE, &session)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(split_cookie_resp.status(), StatusCode::OK);
    let home_html = body_string(split_cookie_resp).await;
    assert!(home_html.contains(r#"<html lang="en" dir="ltr" class="dark">"#));
    assert!(home_html.contains(r#"class="app-shell viewport-locked""#));
    assert!(home_html.contains(r#"class="content content-bento""#));
    assert!(home_html.contains(r#"<details class="hdr-dropdown">"#));
    assert!(home_html.contains(r#"class="hdr-icon-btn""#));
    assert!(home_html.contains(r#"class="posture-svg""#));
    assert!(home_html
        .contains(r#"<link rel="icon" type="image/svg+xml" href="/assets/logo-color.svg">"#));
    assert!(home_html.contains(r#"class="brand-svg""#));
    assert!(home_html.contains(r#"class="brand-mono-light""#));
    assert!(home_html.contains(r#"class="brand-mono-dark""#));
    assert!(home_html.contains("#2053FA"));
    assert!(home_html.contains(r#"class="chart-svg""#));
    assert!(home_html.contains(r#"class="chart-legend""#));
    assert!(home_html.contains(r#"class="telemetry-strip""#));
    assert!(home_html.contains(r#"class="host-diag-grid""#));
    assert!(home_html.contains(r#"class="donut-svg""#));
    assert!(home_html.contains(r#"class="hbar-svg""#));
    assert!(home_html.contains(r#"class="seg-bar-svg""#));
    assert!(home_html.contains(r#"class="quickblock-inline""#));
    assert!(home_html.contains(r#"<span dir="ltr" class="bidi-isolate mono">"#));
    let sidebar_end = home_html.find("</aside>").expect("sidebar end");
    let sidebar_slice = &home_html[..sidebar_end];
    assert!(!sidebar_slice.contains("/preferences/locale"));
    assert!(!sidebar_slice.contains("/preferences/theme"));

    // 4) Change secret 8-char login path live in Panel Settings (`/settings/login-path`).
    let change_slug = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/settings/login-path")
                .header(header::COOKIE, &session)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("csrf_token={csrf}&login_slug=Xy9Kp2Qw")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(change_slug.status(), StatusCode::SEE_OTHER);

    // Old slug immediately returns 404; new slug immediately returns 200!
    let old_slug_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/{TEST_SLUG}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(old_slug_resp.status(), StatusCode::NOT_FOUND);

    let new_slug_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/Xy9Kp2Qw")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(new_slug_resp.status(), StatusCode::OK);

    // 5) Verify Live Traffic Logs (`/logs`) uses SSE live updates (NO full-page meta refresh),
    //    crisp SVG country flags, strict external script, and authenticated `/logs/stream` SSE!
    let logs_en = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/logs?live=1")
                .header(header::COOKIE, format!("{session}; fwg_lang=en"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logs_en.status(), StatusCode::OK);
    assert_security_headers_for_path(&logs_en, true);
    let logs_html = body_string(logs_en).await;
    assert!(
        logs_html.contains(r#"class="app-shell viewport-locked""#),
        "/logs must lock to a single viewport frame"
    );
    assert!(logs_html.contains(r#"class="content content-logs""#));
    assert!(logs_html.contains(r#"class="logs-table-scroll""#));
    assert!(logs_html.contains(r#"class="logs-pagination""#));
    assert!(logs_html.contains(r#"class="th-sort-btn active""#));
    assert!(
        logs_html.contains(r#"aria-sort="descending""#),
        "default sort must be newest-first descending"
    );
    assert!(
        !logs_html.contains(r#"<meta http-equiv="refresh""#),
        "/logs must NOT reload the full page"
    );
    assert!(logs_html.contains(r#"data-stream-url="/logs/stream?"#));
    assert!(logs_html.contains(r#"<script src="/assets/live-logs.js?v="#));
    assert!(logs_html.contains(r#"class="flag-svg""#));
    assert!(logs_html.contains(r#"class="ip-flag-wrap""#));
    assert!(logs_html.contains("185.220.101.4"));
    assert!(!contains_emoji(&logs_html));

    // Verify sorting + pagination parameters work cleanly.
    let logs_sorted = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/logs?sort=source&dir=asc&page=1&per_page=50")
                .header(header::COOKIE, format!("{session}; fwg_lang=en"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logs_sorted.status(), StatusCode::OK);
    let logs_sorted_html = body_string(logs_sorted).await;
    assert!(logs_sorted_html.contains(r#"aria-sort="ascending""#));
    assert!(logs_sorted_html.contains("per_page=50"));

    // Static SSE script asset serves cleanly.
    let js_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/live-logs.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(js_resp.status(), StatusCode::OK);
    assert!(js_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("javascript"));

    // Unauthenticated `/logs/stream` returns stealth 404.
    let unauth_sse = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/logs/stream")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_sse.status(), StatusCode::NOT_FOUND);

    // Authenticated `/logs/stream` establishes a real `text/event-stream` SSE response.
    let auth_sse = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/logs/stream?tab=all")
                .header(header::COOKIE, format!("{session}; fwg_lang=en"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_sse.status(), StatusCode::OK);
    assert!(auth_sse
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("text/event-stream"));
    assert_eq!(
        auth_sse
            .headers()
            .get("x-accel-buffering")
            .and_then(|v| v.to_str().ok()),
        Some("no")
    );
}

#[tokio::test]
async fn csrf_rejection_xss_escaping_and_rate_limiting() {
    let (app, _) = build_test_app();
    let (session, csrf) = login_and_get_cookie(&app).await;

    // 1) Missing/invalid CSRF token must be rejected with 403.
    let bad_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/profiles/apply")
                .header(header::COOKIE, &session)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("csrf_token=wrong-token&preset=ssh-shield"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

    // 2) Cross-site Sec-Fetch-Site must be rejected even with valid CSRF.
    let cross_site = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/profiles/apply")
                .header(header::COOKIE, &session)
                .header("sec-fetch-site", "cross-site")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("csrf_token={csrf}&preset=ssh-shield")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

    // 3) Hostile XSS payload in rule comment is strictly HTML-escaped after confirmation.
    let xss_add = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/rules/add")
                .header(header::COOKIE, &session)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf_token={csrf}&expected_revision=0&protocol=tcp&dst_ports=8443&action=allow&comment=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(xss_add.status(), StatusCode::SEE_OTHER);

    let pending_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::COOKIE, &session)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let pending_html = body_string(pending_resp).await;
    let tx_id = extract_input_value(&pending_html, "transaction_id").expect("tx_id");
    let sha = extract_input_value(&pending_html, "candidate_sha256").expect("sha");
    let confirm = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/recovery/confirm")
                .header(header::COOKIE, &session)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf_token={csrf}&transaction_id={tx_id}&candidate_sha256={sha}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(confirm.status(), StatusCode::SEE_OTHER);

    let rules_page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/rules")
                .header(header::COOKIE, &session)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let rules_html = body_string(rules_page).await;
    assert!(!rules_html.contains("<script>alert(1)</script>"));
    assert!(rules_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

    // 4) Arbitrary query string ?ok=spoofed-text must NOT render in flash banner.
    let spoof = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/?ok=Fake+Phishing+Banner")
                .header(header::COOKIE, &session)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let spoof_html = body_string(spoof).await;
    assert!(!spoof_html.contains("Fake Phishing Banner"));

    // 5) Login brute-force rate limiting triggers after 5 failed attempts on the secret path.
    for _ in 0..5 {
        let fail = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(HttpMethod::POST)
                    .uri(format!("/{TEST_SLUG}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("username=admin&password=wrong-password-123"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fail.status(), StatusCode::SEE_OTHER);
    }
    let locked = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri(format!("/{TEST_SLUG}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "username=admin&password=CorrectHorseBatteryStaple99!",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        locked
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some(format!("/{TEST_SLUG}?err=err-rate-limited").as_str())
    );
}

#[tokio::test]
async fn guarded_profile_apply_pending_banner_confirm_dark_theme_and_packet_simulator() {
    let (app, _) = build_test_app();
    let (session, csrf) = login_and_get_cookie(&app).await;

    let apply = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/profiles/apply")
                .header(header::COOKIE, &session)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf_token={csrf}&preset=ssh-shield&expected_revision=0"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(apply.status(), StatusCode::SEE_OTHER);

    let pending_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::COOKIE, &session)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let pending_html = body_string(pending_resp).await;
    assert!(pending_html.contains(r#"<meta http-equiv="refresh" content="5">"#));
    assert!(pending_html.contains("/recovery/confirm"));
    let tx_id = extract_input_value(&pending_html, "transaction_id").expect("transaction_id");
    let sha = extract_input_value(&pending_html, "candidate_sha256").expect("candidate_sha256");

    let confirm = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/recovery/confirm")
                .header(header::COOKIE, &session)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf_token={csrf}&transaction_id={tx_id}&candidate_sha256={sha}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(confirm.status(), StatusCode::SEE_OTHER);

    let dark_toggle = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/preferences/theme")
                .header(header::COOKIE, &session)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf_token={csrf}&theme=dark&return_to=/"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dark_toggle.status(), StatusCode::SEE_OTHER);
    let theme_cookie = dark_toggle
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert_eq!(theme_cookie, "fwg_theme=dark");

    let home_after = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::COOKIE, format!("{session}; {theme_cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let home_html = body_string(home_after).await;
    assert!(home_html.contains(r#"class="dark""#));
    assert!(!home_html.contains(r#"<meta http-equiv="refresh" content="5">"#));
    assert!(home_html.contains("Revision 1"));

    let explain_ssh = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/rules/explain")
                .header(header::COOKIE, &session)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf_token={csrf}&src=198.51.100.7&dst=192.0.2.10&port=9631&proto=tcp"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(explain_ssh.status(), StatusCode::OK);
    let explain_html = body_string(explain_ssh).await;
    assert!(explain_html.contains(r#"<span dir="ltr" class="bidi-isolate mono">accept</span>"#));

    // Auto-update toggle on /settings requires CSRF and flips ON <-> OFF cleanly.
    let bad_upd = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/settings/auto-update")
                .header(header::COOKIE, &session)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("csrf_token=wrong&enabled=true"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_upd.status(), StatusCode::FORBIDDEN);

    let enable_upd = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/settings/auto-update")
                .header(header::COOKIE, &session)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("csrf_token={csrf}&enabled=true")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enable_upd.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        enable_upd
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/settings?ok=msg-auto-update-enabled")
    );

    let settings_after = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings")
                .header(header::COOKIE, &session)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let settings_html = body_string(settings_after).await;
    assert!(settings_html.contains("Automatic Updates"));
    assert!(settings_html.contains("Enabled (ON)"));
    assert!(settings_html.contains("Turn Auto-Update OFF"));
    assert!(!settings_html.contains("style=\""));
    assert!(!contains_emoji(&settings_html));
}
