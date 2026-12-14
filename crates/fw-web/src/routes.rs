//! Axum HTTP router, strict security headers, CSRF checks, and page/form handlers.
//!
//! Security posture (`docs/12-WEB-UI.md`):
//! - `Content-Security-Policy: default-src 'self'; script-src 'none'; ...`
//! - `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`
//! - Constant-time CSRF validation on every authenticated `POST` route.
//! - Strict local-path validation on `return_to` redirects (prevents open redirects).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::{ConnectInfo, Extension, Form, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use chrono::Utc;
use futures_core::Stream;
use fw_core::addr::{parse_address_value, IpNetValue};
use fw_core::domain::{Action, AddressSelection, Direction, PriorityTier, Protocol};
use fw_core::ids::RuleId;
use fw_core::ports::PortSet;
use fw_core::redact::RedactedString;
use fw_detectors::SensitivityProfile;
use fw_ipc::method::Method;
use fw_nft::compile::{compile_checked, CompileInput, TableState};
use fw_policy::model::{PolicyDocument, PolicyRule};
use fw_policy::presets::{build_preset, PresetContext, PresetId};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{parse_cookie, AuthStore, Session, SESSION_COOKIE_NAME, THEME_COOKIE_NAME};
use crate::backend::WebBackend;
use crate::config::WebConfig;
use crate::i18n::{I18n, Locale, LANG_COOKIE_NAME};
use crate::icons::{LOGO_BLACK_SVG, LOGO_COLOR_SVG, LOGO_WHITE_SVG};
use crate::pages;
use crate::templates::{render_login_page, render_shell, PageContext};

/// Embedded verbatim `global.css` design tokens + logical-property stylesheet.
pub const GLOBAL_CSS: &str = include_str!("../assets/global.css");

/// Embedded zero-dependency SSE live traffic table updater (served ONLY for `/logs`).
pub const LIVE_LOGS_JS: &str = include_str!("../assets/live-logs.js");

const CSP_HEADER: &str = "default-src 'self'; script-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const CSP_LOGS_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// Shared application state for Axum handlers.
pub struct WebState {
    pub auth: AuthStore,
    pub config: WebConfig,
    pub i18n: I18n,
    pub backend: Arc<dyn WebBackend>,
    pub tls_enabled: bool,
}

/// Build the complete Axum router with stealth 8-char secret login path, all sections,
/// panel settings, auth, preferences and static CSS.
pub fn build_router(state: Arc<WebState>) -> Router {
    Router::new()
        .route("/assets/global.css", get(serve_css))
        .route("/assets/live-logs.js", get(serve_live_logs_js))
        .route("/assets/logo-color.svg", get(serve_logo_color))
        .route("/assets/logo-black.svg", get(serve_logo_black))
        .route("/assets/logo-white.svg", get(serve_logo_white))
        .route("/logout", post(logout_post))
        .route("/preferences/theme", post(pref_theme_post))
        .route("/preferences/locale", post(pref_locale_post))
        .route("/", get(overview_get))
        .route("/profiles", get(profiles_get))
        .route("/profiles/apply", post(profiles_apply_post))
        .route("/rules", get(rules_get))
        .route("/rules/add", post(rules_add_post))
        .route("/rules/delete", post(rules_delete_post))
        .route("/rules/explain", post(rules_explain_post))
        .route("/ips", get(ips_get))
        .route("/ips/add", post(ips_add_post))
        .route("/ips/unblock", post(ips_unblock_post))
        .route("/logs", get(logs_get))
        .route("/logs/stream", get(logs_stream_get))
        .route("/defense", get(defense_get))
        .route("/defense/sensitivity", post(defense_sensitivity_post))
        .route("/network", get(network_get))
        .route("/recovery", get(recovery_get))
        .route("/recovery/confirm", post(recovery_confirm_post))
        .route("/recovery/rollback", post(recovery_rollback_post))
        .route("/doctor", get(doctor_get))
        .route("/settings", get(settings_get))
        .route("/settings/login-path", post(settings_login_path_post))
        .route(
            "/settings/login-path/rotate",
            post(settings_login_path_rotate_post),
        )
        .route("/settings/password", post(settings_password_post))
        .route("/settings/auto-update", post(settings_auto_update_post))
        .route("/:slug", get(login_slug_get).post(login_slug_post))
        .with_state(state)
}

fn stealth_not_found(tls_enabled: bool) -> Response {
    with_security_headers(
        (StatusCode::NOT_FOUND, "404 Not Found").into_response(),
        tls_enabled,
    )
}

fn with_security_headers_csp(mut resp: Response, tls_enabled: bool, csp: &'static str) -> Response {
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(csp),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if tls_enabled {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    resp
}

fn with_security_headers(resp: Response, tls_enabled: bool) -> Response {
    with_security_headers_csp(resp, tls_enabled, CSP_HEADER)
}

fn html_response(body: String, tls_enabled: bool) -> Response {
    with_security_headers(Html(body).into_response(), tls_enabled)
}

fn html_response_with_csp(body: String, tls_enabled: bool, csp: &'static str) -> Response {
    with_security_headers_csp(Html(body).into_response(), tls_enabled, csp)
}

/// Search ALL `Cookie` headers (RFC 9113 §8.2.3 allows HTTP/2 clients to split
/// cookies across multiple `cookie:` header fields).
fn find_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for val in headers.get_all(header::COOKIE) {
        if let Ok(text) = val.to_str() {
            if let Some(found) = parse_cookie(text, name) {
                return Some(found);
            }
        }
    }
    None
}

fn resolve_locale(headers: &HeaderMap) -> Locale {
    if let Some(tag) = find_cookie(headers, LANG_COOKIE_NAME) {
        if let Some(loc) = Locale::parse(tag) {
            return loc;
        }
    }
    if let Some(accept) = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
    {
        return Locale::from_accept_language(accept);
    }
    Locale::FALLBACK
}

fn resolve_dark(headers: &HeaderMap) -> bool {
    find_cookie(headers, THEME_COOKIE_NAME) == Some("dark")
}

fn require_session(state: &WebState, headers: &HeaderMap) -> Option<Session> {
    let sid = find_cookie(headers, SESSION_COOKIE_NAME)?;
    state.auth.get_session(sid, Utc::now())
}

fn validate_post_security(headers: &HeaderMap, session: &Session, submitted_csrf: &str) -> bool {
    if !AuthStore::verify_csrf(session, submitted_csrf) {
        return false;
    }
    if let Some(fetch_site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        if !matches!(fetch_site, "same-origin" | "none") {
            return false;
        }
    }
    true
}

fn safe_return_path(raw: Option<&str>, fallback: &str) -> String {
    match raw {
        Some(path)
            if path.starts_with('/')
                && !path.starts_with("//")
                && !path.contains('\r')
                && !path.contains('\n') =>
        {
            path.to_owned()
        }
        _ => fallback.to_owned(),
    }
}

fn redirect_with_flash(
    path: &str,
    ok_key: Option<&str>,
    err_key: Option<&str>,
    tls_enabled: bool,
) -> Response {
    let sep = if path.contains('?') { '&' } else { '?' };
    let target = match (ok_key, err_key) {
        (Some(k), _) => format!("{path}{sep}ok={k}"),
        (_, Some(k)) => format!("{path}{sep}err={k}"),
        _ => path.to_owned(),
    };
    with_security_headers(Redirect::to(&target).into_response(), tls_enabled)
}

fn make_cookie(name: &str, value: &str, max_age_secs: i64, tls_enabled: bool) -> HeaderValue {
    let secure = if tls_enabled { "; Secure" } else { "" };
    let raw = format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Strict{secure}; Max-Age={max_age_secs}"
    );
    HeaderValue::from_str(&raw).unwrap_or_else(|_| HeaderValue::from_static(""))
}

async fn serve_css(State(state): State<Arc<WebState>>) -> Response {
    serve_static_asset(&state, "text/css; charset=utf-8", GLOBAL_CSS)
}

async fn serve_live_logs_js(State(state): State<Arc<WebState>>) -> Response {
    serve_static_asset(
        &state,
        "application/javascript; charset=utf-8",
        LIVE_LOGS_JS,
    )
}

async fn serve_logo_color(State(state): State<Arc<WebState>>) -> Response {
    serve_static_asset(&state, "image/svg+xml; charset=utf-8", LOGO_COLOR_SVG)
}

async fn serve_logo_black(State(state): State<Arc<WebState>>) -> Response {
    serve_static_asset(&state, "image/svg+xml; charset=utf-8", LOGO_BLACK_SVG)
}

async fn serve_logo_white(State(state): State<Arc<WebState>>) -> Response {
    serve_static_asset(&state, "image/svg+xml; charset=utf-8", LOGO_WHITE_SVG)
}

fn serve_static_asset(
    state: &WebState,
    content_type: &'static str,
    body: &'static str,
) -> Response {
    let mut resp = ([(header::CONTENT_TYPE, content_type)], body).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300, must-revalidate"),
    );
    with_security_headers(resp, state.tls_enabled)
}

#[derive(Deserialize, Default)]
struct LoginQuery {
    lang: Option<String>,
    theme: Option<String>,
    err: Option<String>,
}

async fn login_slug_get(
    State(state): State<Arc<WebState>>,
    AxumPath(slug): AxumPath<String>,
    headers: HeaderMap,
    Query(q): Query<LoginQuery>,
) -> Response {
    if !state.config.matches_login_slug(&slug) {
        return stealth_not_found(state.tls_enabled);
    }
    let locale = q
        .lang
        .as_deref()
        .and_then(Locale::parse)
        .unwrap_or_else(|| resolve_locale(&headers));
    let dark = match q.theme.as_deref() {
        Some("dark") => true,
        Some("light") => false,
        _ => resolve_dark(&headers),
    };
    let html = render_login_page(
        &state.i18n,
        locale,
        dark,
        state.auth.has_enrolled_users(),
        &slug,
        q.err.as_deref(),
    );
    let mut resp = html_response(html, state.tls_enabled);
    if q.lang.is_some() {
        resp.headers_mut().append(
            header::SET_COOKIE,
            make_cookie(
                LANG_COOKIE_NAME,
                locale.bcp47(),
                31_536_000,
                state.tls_enabled,
            ),
        );
    }
    if q.theme.is_some() {
        resp.headers_mut().append(
            header::SET_COOKIE,
            make_cookie(
                THEME_COOKIE_NAME,
                if dark { "dark" } else { "light" },
                31_536_000,
                state.tls_enabled,
            ),
        );
    }
    resp
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

async fn login_slug_post(
    State(state): State<Arc<WebState>>,
    AxumPath(slug): AxumPath<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Form(form): Form<LoginForm>,
) -> Response {
    if !state.config.matches_login_slug(&slug) {
        return stealth_not_found(state.tls_enabled);
    }
    let source_key = peer
        .map(|Extension(ConnectInfo(addr))| addr.ip().to_string())
        .unwrap_or_else(|| "local".to_owned());
    match state
        .auth
        .login(&source_key, &form.username, &form.password, Utc::now())
    {
        Ok(session) => {
            let mut resp =
                with_security_headers(Redirect::to("/").into_response(), state.tls_enabled);
            resp.headers_mut().append(
                header::SET_COOKIE,
                make_cookie(SESSION_COOKIE_NAME, &session.id, 43_200, state.tls_enabled),
            );
            resp
        }
        Err(err) => {
            let key = if err.code() == fw_core::error::ErrorCode::RateLimited {
                "err-rate-limited"
            } else {
                "err-login-failed"
            };
            redirect_with_flash(&format!("/{slug}"), None, Some(key), state.tls_enabled)
        }
    }
}

#[derive(Deserialize)]
struct CsrfOnlyForm {
    csrf_token: String,
}

async fn logout_post(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    if let Some(session) = require_session(&state, &headers) {
        if !validate_post_security(&headers, &session, &form.csrf_token) {
            return with_security_headers(
                (StatusCode::FORBIDDEN, "CSRF validation failed").into_response(),
                state.tls_enabled,
            );
        }
        state.auth.logout(&session.id);
        let target = format!("/{}", state.config.login_slug());
        let mut resp =
            with_security_headers(Redirect::to(&target).into_response(), state.tls_enabled);
        resp.headers_mut().append(
            header::SET_COOKIE,
            make_cookie(SESSION_COOKIE_NAME, "", 0, state.tls_enabled),
        );
        return resp;
    }
    stealth_not_found(state.tls_enabled)
}

#[derive(Deserialize)]
struct ThemeForm {
    csrf_token: String,
    theme: String,
    return_to: Option<String>,
}

async fn pref_theme_post(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<ThemeForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    if !validate_post_security(&headers, &session, &form.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "CSRF validation failed").into_response(),
            state.tls_enabled,
        );
    }
    let val = if form.theme == "dark" {
        "dark"
    } else {
        "light"
    };
    let target = safe_return_path(form.return_to.as_deref(), "/");
    let mut resp = with_security_headers(Redirect::to(&target).into_response(), state.tls_enabled);
    resp.headers_mut().append(
        header::SET_COOKIE,
        make_cookie(THEME_COOKIE_NAME, val, 31_536_000, state.tls_enabled),
    );
    resp
}

#[derive(Deserialize)]
struct LocaleForm {
    csrf_token: String,
    locale: String,
    return_to: Option<String>,
}

async fn pref_locale_post(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<LocaleForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    if !validate_post_security(&headers, &session, &form.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "CSRF validation failed").into_response(),
            state.tls_enabled,
        );
    }
    let loc = Locale::parse(&form.locale).unwrap_or(Locale::FALLBACK);
    let target = safe_return_path(form.return_to.as_deref(), "/");
    let mut resp = with_security_headers(Redirect::to(&target).into_response(), state.tls_enabled);
    resp.headers_mut().append(
        header::SET_COOKIE,
        make_cookie(LANG_COOKIE_NAME, loc.bcp47(), 31_536_000, state.tls_enabled),
    );
    resp
}

#[derive(Deserialize, Default)]
struct FlashQuery {
    ok: Option<String>,
    err: Option<String>,
}

fn fetch_status(state: &WebState) -> Value {
    state
        .backend
        .call(Method::SystemStatus, None, json!({}))
        .unwrap_or_else(|_| json!({"mode": "observe", "revision": 0}))
}

async fn overview_get(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(q): Query<FlashQuery>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    let loc = resolve_locale(&headers);
    let dark = resolve_dark(&headers);
    let status = fetch_status(&state);
    let ips = state
        .backend
        .call(Method::IpList, None, json!({}))
        .unwrap_or_else(|_| json!({}));
    let bans = ips["active_bans"].as_array().cloned().unwrap_or_default();
    let ev_resp = state
        .backend
        .call(Method::EventsQuery, None, json!({"limit": 200}))
        .unwrap_or_else(|_| json!({}));
    let events = ev_resp["events"].as_array().cloned().unwrap_or_default();
    let tr_resp = state
        .backend
        .call(Method::TrafficLogs, None, json!({"limit": 150}))
        .unwrap_or_else(|_| json!({}));
    let traffic_entries = tr_resp["entries"].as_array().cloned().unwrap_or_default();

    let body = pages::render_overview(
        &state.i18n,
        loc,
        &session.csrf_token,
        state.tls_enabled,
        &status,
        &bans,
        &events,
        &traffic_entries,
    );
    let ok_msg = q.ok.as_deref().and_then(|k| state.i18n.t_known(loc, k));
    let err_msg = q.err.as_deref().and_then(|k| state.i18n.t_known(loc, k));
    html_response(
        render_shell(
            &PageContext {
                i18n: &state.i18n,
                locale: loc,
                dark,
                tls_enabled: state.tls_enabled,
                active_path: "/",
                page_title_key: "overview-title",
                auto_refresh_secs: None,
                extra_script_href: None,
                csrf_token: &session.csrf_token,
                username: &session.username,
                status_data: &status,
                flash_ok: ok_msg.as_deref(),
                flash_err: err_msg.as_deref(),
            },
            &body,
        ),
        state.tls_enabled,
    )
}

#[derive(Deserialize, Default)]
struct ProfileQuery {
    preview: Option<String>,
    ok: Option<String>,
    err: Option<String>,
}

async fn profiles_get(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(q): Query<ProfileQuery>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    let loc = resolve_locale(&headers);
    let dark = resolve_dark(&headers);
    let status = fetch_status(&state);
    let revision = status["revision"].as_u64().unwrap_or(0);
    let ssh_ports: Vec<u16> = status["host"]["ssh"]["config"]["ports"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_u64)
                .filter_map(|p| u16::try_from(p).ok())
                .collect()
        })
        .unwrap_or_default();
    let peers: Vec<String> = status["host"]["ssh"]["sessions"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s["peer_address"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();

    let web_console_ports =
        serde_json::from_value::<fw_platform::HostReport>(status["host"].clone())
            .map(|h| fw_platform::public_web_console_ports(&h))
            .unwrap_or_default();

    let preview_compiled = q.preview.as_deref().and_then(|slug| {
        let id = PresetId::parse(slug).ok()?;
        let peer_nets: Vec<IpNetValue> = peers
            .iter()
            .filter_map(|p| fw_core::addr::parse_ip(p).ok().map(IpNetValue::host))
            .collect();
        let doc = build_preset(
            id,
            &PresetContext {
                ssh_ports: ssh_ports.clone(),
                protected_peers: peer_nets,
                restrict_ssh_to_protected_peers: false,
                web_console_ports: web_console_ports.clone(),
            },
        )
        .ok()?;
        let compiled = compile_checked(CompileInput {
            policy: &doc,
            table_state: TableState::Absent,
        })
        .ok()?;
        Some((id.as_str().to_owned(), compiled.text))
    });

    let body = pages::render_profiles(
        &state.i18n,
        loc,
        &session.csrf_token,
        revision,
        &ssh_ports,
        &peers,
        preview_compiled
            .as_ref()
            .map(|(s, t)| (s.as_str(), t.as_str())),
    );
    let ok_msg = q.ok.as_deref().and_then(|k| state.i18n.t_known(loc, k));
    let err_msg = q.err.as_deref().and_then(|k| state.i18n.t_known(loc, k));
    html_response(
        render_shell(
            &PageContext {
                i18n: &state.i18n,
                locale: loc,
                dark,
                tls_enabled: state.tls_enabled,
                active_path: "/profiles",
                page_title_key: "profiles-title",
                auto_refresh_secs: None,
                extra_script_href: None,
                csrf_token: &session.csrf_token,
                username: &session.username,
                status_data: &status,
                flash_ok: ok_msg.as_deref(),
                flash_err: err_msg.as_deref(),
            },
            &body,
        ),
        state.tls_enabled,
    )
}

#[derive(Deserialize)]
struct ProfileApplyForm {
    csrf_token: String,
    preset: String,
    expected_revision: Option<u64>,
}

async fn profiles_apply_post(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<ProfileApplyForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    if !validate_post_security(&headers, &session, &form.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "CSRF validation failed").into_response(),
            state.tls_enabled,
        );
    }
    match state.backend.call(
        Method::ProfileApply,
        form.expected_revision,
        json!({"preset": form.preset, "confirm_window_secs": 90}),
    ) {
        Ok(_) => redirect_with_flash(
            "/profiles",
            Some("msg-profile-applied"),
            None,
            state.tls_enabled,
        ),
        Err(err) => redirect_with_flash(
            "/profiles",
            None,
            Some(error_code_key(err.code())),
            state.tls_enabled,
        ),
    }
}

async fn rules_get(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(q): Query<FlashQuery>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    let loc = resolve_locale(&headers);
    let dark = resolve_dark(&headers);
    let status = fetch_status(&state);
    let revision = status["revision"].as_u64().unwrap_or(0);
    let rules_resp = state
        .backend
        .call(Method::RulesSearch, None, json!({}))
        .unwrap_or_else(|_| json!({}));
    let rules = rules_resp["rules"].as_array().cloned().unwrap_or_default();
    let body = pages::render_rules(
        &state.i18n,
        loc,
        &session.csrf_token,
        revision,
        &rules,
        None,
    );
    let ok_msg = q.ok.as_deref().and_then(|k| state.i18n.t_known(loc, k));
    let err_msg = q.err.as_deref().and_then(|k| state.i18n.t_known(loc, k));
    html_response(
        render_shell(
            &PageContext {
                i18n: &state.i18n,
                locale: loc,
                dark,
                tls_enabled: state.tls_enabled,
                active_path: "/rules",
                page_title_key: "rules-title",
                auto_refresh_secs: None,
                extra_script_href: None,
                csrf_token: &session.csrf_token,
                username: &session.username,
                status_data: &status,
                flash_ok: ok_msg.as_deref(),
                flash_err: err_msg.as_deref(),
            },
            &body,
        ),
        state.tls_enabled,
    )
}

#[derive(Deserialize)]
struct AddRuleForm {
    csrf_token: String,
    expected_revision: Option<u64>,
    protocol: String,
    dst_ports: Option<String>,
    src: Option<String>,
    action: String,
    comment: Option<String>,
}

async fn rules_add_post(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<AddRuleForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    if !validate_post_security(&headers, &session, &form.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "CSRF validation failed").into_response(),
            state.tls_enabled,
        );
    }
    let Ok(policy_resp) = state.backend.call(Method::PolicyGet, None, json!({})) else {
        return redirect_with_flash(
            "/rules",
            None,
            Some("err-storage-unavailable"),
            state.tls_enabled,
        );
    };
    let Ok(mut doc) = serde_json::from_value::<PolicyDocument>(policy_resp["policy"].clone())
    else {
        return redirect_with_flash(
            "/rules",
            None,
            Some("err-internal-error"),
            state.tls_enabled,
        );
    };

    let protocol = match form.protocol.as_str() {
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        "icmp" => Protocol::Icmp,
        "icmpv6" => Protocol::Icmpv6,
        _ => {
            return redirect_with_flash(
                "/rules",
                None,
                Some("err-invalid-argument"),
                state.tls_enabled,
            )
        }
    };
    let family = match protocol {
        Protocol::Icmp => AddressSelection::V4,
        Protocol::Icmpv6 => AddressSelection::V6,
        _ => AddressSelection::Both,
    };
    let dst_ports = match form
        .dst_ports
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(list) if protocol.supports_ports() => match PortSet::parse_list(list) {
            Ok(set) => set,
            Err(_) => {
                return redirect_with_flash(
                    "/rules",
                    None,
                    Some("err-invalid-argument"),
                    state.tls_enabled,
                )
            }
        },
        Some(_) => {
            return redirect_with_flash(
                "/rules",
                None,
                Some("err-invalid-argument"),
                state.tls_enabled,
            )
        }
        None => PortSet::default(),
    };
    let src = match form.src.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(text) => match parse_address_value(text) {
            Ok(nets) => nets,
            Err(_) => {
                return redirect_with_flash(
                    "/rules",
                    None,
                    Some("err-invalid-argument"),
                    state.tls_enabled,
                )
            }
        },
        None => Vec::new(),
    };
    let action = match form.action.as_str() {
        "allow" => Action::Accept,
        "deny" => Action::Drop,
        "reject" => Action::Reject,
        "log_then_drop" => Action::LogThenDrop,
        _ => {
            return redirect_with_flash(
                "/rules",
                None,
                Some("err-invalid-argument"),
                state.tls_enabled,
            )
        }
    };
    let priority = if action.is_deny() {
        PriorityTier::AdminDeny
    } else {
        PriorityTier::ServiceAllow
    };

    doc.rules.push(PolicyRule {
        id: RuleId::new(),
        enabled: true,
        direction: Direction::Input,
        family,
        interface: None,
        src,
        dst: Vec::new(),
        protocol,
        dst_ports,
        src_ports: PortSet::default(),
        action,
        priority,
        comment: RedactedString::comment(form.comment.as_deref().unwrap_or("")),
        protected: false,
    });

    match state.backend.call(
        Method::PolicyApply,
        form.expected_revision,
        json!({"policy": doc, "confirm_window_secs": 90}),
    ) {
        Ok(_) => redirect_with_flash("/rules", Some("msg-rule-saved"), None, state.tls_enabled),
        Err(err) => redirect_with_flash(
            "/rules",
            None,
            Some(error_code_key(err.code())),
            state.tls_enabled,
        ),
    }
}

#[derive(Deserialize)]
struct DeleteRuleForm {
    csrf_token: String,
    expected_revision: Option<u64>,
    rule_id: String,
}

async fn rules_delete_post(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<DeleteRuleForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    if !validate_post_security(&headers, &session, &form.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "CSRF validation failed").into_response(),
            state.tls_enabled,
        );
    }
    let Ok(target_id) = form.rule_id.parse::<RuleId>() else {
        return redirect_with_flash(
            "/rules",
            None,
            Some("err-invalid-argument"),
            state.tls_enabled,
        );
    };
    let Ok(policy_resp) = state.backend.call(Method::PolicyGet, None, json!({})) else {
        return redirect_with_flash(
            "/rules",
            None,
            Some("err-storage-unavailable"),
            state.tls_enabled,
        );
    };
    let Ok(mut doc) = serde_json::from_value::<PolicyDocument>(policy_resp["policy"].clone())
    else {
        return redirect_with_flash(
            "/rules",
            None,
            Some("err-internal-error"),
            state.tls_enabled,
        );
    };
    doc.rules.retain(|r| r.id != target_id);
    match state.backend.call(
        Method::PolicyApply,
        form.expected_revision,
        json!({"policy": doc, "confirm_window_secs": 90}),
    ) {
        Ok(_) => redirect_with_flash("/rules", Some("msg-rule-saved"), None, state.tls_enabled),
        Err(err) => redirect_with_flash(
            "/rules",
            None,
            Some(error_code_key(err.code())),
            state.tls_enabled,
        ),
    }
}

#[derive(Deserialize)]
struct ExplainForm {
    csrf_token: String,
    src: String,
    dst: String,
    port: Option<u16>,
    proto: String,
}

async fn rules_explain_post(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<ExplainForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    if !validate_post_security(&headers, &session, &form.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "CSRF validation failed").into_response(),
            state.tls_enabled,
        );
    }
    let loc = resolve_locale(&headers);
    let dark = resolve_dark(&headers);
    let status = fetch_status(&state);
    let revision = status["revision"].as_u64().unwrap_or(0);
    let rules_resp = state
        .backend
        .call(Method::RulesSearch, None, json!({}))
        .unwrap_or_else(|_| json!({}));
    let rules = rules_resp["rules"].as_array().cloned().unwrap_or_default();

    let explain = state.backend.call(
        Method::RulesExplain,
        None,
        json!({
            "src": form.src,
            "dst": form.dst,
            "port": form.port,
            "proto": form.proto,
            "direction": "in",
        }),
    );

    let (result_val, err_msg) = match explain {
        Ok(val) => (Some(val), None),
        Err(err) => (None, Some(state.i18n.error_message(loc, err.code()))),
    };
    let body = pages::render_rules(
        &state.i18n,
        loc,
        &session.csrf_token,
        revision,
        &rules,
        result_val.as_ref(),
    );
    html_response(
        render_shell(
            &PageContext {
                i18n: &state.i18n,
                locale: loc,
                dark,
                tls_enabled: state.tls_enabled,
                active_path: "/rules",
                page_title_key: "rules-title",
                auto_refresh_secs: None,
                extra_script_href: None,
                csrf_token: &session.csrf_token,
                username: &session.username,
                status_data: &status,
                flash_ok: None,
                flash_err: err_msg.as_deref(),
            },
            &body,
        ),
        state.tls_enabled,
    )
}

#[derive(Deserialize, Default)]
struct IpsQuery {
    tab: Option<String>,
    ok: Option<String>,
    err: Option<String>,
}

async fn ips_get(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(q): Query<IpsQuery>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    let loc = resolve_locale(&headers);
    let dark = resolve_dark(&headers);
    let status = fetch_status(&state);
    let revision = status["revision"].as_u64().unwrap_or(0);
    let ips = state
        .backend
        .call(Method::IpList, None, json!({}))
        .unwrap_or_else(|_| json!({}));
    let entries = ips["ip_entries"].as_array().cloned().unwrap_or_default();
    let bans = ips["active_bans"].as_array().cloned().unwrap_or_default();
    let tab = q.tab.as_deref().unwrap_or("all");

    let body = pages::render_ips(
        &state.i18n,
        loc,
        &session.csrf_token,
        revision,
        tab,
        &entries,
        &bans,
    );
    let ok_msg = q.ok.as_deref().and_then(|k| state.i18n.t_known(loc, k));
    let err_msg = q.err.as_deref().and_then(|k| state.i18n.t_known(loc, k));
    html_response(
        render_shell(
            &PageContext {
                i18n: &state.i18n,
                locale: loc,
                dark,
                tls_enabled: state.tls_enabled,
                active_path: "/ips",
                page_title_key: "ips-title",
                auto_refresh_secs: None,
                extra_script_href: None,
                csrf_token: &session.csrf_token,
                username: &session.username,
                status_data: &status,
                flash_ok: ok_msg.as_deref(),
                flash_err: err_msg.as_deref(),
            },
            &body,
        ),
        state.tls_enabled,
    )
}

#[derive(Deserialize)]
struct AddIpForm {
    csrf_token: String,
    expected_revision: Option<u64>,
    address: String,
    action: String,
    ttl_seconds: Option<String>,
    reason: Option<String>,
}

async fn ips_add_post(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<AddIpForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    if !validate_post_security(&headers, &session, &form.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "CSRF validation failed").into_response(),
            state.tls_enabled,
        );
    }
    let ttl = form
        .ttl_seconds
        .as_deref()
        .and_then(|s| s.trim().parse::<u64>().ok());
    match state.backend.call(
        Method::IpMutate,
        form.expected_revision,
        json!({
            "op": "add",
            "address": form.address,
            "action": form.action,
            "ttl_seconds": ttl,
            "reason": form.reason,
        }),
    ) {
        Ok(_) => redirect_with_flash("/ips", Some("msg-ip-saved"), None, state.tls_enabled),
        Err(err) => redirect_with_flash(
            "/ips",
            None,
            Some(error_code_key(err.code())),
            state.tls_enabled,
        ),
    }
}

#[derive(Deserialize)]
struct UnblockIpForm {
    csrf_token: String,
    expected_revision: Option<u64>,
    address: String,
}

async fn ips_unblock_post(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<UnblockIpForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    if !validate_post_security(&headers, &session, &form.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "CSRF validation failed").into_response(),
            state.tls_enabled,
        );
    }
    match state.backend.call(
        Method::IpMutate,
        form.expected_revision,
        json!({"op": "unblock", "address": form.address}),
    ) {
        Ok(_) => redirect_with_flash("/ips", Some("msg-ip-saved"), None, state.tls_enabled),
        Err(err) => redirect_with_flash(
            "/ips",
            None,
            Some(error_code_key(err.code())),
            state.tls_enabled,
        ),
    }
}

#[derive(Deserialize, Default)]
struct LogsQuery {
    tab: Option<String>,
    ip: Option<String>,
    port: Option<String>,
    proto: Option<String>,
    country: Option<String>,
    sort: Option<String>,
    dir: Option<String>,
    page: Option<usize>,
    per_page: Option<usize>,
    live: Option<String>,
    ok: Option<String>,
    err: Option<String>,
}

async fn logs_get(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    let loc = resolve_locale(&headers);
    let dark = resolve_dark(&headers);
    let status = fetch_status(&state);
    let revision = status["revision"].as_u64().unwrap_or(0);
    let tr_resp = state
        .backend
        .call(Method::TrafficLogs, None, json!({"limit": 300}))
        .unwrap_or_else(|_| json!({}));
    let entries = tr_resp["entries"].as_array().cloned().unwrap_or_default();

    let live = q.live.as_deref() != Some("0");
    let tab = q.tab.as_deref().unwrap_or("all");
    let ip_q = q.ip.as_deref().unwrap_or("");
    let port_q = q.port.as_deref().unwrap_or("");
    let proto_q = q.proto.as_deref().unwrap_or("");
    let country_q = q.country.as_deref().unwrap_or("");
    let sort_q = q.sort.as_deref().unwrap_or("time");
    let dir_q = q.dir.as_deref().unwrap_or("desc");
    let page = q.page.unwrap_or(1);
    let per_page = q.per_page.unwrap_or(25);

    let body = pages::render_logs(
        &state.i18n,
        loc,
        &session.csrf_token,
        revision,
        &entries,
        &pages::LogsFilter {
            tab,
            ip_query: ip_q,
            port_query: port_q,
            proto_query: proto_q,
            country_query: country_q,
            sort: sort_q,
            dir: dir_q,
            page,
            per_page,
            live,
        },
    );
    let ok_msg = q.ok.as_deref().and_then(|k| state.i18n.t_known(loc, k));
    let err_msg = q.err.as_deref().and_then(|k| state.i18n.t_known(loc, k));
    html_response_with_csp(
        render_shell(
            &PageContext {
                i18n: &state.i18n,
                locale: loc,
                dark,
                tls_enabled: state.tls_enabled,
                active_path: "/logs",
                page_title_key: "logs-title",
                auto_refresh_secs: None,
                extra_script_href: Some(crate::templates::live_logs_script_href()),
                csrf_token: &session.csrf_token,
                username: &session.username,
                status_data: &status,
                flash_ok: ok_msg.as_deref(),
                flash_err: err_msg.as_deref(),
            },
            &body,
        ),
        state.tls_enabled,
        CSP_LOGS_HEADER,
    )
}

struct ChannelStream<T>(tokio::sync::mpsc::Receiver<T>);

impl<T> Stream for ChannelStream<T> {
    type Item = T;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

fn snapshot_fingerprint(snap: &pages::LogsSnapshot) -> String {
    let raw = format!(
        "{}:{}:{}:{}:{}:{}:{}",
        snap.total,
        snap.blocked,
        snap.active,
        snap.countries,
        snap.page,
        snap.per_page,
        snap.table_html
    );
    fw_core::hash::sha256_hex(raw.as_bytes())
}

async fn logs_stream_get(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Response {
    let Some(sid) = find_cookie(&headers, SESSION_COOKIE_NAME).map(str::to_owned) else {
        return stealth_not_found(state.tls_enabled);
    };
    let Some(session) = state.auth.get_session(&sid, Utc::now()) else {
        return stealth_not_found(state.tls_enabled);
    };
    let loc = resolve_locale(&headers);
    let csrf = session.csrf_token;
    let tab = q.tab.unwrap_or_else(|| "all".to_owned());
    let ip_q = q.ip.unwrap_or_default();
    let port_q = q.port.unwrap_or_default();
    let proto_q = q.proto.unwrap_or_default();
    let country_q = q.country.unwrap_or_default();
    let sort_q = q.sort.unwrap_or_else(|| "time".to_owned());
    let dir_q = q.dir.unwrap_or_else(|| "desc".to_owned());
    let page = q.page.unwrap_or(1);
    let per_page = q.per_page.unwrap_or(25);

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(8);
    let st = Arc::clone(&state);

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(2));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_hash: Option<String> = None;

        loop {
            ticker.tick().await;

            // Stop immediately if the user logged out or the session expired.
            if st.auth.get_session(&sid, Utc::now()).is_none() {
                break;
            }

            let st_blocking = Arc::clone(&st);
            let fetched = tokio::task::spawn_blocking(move || {
                let status = st_blocking
                    .backend
                    .call(Method::SystemStatus, None, json!({}))
                    .unwrap_or_else(|_| json!({}));
                let rev = status["revision"].as_u64().unwrap_or(0);
                let tr = st_blocking
                    .backend
                    .call(Method::TrafficLogs, None, json!({"limit": 300}))
                    .unwrap_or_else(|_| json!({}));
                let entries = tr["entries"].as_array().cloned().unwrap_or_default();
                (rev, entries)
            })
            .await;

            let Ok((revision, entries)) = fetched else {
                break;
            };

            let snap = pages::build_logs_snapshot(
                &st.i18n,
                loc,
                &csrf,
                revision,
                &entries,
                &pages::LogsFilter {
                    tab: &tab,
                    ip_query: &ip_q,
                    port_query: &port_q,
                    proto_query: &proto_q,
                    country_query: &country_q,
                    sort: &sort_q,
                    dir: &dir_q,
                    page,
                    per_page,
                    live: true,
                },
            );

            let fp = snapshot_fingerprint(&snap);
            if last_hash.as_deref() == Some(fp.as_str()) {
                continue;
            }
            last_hash = Some(fp);

            let payload = json!({
                "total": snap.total,
                "blocked": snap.blocked,
                "active": snap.active,
                "countries": snap.countries,
                "page": snap.page,
                "total_pages": snap.total_pages,
                "updated_utc": snap.updated_utc,
                "table_html": snap.table_html,
            });
            let Ok(data) = serde_json::to_string(&payload) else {
                continue;
            };
            let ev = Event::default().event("traffic").data(data);
            if tx.send(Ok(ev)).await.is_err() {
                break;
            }
        }
    });

    let sse = Sse::new(ChannelStream(rx)).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("hb"),
    );
    let mut resp = sse.into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store"),
    );
    resp.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    with_security_headers(resp, state.tls_enabled)
}

async fn defense_get(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(q): Query<FlashQuery>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    let loc = resolve_locale(&headers);
    let dark = resolve_dark(&headers);
    let status = fetch_status(&state);
    let det = state
        .backend
        .call(Method::DetectorsStatus, None, json!({}))
        .unwrap_or_else(|_| json!({}));
    let ev_resp = state
        .backend
        .call(Method::EventsQuery, None, json!({"limit": 50}))
        .unwrap_or_else(|_| json!({}));
    let events = ev_resp["events"].as_array().cloned().unwrap_or_default();

    let body = pages::render_defense(&state.i18n, loc, &session.csrf_token, &det, &events);
    let ok_msg = q.ok.as_deref().and_then(|k| state.i18n.t_known(loc, k));
    let err_msg = q.err.as_deref().and_then(|k| state.i18n.t_known(loc, k));
    html_response(
        render_shell(
            &PageContext {
                i18n: &state.i18n,
                locale: loc,
                dark,
                tls_enabled: state.tls_enabled,
                active_path: "/defense",
                page_title_key: "defense-title",
                auto_refresh_secs: None,
                extra_script_href: None,
                csrf_token: &session.csrf_token,
                username: &session.username,
                status_data: &status,
                flash_ok: ok_msg.as_deref(),
                flash_err: err_msg.as_deref(),
            },
            &body,
        ),
        state.tls_enabled,
    )
}

#[derive(Deserialize)]
struct SensitivityForm {
    csrf_token: String,
    profile: String,
}

async fn defense_sensitivity_post(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<SensitivityForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    if !validate_post_security(&headers, &session, &form.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "CSRF validation failed").into_response(),
            state.tls_enabled,
        );
    }
    let profile = match form.profile.as_str() {
        "relaxed" => SensitivityProfile::Relaxed,
        "balanced" => SensitivityProfile::Balanced,
        "strict" => SensitivityProfile::Strict,
        _ => {
            return redirect_with_flash(
                "/defense",
                None,
                Some("err-invalid-argument"),
                state.tls_enabled,
            )
        }
    };
    match state.backend.set_sensitivity(profile) {
        Ok(()) => redirect_with_flash(
            "/defense",
            Some("msg-sensitivity-saved"),
            None,
            state.tls_enabled,
        ),
        Err(err) => redirect_with_flash(
            "/defense",
            None,
            Some(error_code_key(err.code())),
            state.tls_enabled,
        ),
    }
}

async fn network_get(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    let loc = resolve_locale(&headers);
    let dark = resolve_dark(&headers);
    let status = fetch_status(&state);
    let net = state
        .backend
        .call(Method::SystemListeners, None, json!({}))
        .unwrap_or_else(|_| json!({}));
    let body = pages::render_network(&state.i18n, loc, &net);
    html_response(
        render_shell(
            &PageContext {
                i18n: &state.i18n,
                locale: loc,
                dark,
                tls_enabled: state.tls_enabled,
                active_path: "/network",
                page_title_key: "network-title",
                auto_refresh_secs: None,
                extra_script_href: None,
                csrf_token: &session.csrf_token,
                username: &session.username,
                status_data: &status,
                flash_ok: None,
                flash_err: None,
            },
            &body,
        ),
        state.tls_enabled,
    )
}

async fn recovery_get(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(q): Query<FlashQuery>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    let loc = resolve_locale(&headers);
    let dark = resolve_dark(&headers);
    let status = fetch_status(&state);
    let audit_resp = state
        .backend
        .call(Method::AuditQuery, None, json!({"limit": 50}))
        .unwrap_or_else(|_| json!({}));
    let audit = audit_resp["audit"].as_array().cloned().unwrap_or_default();
    let body = pages::render_recovery(&state.i18n, loc, &status, &audit);
    let ok_msg = q.ok.as_deref().and_then(|k| state.i18n.t_known(loc, k));
    let err_msg = q.err.as_deref().and_then(|k| state.i18n.t_known(loc, k));
    html_response(
        render_shell(
            &PageContext {
                i18n: &state.i18n,
                locale: loc,
                dark,
                tls_enabled: state.tls_enabled,
                active_path: "/recovery",
                page_title_key: "recovery-title",
                auto_refresh_secs: None,
                extra_script_href: None,
                csrf_token: &session.csrf_token,
                username: &session.username,
                status_data: &status,
                flash_ok: ok_msg.as_deref(),
                flash_err: err_msg.as_deref(),
            },
            &body,
        ),
        state.tls_enabled,
    )
}

#[derive(Deserialize)]
struct ConfirmForm {
    csrf_token: String,
    transaction_id: String,
    candidate_sha256: String,
}

async fn recovery_confirm_post(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<ConfirmForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    if !validate_post_security(&headers, &session, &form.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "CSRF validation failed").into_response(),
            state.tls_enabled,
        );
    }
    match state.backend.call(
        Method::PolicyConfirm,
        None,
        json!({
            "transaction_id": form.transaction_id,
            "candidate_sha256": form.candidate_sha256,
        }),
    ) {
        Ok(_) => redirect_with_flash("/recovery", Some("msg-confirmed"), None, state.tls_enabled),
        Err(err) => redirect_with_flash(
            "/recovery",
            None,
            Some(error_code_key(err.code())),
            state.tls_enabled,
        ),
    }
}

async fn recovery_rollback_post(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    if !validate_post_security(&headers, &session, &form.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "CSRF validation failed").into_response(),
            state.tls_enabled,
        );
    }
    match state.backend.call(Method::PolicyRollback, None, json!({})) {
        Ok(_) => redirect_with_flash(
            "/recovery",
            Some("msg-rolled-back"),
            None,
            state.tls_enabled,
        ),
        Err(err) => redirect_with_flash(
            "/recovery",
            None,
            Some(error_code_key(err.code())),
            state.tls_enabled,
        ),
    }
}

async fn doctor_get(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    let loc = resolve_locale(&headers);
    let dark = resolve_dark(&headers);
    let status = fetch_status(&state);
    let report = state
        .backend
        .call(Method::SystemDoctor, None, json!({}))
        .unwrap_or_else(|_| json!({}));
    let body = pages::render_doctor(&state.i18n, loc, &report);
    html_response(
        render_shell(
            &PageContext {
                i18n: &state.i18n,
                locale: loc,
                dark,
                tls_enabled: state.tls_enabled,
                active_path: "/doctor",
                page_title_key: "doctor-title",
                auto_refresh_secs: None,
                extra_script_href: None,
                csrf_token: &session.csrf_token,
                username: &session.username,
                status_data: &status,
                flash_ok: None,
                flash_err: None,
            },
            &body,
        ),
        state.tls_enabled,
    )
}

async fn settings_get(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(q): Query<FlashQuery>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    let loc = resolve_locale(&headers);
    let dark = resolve_dark(&headers);
    let status = fetch_status(&state);
    let slug = state.config.login_slug();
    let update_status = state
        .backend
        .call(Method::UpdateStatus, None, json!({}))
        .unwrap_or_else(|_| json!({}));
    let host_hdr = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|h| !h.is_empty() && !h.contains('\r') && !h.contains('\n'));
    let body = pages::render_settings(
        &state.i18n,
        loc,
        &session.csrf_token,
        &slug,
        host_hdr,
        state.tls_enabled,
        &update_status,
    );
    let ok_msg = q.ok.as_deref().and_then(|k| state.i18n.t_known(loc, k));
    let err_msg = q.err.as_deref().and_then(|k| state.i18n.t_known(loc, k));
    html_response(
        render_shell(
            &PageContext {
                i18n: &state.i18n,
                locale: loc,
                dark,
                tls_enabled: state.tls_enabled,
                active_path: "/settings",
                page_title_key: "settings-title",
                auto_refresh_secs: None,
                extra_script_href: None,
                csrf_token: &session.csrf_token,
                username: &session.username,
                status_data: &status,
                flash_ok: ok_msg.as_deref(),
                flash_err: err_msg.as_deref(),
            },
            &body,
        ),
        state.tls_enabled,
    )
}

#[derive(Deserialize)]
struct LoginPathForm {
    csrf_token: String,
    login_slug: String,
}

async fn settings_login_path_post(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<LoginPathForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    if !validate_post_security(&headers, &session, &form.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "CSRF validation failed").into_response(),
            state.tls_enabled,
        );
    }
    match state.config.set_login_slug(&form.login_slug) {
        Ok(_) => redirect_with_flash(
            "/settings",
            Some("msg-login-path-saved"),
            None,
            state.tls_enabled,
        ),
        Err(err) => redirect_with_flash(
            "/settings",
            None,
            Some(error_code_key(err.code())),
            state.tls_enabled,
        ),
    }
}

async fn settings_login_path_rotate_post(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    if !validate_post_security(&headers, &session, &form.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "CSRF validation failed").into_response(),
            state.tls_enabled,
        );
    }
    match state.config.rotate_login_slug() {
        Ok(_) => redirect_with_flash(
            "/settings",
            Some("msg-login-path-saved"),
            None,
            state.tls_enabled,
        ),
        Err(err) => redirect_with_flash(
            "/settings",
            None,
            Some(error_code_key(err.code())),
            state.tls_enabled,
        ),
    }
}

#[derive(Deserialize)]
struct ChangePasswordForm {
    csrf_token: String,
    current_password: String,
    new_password: String,
}

async fn settings_password_post(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<ChangePasswordForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    if !validate_post_security(&headers, &session, &form.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "CSRF validation failed").into_response(),
            state.tls_enabled,
        );
    }
    match state.auth.change_password(
        &session.username,
        &form.current_password,
        &form.new_password,
    ) {
        Ok(()) => redirect_with_flash(
            "/settings",
            Some("msg-password-saved"),
            None,
            state.tls_enabled,
        ),
        Err(err) => redirect_with_flash(
            "/settings",
            None,
            Some(error_code_key(err.code())),
            state.tls_enabled,
        ),
    }
}

#[derive(Deserialize)]
struct AutoUpdateForm {
    csrf_token: String,
    enabled: String,
}

async fn settings_auto_update_post(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<AutoUpdateForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers) else {
        return stealth_not_found(state.tls_enabled);
    };
    if !validate_post_security(&headers, &session, &form.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "CSRF validation failed").into_response(),
            state.tls_enabled,
        );
    }
    let enabled = match form.enabled.trim() {
        "true" | "1" | "on" => true,
        "false" | "0" | "off" => false,
        _ => {
            return redirect_with_flash(
                "/settings",
                None,
                Some("err-invalid-argument"),
                state.tls_enabled,
            )
        }
    };
    match state.backend.call(
        Method::UpdateConfigure,
        None,
        json!({ "auto_update_enabled": enabled }),
    ) {
        Ok(_) => redirect_with_flash(
            "/settings",
            Some(if enabled {
                "msg-auto-update-enabled"
            } else {
                "msg-auto-update-disabled"
            }),
            None,
            state.tls_enabled,
        ),
        Err(err) => redirect_with_flash(
            "/settings",
            None,
            Some(error_code_key(err.code())),
            state.tls_enabled,
        ),
    }
}

fn error_code_key(code: fw_core::error::ErrorCode) -> &'static str {
    use fw_core::error::ErrorCode::*;
    match code {
        InvalidArgument | MessageTooLarge => "err-invalid-argument",
        AuthRequired => "err-auth-required",
        Forbidden => "err-forbidden",
        UnsupportedOs => "err-unsupported-os",
        UnsupportedCapability => "err-unsupported-capability",
        ExternalFirewallOwnerActive => "err-external-firewall-owner-active",
        PolicyConflict => "err-policy-conflict",
        StaleRevision => "err-stale-revision",
        RecoveryNotArmed => "err-recovery-not-armed",
        ApplyFailed => "err-apply-failed",
        VerificationFailed => "err-verification-failed",
        TransactionExpired => "err-transaction-expired",
        RateLimited => "err-rate-limited",
        StorageUnavailable => "err-storage-unavailable",
        FeatureNotAvailable => "err-feature-not-available",
        NotFound => "err-not-found",
        IdempotencyConflict => "err-idempotency-conflict",
        Timeout | UnsupportedApiVersion | InternalError => "err-internal-error",
    }
}
