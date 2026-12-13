//! `fwguard-web` — unprivileged, 100% Rust SSR management console with built-in TLS 1.3
//! and per-install unique 8-character secret admin login path.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use chrono::{SecondsFormat, Utc};
use clap::{Parser, Subcommand};
use fw_platform::{
    build_web_access_urls, discover, inspect_web_service_binding, rank_reachable_host_ips,
    DiscoveryContext, RealCommandRunner, RealProbeSource, WebAccessUrls,
};
use fw_web::tls::{ensure_auto_tls, ensure_auto_tls_with_status};
use fw_web::{AuthStore, I18n, PreviewBackend, UnixDaemonBackend, WebBackend, WebConfig, WebState};
use serde_json::json;

const DEFAULT_BIND: &str = "127.0.0.1:8448";
const DEFAULT_AUTH_FILE: &str = "/var/lib/fwguard-web/users.json";

#[derive(Debug, Parser)]
#[command(
    name = "fwguard-web",
    version,
    about = "Unprivileged 100% Rust SSR web console for FWGuard with built-in TLS 1.3"
)]
struct Cli {
    /// Path to enrolled web administrator credentials file (mode 0600).
    #[arg(long, default_value = DEFAULT_AUTH_FILE, global = true)]
    auth_file: PathBuf,

    /// Path to web panel config file storing the secret 8-char login path (defaults next to --auth-file).
    #[arg(long, global = true)]
    config_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Ensure secret 8-char login path, TLS certificate, and initial admin user exist cleanly.
    Setup {
        /// Initial admin username created ONLY when no credential file/user exists yet.
        #[arg(long, default_value = "admin")]
        username: String,
        /// Directory for auto-generated ECDSA TLS certificate & 0600 private key.
        #[arg(long, default_value = "/var/lib/fwguard-web/tls")]
        tls_dir: PathBuf,
        /// Skip auto-generating TLS certificate files (for loopback-only setups).
        #[arg(long)]
        skip_tls: bool,
        /// Emit machine-readable JSON output for `fwguard install`.
        #[arg(long)]
        json: bool,
    },
    /// Enroll or update a local web administrator account (Argon2id) and print the unique 8-char login path.
    Enroll {
        /// Administrator username.
        #[arg(long)]
        username: String,
        /// Password (10..=128 bytes); omit and pass --password-stdin to avoid shell argv exposure.
        #[arg(long)]
        password: Option<String>,
        /// Read password from stdin (recommended for scripts and production hosts).
        #[arg(long)]
        password_stdin: bool,
        /// Optional custom 8-character alphanumeric secret login path (auto-generated if omitted).
        #[arg(long)]
        login_path: Option<String>,
    },
    /// Run the web console server (default: 127.0.0.1:8448; public bind requires TLS).
    Serve {
        /// Listen address (non-loopback requires --allow-public-bind and TLS).
        #[arg(long, default_value = DEFAULT_BIND)]
        bind: SocketAddr,
        /// Explicit confirmation required before binding a non-loopback address.
        #[arg(long)]
        allow_public_bind: bool,
        /// Directory for auto-generated ECDSA TLS certificate & 0600 private key.
        #[arg(long)]
        tls_auto: Option<PathBuf>,
        /// Additional SAN hostnames or IP addresses included in auto-generated TLS certificate.
        #[arg(long = "tls-san")]
        tls_sans: Vec<String>,
        /// Path to an existing PEM certificate chain (e.g. Let's Encrypt fullchain.pem).
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        /// Path to an existing PEM private key matching --tls-cert.
        #[arg(long)]
        tls_key: Option<PathBuf>,
        /// Unix socket path of privileged fwguardd.
        #[arg(long, default_value = fw_daemon::DEFAULT_SOCKET_PATH)]
        socket: PathBuf,
        /// Run in isolated in-memory preview mode against a fixture host directory (no root/nft).
        #[arg(long)]
        preview_fixtures: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("fwguard-web: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn resolve_config_path(cli: &Cli) -> PathBuf {
    if let Some(p) = &cli.config_file {
        return p.clone();
    }
    cli.auth_file
        .parent()
        .map(|d| d.join("config.json"))
        .unwrap_or_else(|| PathBuf::from("config.json"))
}

async fn run(cli: Cli) -> Result<(), String> {
    let config_path = resolve_config_path(&cli);

    match cli.command {
        Command::Setup {
            username,
            tls_dir,
            skip_tls,
            json,
        } => {
            let outcome = run_setup(&cli.auth_file, &config_path, &username, &tls_dir, skip_tls)?;
            let (urls, _) = discover_host_urls(&outcome.login_slug);
            if json {
                let payload = json!({
                    "login_slug": outcome.login_slug,
                    "slug_created": outcome.slug_created,
                    "created_initial_admin": outcome.created_initial_admin,
                    "initial_username": outcome.initial_username,
                    "initial_password": outcome.initial_password,
                    "tls_generated": outcome.tls_generated,
                    "primary_url": urls.primary_url,
                    "alternate_urls": urls.alternate_urls,
                    "ssh_tunnel_command": urls.ssh_tunnel_command,
                    "bind_mode": if urls.binding.public_bind { "https_tls13" } else { "loopback" },
                });
                println!("{payload}");
            } else {
                println!("============================================================");
                println!("FWGuard Web Console Provisioned");
                println!("  Login URL:       {}", urls.primary_url);
                for alt in &urls.alternate_urls {
                    println!("  Alternate URL:   {alt}");
                }
                if let Some(tunnel) = &urls.ssh_tunnel_command {
                    println!("  SSH Tunnel:      {tunnel}");
                }
                println!(
                    "  Login Path:      /{}  (8-char secret path)",
                    outcome.login_slug
                );
                if outcome.created_initial_admin {
                    if let (Some(user), Some(pass)) =
                        (&outcome.initial_username, &outcome.initial_password)
                    {
                        println!("  Admin User:      {user}");
                        println!("  Initial Pass:    {pass}  (shown once — change in Settings)");
                    }
                } else {
                    println!("  Admin User:      existing credentials preserved");
                }
                println!("============================================================");
            }
            Ok(())
        }
        Command::Enroll {
            username,
            password,
            password_stdin,
            login_path,
        } => {
            let secret = if password_stdin {
                use std::io::Read;
                let mut buf = String::new();
                std::io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("failed to read password from stdin: {e}"))?;
                buf.trim_end_matches(['\r', '\n']).to_owned()
            } else {
                password.ok_or_else(|| {
                    "provide --password-stdin (recommended) or --password <PASS>".to_owned()
                })?
            };
            let store = AuthStore::load_file(&cli.auth_file).map_err(|e| e.to_string())?;
            store
                .enroll(&username, &secret)
                .map_err(|e| e.to_string())?;
            store.save_file(&cli.auth_file).map_err(|e| e.to_string())?;

            let (cfg, _) = WebConfig::load_or_create(&config_path).map_err(|e| e.to_string())?;
            let slug = if let Some(custom) = login_path {
                cfg.set_login_slug(&custom).map_err(|e| e.to_string())?
            } else {
                cfg.login_slug()
            };
            let (urls, _) = discover_host_urls(&slug);

            println!("============================================================");
            println!("FWGuard Web Console Enrollment Complete");
            println!("  Username:        {username}");
            println!("  Login Path:      /{slug}  (8-char secret path)");
            println!("  Access URL:      {}", urls.primary_url);
            for alt in &urls.alternate_urls {
                println!("  Alternate URL:   {alt}");
            }
            if let Some(tunnel) = &urls.ssh_tunnel_command {
                println!("  SSH Tunnel:      {tunnel}");
            }
            println!("  Auth Store:      {}", cli.auth_file.display());
            println!("  Config File:     {}", config_path.display());
            println!("  Tip:             Change /{slug} anytime under Panel Settings.");
            println!("============================================================");
            Ok(())
        }
        Command::Serve {
            bind,
            allow_public_bind,
            tls_auto,
            tls_sans,
            tls_cert,
            tls_key,
            socket,
            preview_fixtures,
        } => {
            let tls_material = match (tls_cert, tls_key, tls_auto) {
                (Some(cert_path), Some(key_path), _) => Some(fw_web::tls::TlsMaterial {
                    cert_path,
                    key_path,
                }),
                (Some(_), None, _) | (None, Some(_), _) => {
                    return Err("both --tls-cert and --tls-key must be supplied together".to_owned())
                }
                (None, None, Some(dir)) => {
                    let mut combined_sans = tls_sans.clone();
                    if combined_sans.is_empty() {
                        combined_sans = discover_local_sans();
                    }
                    Some(ensure_auto_tls(&dir, &combined_sans).map_err(|e| e.to_string())?)
                }
                (None, None, None) => None,
            };

            if !bind.ip().is_loopback() {
                if !allow_public_bind {
                    return Err(
                        "refusing non-loopback bind without explicit --allow-public-bind (and TLS)"
                            .to_owned(),
                    );
                }
                if tls_material.is_none() {
                    return Err(
                        "refusing unencrypted HTTP on non-loopback address; pass --tls-auto <DIR> or --tls-cert/--tls-key"
                            .to_owned(),
                    );
                }
            }

            let tls_enabled = tls_material.is_some();
            let auth = AuthStore::load_file(&cli.auth_file).map_err(|e| e.to_string())?;
            let (config, _) = WebConfig::load_or_create(&config_path).map_err(|e| e.to_string())?;
            let active_slug = config.login_slug();

            let backend: Arc<dyn WebBackend> = match preview_fixtures {
                Some(dir) => {
                    let preview = PreviewBackend::new(dir).map_err(|e| e.to_string())?;
                    preview.seed_sample_attack_wave();
                    Arc::new(preview)
                }
                None => Arc::new(UnixDaemonBackend::new(socket)),
            };
            let state = Arc::new(WebState {
                auth,
                config,
                i18n: I18n::load(),
                backend,
                tls_enabled,
            });
            let router = fw_web::build_router(state);

            if let Some(mat) = tls_material {
                #[allow(deprecated)]
                let _ = rustls::crypto::ring::default_provider().install_default();
                let tls_config = axum_server::tls_rustls::RustlsConfig::from_pem_file(
                    &mat.cert_path,
                    &mat.key_path,
                )
                .await
                .map_err(|e| format!("failed to load TLS cert/key: {e}"))?;
                println!("fwguard-web listening on https://{bind}/{active_slug} (TLS 1.3)");
                axum_server::bind_rustls(bind, tls_config)
                    .serve(router.into_make_service_with_connect_info::<SocketAddr>())
                    .await
                    .map_err(|e| format!("HTTPS server error: {e}"))
            } else {
                let listener = tokio::net::TcpListener::bind(bind)
                    .await
                    .map_err(|e| format!("failed to bind {bind}: {e}"))?;
                println!("fwguard-web listening on http://{bind}/{active_slug} (loopback)");
                axum::serve(
                    listener,
                    router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                .map_err(|e| format!("HTTP server error: {e}"))
            }
        }
    }
}

struct SetupOutcome {
    login_slug: String,
    slug_created: bool,
    created_initial_admin: bool,
    initial_username: Option<String>,
    initial_password: Option<String>,
    tls_generated: bool,
}

fn run_setup(
    auth_file: &Path,
    config_path: &Path,
    username: &str,
    tls_dir: &Path,
    skip_tls: bool,
) -> Result<SetupOutcome, String> {
    if let Some(parent) = auth_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create web state directory: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    let (cfg, slug_created) = WebConfig::load_or_create(config_path).map_err(|e| e.to_string())?;
    let login_slug = cfg.login_slug();

    let store = AuthStore::load_file(auth_file).map_err(|e| e.to_string())?;
    let (created_initial_admin, initial_username, initial_password) = if !store.has_enrolled_users()
    {
        let pass = AuthStore::generate_initial_password(16);
        store.enroll(username, &pass).map_err(|e| e.to_string())?;
        store.save_file(auth_file).map_err(|e| e.to_string())?;
        (true, Some(username.trim().to_owned()), Some(pass))
    } else {
        (false, None, None)
    };

    let tls_generated = if skip_tls {
        false
    } else {
        let sans = discover_local_sans();
        let (_, generated) =
            ensure_auto_tls_with_status(tls_dir, &sans).map_err(|e| e.to_string())?;
        generated
    };

    Ok(SetupOutcome {
        login_slug,
        slug_created,
        created_initial_admin,
        initial_username,
        initial_password,
        tls_generated,
    })
}

fn discover_local_sans() -> Vec<String> {
    let mut sans = Vec::new();
    let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let runner = RealCommandRunner;
    let probe = RealProbeSource;
    if let Ok(report) = discover(&DiscoveryContext {
        runner: &runner,
        probe: &probe,
        generated_at_utc: &ts,
    }) {
        sans.extend(rank_reachable_host_ips(&report.interfaces));
    }
    if let Ok(host) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let trimmed = host.trim();
        if !trimmed.is_empty() && !sans.iter().any(|s| s == trimmed) {
            sans.push(trimmed.to_owned());
        }
    }
    sans
}

fn discover_host_urls(slug: &str) -> (WebAccessUrls, Vec<String>) {
    let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let runner = RealCommandRunner;
    let probe = RealProbeSource;
    let binding = inspect_web_service_binding(Path::new("/etc/systemd/system"));
    match discover(&DiscoveryContext {
        runner: &runner,
        probe: &probe,
        generated_at_utc: &ts,
    }) {
        Ok(report) => {
            let ips = rank_reachable_host_ips(&report.interfaces);
            let urls = build_web_access_urls(&report, &binding, slug);
            (urls, ips)
        }
        Err(_) => {
            let scheme = if binding.tls_enabled { "https" } else { "http" };
            let port = binding.port;
            let urls = WebAccessUrls {
                binding: binding.clone(),
                primary_host_ip: None,
                host_ips: Vec::new(),
                primary_url: format!("{scheme}://127.0.0.1:{port}/{slug}"),
                alternate_urls: Vec::new(),
                ssh_tunnel_command: None,
            };
            (urls, Vec::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_creates_initial_admin_slug_and_tls_then_preserves_existing() {
        let dir = std::env::temp_dir().join(format!("fwweb-setup-{}", uuid::Uuid::new_v4()));
        let auth = dir.join("users.json");
        let cfg = dir.join("config.json");
        let tls = dir.join("tls");

        let first = run_setup(&auth, &cfg, "admin", &tls, false).expect("first setup");
        assert!(first.slug_created);
        assert_eq!(first.login_slug.len(), 8);
        assert!(first.created_initial_admin);
        assert_eq!(first.initial_username.as_deref(), Some("admin"));
        let generated_pass = first.initial_password.expect("initial password");
        assert_eq!(generated_pass.len(), 16);
        assert!(first.tls_generated);
        assert!(tls.join("cert.pem").is_file());
        assert!(tls.join("key.pem").is_file());

        let store = AuthStore::load_file(&auth).expect("reload auth");
        assert!(store
            .login("127.0.0.1", "admin", &generated_pass, Utc::now())
            .is_ok());

        let second = run_setup(&auth, &cfg, "admin", &tls, false).expect("second setup");
        assert!(!second.slug_created);
        assert_eq!(second.login_slug, first.login_slug);
        assert!(!second.created_initial_admin);
        assert!(second.initial_password.is_none());
        assert!(!second.tls_generated);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
