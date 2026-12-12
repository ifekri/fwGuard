//! `fwguard-web` — unprivileged, 100% Rust SSR management console with built-in TLS 1.3
//! and per-install unique 8-character secret admin login path.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use fw_web::tls::ensure_auto_tls;
use fw_web::{AuthStore, I18n, PreviewBackend, UnixDaemonBackend, WebBackend, WebConfig, WebState};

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
            store.enroll(&username, &secret).map_err(|e| e.to_string())?;
            store.save_file(&cli.auth_file).map_err(|e| e.to_string())?;

            let (cfg, _) = WebConfig::load_or_create(&config_path).map_err(|e| e.to_string())?;
            let slug = if let Some(custom) = login_path {
                cfg.set_login_slug(&custom).map_err(|e| e.to_string())?
            } else {
                cfg.login_slug()
            };

            println!("============================================================");
            println!("FWGuard Web Console Enrollment Complete");
            println!("  Username:        {username}");
            println!("  Login Path:      /{slug}  (8-char secret path)");
            println!("  Access URL:      https://<SERVER_IP>:8448/{slug}");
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
                    Some(ensure_auto_tls(&dir, &tls_sans).map_err(|e| e.to_string())?)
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
            let (config, _) =
                WebConfig::load_or_create(&config_path).map_err(|e| e.to_string())?;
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
                println!(
                    "fwguard-web listening on https://{bind}/{active_slug} (TLS 1.3)"
                );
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
