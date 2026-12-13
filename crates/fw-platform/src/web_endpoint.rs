//! Read-only discovery of the FWGuard Web Console endpoint and reachable host URLs.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::discovery::{detected_ssh_ports, HostReport};
use crate::interfaces::{format_url_host, rank_reachable_host_ips};

/// Default listening TCP port for `fwguard-web`.
pub const DEFAULT_WEB_PORT: u16 = 8448;

/// Effective bind & TLS mode parsed from `fwguard-web.service` and drop-in overrides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebConsoleBinding {
    /// True when bound to a non-loopback address (e.g. `0.0.0.0:8448`).
    pub public_bind: bool,
    /// True when TLS 1.3 is configured (`--tls-auto` or `--tls-cert`).
    pub tls_enabled: bool,
    /// Effective socket bind string (e.g. `0.0.0.0:8448`).
    pub bind_address: String,
    /// Effective TCP port.
    pub port: u16,
}

impl Default for WebConsoleBinding {
    fn default() -> Self {
        Self {
            public_bind: true,
            tls_enabled: true,
            bind_address: format!("0.0.0.0:{DEFAULT_WEB_PORT}"),
            port: DEFAULT_WEB_PORT,
        }
    }
}

/// Reachable Web Console URLs computed for the current host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAccessUrls {
    /// Effective unit bind/TLS configuration.
    pub binding: WebConsoleBinding,
    /// Best reachable host IP token, if any non-loopback address exists.
    pub primary_host_ip: Option<String>,
    /// Ordered reachable host IP tokens (bare IPv4/IPv6 strings, suitable for TLS SANs).
    pub host_ips: Vec<String>,
    /// Primary clickable browser URL for the operator terminal.
    pub primary_url: String,
    /// Secondary reachable URLs (e.g. IPv6 or loopback).
    pub alternate_urls: Vec<String>,
    /// Ready-to-run SSH port-forwarding fallback command using host IP and SSH port.
    pub ssh_tunnel_command: Option<String>,
}

/// Parse effective `fwguard-web` binding from base unit contents plus sorted drop-in `.conf` files.
pub fn parse_web_service_unit(base_unit: &str, dropins: &[&str]) -> WebConsoleBinding {
    let mut active_exec: Option<String> = None;

    for content in std::iter::once(&base_unit).chain(dropins.iter()) {
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("ExecStart=") {
                let cmd = rest.trim();
                if cmd.is_empty() {
                    active_exec = None;
                } else {
                    active_exec = Some(cmd.to_owned());
                }
            }
        }
    }

    let Some(exec_line) = active_exec else {
        return WebConsoleBinding::default();
    };

    let tokens: Vec<&str> = exec_line.split_whitespace().collect();
    let mut bind_addr: Option<SocketAddr> = None;
    let mut allow_public = false;
    let mut tls_enabled = false;

    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "--bind" {
            if let Some(val) = tokens.get(i + 1) {
                bind_addr = val.parse::<SocketAddr>().ok();
                i += 1;
            }
        } else if let Some(val) = tok.strip_prefix("--bind=") {
            bind_addr = val.parse::<SocketAddr>().ok();
        } else if tok == "--allow-public-bind" {
            allow_public = true;
        } else if tok == "--tls-auto"
            || tok.starts_with("--tls-auto=")
            || tok == "--tls-cert"
            || tok.starts_with("--tls-cert=")
        {
            tls_enabled = true;
        }
        i += 1;
    }

    let resolved =
        bind_addr.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], DEFAULT_WEB_PORT)));
    let public_bind = !resolved.ip().is_loopback() && allow_public && tls_enabled;

    WebConsoleBinding {
        public_bind,
        tls_enabled,
        bind_address: resolved.to_string(),
        port: resolved.port(),
    }
}

/// Inspect `<systemd_dir>/fwguard-web.service` and `<systemd_dir>/fwguard-web.service.d/*.conf`.
pub fn inspect_web_service_binding(systemd_dir: &Path) -> WebConsoleBinding {
    let unit_path = systemd_dir.join("fwguard-web.service");
    let Ok(base) = fs::read_to_string(&unit_path) else {
        return WebConsoleBinding::default();
    };

    let dropin_dir = systemd_dir.join("fwguard-web.service.d");
    let mut dropin_paths: Vec<PathBuf> = fs::read_dir(&dropin_dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("conf"))
        .collect();
    dropin_paths.sort();

    let mut dropin_strings = Vec::with_capacity(dropin_paths.len());
    for path in dropin_paths {
        if let Ok(text) = fs::read_to_string(path) {
            dropin_strings.push(text);
        }
    }
    let dropin_refs: Vec<&str> = dropin_strings.iter().map(String::as_str).collect();
    parse_web_service_unit(&base, &dropin_refs)
}

/// Build primary and alternate Web Console URLs tailored to the discovered host IPs & SSH port.
pub fn build_web_access_urls(
    report: &HostReport,
    binding: &WebConsoleBinding,
    path_segment: &str,
) -> WebAccessUrls {
    let host_ips = rank_reachable_host_ips(&report.interfaces);
    let primary_host_ip = host_ips.first().cloned();
    let slug = path_segment.trim_start_matches('/');
    let scheme = if binding.tls_enabled { "https" } else { "http" };
    let port = binding.port;

    let mut alternate_urls = Vec::new();
    let primary_url = if binding.public_bind {
        if let Some(ref primary) = primary_host_ip {
            for extra_ip in host_ips.iter().skip(1) {
                alternate_urls.push(format!(
                    "{scheme}://{}:{port}/{slug}",
                    format_url_host(extra_ip)
                ));
            }
            alternate_urls.push(format!("{scheme}://127.0.0.1:{port}/{slug}"));
            format!("{scheme}://{}:{port}/{slug}", format_url_host(primary))
        } else {
            format!("{scheme}://127.0.0.1:{port}/{slug}")
        }
    } else {
        format!("{scheme}://127.0.0.1:{port}/{slug}")
    };

    let ssh_port = detected_ssh_ports(report).first().copied().unwrap_or(22);
    let ssh_tunnel_command = primary_host_ip.as_ref().map(|ip| {
        let host = format_url_host(ip);
        if ssh_port == 22 {
            format!("ssh -L {port}:127.0.0.1:{port} <user>@{host}")
        } else {
            format!("ssh -p {ssh_port} -L {port}:127.0.0.1:{port} <user>@{host}")
        }
    });

    WebAccessUrls {
        binding: binding.clone(),
        primary_host_ip,
        host_ips,
        primary_url,
        alternate_urls,
        ssh_tunnel_command,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interfaces::parse_ip_addr;
    use crate::probe::FixtureProbeSource;
    use crate::runner::CommandRunner;
    use crate::testing::{FakeCommandRunner, FakeResponse};
    use crate::{discover, DiscoveryContext};

    fn fixture_ubuntu_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/hosts/ubuntu-24.04")
    }

    #[test]
    fn parses_public_tls_and_loopback_dropin_overrides() {
        let unit = r#"
[Service]
ExecStart=/usr/lib/fwguard/fwguard-web --auth-file /var/lib/fwguard-web/users.json serve --bind 0.0.0.0:8448 --allow-public-bind --tls-auto /var/lib/fwguard-web/tls --socket /run/fwguard/control.sock
"#;
        let pub_binding = parse_web_service_unit(unit, &[]);
        assert!(pub_binding.public_bind);
        assert!(pub_binding.tls_enabled);
        assert_eq!(pub_binding.port, 8448);

        let dropin = r#"
[Service]
ExecStart=
ExecStart=/usr/lib/fwguard/fwguard-web --auth-file /var/lib/fwguard-web/users.json serve --bind 127.0.0.1:8448 --socket /run/fwguard/control.sock
"#;
        let local_binding = parse_web_service_unit(unit, &[dropin]);
        assert!(!local_binding.public_bind);
        assert!(!local_binding.tls_enabled);
        assert_eq!(local_binding.bind_address, "127.0.0.1:8448");
    }

    #[test]
    fn builds_host_specific_public_url_and_ssh_tunnel() {
        let runner = FakeCommandRunner::new();
        runner.on(
            "/usr/sbin/nft --version",
            FakeResponse::ok("nftables v1.0.9\n"),
        );
        let probe = FixtureProbeSource::new(fixture_ubuntu_dir());
        let mut report = discover(&DiscoveryContext {
            runner: &runner as &dyn CommandRunner,
            probe: &probe,
            generated_at_utc: "2026-12-12T23:30:00Z",
        })
        .expect("discover");
        report.interfaces = parse_ip_addr(
            "2: eth0 inet 2.25.126.79/24 scope global eth0\n\
             2: eth0 inet6 2a02:4780:95:90bf::1/48 scope global\n\
             8: docker0 inet 172.16.0.1/16 scope global docker0\n",
        );
        report.ssh.config.ports = [9631].into_iter().collect();

        let urls = build_web_access_urls(&report, &WebConsoleBinding::default(), "a6kzKwIV");
        assert_eq!(urls.primary_url, "https://2.25.126.79:8448/a6kzKwIV");
        assert!(urls
            .alternate_urls
            .contains(&"https://[2a02:4780:95:90bf::1]:8448/a6kzKwIV".to_owned()));
        assert_eq!(
            urls.ssh_tunnel_command.as_deref(),
            Some("ssh -p 9631 -L 8448:127.0.0.1:8448 <user>@2.25.126.79")
        );
    }
}
