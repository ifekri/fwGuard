//! Daemon communication abstraction for `fwguard-web`.
//!
//! In production on Linux, `fwguard-web` communicates exclusively over the
//! scoped local Unix socket (`/run/fwguard/control.sock`) and never runs `nft`.
//! For local preview and deterministic integration tests, an in-process
//! [`PreviewBackend`] wraps [`fw_daemon::DaemonState`] with injectable fakes.

use std::path::PathBuf;
use std::sync::Mutex;

use fw_core::clock::SystemClock;
use fw_core::error::{ErrorCode, FwError};
use fw_daemon::{DaemonConfig, DaemonContext, DaemonState};
use fw_detectors::SensitivityProfile;
use fw_ipc::auth::PeerCredentials;
use fw_ipc::envelope::{RequestEnvelope, ResponseEnvelope};
use fw_ipc::method::Method;
use fw_platform::probe::FixtureProbeSource;
use fw_platform::testing::{FakeCommandRunner, FakeResponse};
use fw_recovery::TimerController;
use fw_store::Store;
use serde_json::{json, Value};

/// Backend transport consumed by Axum handlers.
pub trait WebBackend: Send + Sync {
    /// Call one daemon RPC method with typed parameters.
    fn call(
        &self,
        method: Method,
        expected_revision: Option<u64>,
        params: Value,
    ) -> Result<Value, FwError>;

    /// Update SSH Shield detector sensitivity (supported in preview/local daemon).
    fn set_sensitivity(&self, profile: SensitivityProfile) -> Result<(), FwError>;
}

/// Production Unix-socket client communicating with privileged `fwguardd`.
pub struct UnixDaemonBackend {
    socket_path: PathBuf,
}

impl UnixDaemonBackend {
    /// Connect to `fwguardd` at `socket_path`.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }
}

impl WebBackend for UnixDaemonBackend {
    fn call(
        &self,
        method: Method,
        expected_revision: Option<u64>,
        params: Value,
    ) -> Result<Value, FwError> {
        let mut req = RequestEnvelope::new(method, params);
        req.expected_revision = expected_revision;
        let resp: ResponseEnvelope = fw_daemon::server::send_unix_request(&self.socket_path, &req)?;
        if resp.ok {
            Ok(resp.result.unwrap_or(Value::Null))
        } else if let Some(err) = resp.error {
            Err(err.to_error())
        } else {
            Err(FwError::new(
                ErrorCode::InternalError,
                "daemon returned malformed error",
            ))
        }
    }

    fn set_sensitivity(&self, _profile: SensitivityProfile) -> Result<(), FwError> {
        Err(FwError::new(
            ErrorCode::FeatureNotAvailable,
            "runtime sensitivity change over Unix socket requires daemon config reload",
        ))
    }
}

struct PreviewTimer;
impl TimerController for PreviewTimer {
    fn arm(&self, _: fw_core::ids::TransactionId, _: &str) -> Result<(), FwError> {
        Ok(())
    }
    fn disarm(&self, _: fw_core::ids::TransactionId) -> Result<(), FwError> {
        Ok(())
    }
}

/// In-process preview & test backend backed by a real in-memory [`DaemonState`],
/// deterministic fixtures, and zero host firewall mutation.
pub struct PreviewBackend {
    state: Mutex<DaemonState>,
    runner: FakeCommandRunner,
    probe: FixtureProbeSource,
    recovery_dir: PathBuf,
}

impl Drop for PreviewBackend {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.recovery_dir);
    }
}

impl PreviewBackend {
    /// Construct an isolated in-memory preview backend using repository host fixtures.
    pub fn new(fixture_host_dir: PathBuf) -> Result<Self, FwError> {
        let recovery_dir =
            std::env::temp_dir().join(format!("fwguard-web-preview-{}", uuid::Uuid::new_v4()));
        let store = Store::open_in_memory()?;
        let config = DaemonConfig {
            recovery_dir: recovery_dir.clone(),
            boot_id: "preview-boot-1".to_owned(),
            ..DaemonConfig::default()
        };
        let state = DaemonState::new(store, config)?;

        let runner = FakeCommandRunner::new();
        let cand = recovery_dir.join("candidate.nft").display().to_string();
        let prev = recovery_dir.join("last-good.nft").display().to_string();
        let del = recovery_dir
            .join("rollback-delete-managed.nft")
            .display()
            .to_string();
        runner.on(
            "/usr/sbin/nft --version",
            FakeResponse::ok("nftables v1.0.9 (Old Doc Yak #3)\n"),
        );
        runner.on("/usr/bin/uname -m", FakeResponse::ok("x86_64\n"));
        runner.on(
            "/usr/bin/ip -o addr show",
            FakeResponse::ok(
                "1: lo inet 127.0.0.1/8 scope host lo\n2: eth0 inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\n2: eth0 inet6 2001:db8::10/64 scope global\n",
            ),
        );
        runner.on(
            "/usr/bin/ss -H -tulpn",
            FakeResponse::ok(
                "tcp LISTEN 0 128 0.0.0.0:9631 0.0.0.0:* users:((\"sshd\",pid=812,fd=3))\ntcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=920,fd=6))\n",
            ),
        );
        runner.on(
            "/usr/bin/ss -H -tnp",
            FakeResponse::ok(
                "ESTAB 0 0 192.0.2.10:9631 213.134.12.26:52000 users:((\"sshd\",pid=812,fd=4))\n",
            ),
        );
        runner.on(
            "/usr/sbin/sshd -T",
            FakeResponse::ok("port 9631\nlistenaddress 0.0.0.0:9631\nlistenaddress [::]:9631\n"),
        );
        runner.on(format!("/usr/sbin/nft -c -f {cand}"), FakeResponse::ok(""));
        runner.on(format!("/usr/sbin/nft -f {cand}"), FakeResponse::ok(""));
        runner.on(format!("/usr/sbin/nft -f {prev}"), FakeResponse::ok(""));
        runner.on(format!("/usr/sbin/nft -f {del}"), FakeResponse::ok(""));
        runner.on(
            "/usr/sbin/nft -j list ruleset",
            FakeResponse::ok(
                r#"{"nftables":[{"table":{"family":"inet","name":"fwguard_filter"}}]}"#,
            ),
        );
        let now_iso = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let sample_klog = format!(
            "{now_iso} srv kernel: [UFW BLOCK] IN=eth0 OUT= SRC=185.220.101.4 DST=192.0.2.10 LEN=40 TTL=52 PROTO=TCP SPT=51420 DPT=22 SYN\n\
             {now_iso} srv kernel: [UFW BLOCK] IN=eth0 OUT= SRC=45.95.147.22 DST=192.0.2.10 LEN=44 TTL=51 PROTO=TCP SPT=49821 DPT=445 SYN\n\
             {now_iso} srv kernel: [UFW BLOCK] IN=eth0 OUT= SRC=35.203.210.34 DST=192.0.2.10 LEN=44 TTL=243 PROTO=TCP SPT=54304 DPT=3389 SYN\n"
        );
        for cap in ["100", "200", "300", "400", "500", "600", "1000"] {
            runner.on(
                format!("/usr/bin/journalctl -k --no-pager -o short-iso -n {cap}"),
                FakeResponse::ok(sample_klog.clone()),
            );
        }

        let probe = FixtureProbeSource::new(fixture_host_dir);

        Ok(Self {
            state: Mutex::new(state),
            runner,
            probe,
            recovery_dir,
        })
    }

    /// Seed synthetic SSH attack events into the preview detector for local demo/testing.
    pub fn seed_sample_attack_wave(&self) {
        let timer = PreviewTimer;
        let clock = SystemClock;
        let ctx = DaemonContext {
            runner: &self.runner,
            probe: &self.probe,
            timer: &timer,
            clock: &clock,
        };
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let mut records = Vec::new();
        for i in 0..5u16 {
            records.push(fw_detectors::RawLogRecord {
                origin_source: "journald".to_owned(),
                line: format!(
                    "{now} srv sshd[100]: Failed password for invalid user admin from 203.0.113.45 port {} ssh2",
                    51000 + i
                ),
            });
        }
        let batch = fw_detectors::LogBatch {
            records,
            next_cursor: None,
            gap_detected: false,
        };
        if let Ok(mut guard) = self.state.lock() {
            let _ = guard.ingest_detector_batch(&ctx, "journald", &batch);
        }
    }
}

impl WebBackend for PreviewBackend {
    fn call(
        &self,
        method: Method,
        expected_revision: Option<u64>,
        params: Value,
    ) -> Result<Value, FwError> {
        let timer = PreviewTimer;
        let clock = SystemClock;
        let ctx = DaemonContext {
            runner: &self.runner,
            probe: &self.probe,
            timer: &timer,
            clock: &clock,
        };
        let mut req = RequestEnvelope::new(method, params);
        req.expected_revision = expected_revision;
        let root = PeerCredentials::new(0, 0, vec![]);
        let resp = self
            .state
            .lock()
            .map_err(|_| FwError::new(ErrorCode::InternalError, "preview lock poisoned"))?
            .handle_request(&ctx, Some(&root), &req);
        if resp.ok {
            Ok(resp.result.unwrap_or(json!({})))
        } else if let Some(err) = resp.error {
            Err(err.to_error())
        } else {
            Err(FwError::new(
                ErrorCode::InternalError,
                "preview daemon returned malformed error",
            ))
        }
    }

    fn set_sensitivity(&self, profile: SensitivityProfile) -> Result<(), FwError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| FwError::new(ErrorCode::InternalError, "preview lock poisoned"))?;
        guard.set_detector_config(profile.config());
        Ok(())
    }
}
