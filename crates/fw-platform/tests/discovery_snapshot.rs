//! End-to-end read-only discovery snapshots (T004, T010, T011).
//!
//! Each case builds a host from a deterministic probe source and a fake command
//! runner. The assertions pin the owner classification and capability state, and
//! every case verifies that discovery issued no mutating command.

use fw_platform::capability::{PlatformTier, SupportState};
use fw_platform::discovery::{discover, DiscoveryContext, HostReport};
use fw_platform::firewall::OwnerKind;
use fw_platform::testing::{FakeCommandRunner, FakeProbeSource, FakeResponse};

const GENERATED_AT: &str = "2026-12-01T12:00:00Z";

fn os_release(id: &str, version: &str, pretty: &str) -> String {
    format!(
        "PRETTY_NAME=\"{pretty}\"\nNAME=\"{id}\"\nVERSION_ID=\"{version}\"\nID={id}\nID_LIKE=debian\n"
    )
}

fn base_probe(id: &str, version: &str, pretty: &str) -> FakeProbeSource {
    FakeProbeSource::new()
        .with_file("/etc/os-release", os_release(id, version, pretty))
        .with_file("/proc/sys/kernel/osrelease", "6.8.0-45-generic\n")
        .with_file(
            "/proc/net/dev",
            "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n    lo: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n  eth0: 2 2 0 0 0 0 0 0 2 2 0 0 0 0 0 0\n",
        )
        .with_file("/proc/1/cgroup", "0::/init.scope\n")
}

fn base_runner() -> FakeCommandRunner {
    let runner = FakeCommandRunner::new();
    runner.on(
        "/usr/sbin/nft --version",
        FakeResponse::ok("nftables v1.0.9 (Old Doc Yak #3)\n"),
    );
    runner.on("/usr/bin/uname -m", FakeResponse::ok("x86_64\n"));
    runner.on(
        "/usr/bin/ip -o addr show",
        FakeResponse::ok(
            "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\\       valid_lft forever preferred_lft forever\n2: eth0    inet6 2001:db8::10/64 scope global\\       valid_lft forever preferred_lft forever\n",
        ),
    );
    runner.on(
        "/usr/bin/ss -H -tulpn",
        FakeResponse::ok("tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=900,fd=3))\n"),
    );
    runner.on("/usr/bin/ss -H -tnp", FakeResponse::ok(""));
    runner.on(
        "/usr/sbin/sshd -T",
        FakeResponse::ok("port 2222\nlistenaddress 0.0.0.0:2222\nlistenaddress [::]:2222\n"),
    );
    runner.on("/usr/sbin/iptables -S", FakeResponse::ok(""));
    runner.on(
        "/usr/bin/systemctl is-active firewalld",
        FakeResponse::ok("inactive\n"),
    );
    runner.on(
        "/usr/bin/systemctl is-active nftables",
        FakeResponse::ok("inactive\n"),
    );
    runner
}

fn run(probe: &FakeProbeSource, runner: &FakeCommandRunner) -> HostReport {
    discover(&DiscoveryContext {
        runner,
        probe,
        generated_at_utc: GENERATED_AT,
    })
    .expect("discovery succeeds")
}

fn assert_no_mutation(runner: &FakeCommandRunner) {
    for call in runner.calls() {
        assert!(
            !call.contains(" -f") && !call.contains("flush") && !call.contains(" add "),
            "read-only discovery issued a mutating command: {call}"
        );
    }
}

#[test]
fn supported_ubuntu_has_no_conflicting_owner() {
    let probe = base_probe("ubuntu", "24.04", "Ubuntu 24.04.1 LTS");
    let runner = base_runner();
    let report = run(&probe, &runner);

    assert_eq!(report.capability.state, SupportState::Supported);
    assert_eq!(report.capability.tier, PlatformTier::TierA);
    assert!(report.firewall.owners.is_empty());
    assert_eq!(
        report.ssh.config.ports.iter().copied().collect::<Vec<_>>(),
        vec![2222]
    );
    assert_eq!(report.listeners.len(), 1);
    assert!(report
        .interfaces
        .iter()
        .any(|interface| interface.name == "eth0"));
    assert_no_mutation(&runner);
}

#[test]
fn active_ufw_downgrades_to_observe_only() {
    let probe = base_probe("ubuntu", "24.04", "Ubuntu 24.04.1 LTS");
    let runner = base_runner();
    runner.on(
        "/usr/sbin/ufw status",
        FakeResponse::ok(
            "Status: active\n\nTo Action From\n-- ------ ----\n22/tcp ALLOW Anywhere\n",
        ),
    );
    runner.on(
        "/usr/sbin/nft -j list ruleset",
        FakeResponse::ok(
            r#"{"nftables":[{"table":{"family":"inet","name":"ufw"}},{"chain":{"family":"inet","table":"ufw","name":"input","hook":"input","prio":0,"type":"filter"}}]}"#,
        ),
    );
    let report = run(&probe, &runner);

    assert_eq!(report.capability.state, SupportState::ObserveOnly);
    assert!(report
        .firewall
        .owners
        .iter()
        .any(|owner| owner.kind == OwnerKind::Ufw && owner.active));
    assert_no_mutation(&runner);
}

#[test]
fn foreign_nft_owner_on_debian_downgrades_to_observe_only() {
    let probe = base_probe("debian", "12", "Debian GNU/Linux 12 (bookworm)");
    let runner = base_runner();
    runner.on(
        "/usr/sbin/nft -j list ruleset",
        FakeResponse::ok(
            r#"{"nftables":[{"table":{"family":"inet","name":"filter"}},{"chain":{"family":"inet","table":"filter","name":"input","hook":"input","prio":0,"type":"filter"}}]}"#,
        ),
    );
    let report = run(&probe, &runner);

    assert_eq!(report.capability.state, SupportState::ObserveOnly);
    assert!(report
        .firewall
        .owners
        .iter()
        .any(|owner| owner.kind == OwnerKind::ForeignNft && owner.id == "inet:filter"));
    assert!(report
        .firewall
        .foreign_tables
        .contains(&"inet filter".to_owned()));
    assert_no_mutation(&runner);
}

#[test]
fn unknown_distro_is_unsupported() {
    let probe = base_probe("alpine", "3.20", "Alpine Linux v3.20").with_file(
        "/etc/os-release",
        "PRETTY_NAME=\"Alpine Linux v3.20\"\nNAME=\"Alpine Linux\"\nVERSION_ID=3.20.3\nID=alpine\n",
    );
    let runner = base_runner();
    let report = run(&probe, &runner);
    assert_eq!(report.capability.state, SupportState::Unsupported);
    assert_no_mutation(&runner);
}

#[test]
fn missing_nft_is_unsupported() {
    let probe = base_probe("ubuntu", "24.04", "Ubuntu 24.04.1 LTS");
    let runner = FakeCommandRunner::new();
    runner.on("/usr/bin/uname -m", FakeResponse::ok("x86_64\n"));
    let report = run(&probe, &runner);
    assert_eq!(report.capability.state, SupportState::Unsupported);
    assert!(!report.nft.present);
}

#[test]
fn snapshot_is_stable_for_the_same_inputs() {
    let probe = base_probe("ubuntu", "24.04", "Ubuntu 24.04.1 LTS");
    let first = run(&probe, &base_runner());
    let second = run(&probe, &base_runner());
    assert_eq!(first, second);
}

#[test]
fn nonstandard_ssh_session_without_netid_column_is_discovered() {
    let probe = base_probe("ubuntu", "24.04", "Ubuntu 24.04.5 LTS").with_file(
        "/etc/nftables.conf",
        "#!/usr/sbin/nft -f\nflush ruleset\n",
    );
    let runner = base_runner();
    runner.on(
        "/usr/bin/systemctl is-enabled nftables",
        FakeResponse::fail(1, "disabled\n"),
    );
    runner.on(
        "/usr/sbin/sshd -T",
        FakeResponse::ok("port 9631\nlistenaddress [::]:9631\nlistenaddress 0.0.0.0:9631\n"),
    );
    runner.on(
        "/usr/bin/ss -H -tnp",
        FakeResponse::ok(
            "ESTAB 0      1500   2.25.126.79:9631 213.134.12.26:62533 users:((\"sshd\",pid=780387,fd=4))\n",
        ),
    );
    let report = run(&probe, &runner);

    assert_eq!(report.capability.state, SupportState::Supported);
    assert!(report.firewall.boot_loaders.is_empty());
    assert_eq!(
        report.ssh.config.ports.iter().copied().collect::<Vec<_>>(),
        vec![9631]
    );
    assert_eq!(report.ssh.sessions.len(), 1);
    assert_eq!(report.ssh.sessions[0].local_port, 9631);
    assert_eq!(report.ssh.sessions[0].peer_address, "213.134.12.26");
    assert_no_mutation(&runner);
}

#[test]
fn unprivileged_discovery_detects_ufw_via_systemd_and_never_false_cleans() {
    let probe = base_probe("ubuntu", "24.04", "Ubuntu 24.04.5 LTS");
    let runner = base_runner();
    runner.on(
        "/usr/sbin/nft -j list ruleset",
        FakeResponse::fail(1, "Operation not permitted"),
    );
    runner.on(
        "/usr/sbin/ufw status",
        FakeResponse::fail(1, "ERROR: You need to be root to run this script"),
    );
    runner.on(
        "/usr/bin/systemctl is-active ufw",
        FakeResponse::ok("active\n"),
    );
    let report = run(&probe, &runner);

    assert_eq!(report.capability.state, SupportState::ObserveOnly);
    assert!(report
        .firewall
        .owners
        .iter()
        .any(|owner| owner.kind == OwnerKind::Ufw && owner.active));
    assert_no_mutation(&runner);
}
