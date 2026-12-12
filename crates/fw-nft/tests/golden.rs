//! Golden-file acceptance for the canonical compiler (T012).
//!
//! The fixture pair `fixtures/policies/dual-stack.toml` and
//! `fixtures/nft/dual-stack.nft` is the reviewable contract for IPv4 + IPv6
//! output. If the compiler changes intentionally, the fixture changes in the
//! same commit.

use fw_nft::compile::{compile_checked, CompileInput, TableState};
use fw_policy::model::PolicyDocument;
use fw_testkit::{fixtures_dir, read_fixture};

fn compile_fixture() -> fw_nft::compile::CompiledPolicy {
    let text = read_fixture("policies/dual-stack.toml");
    let policy = PolicyDocument::from_toml(&text).expect("policy parses");
    compile_checked(CompileInput {
        policy: &policy,
        table_state: TableState::Absent,
    })
    .expect("policy compiles")
}

#[test]
fn dual_stack_output_matches_golden_file() {
    let compiled = compile_fixture();
    let golden = read_fixture("nft/dual-stack.nft");
    assert_eq!(
        compiled.text, golden,
        "compiled output drifted from fixtures/nft/dual-stack.nft"
    );
}

#[test]
fn golden_fixture_exists_where_the_test_expects_it() {
    let path = fixtures_dir().join("nft/dual-stack.nft");
    assert!(path.is_file(), "missing golden fixture {}", path.display());
}

#[test]
fn compilation_is_deterministic_across_runs() {
    let first = compile_fixture();
    let second = compile_fixture();
    assert_eq!(first.text, second.text);
    assert_eq!(first.policy_hash, second.policy_hash);
}

#[test]
fn present_table_emits_a_replacement_delete_first() {
    let text = read_fixture("policies/dual-stack.toml");
    let policy = PolicyDocument::from_toml(&text).expect("policy parses");
    let compiled = compile_checked(CompileInput {
        policy: &policy,
        table_state: TableState::Present,
    })
    .expect("compiles");
    let delete = "delete table inet fwguard_filter\n";
    let create = "table inet fwguard_filter {";
    let delete_at = compiled.text.find(delete).expect("delete present");
    let create_at = compiled.text.find(create).expect("table present");
    assert!(
        delete_at < create_at,
        "replacement must delete before create"
    );
}

#[test]
fn golden_output_contains_no_apply_or_flush_directive() {
    let golden = read_fixture("nft/dual-stack.nft");
    for forbidden in ["flush", "nft -f", "systemctl", "iptables"] {
        assert!(
            !golden.contains(forbidden),
            "golden output must not contain `{forbidden}`"
        );
    }
}
