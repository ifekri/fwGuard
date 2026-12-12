## Summary

<!-- Describe what this PR changes and why. Reference feature/requirement/issue IDs if applicable. -->

## Safety & Invariants Checklist

- [ ] No global `nft flush ruleset` or mutation of foreign firewall tables/chains
- [ ] All user/external inputs are parsed into typed structures (no shell interpolation or raw nft syntax)
- [ ] New or changed behavior includes deterministic unit tests (including negative/failure cases)
- [ ] Any unimplemented or Linux-VM-unverified capability is clearly labeled as such in docs/output
- [ ] Repository content, comments, and docs remain 100% English

## Verification

Paste the exact commands run and observed results:

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```
