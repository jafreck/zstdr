## Summary

<!-- Describe what changed and why. -->

## Wire & Parity Compatibility

<!-- Note any impact on Zstandard 1.5.7 frame output, CLI flags, or C ↔ Rust interoperability. -->

## Checklist

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
- [ ] `cargo clippy --workspace --all-targets --no-default-features --locked -- -D warnings`
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked`
- [ ] `cargo test --workspace --locked`
- [ ] `python3 tools/parity/run_parity_suite.py --mode policy`
- [ ] `cargo package --workspace --locked`
