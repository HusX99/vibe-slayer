## Summary

- What changed and why?

## Verification

- [ ] `cargo fmt --all -- --check` and `cargo clippy --locked --workspace --all-targets -- -D warnings`
- [ ] `cargo test --locked --workspace`
- [ ] JS SDK tests + `bash scripts/ci-typecheck.sh` + `node --test scripts/ci-contracts.test.js` (if touched)
- [ ] Added or updated regression tests covering the change

## Security & Compatibility

- [ ] Preserves `#![forbid(unsafe_code)]`, zero runtime JS dependencies, and Apache-2.0 license compatibility
- [ ] No breaking CLI/wire changes (or clearly documented for a major release)
