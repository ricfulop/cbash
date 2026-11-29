# Contributing to cbash

Contributions to both the CBASH-1 specification and the Rust reference implementation are welcome.

## Development setup

Requires Rust 1.78 or newer.

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Run the self-conformance check against your debug build:

```sh
cargo build
./target/debug/cbash conformance ./target/debug/cbash
```

## Adding a new provider driver

1. Add the variant to `ProviderKind` in `src/domain.rs`.
2. Register its `ProviderDescriptor` (binary name, isolation env var, and supported features) in `src/providers.rs`.
3. Add pure flag translation in `compile_plan` and interactive passthrough in `compile_chat_plan`.
4. Return `SpecError::Unsupported` (exit code `13`) for flags the backend does not support instead of dropping them silently.
5. Add unit tests for plan compilation and integration tests for `--dry-run`.
6. Update the provider matrix in `spec/CBASH-1.md` and `README.md`.

## Specification changes

Any change to flags, exit codes, or JSON output formats must update:

1. `spec/CBASH-1.md`
2. The corresponding JSON Schema under `spec/schemas/`
3. The conformance verifier in `src/conformance.rs`
