# eco-retail-audit-registry

A tamper-evident audit registry that links records with cryptographic digest chains.

## Domain

This repository implements retail commerce behavior around products and order records.

## Run

```powershell
cargo run
```

## Validate

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --all-targets
```

## Architecture

- Typed Rust domain model
- Explicit error types
- Deterministic selection or integrity logic
- Unit tests
- GitHub Actions CI
