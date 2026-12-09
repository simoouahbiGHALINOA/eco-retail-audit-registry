# eco-retail-audit-registry

An append-only retail event registry with a verifiable SHA-256 digest chain.

## Features

- Records timestamped actor, action, subject, and detail fields in sequence.
- Links each event to the previous digest; the first event is anchored to a fixed genesis marker.
- Uses length-prefixed UTF-8 fields and a versioned domain separator to prevent ambiguous encodings.
- Rejects empty identities and timestamp regressions; verifies imported entries before accepting them.
- Detects changed event content, broken links, reordered sequences, and invalid timestamp order.

The registry is an integrity mechanism, not a signature or access-control system. Protecting who may append records and storing an independent trusted chain head are deployment responsibilities.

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

See [docs/architecture.md](docs/architecture.md) for record encoding and chain verification. A tailored project overview is available at [docs/index.html](docs/index.html).

SHA-256 is provided by the `sha2` crate. GitHub Actions validates formatting, lint, tests, and build. A separate Pages workflow can deploy the static `docs/` site when run by the repository owner.
