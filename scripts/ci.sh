#!/usr/bin/env bash
# Format, lint and test. Integration tests start their own containers unless
# RELAY_TEST_HORIZON_URL / RELAY_TEST_DATABASE_URL point at running services.
set -euo pipefail
export SQLX_OFFLINE=true
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
