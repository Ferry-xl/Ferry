# Relay

A fee sponsorship relayer for Stellar. Apps send transactions signed by their
users; Relay wraps each one in a fee bump signed by a sponsor account and
submits it, so end users never need XLM for fees.

## Status

| Phase | Scope | State |
|---|---|---|
| 0 | Workspace, hashing/signing verified against testnet, local stack | done |
| a | Classic fee bump relay, status, idempotency, worker, health | done |
| b | Soroban transactions | next |
| c | Sponsored account creation, channel accounts | |
| d | Tenant budgets, policy, rate limits | |
| e | Webhooks, admin API | |

## Layout

```
crates/
  relay-stellar/  network IDs, tx hashing, keys, Horizon client, result-code mapping
  relay-core/     inner tx validation, fee math, fee bump building (no I/O)
  relay-db/       Postgres repositories (sqlx, compile-time checked)
  relay-worker/   submission state machine, poller, balance monitor, config (binary: relay-worker)
  relay-api/      axum HTTP API (binary: relay-api)
  relay-testkit/  quickstart + Postgres test environment, tx builders
migrations/       sqlx migrations
.sqlx/            offline query cache (regenerate with `cargo sqlx prepare --workspace`)
```

## Running locally

Requirements: Rust stable (1.85+, edition 2024), Docker, and
`cargo install sqlx-cli --no-default-features --features postgres,rustls`.

```sh
cp .env.example .env
docker compose up -d postgres stellar   # private network on :8000 (Horizon, RPC, friendbot)
```

Create and fund a sponsor account, then put its seed in `.env` as
`RELAY_SPONSOR_SECRET`:

```sh
curl "http://localhost:8000/friendbot?addr=<G... address of your sponsor>"
```

Run the API with the worker in the same process:

```sh
set -a; . ./.env; set +a
cargo run -p relay-api -- --all-in-one
```

Or run them separately with `cargo run -p relay-api` and `cargo run -p relay-worker`.
Migrations run at startup.

For OpenTelemetry traces: `docker compose --profile tracing up -d jaeger`, set
`OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4317`, and open http://localhost:16686.

### Configuration

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | required | Postgres connection string |
| `RELAY_HORIZON_URL` | required | Horizon base URL |
| `RELAY_NETWORK_PASSPHRASE` | required | Checked against Horizon at startup |
| `RELAY_SPONSOR_SECRET_NAME` | `RELAY_SPONSOR_SECRET` | Name of the secret holding the sponsor seed |
| `RELAY_ADMIN_TOKEN_NAME` | `RELAY_ADMIN_TOKEN` | Name of the secret holding the admin bearer token |
| `RELAY_BIND` | `127.0.0.1:8080` | Listen address |
| `RELAY_INCLUSION_FEE` | `100` | Inclusion fee per operation (stroops) |
| `RELAY_MAX_FEE` | `1000000` | Hard cap on any fee bump fee (stroops) |
| `RELAY_MAX_TIME_WINDOW_SECS` | `300` | Max allowed `max_time - now` on inner transactions |
| `RELAY_LOW_BALANCE_STROOPS` | 1,000 XLM | Sponsor balance alert threshold |
| `RELAY_POLL_INTERVAL_MS` | `1000` | Worker poll interval |
| `RELAY_BALANCE_CHECK_SECS` | `30` | Sponsor balance check interval |
| `RELAY_SHUTDOWN_GRACE_SECS` | `30` | Max wait for in-flight work on shutdown |

Secrets are read through the `SecretSource` trait (`relay_stellar::keys`). The
env implementation is the default; a KMS implementation can replace it without
touching callers. Seeds are held in zeroizing types and never logged.

## API (phase a)

All tenant endpoints take `Authorization: Bearer rk_...`.

**Create a tenant** (admin): `POST /admin/v1/tenants` with `{"name": "my-app"}`
and `Authorization: Bearer $RELAY_ADMIN_TOKEN`. Returns the API key once.

**Submit**: `POST /v1/transactions` with `{"xdr": "<signed inner envelope, base64>"}`.
An optional `Idempotency-Key` header makes retries safe: the same key with the
same body returns the original transaction (200); with a different body, 422.

- `202` with `status: "pending"` when the network accepted it.
- `409 duplicate_transaction` when the inner hash was already submitted.
- `422` with a validation code or the network's result code (e.g. `tx_bad_seq`),
  plus `transaction_id` when a record was created.

**Status**: `GET /v1/transactions/{id}` returns `status` (`submitting`,
`pending`, `success`, `failed`), hashes, `fee_bump_fee`, `fee_charged`,
`ledger`, `result_code` and `op_codes`.

**Health**: `GET /health`. `sponsor_low_balance: true` and `status: "degraded"`
when the sponsor is below threshold or its balance is unknown or stale.

### What the inner transaction must satisfy

- Signed for the configured network (checked against the source and op-source
  keys, then the source account's on-chain signers).
- Time bounds with a non-zero `max_time` at most `RELAY_MAX_TIME_WINDOW_SECS` ahead.
- Neither the sponsor nor a channel account may be the transaction source or
  any operation source.
- The inner `fee` may be 0; the sponsor pays `max(inclusion fee, inner rate) × (ops + 1)`.

### Retry behaviour

Submission uses Horizon's `/transactions_async`. The worker polls open
transactions until final:

| Outcome | Action |
|---|---|
| `PENDING` / `DUPLICATE` | poll; resubmit the same envelope every 15 s (same hash, so safe) |
| `TRY_AGAIN_LATER`, transport error, `tx_internal_error` | resubmit with backoff |
| `tx_insufficient_fee` | re-bump with double the fee, up to `RELAY_MAX_FEE` |
| `tx_too_late`, `tx_bad_seq`, other inner rejections | fail, no fee charged |
| outer-level rejection (`tx_no_account`, `tx_insufficient_balance`, ...) | fail and alert: sponsor problem |
| not in a ledger 30 s after `max_time` | fail as `tx_too_late` |

Before marking a resubmitted transaction failed for `tx_bad_seq`, the worker
looks it up by outer and inner hash, because a transaction that already
applied reports `tx_bad_seq` when sent again.

## Testing

```sh
./scripts/ci.sh
```

Unit tests cover hashing and signatures against real testnet transactions
(`crates/relay-stellar/tests/fixtures`), validation and fee math. Integration
tests (`crates/relay-api/tests`) start `stellar/quickstart` and Postgres with
testcontainers. To reuse the compose stack instead (faster):

```sh
RELAY_TEST_HORIZON_URL=http://localhost:8000 \
RELAY_TEST_DATABASE_URL=postgres://relay:relay@localhost:5432/relay \
cargo test --workspace
```
