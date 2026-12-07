# Relay

A fee sponsorship relayer for Stellar. Apps send transactions signed by their
users; Relay wraps each one in a fee bump signed by a sponsor account and
submits it, so end users never need XLM for fees.

## Status

| Phase | Scope | State |
|---|---|---|
| 0 | Workspace, hashing/signing verified against testnet, local stack | done |
| a | Classic fee bump relay, status, idempotency, worker, health | done |
| b | Soroban transactions | done |
| c | Sponsored account creation, channel accounts | done |
| d | Tenant budgets, policy, rate limits | done |
| e | Webhooks, admin API | done |

## Layout

```
crates/
  relay-stellar/  network IDs, tx hashing, keys, Horizon and RPC clients, result-code mapping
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
| `RELAY_RPC_URL` | required | Stellar RPC URL (Soroban submission) |
| `RELAY_NETWORK_PASSPHRASE` | required | Checked against Horizon and RPC at startup |
| `RELAY_SPONSOR_SECRET_NAME` | `RELAY_SPONSOR_SECRET` | Name of the secret holding the sponsor seed |
| `RELAY_ADMIN_TOKEN_NAME` | `RELAY_ADMIN_TOKEN` | Name of the secret holding the admin bearer token |
| `RELAY_WEBHOOK_KEY_NAME` | `RELAY_WEBHOOK_KEY` | Name of the secret (32+ bytes) webhook secrets are derived from; webhooks are off when unset |
| `RELAY_WEBHOOK_ALLOW_INSECURE` | `false` | Allow http and private-network webhook URLs (local development only) |
| `RELAY_BIND` | `127.0.0.1:8080` | Listen address |
| `RELAY_INCLUSION_FEE` | `100` | Inclusion fee per operation (stroops) |
| `RELAY_MAX_FEE` | `1000000` | Cap on the inclusion part of any fee bump (stroops) |
| `RELAY_MAX_RESOURCE_FEE` | `50000000` | Cap on a Soroban transaction's declared resource fee (stroops) |
| `RELAY_MAX_TIME_WINDOW_SECS` | `300` | Max allowed `max_time - now` on inner transactions |
| `RELAY_CHANNEL_COUNT` | `4` | Channel accounts for account creation (max 1,000); `0` disables it |
| `RELAY_ACCOUNT_TTL_SECS` | `120` | How long a prepared account creation can be signed (at most `RELAY_MAX_TIME_WINDOW_SECS`) |
| `RELAY_LOW_BALANCE_STROOPS` | 1,000 XLM | Alert threshold for the sponsor's balance above its reserves |
| `RELAY_POLL_INTERVAL_MS` | `1000` | Worker poll interval |
| `RELAY_BALANCE_CHECK_SECS` | `30` | Sponsor balance check interval |
| `RELAY_SHUTDOWN_GRACE_SECS` | `30` | Max wait for in-flight work on shutdown |

Secrets are read through the `SecretSource` trait (`relay_stellar::keys`). The
env implementation is the default; a KMS implementation can replace it without
touching callers. Seeds are held in zeroizing types and never logged.

## API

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
`sponsor.available_stroops` is the balance above the sponsor's minimum, which
grows by one base reserve for every entry it sponsors. `channels` reports
`configured`, `ready` and `leased`; fewer ready than configured is degraded.

### What the inner transaction must satisfy

- Signed for the configured network (checked against the source and op-source
  keys, then the source account's on-chain signers).
- Time bounds with a non-zero `max_time` at most `RELAY_MAX_TIME_WINDOW_SECS` ahead.
- Neither the sponsor nor a channel account may be the transaction source or
  any operation source.
- The inner `fee` may be 0; the sponsor pays `max(inclusion fee, inner rate) × (ops + 1)`.

### Soroban transactions (phase b)

Send the inner transaction exactly as you would submit it yourself: simulated,
with `SorobanTransactionData` and auth entries attached, and signed. Relay:

- reads the resource fee from `SorobanTransactionData.resource_fee` and pays
  `resource_fee + max(inclusion fee, inner rate) × 2` (one op plus the bump);
- rejects `resource_fee_too_high` above `RELAY_MAX_RESOURCE_FEE`;
- rejects `forbidden_auth_address` if a sponsor or channel account signs any
  auth entry (including delegates);
- records the invoked contract ID and host function kind for policy (phase d);
- submits through RPC `sendTransaction` and tracks with `getTransaction`,
  falling back to Horizon by outer and inner hash.

The inner `fee` may be 0, even though it is below the resource fee. The
network accepts this when the transaction is fee-bumped; the integration
tests confirm it on protocol 30. `fee_charged` is the final fee after the
network refunds unused resources. For example, 11,917 stroops were reserved
and 7,042 charged, which matched the sponsor's balance change exactly.

### Sponsored account creation (phase c)

Relay creates accounts with a starting balance of 0 and the sponsor paying the
base reserve (CAP-33), so new users need no XLM at all:

```
source: channel account (fee 0, fee-bumped by the sponsor)
  BeginSponsoringFutureReserves(account)   source: sponsor
  CreateAccount(account, 0)                source: sponsor
  EndSponsoringFutureReserves              source: account
```

The last operation needs the new account's signature, so creation takes two
calls:

1. `POST /v1/accounts` with `{"account": "G..."}` returns `201` with `id`,
   `xdr` (the unsigned transaction), `hash`, `network_passphrase` and
   `expires_at`. `409 account_exists` if it already exists;
   `503 no_channel_available` if every channel is busy.
2. The user signs `xdr` (any wallet that signs a transaction envelope) and the
   app sends `POST /v1/accounts/{id}/submit` with `{"xdr": "<signed>"}`. Relay
   checks the transaction is unchanged (`transaction_mismatch`) and that the
   new account signed it (`bad_signature_or_network`), adds the channel and
   sponsor signatures, fee-bumps and submits it. Returns `202`; submitting
   again returns the same transaction.

`GET /v1/accounts/{id}` reports `status` (`prepared`, `expired`, then the
transaction's status) and the carrying `transaction`. The sponsor pays the fee
(400 stroops at the default rate) and locks 2 base reserves (1 XLM today) per
account; that XLM stays on the sponsor and counts against `available_stroops`.

**Channel accounts** provide sequence numbers for the transactions Relay
builds, so concurrent creations never contend on the sponsor's sequence. They
are derived from the sponsor seed (`sha256("relay/channel/v1" || seed || i)`),
so there are no extra secrets. At startup the worker creates any missing ones
with 0 XLM and sponsored reserves (1 XLM locked each). Each channel is leased
to one request at a time, from prepare until its transaction is final, or
until 60 s after `expires_at` if it is never submitted. Clients can never use
a channel as a transaction, operation or auth source. Changing the sponsor
seed changes the channels; the old ones keep their reserves locked until
merged.

### Tenant policy, budgets and rate limits (phase d)

Every tenant has a policy, created with these defaults:

| Field | Default | Meaning |
|---|---|---|
| `daily_fee_budget_stroops` | 1,000,000,000 (100 XLM) | Fees per UTC day |
| `max_fee_per_tx_stroops` | none | Cap on one fee bump's fee; also caps re-bumps |
| `max_sponsored_accounts` | 100 | Accounts the sponsor may create for the tenant, ever |
| `allow_soroban` | `true` | Allow Soroban transactions |
| `allowed_operations` | any | Operation type names, e.g. `["Payment", "ChangeTrust"]` |
| `allowed_contracts` | any | `C...` contracts a Soroban call may invoke at top level |
| `rate_per_sec`, `rate_burst` | 10, 20 | Write requests per second, per API instance |

`GET /admin/v1/tenants/{id}/policy` shows it; `PATCH` the same path changes
it. Omitted fields are kept, `null` removes a limit or allow-list, and
unknown fields, operation names or contract addresses are rejected
(`invalid_policy`). Changes apply to the next request.

| Check | Response |
|---|---|
| Operation, Soroban or contract not allowed | `403 operation_not_allowed` / `soroban_not_allowed` / `contract_not_allowed` |
| Fee above `max_fee_per_tx_stroops` | `422 fee_over_tenant_limit` |
| Daily budget would be exceeded | `429 budget_exceeded`, `Retry-After` until UTC midnight |
| Sponsored account cap reached | `403 account_limit_reached` |
| Rate limit | `429 rate_limited` with `Retry-After` |

**Budget accounting.** When a transaction is recorded, its fee bump fee is
held against today's budget in the same database transaction, so concurrent
requests cannot overspend. When it becomes final, the held amount is replaced
by `fee_charged` (0 if nothing was charged). A re-bump holds the extra fee
first; if that would exceed the budget, the transaction fails with
`budget_exceeded`. A failed account creation frees its slot under
`max_sponsored_accounts`.

`GET /v1/usage` (tenant key) shows today's `fee_stroops` (charged plus held),
the budget, `transactions`, `sponsored_accounts` and the account cap.

Limits:

- The contract allow-list checks the contract a transaction invokes directly,
  not the contracts that call goes on to invoke. It also rejects deployments
  and Wasm uploads, which invoke no contract.
- Rate limits apply to `POST` endpoints. Reads are not limited.
- Rate limits are kept in memory per process, so N API instances allow up to
  N times the rate. Budgets and the account cap are in Postgres and hold
  across instances.

### Webhooks (phase e)

A tenant registers one endpoint with `PUT /v1/webhook` and `{"url": "https://..."}`.
The response includes `secret` (`whsec_...`). It is shown only then; setting
the webhook again, even to the same URL, rotates it. `GET /v1/webhook` shows the
current endpoint, `DELETE` removes it, and `POST /v1/webhook/test` queues a
`webhook.test` event.

Events: `transaction.succeeded` and `transaction.failed`, sent once a
transaction is final, account creations included. They are written to an
outbox in the same database transaction that finalizes the transaction, so
none are lost or sent for a change that didn't commit. Body:

```json
{"id": "<event id>", "type": "transaction.succeeded", "created_at": "...",
 "data": { ...same fields as GET /v1/transactions/{id}..., "account_request_id": "<for account creations>"}}
```

Headers: `Relay-Event-Id` (stable across retries; use it to ignore
duplicates), `Relay-Event-Type`, and `Relay-Signature: t=<unix>,v1=<hex>`.
`v1` is `HMAC-SHA256(secret, "<t>.<raw body>")`. Check it with a
constant-time comparison and reject old `t` values.

Delivery is at least once. Any 2xx response is success. Otherwise Relay retries
after 10 s, 30 s, 1 min, 5 min, 15 min, 30 min, then 1, 3, 6 and 12 h (about a
day in all), then marks the event failed. `GET /v1/webhook/deliveries` shows
recent attempts and errors. Deliveries are made by the worker.

Secrets are not stored: each is `HMAC(webhook key, webhook id)`, so changing
`RELAY_WEBHOOK_KEY` rotates every tenant's secret at once.

Because tenants choose the URLs, Relay only calls `https` URLs with a public
host name. It refuses IP literals, `localhost` and names without a dot.
Addresses are checked when each connection is made, so a host name that
later resolves to a private, loopback, link-local or similar address (DNS
rebinding) is refused too. Redirects are not followed.

### Admin API (phase e)

All take `Authorization: Bearer $RELAY_ADMIN_TOKEN`. Lists are newest first,
take `limit` (1-100, default 50) and `before=<id>` for the next page.

| Endpoint | Purpose |
|---|---|
| `POST /admin/v1/tenants` | Create a tenant; returns its first API key |
| `GET /admin/v1/tenants`, `GET /admin/v1/tenants/{id}` | Tenants with status, sponsored accounts and today's fees |
| `PATCH /admin/v1/tenants/{id}` | `{"name"?, "status": "active" \| "suspended"}`. Suspended keys get 403; open transactions still finish |
| `GET`/`POST /admin/v1/tenants/{id}/keys` | List keys (prefix only) / add a key, shown once |
| `DELETE /admin/v1/tenants/{id}/keys/{key_id}` | Revoke a key |
| `GET`/`PATCH /admin/v1/tenants/{id}/policy` | Tenant policy (phase d) |
| `GET /admin/v1/transactions` | All tenants; filter by `tenant_id`, `status` |
| `GET /admin/v1/channels` | Channel accounts and their leases |

Tenants can list their own transactions with `GET /v1/transactions`, which
takes the same `status`, `before` and `limit` parameters.

### Retry behaviour

Classic transactions go through Horizon's `/transactions_async`, Soroban
ones through RPC `sendTransaction`; both are asynchronous. The worker polls
open transactions until final:

| Outcome | Action |
|---|---|
| `PENDING` / `DUPLICATE` | poll; resubmit the same envelope every 15 s (same hash, so safe) |
| `TRY_AGAIN_LATER`, transport error, `tx_internal_error` | resubmit with backoff |
| `tx_insufficient_fee` | re-bump with double the fee, up to `RELAY_MAX_FEE` |
| `tx_too_late`, `tx_bad_seq`, other inner rejections | fail, no fee charged |
| outer-level rejection (`tx_no_account`, `tx_insufficient_balance`, ...) | fail and alert: sponsor problem |
| re-bump would exceed the tenant's daily budget | fail as `budget_exceeded` |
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
