-- Tenants and API keys. Keys are stored as sha256 of the full token.
CREATE TABLE tenants (
    id          uuid PRIMARY KEY,
    name        text NOT NULL,
    status      text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE api_keys (
    id          uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants(id),
    prefix      text NOT NULL UNIQUE,
    key_hash    bytea NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    revoked_at  timestamptz
);
CREATE INDEX api_keys_tenant ON api_keys(tenant_id);

-- One row per sponsored inner transaction. inner_hash is unique across tenants.
CREATE TABLE transactions (
    id              uuid PRIMARY KEY,
    tenant_id       uuid NOT NULL REFERENCES tenants(id),
    inner_hash      text NOT NULL UNIQUE,
    outer_hash      text NOT NULL,
    kind            text NOT NULL CHECK (kind IN ('classic', 'soroban')),
    end_user        text NOT NULL,
    status          text NOT NULL CHECK (status IN ('submitting', 'pending', 'success', 'failed')),
    inner_xdr       text NOT NULL,
    outer_xdr       text NOT NULL,
    outer_fee       bigint NOT NULL,
    max_fee         bigint NOT NULL,
    inner_max_time  timestamptz NOT NULL,
    fee_charged     bigint,
    ledger          integer,
    result_code     text,
    op_codes        text[] NOT NULL DEFAULT '{}',
    attempts        integer NOT NULL DEFAULT 0,
    last_error      text,
    next_check_at   timestamptz NOT NULL DEFAULT now(),
    last_submit_at  timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX transactions_open ON transactions(next_check_at)
    WHERE status IN ('submitting', 'pending');
CREATE INDEX transactions_tenant_created ON transactions(tenant_id, created_at DESC);

-- Idempotency keys map to the transaction they created.
CREATE TABLE idempotency_keys (
    tenant_id       uuid NOT NULL REFERENCES tenants(id),
    key             text NOT NULL,
    request_hash    bytea NOT NULL,
    transaction_id  uuid NOT NULL REFERENCES transactions(id),
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, key)
);

-- Latest sponsor balance check, written by the worker, read by /health.
CREATE TABLE sponsor_status (
    account         text PRIMARY KEY,
    balance_stroops bigint NOT NULL,
    low             boolean NOT NULL,
    checked_at      timestamptz NOT NULL
);
