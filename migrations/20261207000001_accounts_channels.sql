-- Phase (c): sponsored account creation through channel accounts.

ALTER TABLE transactions DROP CONSTRAINT transactions_kind_check;
ALTER TABLE transactions ADD CONSTRAINT transactions_kind_check
    CHECK (kind IN ('classic', 'soroban', 'create_account'));

-- Channel accounts that exist on-chain. A channel is leased to one account
-- request at a time, so its sequence number is never used concurrently.
CREATE TABLE channel_accounts (
    public_key    text PRIMARY KEY,
    lease_id      uuid,
    leased_until  timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    CHECK ((lease_id IS NULL) = (leased_until IS NULL))
);

-- A prepared account creation, waiting for the user's signature. Once
-- submitted it points at the sponsored transaction that carries it.
CREATE TABLE account_requests (
    id              uuid PRIMARY KEY,
    tenant_id       uuid NOT NULL REFERENCES tenants(id),
    account         text NOT NULL,
    channel         text NOT NULL REFERENCES channel_accounts(public_key),
    tx_hash         text NOT NULL UNIQUE,
    tx_xdr          text NOT NULL,
    max_time        timestamptz NOT NULL,
    transaction_id  uuid UNIQUE REFERENCES transactions(id),
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX account_requests_tenant_created ON account_requests(tenant_id, created_at DESC);

-- Spendable balance after reserves, including reserves locked by sponsorships.
ALTER TABLE sponsor_status ADD COLUMN available_stroops bigint;
