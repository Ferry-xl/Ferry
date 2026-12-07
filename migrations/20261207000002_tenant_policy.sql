-- Phase (d): tenant policy, budgets and rate limits.

-- NULL limits mean unlimited; NULL allow-lists mean anything is allowed.
CREATE TABLE tenant_policies (
    tenant_id                 uuid PRIMARY KEY REFERENCES tenants(id),
    -- Fee spend per UTC day, in stroops (100 XLM by default).
    daily_fee_budget_stroops  bigint DEFAULT 1000000000 CHECK (daily_fee_budget_stroops >= 0),
    -- Cap on any single fee bump's fee, in stroops.
    max_fee_per_tx_stroops    bigint CHECK (max_fee_per_tx_stroops > 0),
    -- Accounts whose reserves the sponsor locks for this tenant, ever.
    max_sponsored_accounts    integer DEFAULT 100 CHECK (max_sponsored_accounts >= 0),
    allow_soroban             boolean NOT NULL DEFAULT true,
    -- Operation type names, e.g. {Payment,ChangeTrust}.
    allowed_operations        text[],
    -- Contract addresses (C...) a Soroban transaction may invoke at top level.
    allowed_contracts         text[],
    rate_per_sec              integer NOT NULL DEFAULT 10 CHECK (rate_per_sec > 0),
    rate_burst                integer NOT NULL DEFAULT 20 CHECK (rate_burst > 0),
    updated_at                timestamptz NOT NULL DEFAULT now()
);
INSERT INTO tenant_policies (tenant_id) SELECT id FROM tenants;

-- Fees reserved or spent per tenant and UTC day. An open transaction holds
-- its current outer fee; finalizing replaces that with fee_charged.
CREATE TABLE tenant_usage (
    tenant_id    uuid NOT NULL REFERENCES tenants(id),
    day          date NOT NULL,
    fee_stroops  bigint NOT NULL DEFAULT 0,
    tx_count     integer NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, day)
);

-- Day whose budget a transaction is charged to.
ALTER TABLE transactions ADD COLUMN budget_day date NOT NULL DEFAULT (now() AT TIME ZONE 'utc')::date;

-- Accounts created (or being created) with this tenant's sponsorship.
ALTER TABLE tenants ADD COLUMN sponsored_accounts integer NOT NULL DEFAULT 0;
UPDATE tenants t SET sponsored_accounts = (
    SELECT count(*) FROM account_requests a JOIN transactions x ON x.id = a.transaction_id
    WHERE a.tenant_id = t.id AND x.status <> 'failed');

-- Transactions open at upgrade hold their current fee in today's budget.
INSERT INTO tenant_usage (tenant_id, day, fee_stroops, tx_count)
SELECT tenant_id, budget_day, sum(outer_fee), count(*) FROM transactions
WHERE status IN ('submitting', 'pending') GROUP BY tenant_id, budget_day;
