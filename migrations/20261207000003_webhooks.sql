-- Phase (e): webhooks.

-- One endpoint per tenant. Its signing secret is derived from a server key and
-- id, so it is never stored; replacing the webhook (new id) rotates the secret.
CREATE TABLE webhooks (
    tenant_id   uuid PRIMARY KEY REFERENCES tenants(id),
    id          uuid NOT NULL UNIQUE,
    url         text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Outbox of events to deliver, written in the same transaction as the state
-- change they report. Delivered to the tenant's webhook at send time.
CREATE TABLE webhook_deliveries (
    id               uuid PRIMARY KEY,
    tenant_id        uuid NOT NULL REFERENCES tenants(id),
    event            text NOT NULL,
    transaction_id   uuid REFERENCES transactions(id),
    status           text NOT NULL DEFAULT 'pending'
                     CHECK (status IN ('pending', 'delivered', 'failed')),
    attempts         integer NOT NULL DEFAULT 0,
    next_attempt_at  timestamptz NOT NULL DEFAULT now(),
    last_status      integer,
    last_error       text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    delivered_at     timestamptz
);
CREATE INDEX webhook_deliveries_due ON webhook_deliveries(next_attempt_at) WHERE status = 'pending';
CREATE INDEX webhook_deliveries_tenant ON webhook_deliveries(tenant_id, created_at DESC);
