//! Tenants and API keys.

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct ApiKeyLookup {
    pub tenant_id: Uuid,
    pub key_hash: Vec<u8>,
    pub tenant_active: bool,
}

pub async fn create_tenant(pool: &PgPool, name: &str) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::now_v7();
    let mut db = pool.begin().await?;
    sqlx::query!("INSERT INTO tenants (id, name) VALUES ($1, $2)", id, name)
        .execute(&mut *db)
        .await?;
    // Every tenant starts with the default policy.
    sqlx::query!("INSERT INTO tenant_policies (tenant_id) VALUES ($1)", id)
        .execute(&mut *db)
        .await?;
    db.commit().await?;
    Ok(id)
}

pub async fn insert_api_key(
    pool: &PgPool,
    tenant_id: Uuid,
    prefix: &str,
    key_hash: &[u8],
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::now_v7();
    sqlx::query!(
        "INSERT INTO api_keys (id, tenant_id, prefix, key_hash) VALUES ($1, $2, $3, $4)",
        id,
        tenant_id,
        prefix,
        key_hash
    )
    .execute(pool)
    .await?;
    Ok(id)
}

/// Finds an unrevoked key by its public prefix.
pub async fn find_api_key(
    pool: &PgPool,
    prefix: &str,
) -> Result<Option<ApiKeyLookup>, sqlx::Error> {
    let row = sqlx::query!(
        r#"SELECT k.tenant_id, k.key_hash, t.status = 'active' AS "active!"
           FROM api_keys k JOIN tenants t ON t.id = k.tenant_id
           WHERE k.prefix = $1 AND k.revoked_at IS NULL"#,
        prefix
    )
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|r| ApiKeyLookup {
        tenant_id: r.tenant_id,
        key_hash: r.key_hash,
        tenant_active: r.active,
    }))
}

#[derive(Debug, Clone)]
pub struct TenantRow {
    pub id: Uuid,
    pub name: String,
    pub status: String,
    pub sponsored_accounts: i32,
    /// Fees charged or held today (UTC).
    pub fee_today: i64,
    pub created_at: OffsetDateTime,
}

/// Tenants newest first; `before` is an ID cursor.
pub async fn list(
    pool: &PgPool,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Vec<TenantRow>, sqlx::Error> {
    sqlx::query_as!(
        TenantRow,
        r#"SELECT t.id, t.name, t.status, t.sponsored_accounts,
                  COALESCE(u.fee_stroops, 0) AS "fee_today!", t.created_at
           FROM tenants t
           LEFT JOIN tenant_usage u
             ON u.tenant_id = t.id AND u.day = (now() AT TIME ZONE 'utc')::date
           WHERE ($1::uuid IS NULL OR t.id < $1)
           ORDER BY t.id DESC LIMIT $2"#,
        before,
        limit
    )
    .fetch_all(pool)
    .await
}

pub async fn get(pool: &PgPool, id: Uuid) -> Result<Option<TenantRow>, sqlx::Error> {
    sqlx::query_as!(
        TenantRow,
        r#"SELECT t.id, t.name, t.status, t.sponsored_accounts,
                  COALESCE(u.fee_stroops, 0) AS "fee_today!", t.created_at
           FROM tenants t
           LEFT JOIN tenant_usage u
             ON u.tenant_id = t.id AND u.day = (now() AT TIME ZONE 'utc')::date
           WHERE t.id = $1"#,
        id
    )
    .fetch_optional(pool)
    .await
}

/// Updates name and/or status. Returns false if the tenant does not exist.
pub async fn update(
    pool: &PgPool,
    id: Uuid,
    name: Option<&str>,
    status: Option<&str>,
) -> Result<bool, sqlx::Error> {
    let r = sqlx::query!(
        r#"UPDATE tenants SET name = COALESCE($2, name), status = COALESCE($3, status)
           WHERE id = $1"#,
        id,
        name,
        status
    )
    .execute(pool)
    .await?;
    Ok(r.rows_affected() == 1)
}

#[derive(Debug, Clone)]
pub struct ApiKeyRow {
    pub id: Uuid,
    pub prefix: String,
    pub created_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
}

pub async fn list_keys(pool: &PgPool, tenant_id: Uuid) -> Result<Vec<ApiKeyRow>, sqlx::Error> {
    sqlx::query_as!(
        ApiKeyRow,
        r#"SELECT id, prefix, created_at, revoked_at FROM api_keys
           WHERE tenant_id = $1 ORDER BY created_at"#,
        tenant_id
    )
    .fetch_all(pool)
    .await
}

/// Revokes a key. Returns false if it does not exist or is already revoked.
pub async fn revoke_key(pool: &PgPool, tenant_id: Uuid, key_id: Uuid) -> Result<bool, sqlx::Error> {
    let r = sqlx::query!(
        r#"UPDATE api_keys SET revoked_at = now()
           WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL"#,
        key_id,
        tenant_id
    )
    .execute(pool)
    .await?;
    Ok(r.rows_affected() == 1)
}
