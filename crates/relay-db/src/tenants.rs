//! Tenants and API keys.

use sqlx::PgPool;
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
