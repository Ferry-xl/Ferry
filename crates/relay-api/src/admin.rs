//! Admin endpoints. Phase (a) has tenant creation only.

use axum::{Json, extract::State, http::StatusCode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    auth::{AdminAuth, generate_key},
    error::ApiError,
    state::AppState,
};

#[derive(Deserialize)]
pub struct CreateTenant {
    pub name: String,
}

#[derive(Serialize)]
pub struct CreatedTenant {
    pub tenant_id: Uuid,
    /// Shown once; only its hash is stored.
    pub api_key: String,
}

pub async fn create_tenant(
    _: AdminAuth,
    State(st): State<AppState>,
    Json(req): Json<CreateTenant>,
) -> Result<(StatusCode, Json<CreatedTenant>), ApiError> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 200 {
        return Err(ApiError::unprocessable(
            "invalid_name",
            "name must be 1-200 characters",
        ));
    }
    let tenant_id = relay_db::tenants::create_tenant(&st.pool, name).await?;
    let key = generate_key();
    relay_db::tenants::insert_api_key(&st.pool, tenant_id, &key.prefix, &key.hash).await?;
    tracing::info!(%tenant_id, "tenant created");
    Ok((
        StatusCode::CREATED,
        Json(CreatedTenant {
            tenant_id,
            api_key: key.token,
        }),
    ))
}
