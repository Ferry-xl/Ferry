//! Health endpoint with the sponsor low-balance flag.

use axum::{Json, extract::State, http::StatusCode};
use serde::Serialize;
use time::OffsetDateTime;

use crate::state::AppState;

/// Balance data older than this is reported as stale.
const STALE_AFTER_SECS: i64 = 300;

#[derive(Serialize)]
pub struct Health {
    pub status: &'static str,
    pub database: bool,
    pub sponsor_low_balance: bool,
    pub sponsor: Option<SponsorHealth>,
    /// Channel accounts for account creation; absent when disabled.
    pub channels: Option<ChannelHealth>,
}

#[derive(Serialize)]
pub struct ChannelHealth {
    pub configured: usize,
    /// Created on-chain and recorded.
    pub ready: i64,
    pub leased: i64,
}

#[derive(Serialize)]
pub struct SponsorHealth {
    pub account: String,
    pub balance_stroops: i64,
    /// Balance above the sponsor's minimum (reserves, including sponsorships).
    pub available_stroops: Option<i64>,
    pub low: bool,
    pub stale: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub checked_at: OffsetDateTime,
}

pub async fn health(State(st): State<AppState>) -> (StatusCode, Json<Health>) {
    let sponsor = relay_db::sponsor::get(&st.pool, &st.sponsor_address()).await;
    let database = sponsor.is_ok();
    let sponsor = sponsor.ok().flatten().map(|s| SponsorHealth {
        stale: (OffsetDateTime::now_utc() - s.checked_at).whole_seconds() > STALE_AFTER_SECS,
        account: s.account,
        balance_stroops: s.balance_stroops,
        available_stroops: s.available_stroops,
        low: s.low,
        checked_at: s.checked_at,
    });
    let channels = if st.channels.is_empty() {
        None
    } else {
        relay_db::accounts::channel_counts(&st.pool, &st.channels.addresses())
            .await
            .ok()
            .map(|(ready, leased)| ChannelHealth {
                configured: st.channels.len(),
                ready,
                leased,
            })
    };
    let channels_missing = !st.channels.is_empty()
        && channels
            .as_ref()
            .is_none_or(|c| usize::try_from(c.ready).unwrap_or(0) < c.configured);
    let low = sponsor.as_ref().is_some_and(|s| s.low);
    // No fresh balance reading counts as degraded: we can't vouch for the sponsor.
    let unknown = sponsor.as_ref().is_none_or(|s| s.stale);
    let (code, status) = match (database, low || unknown || channels_missing) {
        (false, _) => (StatusCode::SERVICE_UNAVAILABLE, "down"),
        (true, true) => (StatusCode::OK, "degraded"),
        (true, false) => (StatusCode::OK, "ok"),
    };
    (
        code,
        Json(Health {
            status,
            database,
            sponsor_low_balance: low,
            sponsor,
            channels,
        }),
    )
}
