//! Phase (e): webhooks and the admin API.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode as AxStatus},
    routing::post,
};
use common::{ADMIN, CHANNELS, Harness};
use relay_stellar::{
    envelope::{decode_envelope, encode_envelope, into_v1},
    hash::tx_hash,
    keys::Keypair,
    xdr::{TransactionEnvelope, TransactionV1Envelope},
};
use relay_testkit::txbuilder::TxSpec;
use relay_worker::webhooks::sign;
use reqwest::StatusCode;
use serde_json::{Value, json};

#[derive(Clone, Default)]
struct Receiver {
    got: Arc<Mutex<Vec<(HeaderMap, Bytes)>>>,
    /// Requests to answer with 500 before accepting.
    fail_next: Arc<AtomicUsize>,
}

async fn receive(State(r): State<Receiver>, headers: HeaderMap, body: Bytes) -> AxStatus {
    let failing = r
        .fail_next
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok();
    if failing {
        return AxStatus::INTERNAL_SERVER_ERROR;
    }
    r.got.lock().unwrap().push((headers, body));
    AxStatus::NO_CONTENT
}

impl Receiver {
    async fn start() -> (Self, String) {
        let r = Self::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hooks", listener.local_addr().unwrap());
        let app = Router::new()
            .route("/hooks", post(receive))
            .with_state(r.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        (r, url)
    }

    /// Waits for an event matching `pred`; returns its headers and JSON body.
    async fn wait(&self, pred: impl Fn(&Value) -> bool) -> (HeaderMap, Bytes, Value) {
        for _ in 0..200 {
            let found = self.got.lock().unwrap().iter().find_map(|(h, b)| {
                let v: Value = serde_json::from_slice(b).ok()?;
                pred(&v).then(|| (h.clone(), b.clone(), v))
            });
            if let Some(f) = found {
                return f;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("no matching webhook received");
    }
}

#[tokio::test]
async fn webhooks_and_admin() {
    let h = Harness::start().await;
    let (rx, url) = Receiver::start().await;
    let secret = webhook_setup(&h, &url).await;
    signed_test_event(&h, &rx, &secret).await;
    transaction_events(&h, &rx, &secret).await;
    account_creation_event(&h, &rx).await;
    failed_delivery_is_retried(&h, &rx).await;
    rotation_and_removal(&h, &rx, &url).await;
    admin_tenants_and_keys(&h).await;
    transaction_listing(&h).await;
    h.shutdown.cancel();
}

async fn webhook_setup(h: &Harness, url: &str) -> String {
    let put = |u: &str| {
        h.http
            .put(format!("{}/v1/webhook", h.base))
            .bearer_auth(&h.key)
            .json(&json!({ "url": u }))
            .send()
    };
    let r = put("ftp://hooks.example.com/").await.unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"]["code"],
        "invalid_webhook_url"
    );

    let r = h
        .http
        .get(format!("{}/v1/webhook", h.base))
        .bearer_auth(&h.key)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    let set: Value = put(url).await.unwrap().json().await.unwrap();
    assert_eq!(set["url"], url);
    let secret = set["secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("whsec_"));

    let got = h.get("/v1/webhook").await;
    assert_eq!(got["id"], set["id"]);
    assert!(got.get("secret").is_none(), "secret is shown only when set");
    secret
}

/// Checks `Relay-Signature` the way a receiver would.
fn assert_signed(headers: &HeaderMap, body: &[u8], secret: &str) {
    let sig = headers["relay-signature"].to_str().unwrap();
    let (t, v1) = sig.split_once(",v1=").unwrap();
    let t: i64 = t.strip_prefix("t=").unwrap().parse().unwrap();
    assert_eq!(v1, sign(secret, t, body), "signature must verify");
    let age = time::OffsetDateTime::now_utc().unix_timestamp() - t;
    assert!((0..60).contains(&age), "fresh timestamp");
}

async fn signed_test_event(h: &Harness, rx: &Receiver, secret: &str) {
    let (s, queued) = h.post("/v1/webhook/test", json!({})).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{queued}");
    let id = queued["delivery_id"].as_str().unwrap().to_owned();
    let (headers, body, v) = rx.wait(|v| v["id"] == id.as_str()).await;
    assert_eq!(v["type"], "webhook.test");
    assert_eq!(headers["relay-event-id"], id.as_str());
    assert_eq!(headers["relay-event-type"], "webhook.test");
    assert_signed(&headers, &body, secret);
    // A receiver with the wrong secret rejects it.
    let sig = headers["relay-signature"].to_str().unwrap();
    let (t, v1) = sig.split_once(",v1=").unwrap();
    let t: i64 = t.strip_prefix("t=").unwrap().parse().unwrap();
    assert_ne!(v1, sign("whsec_wrong", t, &body));
}

async fn transaction_events(h: &Harness, rx: &Receiver, secret: &str) {
    let user = h.stellar.funded_keypair().await.unwrap();
    let dest = h.stellar.funded_keypair().await.unwrap();
    let seq = h.stellar.sequence(&user.address()).await.unwrap();

    let ok = TxSpec::payment(seq + 1, dest.public_key(), 1)
        .sign(&user, &[&user], h.net())
        .unwrap();
    let (_, b) = h.submit(&ok, None).await;
    let tx_id = b["id"].as_str().unwrap().to_owned();
    let (headers, body, v) = rx.wait(|v| v["data"]["id"] == tx_id.as_str()).await;
    assert_eq!(v["type"], "transaction.succeeded", "{v}");
    assert_eq!(v["data"]["status"], "success");
    assert_eq!(v["data"]["kind"], "classic");
    assert!(v["data"]["fee_charged"].as_i64().unwrap() > 0);
    assert_signed(&headers, &body, secret);

    // Applied but failed (no such destination): reported as failed.
    let missing = Keypair::from_raw(&rand::random());
    let bad = TxSpec::payment(seq + 2, missing.public_key(), 1)
        .sign(&user, &[&user], h.net())
        .unwrap();
    let (_, b) = h.submit(&bad, None).await;
    let tx_id = b["id"].as_str().unwrap().to_owned();
    let (_, _, v) = rx.wait(|v| v["data"]["id"] == tx_id.as_str()).await;
    assert_eq!(v["type"], "transaction.failed");
    assert_eq!(v["data"]["result_code"], "tx_failed");
    assert_eq!(v["data"]["op_codes"], json!(["payment_no_destination"]));
}

async fn account_creation_event(h: &Harness, rx: &Receiver) {
    let user = Keypair::from_raw(&rand::random());
    let (s, p) = h
        .post("/v1/accounts", json!({"account": user.address()}))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    let id = p["id"].as_str().unwrap().to_owned();
    let env = into_v1(decode_envelope(p["xdr"].as_str().unwrap()).unwrap()).unwrap();
    let hash = tx_hash(h.net().id(), &env.tx).unwrap();
    let signed = encode_envelope(&TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: env.tx,
        signatures: vec![user.sign_hash(&hash).unwrap()].try_into().unwrap(),
    }))
    .unwrap();
    let (s, b) = h
        .post(&format!("/v1/accounts/{id}/submit"), json!({"xdr": signed}))
        .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{b}");
    let (_, _, v) = rx
        .wait(|v| v["data"]["account_request_id"] == id.as_str())
        .await;
    assert_eq!(v["type"], "transaction.succeeded");
    assert_eq!(v["data"]["kind"], "create_account");
    assert_eq!(v["data"]["end_user"], user.address());
}

async fn failed_delivery_is_retried(h: &Harness, rx: &Receiver) {
    rx.fail_next.store(1, Ordering::SeqCst);
    let (_, queued) = h.post("/v1/webhook/test", json!({})).await;
    let id = queued["delivery_id"].as_str().unwrap().to_owned();

    let mut seen_failure = false;
    for _ in 0..40 {
        let list = h.get("/v1/webhook/deliveries?limit=10").await;
        let d = list
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["id"] == id.as_str())
            .cloned()
            .unwrap();
        if d["status"] == "pending" && d["attempts"] == 1 {
            assert_eq!(d["last_status"], 500, "{d}");
            seen_failure = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(seen_failure, "first attempt should fail and stay pending");

    // The first retry is 10 s later.
    rx.wait(|v| v["id"] == id.as_str()).await;
    for _ in 0..50 {
        let list = h.get("/v1/webhook/deliveries").await;
        let d = list
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["id"] == id.as_str())
            .cloned()
            .unwrap();
        if d["status"] == "delivered" {
            assert_eq!(d["attempts"], 2);
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("delivery not marked delivered");
}

async fn rotation_and_removal(h: &Harness, rx: &Receiver, url: &str) {
    let first = h.get("/v1/webhook").await;
    let again: Value = h
        .http
        .put(format!("{}/v1/webhook", h.base))
        .bearer_auth(&h.key)
        .json(&json!({ "url": url }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(again["id"], first["id"]);
    let new_secret = again["secret"].as_str().unwrap().to_owned();

    let (_, queued) = h.post("/v1/webhook/test", json!({})).await;
    let id = queued["delivery_id"].as_str().unwrap().to_owned();
    let (headers, body, _) = rx.wait(|v| v["id"] == id.as_str()).await;
    assert_signed(&headers, &body, &new_secret);

    let r = h
        .http
        .delete(format!("{}/v1/webhook", h.base))
        .bearer_auth(&h.key)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let (s, _) = h.post("/v1/webhook/test", json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

async fn admin(
    h: &Harness,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = h
        .http
        .request(method, format!("{}{path}", h.base))
        .bearer_auth(ADMIN);
    if let Some(b) = body {
        req = req.json(&b);
    }
    let r = req.send().await.unwrap();
    let s = r.status();
    let text = r.text().await.unwrap();
    (s, serde_json::from_str(&text).unwrap_or(Value::Null))
}

async fn admin_tenants_and_keys(h: &Harness) {
    use reqwest::Method;
    let (tenant, key) = h.new_tenant("admin-target").await;

    let (s, list) = admin(h, Method::GET, "/admin/v1/tenants?limit=100", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        list.as_array()
            .unwrap()
            .iter()
            .any(|t| t["id"] == tenant.as_str())
    );
    let (_, page) = admin(h, Method::GET, "/admin/v1/tenants?limit=1", None).await;
    assert_eq!(page.as_array().unwrap().len(), 1);
    let (s, _) = admin(h, Method::GET, "/admin/v1/tenants?limit=0", None).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let (_, t) = admin(h, Method::GET, &format!("/admin/v1/tenants/{tenant}"), None).await;
    assert_eq!(t["name"], "admin-target");
    assert_eq!(t["status"], "active");

    // Suspension blocks the tenant's keys; reactivation restores them.
    let path = format!("/admin/v1/tenants/{tenant}");
    let (s, t) = admin(
        h,
        Method::PATCH,
        &path,
        Some(json!({"status": "suspended"})),
    )
    .await;
    assert_eq!(
        (s, t["status"].clone()),
        (StatusCode::OK, json!("suspended"))
    );
    let r = h
        .post_as(&key, "/v1/transactions", json!({"xdr": "AAAA"}))
        .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let (s, _) = admin(h, Method::PATCH, &path, Some(json!({"status": "deleted"}))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    admin(
        h,
        Method::PATCH,
        &path,
        Some(json!({"status": "active", "name": "renamed"})),
    )
    .await;
    let r = h
        .post_as(&key, "/v1/transactions", json!({"xdr": "AAAA"}))
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY, "active again");

    // Key rotation: add a key, revoke the old one.
    let keys_path = format!("/admin/v1/tenants/{tenant}/keys");
    let (s, created) = admin(h, Method::POST, &keys_path, None).await;
    assert_eq!(s, StatusCode::CREATED);
    let new_key = created["api_key"].as_str().unwrap().to_owned();
    let (_, keys) = admin(h, Method::GET, &keys_path, None).await;
    let keys = keys.as_array().unwrap();
    assert_eq!(keys.len(), 2);
    assert!(
        keys.iter().all(|k| k.get("api_key").is_none()),
        "keys are never shown again"
    );
    let old_id = keys.iter().find(|k| k["id"] != created["id"]).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (s, _) = admin(h, Method::DELETE, &format!("{keys_path}/{old_id}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = admin(h, Method::DELETE, &format!("{keys_path}/{old_id}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let r = h
        .post_as(&key, "/v1/transactions", json!({"xdr": "AAAA"}))
        .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "revoked key");
    let r = h
        .post_as(&new_key, "/v1/transactions", json!({"xdr": "AAAA"}))
        .await;
    assert_eq!(
        r.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "new key works"
    );

    let (_, channels) = admin(h, Method::GET, "/admin/v1/channels", None).await;
    assert_eq!(channels.as_array().unwrap().len(), CHANNELS as usize);

    let r = h
        .http
        .get(format!("{}/admin/v1/tenants", h.base))
        .bearer_auth(&h.key)
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::UNAUTHORIZED,
        "tenant keys are not admin"
    );
}

async fn transaction_listing(h: &Harness) {
    use reqwest::Method;
    let mine = h.get("/v1/transactions?limit=100").await;
    let mine = mine.as_array().unwrap();
    assert!(mine.len() >= 3, "{mine:?}");
    let ids: Vec<&str> = mine.iter().map(|t| t["id"].as_str().unwrap()).collect();
    let mut sorted = ids.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(ids, sorted, "newest first");

    // Pagination with the ID cursor.
    let page1 = h.get("/v1/transactions?limit=1").await;
    let first = page1[0]["id"].as_str().unwrap();
    let page2 = h
        .get(&format!("/v1/transactions?limit=1&before={first}"))
        .await;
    assert_eq!(page2[0]["id"], ids[1]);

    let failed = h.get("/v1/transactions?status=failed").await;
    assert!(
        failed
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["status"] == "failed")
    );
    let bad = h.get("/v1/transactions?status=done").await;
    assert_eq!(bad["error"]["code"], "invalid_status");

    // Another tenant sees none of these; the admin sees them with tenant IDs.
    let (_, other_key) = h.new_tenant("other").await;
    assert_eq!(h.get_as(&other_key, "/v1/transactions").await, json!([]));
    let (_, all) = admin(h, Method::GET, "/admin/v1/transactions?limit=100", None).await;
    let all = all.as_array().unwrap();
    assert!(all.iter().any(|t| t["id"] == ids[0]));
    let tenant_id = all.iter().find(|t| t["id"] == ids[0]).unwrap()["tenant_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, filtered) = admin(
        h,
        Method::GET,
        &format!("/admin/v1/transactions?tenant_id={tenant_id}&limit=100"),
        None,
    )
    .await;
    assert_eq!(filtered.as_array().unwrap().len(), mine.len());
}
