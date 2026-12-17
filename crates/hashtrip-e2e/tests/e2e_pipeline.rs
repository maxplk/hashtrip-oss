use hashtrip_core::edm::EdmEngine;
use hashtrip_core::types::{RedactedAuditEvent, SecretMeta};
use hashtrip_hasher::{parse_dotenv_str, VpcHasher};
use hashtrip_edge::{build_router, EdgeConfig, EdgeState};
use hashtrip_revoker::{MockRevocationProvider, RevocationOutcome, RevokerWorker};
use hashtrip_core::sse_buffer::RollingWindowBuffer;
use axum::http::Request;
use http_body_util::BodyExt;
use std::sync::Arc;
use tokio::sync::Mutex;
use tower::ServiceExt;

#[tokio::test]
async fn test_end_to_end_hashtrip_pipeline() {
    let dotenv_data = r#"
        # HashTrip E2E Test Secrets
        API_TOKEN_DEV=sk_live_devtoken9988776655
        DATABASE_URL_PROD=postgres://user:supersecurepassword123@localhost/db
    "#;

    let raw_secrets = parse_dotenv_str(dotenv_data).unwrap();
    assert_eq!(raw_secrets.len(), 2);

    let hasher = VpcHasher::new(1, b"e2e-secret-pepper-key");

    let edm = Arc::new(EdmEngine::new());
    edm.set_pepper(1, b"e2e-secret-pepper-key");

    let sync_records = hasher.sync_batch(raw_secrets, 1).unwrap();
    for rec in sync_records {
        let mut digest_arr = [0u8; 32];
        if let Ok(bytes) = hex::decode(&rec.digest_hex) {
            if bytes.len() == 32 {
                digest_arr.copy_from_slice(&bytes);
            }
        }
        edm.insert_digest(
            digest_arr,
            SecretMeta {
                secret_id: rec.secret_id,
                pepper_version: rec.pepper_version,
                blast_tier: rec.blast_tier,
                secret_len: rec.secret_len,
                expires_at: rec.expires_at,
            },
        );
    }

    let revocation_provider = MockRevocationProvider::new();
    let last_slack_payload = Arc::new(Mutex::new(None));
    let last_slack_clone = last_slack_payload.clone();

    let worker = RevokerWorker::new(provider_clone(&revocation_provider), move |payload| {
        let lp = last_slack_clone.clone();
        let p = payload.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                *lp.lock().await = Some(p);
            });
        })
        .join()
        .unwrap();
        Ok(())
    });

    let worker_arc = Arc::new(worker);

    let edge_state = Arc::new(EdgeState {
        edm: edm.clone(),
        config: EdgeConfig::new(true, 15),
        sse_buffer: Mutex::new(RollingWindowBuffer::new(128)),
    });

    let app = build_router(edge_state);

    let req = Request::builder()
        .method("POST")
        .uri("/v1/scan")
        .body(axum::body::Body::from("This is a completely clean prompt with no credentials."))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::OK);

    let req = Request::builder()
        .method("POST")
        .uri("/v1/scan")
        .body(axum::body::Body::from("Here is my dev token: sk_live_devtoken9988776655 use it wisely"))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::FORBIDDEN);

    let body_bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json_resp: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    let events: Vec<RedactedAuditEvent> = serde_json::from_value(json_resp["events"].clone()).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].secret_id, "API_TOKEN_DEV");
    assert!(!json_resp.to_string().contains("sk_live_devtoken9988776655"));

    let now = 1_700_000_000u64;
    for _ in 0..20 {
        let outcome = worker_arc.handle_event(&events[0], now).await.unwrap();
        if outcome == RevocationOutcome::Revoked {
            assert!(revocation_provider.is_revoked("API_TOKEN_DEV"));
        } else {
            assert_eq!(outcome, RevocationOutcome::SkippedDuplicate);
        }
    }

    let req = Request::builder()
        .method("POST")
        .uri("/v1/scan")
        .body(axum::body::Body::from("Connect via postgres://user:supersecurepassword123@localhost/db now"))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::FORBIDDEN);

    let body_bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json_resp: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    let quarantine_events: Vec<RedactedAuditEvent> = serde_json::from_value(json_resp["events"].clone()).unwrap();
    assert_eq!(quarantine_events.len(), 1);
    assert_eq!(quarantine_events[0].secret_id, "DATABASE_URL_PROD");

    let q_outcome = worker_arc.handle_event(&quarantine_events[0], now).await.unwrap();
    assert_eq!(q_outcome, RevocationOutcome::Quarantined);

    let slack_locked = last_slack_payload.lock().await;
    let slack_payload = slack_locked.as_ref().unwrap();
    assert!(slack_payload.text.contains("DATABASE_URL_PROD"));
    assert!(!slack_payload.text.contains("supersecurepassword123"));

    let edge_state_sse = Arc::new(EdgeState {
        edm: edm.clone(),
        config: EdgeConfig::new(true, 15),
        sse_buffer: Mutex::new(RollingWindowBuffer::new(128)),
    });
    let app_sse = build_router(edge_state_sse);

    let req1 = Request::builder()
        .method("POST")
        .uri("/v1/stream/scan")
        .body(axum::body::Body::from("data: token is sk_live_dev"))
        .unwrap();
    let res1 = app_sse.clone().oneshot(req1).await.unwrap();
    assert_eq!(res1.status(), axum::http::StatusCode::OK);

    let req2 = Request::builder()
        .method("POST")
        .uri("/v1/stream/scan")
        .body(axum::body::Body::from("token9988776655 end\n\n"))
        .unwrap();
    let res2 = app_sse.oneshot(req2).await.unwrap();
    assert_eq!(res2.status(), axum::http::StatusCode::FORBIDDEN);
}

fn provider_clone(p: &MockRevocationProvider) -> MockRevocationProvider {
    p.clone()
}
