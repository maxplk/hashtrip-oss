use crate::circuit_breaker::{scan_with_timeout, CircuitDecision};
use crate::config::EdgeConfig;
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use hashtrip_core::edm::EdmEngine;
use hashtrip_core::sse_buffer::RollingWindowBuffer;
use std::sync::Arc;
use tokio::sync::Mutex;

pub struct EdgeState {
    pub edm: Arc<EdmEngine>,
    pub config: EdgeConfig,
    pub sse_buffer: Mutex<RollingWindowBuffer>,
}

pub fn build_router(state: Arc<EdgeState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/v1/scan", post(scan_handler))
        .route("/v1/stream/scan", post(stream_scan_handler))
        .with_state(state)
}

async fn healthz_handler() -> impl IntoResponse {
    StatusCode::OK
}

async fn scan_handler(
    State(state): State<Arc<EdgeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = headers
        .get("x-original-uri")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("/v1/scan");

    let policy = state.config.get_policy(path);
    let now_unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let decision = scan_with_timeout(
        state.edm.clone(),
        body.to_vec(),
        policy.fail_closed,
        policy.scan_timeout_ms,
        now_unix_secs,
    )
    .await;

    match decision {
        CircuitDecision::Allow => StatusCode::OK.into_response(),
        CircuitDecision::BlockTimeout { fail_closed } => {
            if fail_closed {
                (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "Scan timed out (fail-closed enforced)",
                        "events": []
                    })),
                )
                    .into_response()
            } else {
                StatusCode::OK.into_response()
            }
        }
        CircuitDecision::BlockLeak(events) => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Secret leak detected",
                "events": events
            })),
        )
            .into_response(),
    }
}

async fn stream_scan_handler(
    State(state): State<Arc<EdgeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = headers
        .get("x-original-uri")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("/v1/stream/scan");

    let _policy = state.config.get_policy(path);
    let now_unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let events = {
        let mut buffer = state.sse_buffer.lock().await;
        buffer.push_and_scan(&body, &state.edm, now_unix_secs)
    };

    if events.is_empty() {
        StatusCode::OK.into_response()
    } else {
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Secret leak detected in SSE stream chunk",
                "events": events
            })),
        )
            .into_response()
    }
}

pub fn rewrite_auto_model(body_bytes: &[u8], fallback_model: &str) -> Vec<u8> {
    if let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(body_bytes) {
        if let Some(model_val) = v.get("model") {
            if let Some(s) = model_val.as_str() {
                if s.eq_ignore_ascii_case("auto") {
                    v["model"] = serde_json::Value::String(fallback_model.to_string());
                    if let Ok(new_bytes) = serde_json::to_vec(&v) {
                        return new_bytes;
                    }
                }
            }
        }
    }
    body_bytes.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use hashtrip_core::types::{BlastRadiusTier, SecretMeta};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn tests_proxy_scan_and_stream() {
        let edm = {
            let e = EdmEngine::new();
            e.set_pepper(1, b"pepper");
            let secret = b"secret-token-1";
            let digest = e.compute_digest(1, secret).unwrap();
            e.insert_digest(
                digest,
                SecretMeta {
                    secret_id: "API_KEY".to_string(),
                    pepper_version: 1,
                    blast_tier: BlastRadiusTier::AutoRevoke,
                    secret_len: secret.len(),
                    expires_at: None,
                },
            );
            e
        };

        let state = Arc::new(EdgeState {
            edm: Arc::new(edm),
            config: EdgeConfig::new(true, 15),
            sse_buffer: Mutex::new(RollingWindowBuffer::new(64)),
        });

        let app = build_router(state);

        // Test healthz
        let req = Request::builder()
            .uri("/healthz")
            .body(axum::body::Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Test clean scan
        let req = Request::builder()
            .method("POST")
            .uri("/v1/scan")
            .body(axum::body::Body::from("Hello clean world"))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Test leaked scan
        let req = Request::builder()
            .method("POST")
            .uri("/v1/scan")
            .body(axum::body::Body::from("My secret is secret-token-1"))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["events"][0]["secret_id"], "API_KEY");

        // Test stream scan (split secret)
        let req1 = Request::builder()
            .method("POST")
            .uri("/v1/stream/scan")
            .body(axum::body::Body::from("my token is secret-"))
            .unwrap();
        let res1 = app.clone().oneshot(req1).await.unwrap();
        assert_eq!(res1.status(), StatusCode::OK);

        let req2 = Request::builder()
            .method("POST")
            .uri("/v1/stream/scan")
            .body(axum::body::Body::from("token-1 here"))
            .unwrap();
        let res2 = app.oneshot(req2).await.unwrap();
        assert_eq!(res2.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_rewrite_auto_model() {
        let payload = b"{\"model\":\"auto\",\"messages\":[]}";
        let rewritten = rewrite_auto_model(payload, "gemini/gemini-3.5-flash-lite");
        let v: serde_json::Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(v["model"], "gemini/gemini-3.5-flash-lite");

        let payload_upper = b"{\"model\":\"AUTO\",\"messages\":[]}";
        let rewritten_upper = rewrite_auto_model(payload_upper, "gemini/gemini-3.5-flash-lite");
        let v_upper: serde_json::Value = serde_json::from_slice(&rewritten_upper).unwrap();
        assert_eq!(v_upper["model"], "gemini/gemini-3.5-flash-lite");

        let payload_other = b"{\"model\":\"gpt-4\",\"messages\":[]}";
        let rewritten_other = rewrite_auto_model(payload_other, "gemini/gemini-3.5-flash-lite");
        let v_other: serde_json::Value = serde_json::from_slice(&rewritten_other).unwrap();
        assert_eq!(v_other["model"], "gpt-4");
    }
}

