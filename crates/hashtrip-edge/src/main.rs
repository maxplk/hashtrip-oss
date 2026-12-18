use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{any, get, post},
    Json, Router,
};
use futures_core::Stream;
use hashtrip_core::edm::EdmEngine;
use hashtrip_core::sse_buffer::RollingWindowBuffer;
use hashtrip_edge::circuit_breaker::{scan_with_timeout, CircuitDecision};
use hashtrip_edge::config::EdgeConfig;
use hashtrip_edge::proxy::EdgeState;
use hashtrip_hasher::{parse_dotenv_str, VpcHasher};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::sync::Mutex;

struct ProxyState {
    edge_state: Arc<EdgeState>,
    upstream_url: String,
    client: reqwest::Client,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let listen_addr = std::env::var("LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:9090".into());
    let upstream_url =
        std::env::var("UPSTREAM_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    let env_file_path = std::env::var("HASHTRIP_ENV_FILE").ok();

    println!(
        "[HashTrip Edge] Starting gateway proxy on {} -> upstream {}",
        listen_addr, upstream_url
    );

    let edm = Arc::new(EdmEngine::new());
    edm.set_pepper(1, b"hashtrip-default-tenant-pepper-32bytes-min!");

    if let Some(path) = env_file_path {
        if let Ok(content) = std::fs::read_to_string(&path) {
            if let Ok(raw_secrets) = parse_dotenv_str(&content) {
                let pepper_bytes = b"hashtrip-default-tenant-pepper-32bytes-min!";
                let hasher = VpcHasher::new(1, pepper_bytes);
                if let Ok(records) = hasher.sync_batch(raw_secrets, 1) {
                    let count = records.len();
                    for r in records {
                        if let Ok(digest_bytes) = decode_hex_local(&r.digest_hex) {
                            if digest_bytes.len() == 32 {
                                let mut digest_arr = [0u8; 32];
                                digest_arr.copy_from_slice(&digest_bytes);
                                let meta = hashtrip_core::types::SecretMeta {
                                    secret_id: r.secret_id,
                                    pepper_version: r.pepper_version,
                                    blast_tier: r.blast_tier,
                                    secret_len: r.secret_len,
                                    expires_at: r.expires_at,
                                };
                                edm.insert_digest(digest_arr, meta);
                            }
                        }
                    }
                    println!(
                        "[HashTrip Edge] Loaded {} secrets from .env file into EDM store.",
                        count
                    );
                }
            }
        }
    }

    let edge_state = Arc::new(EdgeState {
        edm,
        config: EdgeConfig::from_env(),
        sse_buffer: Mutex::new(RollingWindowBuffer::new(256)),
    });

    let proxy_state = Arc::new(ProxyState {
        edge_state,
        upstream_url,
        client: reqwest::Client::new(),
    });

    let app = Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route("/v1/scan", post(scan_proxy_handler))
        .route("/v1/stream/scan", post(stream_scan_proxy_handler))
        .fallback(any(catch_all_proxy_handler))
        .with_state(proxy_state);

    let addr: SocketAddr = listen_addr.parse()?;
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn scan_proxy_handler(
    State(state): State<Arc<ProxyState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let _body_str = match std::str::from_utf8(&body) {
        Ok(s) => s,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };

    let decision = scan_with_timeout(
        Arc::clone(&state.edge_state.edm),
        body.to_vec(),
        state.edge_state.config.default_fail_closed,
        state.edge_state.config.default_scan_timeout_ms,
        0,
    )
    .await;
    match decision {
        CircuitDecision::Allow => forward_to_upstream(state, headers, body, None).await,
        CircuitDecision::BlockTimeout { fail_closed } => {
            if fail_closed {
                (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "Request blocked due to scan timeout (fail-closed policy)",
                        "code": "HASHTRIP_SCAN_TIMEOUT"
                    })),
                )
                    .into_response()
            } else {
                forward_to_upstream(state, headers, body, None).await
            }
        }
        CircuitDecision::BlockLeak(audits) => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Secret leak detected by HashTrip Edge",
                "code": "HASHTRIP_SECRET_LEAK",
                "audit_events": audits
            })),
        )
            .into_response(),
    }
}

async fn stream_scan_proxy_handler(
    State(state): State<Arc<ProxyState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let _body_str = match std::str::from_utf8(&body) {
        Ok(s) => s,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };

    let audits = {
        let mut buf = state.edge_state.sse_buffer.lock().await;
        buf.push_and_scan(&body, &state.edge_state.edm, 0)
    };
    match audits {
        audits if audits.is_empty() => forward_to_upstream(state, headers, body, None).await,
        audits => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Secret leak detected across SSE chunk boundary",
                "code": "HASHTRIP_SSE_LEAK",
                "audit_events": audits
            })),
        )
            .into_response(),
    }
}

async fn catch_all_proxy_handler(
    State(state): State<Arc<ProxyState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body_str = std::str::from_utf8(&body).unwrap_or("");
    if !body_str.is_empty() {
        let decision = scan_with_timeout(
            Arc::clone(&state.edge_state.edm),
            body.to_vec(),
            state.edge_state.config.default_fail_closed,
            state.edge_state.config.default_scan_timeout_ms,
            0,
        )
        .await;
        match decision {
            CircuitDecision::BlockTimeout { fail_closed } if fail_closed => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "Request blocked due to scan timeout (fail-closed policy)",
                        "code": "HASHTRIP_SCAN_TIMEOUT"
                    })),
                )
                    .into_response();
            }
            CircuitDecision::BlockLeak(audits) => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "Secret leak detected by HashTrip Edge",
                        "code": "HASHTRIP_SECRET_LEAK",
                        "audit_events": audits
                    })),
                )
                    .into_response();
            }
            _ => {}
        }
    }

    forward_to_upstream(state, headers, body, Some((method, uri))).await
}

async fn forward_to_upstream(
    state: Arc<ProxyState>,
    headers: HeaderMap,
    body: Bytes,
    override_req: Option<(Method, Uri)>,
) -> Response {
    let fallback_model = std::env::var("HASHTRIP_AUTO_MODEL_FALLBACK")
        .unwrap_or_else(|_| "gemini/gemini-3.5-flash-lite".to_string());
    let rewritten_bytes = hashtrip_edge::proxy::rewrite_auto_model(&body, &fallback_model);
    let body = Bytes::from(rewritten_bytes);

    let (method, path_and_query) = if let Some((m, u)) = override_req {

        (
            m,
            u.path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/")
                .to_string(),
        )
    } else {
        (Method::POST, "/v1/chat/completions".to_string())
    };

    let target_url = format!(
        "{}{}",
        state.upstream_url.trim_end_matches('/'),
        path_and_query
    );

    let mut req_builder = state.client.request(method, &target_url);
    for (name, value) in headers.iter() {
        let name_str = name.as_str().to_ascii_lowercase();
        if name_str != "host"
            && name_str != "content-length"
            && name_str != "connection"
            && name_str != "keep-alive"
            && name_str != "proxy-authenticate"
            && name_str != "proxy-authorization"
            && name_str != "te"
            && name_str != "trailers"
            && name_str != "transfer-encoding"
            && name_str != "upgrade"
        {
            req_builder = req_builder.header(name, value);
        }
    }
    req_builder = req_builder.body(body);

    match req_builder.send().await {
        Ok(resp) => {
            let status = resp.status();
            let mut resp_builder = Response::builder().status(status);
            for (name, value) in resp.headers().iter() {
                let name_str = name.as_str().to_ascii_lowercase();
                if name_str != "connection"
                    && name_str != "keep-alive"
                    && name_str != "proxy-authenticate"
                    && name_str != "proxy-authorization"
                    && name_str != "te"
                    && name_str != "trailers"
                    && name_str != "transfer-encoding"
                    && name_str != "upgrade"
                    && name_str != "content-length"
                {
                    resp_builder = resp_builder.header(name, value);
                }
            }

            let (tx, rx) = tokio::sync::mpsc::channel(16);
            let upstream_stream = resp.bytes_stream();

            tokio::spawn(async move {
                use futures_core::Stream;
                use std::pin::Pin;
                use std::task::{Context, Poll};

                // We can poll upstream_stream or use try_next / next without futures_util if we poll or use Pin
                // Actually reqwest's bytes_stream() implements futures_core::Stream<Item = Result<Bytes, reqwest::Error>>
                struct ReqwestStreamWrapper<S> {
                    inner: S,
                }
                impl<S: Stream> Stream for ReqwestStreamWrapper<S> {
                    type Item = S::Item;
                    fn poll_next(
                        self: Pin<&mut Self>,
                        cx: &mut Context<'_>,
                    ) -> Poll<Option<Self::Item>> {
                        unsafe { self.map_unchecked_mut(|s| &mut s.inner).poll_next(cx) }
                    }
                }

                let wrapped = ReqwestStreamWrapper {
                    inner: upstream_stream,
                };
                let mut pinned = Box::pin(wrapped);

                loop {
                    let next_item = std::future::poll_fn(|cx| pinned.as_mut().poll_next(cx)).await;
                    match next_item {
                        Some(Ok(chunk)) => {
                            if tx.send(Ok(chunk)).await.is_err() {
                                break;
                            }
                        }
                        Some(Err(err)) => {
                            let io_err = std::io::Error::other(err.to_string());
                            let _ = tx.send(Err(io_err)).await;
                            break;
                        }
                        None => {
                            break;
                        }
                    }
                }
            });

            resp_builder
                .body(axum::body::Body::from_stream(MpscByteStream { rx }))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(_) => StatusCode::BAD_GATEWAY.into_response(),
    }
}
struct MpscByteStream {
    rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
}

impl Stream for MpscByteStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

fn decode_hex_local(hex_str: &str) -> Result<Vec<u8>, ()> {
    let bytes = hex_str.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = (chunk[0] as char).to_digit(16).ok_or(())?;
        let lo = (chunk[1] as char).to_digit(16).ok_or(())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}
