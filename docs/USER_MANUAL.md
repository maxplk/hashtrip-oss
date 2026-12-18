# HashTrip OSS Operator & User Manual

---

## 1. Core Concepts
* **Customer VPC Hasher (`hashtrip-hasher`)**: Never transmits raw secrets. It loads raw secrets, applies customer HMAC peppers locally, emits non-sensitive `SecretSyncRecord` metadata (`digest`, `secret_id`, `pepper_version`, `blast_tier`, `secret_len`), and zeroizes raw secret bytes (`zeroize::Zeroizing`) immediately.
* **Edge Proxy (`hashtrip-edge`)**: An Axum-based HTTP proxy sitting inline at the AI gateway. It inspects prompts and responses against cached EDM digests without holding private customer peppers or raw secrets.
* **Wasm Pre-flight Scanner (`hashtrip-wasm`)**: A lightweight client-side heuristic scanner running in browser/Wasm runtimes in `< 1 ms` to catch high-entropy tokens and known prefix patterns before transmission.

---

## 2. Installation & Building
Add crates to your Cargo workspace or build directly from source:
```bash
cargo build --workspace --release
```

---

## 3. Configuration Reference (`EdgeConfig` & `RoutePolicy`)
Routing and failure policies at the edge are configured via `EdgeConfig`:

* **`EdgeConfig`**:
  * `routes`: `Vec<RoutePolicy>` (per-route prefix overrides)
  * `default_fail_closed`: `bool` (default `true`)
  * `default_scan_timeout_ms`: `u64` (default `15`)
* **`RoutePolicy`**:
  * `route_prefix`: `String` (e.g., `"/v1/chat"`)
  * `fail_closed`: `bool` (`true` returns HTTP `403` on scan timeout/error; `false` fails open with HTTP `200`)
  * `scan_timeout_ms`: `u64` (maximum allowed scan duration before circuit-breaker trip)

---

## 4. Pepper Rotation & Lease Eviction
* **Pepper Rotation**: `EdmEngine::set_pepper(version, pepper_bytes)` registers concurrent active keys to support dual-version zero-downtime rotation.
* **Retiring Peppers**: `EdmEngine::retire_pepper_version(version)` purges expired pepper versions and associated length buckets.
* **Dynamic Lease Expiry**: `EdmEngine::evict_expired(now_unix_secs)` evicts dynamic secrets whose `expires_at` timestamp has passed.

---

## 5. Troubleshooting & Audit Logging
When a secret is detected, the edge proxy returns HTTP `403 Forbidden` with a JSON payload containing `RedactedAuditEvent` entries. 

* **`RedactedAuditEvent` Structure**:
  * `secret_id`: Identifier of the matched secret.
  * `masked_hint`: Masked preview (e.g., `sk-li****2345`).
  * `byte_offset`: Location in the inspected payload.
  * `detection_kind`: `ExactMatch` or `HeuristicMatch`.
* **Zero Raw Secrets**: Logs and 403 responses never contain raw secret strings or pepper material.
