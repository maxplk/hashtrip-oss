# HashTrip OSS Architecture & Design

---

## 1. Crate Layout & Modularization
* **`hashtrip-core` (AGPL-3.0-only)**: Foundational types, normalization engine (`normalize_payload`), lock-free EDM store (`DashMap`), sliding-window HMAC-SHA256 matching, and SSE buffer (`RollingWindowBuffer`).
* **`hashtrip-hasher` (Apache-2.0)**: VPC-side daemon for dotenv/vault parsing, customer pepper application, memory zeroization, and gRPC sync streams (`EdgeGrpcStreamer`).
* **`hashtrip-edge` (AGPL-3.0-only)**: Axum gateway sidecar, circuit-breaker timeout enforcement (`scan_with_timeout`), and route policy evaluation (`EdgeConfig`).
* **`hashtrip-wasm` (AGPL-3.0-only)**: Client-side pre-flight heuristic scanner (`PreflightScanner`) and Wasm-bindgen wrapper (`scan_preflight_json`).

---

## 2. Zero-Knowledge Data Flow
1. **Customer VPC (Private)**: Raw secrets reside solely inside the secure customer VPC and are loaded into `RawVaultSecret` wrapped in `zeroize::Zeroizing<Vec<u8>>`.
2. **Local Hashing**: `VpcHasher` computes HMAC-SHA256 digests locally using customer-owned peppers.
3. **Transmission**: Raw secret bytes are wiped from RAM (`zeroize`). Only non-sensitive `SecretSyncRecord` metadata crosses VPC boundaries via gRPC / mTLS.
4. **Edge Gateway**: The AI gateway holds only irreversible HMAC digests and metadata tags. It cannot reverse digests to recover raw secrets even if compromised.

---

## 3. Normalization & Streaming Pipeline
Before Exact Data Matching, `normalize_payload` produces multiple normalized variants (raw, JSON/quote unescaped, URL-decoded, and up to 2 layers of Base64/Hex decoded variants). 

For streaming SSE responses or multi-turn chats, `RollingWindowBuffer` maintains a rolling ring-buffer to detect credentials split across chunk boundaries.

---

## 4. Open-Core Boundary
* **Open Source (`hashtrip-oss`)**: Core detection, hashing, edge proxy, Wasm client scanning, and supply-chain governance.
* **Commercial Enterprise (`hashtrip-enterprise`)**: Automated incident response (`hashtrip-revoker`), `AutoRevoke` deduplicated provider execution, and interactive Slack quarantine approval payloads (`SlackQuarantinePayload`).
