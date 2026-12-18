# HashTrip Security Overview
**Zero-Knowledge Secret Leak Prevention for AI & Edge Gateways**

HashTrip detects and blocks leaked credentials inline across LLM prompts, API payloads, and streaming SSE responses without ever exposing raw vault secrets outside the customer VPC.

---

### 1. Zero-Knowledge Trust Boundary
* **Raw secrets never leave the Customer VPC:** `VpcHasher` (`hashtrip-hasher`) computes HMAC-SHA256 digests locally and transmits only non-sensitive `SecretSyncRecord` metadata (`secret_id`, `pepper_version`, `blast_tier`, `secret_len`, `digest`) over mTLS/gRPC via `TonicEdgeClient`.
* **Memory hygiene:** Raw secret buffers in `RawVaultSecret` are wrapped in `zeroize::Zeroizing<Vec<u8>>` and wiped immediately on drop; values shorter than `MIN_SECRET_LEN` (8 bytes) are ignored.
* **Zero secret leakage in telemetry:** Both `RedactedAuditEvent` (HTTP `403` / logs) and `SlackQuarantinePayload` emit masked hints only (e.g., `sk-li****2345`). No raw payloads, unmasked secrets, or pepper keys appear in logs or error responses.
* **Zero-downtime rotation & lease eviction:** `EdmEngine` maintains concurrent versioned peppers (`set_pepper`, `retire_pepper_version`) and enforces automatic lease expiry (`evict_expired`) without gateway restarts.
* **Client-side isolation:** `PreflightScanner` (`hashtrip-wasm`) executes prefix and entropy heuristics purely in client memory with zero server-side digests, peppers, or vault secrets.

---

### 2. Detection Accuracy & Inline Performance
Before Exact Data Matching, `normalize_payload` recursively strips JSON/quote escapes, URL-decodes strings, and unwinds up to two layers of Base64/Hex encoding. For streaming traffic, `RollingWindowBuffer::push_and_scan` retains trailing sliding-window bytes so credentials split across SSE chunks are caught and blocked with HTTP `403`.

| Benchmark (`crates/hashtrip-core/benches/scan_latency.rs`) | Measured Latency | Target / Context |
| :--- | :--- | :--- |
| `normalize_clean_10kb` | **~44.1 µs** | Clean 10 KB payload normalization |
| `normalize_obfuscated_base64` | **~85.6 µs** | Multi-layer encoded payload normalization |
| `edm_scan_clean_10kb` | **~88.5 µs** | Well under 3 ms edge budget |
| `edm_scan_leak_10kb` | **~91.1 µs** | Well under 3 ms edge budget |
| `sse_buffer_push_and_scan` | **~30.2 µs** | Streaming SSE chunk-boundary scan |

Optimization relies on `SpanSignature` pre-filtering and variant/window deduplication to keep cryptographic EDM checks well inside the sub-millisecond budget.

---

### 3. Blast-Radius & Operational Safety
* **Configurable circuit breaker (`EdgeConfig`):** Enforces explicit timeout/failure policy per route—`fail_closed = true` blocks with HTTP `403 Forbidden`, while `fail_closed = false` fails open with HTTP `200 OK` (verified via `config`, `circuit_breaker`, and `proxy` test suites).
* **Tiered incident response (`hashtrip-enterprise`):** Commercial revocation workers separate `AutoRevoke` (idempotency-window deduplicated provider revocation to prevent retry storms) from `Quarantine` (redacted Slack approval alerts for high-impact production keys).

---

### 4. Open-Core Architecture & Supply-Chain Governance
| Repository | Visibility & License | Scope | Verified Release / CI |
| :--- | :--- | :--- | :--- |
| `maxplk/hashtrip-oss` | Public (`Apache-2.0` / `AGPL-3.0-only`) | `hashtrip-core`, `hashtrip-edge`, `hashtrip-hasher`, `hashtrip-wasm` | `v0.1.7` (`#c486eb94`), CI run `50341517823` (`success`) |
| `maxplk/hashtrip-enterprise` | Private (`LicenseRef-Commercial`) | `hashtrip-revoker`, `hashtrip-e2e` (Slack approvals, provider revocation, idempotency) | Pinned to `v0.1.7#c486eb94`, CI run `50343644176` (`success`) |

Both repositories enforce four automated GitHub Actions gates on every push: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `cargo deny check advisories bans sources licenses` (including `zip v9.10.0`, `Zlib` license allowance for `zlib-rs`, and strict `github.com/maxplk` source controls).
