# HashTrip Edge & Gateway

## Auto-Model Fallback

HashTrip Edge supports an optional environment variable `HASHTRIP_AUTO_MODEL_FALLBACK` (defaulting to `gemini/gemini-3.5-flash-lite`). When configured, incoming requests with `"model": "auto"` (case-insensitive) on chat/completions endpoints are transparently rewritten to the fallback model before being forwarded upstream.

### Security Invariants & Ordering
- **Strict Pre-Rewrite Scanning**: EDM secret scanning (`scan_with_timeout`) and fail-closed security policies always run strictly *before* any model rewriting or upstream proxying takes place.
- **Fail-Closed Protection**: If a secret leak or timeout occurs, the request is immediately rejected with `403 Forbidden` prior to any upstream interaction or logging.

---

# HashTrip OSS: Zero-Knowledge Secret Protection & EDM Gateway

HashTrip OSS is a high-performance, zero-knowledge security engine written in Rust designed to prevent accidental secret leakage in LLM prompts, chat applications, file uploads, and streaming AI gateway responses.

---

## 🌟 Why HashTrip?
- **Zero-Knowledge Architecture**: Raw secrets never leave your Customer VPC. The edge gateway sees only irreversible HMAC-SHA256 digests and metadata tags.
- **Sub-Millisecond Inline Performance**: Exact Data Match (EDM) scanning completes in **~88 µs** (well under the 3 ms edge latency budget).
- **Safe at the Edge**: Configurable circuit breakers (fail-closed vs. fail-open) and streaming SSE chunk-boundary protection.

---

## 📚 Documentation
Explore the complete operator and developer guides:
- [Quickstart Guide](docs/QUICKSTART.md) — 5-minute local setup and validation.
- [User Manual](docs/USER_MANUAL.md) — Operator guide, configuration reference (`EdgeConfig`), and pepper rotation.
- [Architecture Reference](docs/ARCHITECTURE.md) — Crate layout, zero-knowledge data flow, and normalization pipeline.
- [Security Overview](docs/SECURITY_OVERVIEW.md) — Trust boundary, benchmark tables, and 12/12 CISO validation sign-off table.

---

## 📦 Core Architecture & Open-Core Split
- **`hashtrip-core`** (AGPL-3.0-only): Types, robust payload normalization, lock-free EDM store (`DashMap`), sliding-window HMAC-SHA256 matching, and SSE rolling-window buffering.
- **`hashtrip-hasher`** (Apache-2.0): VPC daemon for dotenv/vault ingestion, customer pepper application, and immediate memory zeroization (`zeroize`).
- **`hashtrip-edge`** (AGPL-3.0-only): Axum gateway sidecar, circuit-breaker timeout policy, and SSE stream scanner.
- **`hashtrip-wasm`** (AGPL-3.0-only): Client-side pre-flight heuristic scanner (`PreflightScanner`) running in `< 1 ms`.

*(Note: Automated blast-radius quarantine and Slack approval workflows live in the commercial enterprise extension crate `hashtrip-revoker` in `maxplk/hashtrip-enterprise`.)*

---

## ⚡ Verified Criterion Benchmarks
Measured on the optimized `hashtrip-core` scanning engine (`edm_scan_clean_10kb` / `edm_scan_leak_10kb` optimized via structural span pre-filtering and variant deduplication):

| Benchmark | Median Latency | Target Budget | Status |
| :--- | :--- | :--- | :--- |
| `normalize_clean_10kb` | ~47.1 µs | < 3.0 ms | **PASS** |
| `normalize_obfuscated_base64` | ~88.0 µs | < 3.0 ms | **PASS** |
| `edm_scan_clean_10kb` | ~87.8 µs | < 3.0 ms | **PASS** |
| `edm_scan_leak_10kb` | ~87.3 µs | < 3.0 ms | **PASS** |
| `sse_buffer_push_and_scan` | ~25.8 µs | < 3.0 ms | **PASS** |

---

## 🚀 Quickstart & Validation
```bash
# Run full workspace test suite
cargo test --workspace -- --nocapture

# Run clippy checks across all targets
cargo clippy --workspace --all-targets -- -D warnings

# Run latency benchmarks
cargo bench -p hashtrip-core --bench scan_latency -- --quick
```

---

## 📄 License
Dual-licensed under Apache-2.0 (`hashtrip-hasher`) and AGPL-3.0-only (`hashtrip-core`, `hashtrip-edge`, `hashtrip-wasm`).
