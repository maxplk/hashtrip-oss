# HashTrip OSS: Zero-Knowledge Secret Protection & EDM Gateway

HashTrip OSS is a high-performance, zero-knowledge security engine written in Rust designed to prevent accidental secret leakage in LLM prompts, chat applications, file uploads, and streaming AI gateway responses.

## Architecture & Core Crates

HashTrip operates on a strict zero-knowledge trust boundary:
- **`hashtrip-core`** (AGPL-3.0-only): Foundational types, robust payload normalization (handling raw bytes, JSON/quote escapes, URL encoding, and recursive Base64/Hex decoding), lock-free Exact Data Match (EDM) store (`DashMap`), sliding-window HMAC-SHA256 matching, and SSE rolling-window buffering.
- **`hashtrip-hasher`** (Apache-2.0): VPC-side daemon responsible for reading secrets from local `.env` files or secret vaults, applying customer peppers, and emitting non-sensitive HMAC-SHA256 sync records while immediately zeroizing raw secret bytes in RAM.
- **`hashtrip-edge`** (AGPL-3.0-only): High-performance Axum sidecar sitting inline at AI gateways to intercept prompts, inspect payloads under strict circuit-breaker timeout policies (fail-closed vs fail-open), and scan streaming Server-Sent Events (SSE).
- **`hashtrip-wasm`** (AGPL-3.0-only): Client-side pre-flight heuristic scanner and chat SDK support running entirely in browser/Wasm runtimes in `< 1 ms`.

*(Note: Automated blast-radius quarantine and Slack approval workflows live in the commercial enterprise extension crate `hashtrip-revoker`.)*

## Verified Criterion Benchmarks

Measured on the optimized `hashtrip-core` scanning engine (`edm_scan_clean_10kb` / `edm_scan_leak_10kb` optimized via structural span pre-filtering and variant deduplication):

| Benchmark | Median Latency | Target Budget | Status |
| :--- | :--- | :--- | :--- |
| `normalize_clean_10kb` | ~47.1 µs | < 3.0 ms | **PASS** |
| `normalize_obfuscated_base64` | ~88.0 µs | < 3.0 ms | **PASS** |
| `edm_scan_clean_10kb` | ~87.8 µs | < 3.0 ms | **PASS** |
| `edm_scan_leak_10kb` | ~87.3 µs | < 3.0 ms | **PASS** |
| `sse_buffer_push_and_scan` | ~25.8 µs | < 3.0 ms | **PASS** |

## Quickstart & Validation

```bash
# Run full workspace test suite
cargo test --workspace -- --nocapture

# Run clippy checks across all targets
cargo clippy --workspace --all-targets -- -D warnings

# Run latency benchmarks
cargo bench -p hashtrip-core --bench scan_latency -- --quick
```

## License

Dual-licensed under Apache-2.0 (`hashtrip-hasher`) and AGPL-3.0-only (`hashtrip-core`, `hashtrip-edge`, `hashtrip-wasm`).

## Security

- [Security Overview](docs/SECURITY_OVERVIEW.md) — zero-knowledge trust boundary, sub-100 µs EDM scan benchmarks, blast-radius safety, and open-core supply-chain governance.
