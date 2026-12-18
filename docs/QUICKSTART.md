# See it in action in 10 seconds

```bash
cargo run -p hashtrip-edge --example live_demo
```

# HashTrip OSS Quickstart Guide

Get HashTrip running locally in under 5 minutes using the built-in workspace test suites and components.

---

## Prerequisites
- Rust (stable toolchain supporting Edition 2021)
- Cargo

---

## 1. Verify Installation & Run Workspace Tests
Clone the repository (or navigate to your workspace) and run the full test suite to verify all core components (`hashtrip-core`, `hashtrip-hasher`, `hashtrip-edge`, `hashtrip-wasm`, and `hashtrip-e2e`):

```bash
cargo test --workspace -- --nocapture
```

---

## 2. Test VPC Hasher & Secret Parsing (`hashtrip-hasher`)
The hasher reads secrets from local `.env` files or secret vaults, computes keyed HMAC-SHA256 digests using customer peppers, and immediately zeroizes raw secret bytes in RAM.

You can verify parsing and hashing via unit tests:
```bash
cargo test -p hashtrip-hasher -- --nocapture
```

---

## 3. Test Inline Edge Proxy & Circuit Breaker (`hashtrip-edge`)
The Axum-based edge proxy intercepts prompts, inspects payloads against the lock-free EDM store (`EdmEngine`), and enforces circuit-breaker policies (`fail_closed = true` vs. `fail_open = false`).

Run the edge test suite to see clean requests (`200 OK`) and blocked leaks (`403 Forbidden` with `RedactedAuditEvent` metadata):
```bash
cargo test -p hashtrip-edge -- --nocapture
```

---

## 4. Test Streaming SSE Chunk-Boundary Detection
HashTrip features a rolling window ring-buffer (`RollingWindowBuffer`) that retains trailing bytes across streaming Server-Sent Events (SSE) or multi-turn conversations.

Run the SSE buffer test to verify that credentials split across multiple streaming chunks are caught instantly:
```bash
cargo test -p hashtrip-core sse_buffer -- --nocapture
```

---

## 5. Run Performance Benchmarks
Verify that Exact Data Match (EDM) scanning operates well under the sub-millisecond edge latency target (~88 µs for 10 KB payloads):

```bash
cargo bench -p hashtrip-core --bench scan_latency -- --quick
```
