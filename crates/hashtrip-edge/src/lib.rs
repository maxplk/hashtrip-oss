pub mod config;
pub mod circuit_breaker;
pub mod proxy;

pub use config::{EdgeConfig, RoutePolicy};
pub use circuit_breaker::{scan_with_timeout, CircuitDecision};
pub use proxy::{build_router, EdgeState};
