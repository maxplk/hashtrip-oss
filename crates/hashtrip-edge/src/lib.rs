pub mod circuit_breaker;
pub mod config;
pub mod proxy;

pub use circuit_breaker::{scan_with_timeout, CircuitDecision};
pub use config::{EdgeConfig, RoutePolicy};
pub use proxy::{build_router, EdgeState};
