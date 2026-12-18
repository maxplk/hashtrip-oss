use serde::{Deserialize, Serialize};

const DEFAULT_SCAN_TIMEOUT_MS: u64 = 15;

fn default_scan_timeout_ms() -> u64 {
    std::env::var("HASHTRIP_SCAN_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .unwrap_or(DEFAULT_SCAN_TIMEOUT_MS)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutePolicy {
    pub route_prefix: String,
    pub fail_closed: bool,
    pub scan_timeout_ms: u64,
}

impl Default for RoutePolicy {
    fn default() -> Self {
        Self {
            route_prefix: "/v1/".to_string(),
            fail_closed: true,
            scan_timeout_ms: default_scan_timeout_ms(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EdgeConfig {
    pub routes: Vec<RoutePolicy>,
    pub default_fail_closed: bool,
    pub default_scan_timeout_ms: u64,
}

impl EdgeConfig {
    pub fn new(default_fail_closed: bool, default_scan_timeout_ms: u64) -> Self {
        Self {
            routes: Vec::new(),
            default_fail_closed,
            default_scan_timeout_ms,
        }
    }

    pub fn from_env() -> Self {
        let fail_closed = std::env::var("HASHTRIP_FAIL_CLOSED")
            .ok()
            .map(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
            .unwrap_or(true);

        let timeout_ms = std::env::var("HASHTRIP_SCAN_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&ms| ms > 0)
            .unwrap_or(15);

        Self::new(fail_closed, timeout_ms)
    }

    pub fn add_route(&mut self, policy: RoutePolicy) {
        self.routes.push(policy);
    }

    pub fn get_policy(&self, path: &str) -> RoutePolicy {
        for route in &self.routes {
            if path.starts_with(&route.route_prefix) {
                return route.clone();
            }
        }
        RoutePolicy {
            route_prefix: path.to_string(),
            fail_closed: self.default_fail_closed,
            scan_timeout_ms: if self.default_scan_timeout_ms == 0 {
                15
            } else {
                self.default_scan_timeout_ms
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tests_edge_config_route_lookup() {
        let mut config = EdgeConfig::new(true, 15);
        config.add_route(RoutePolicy {
            route_prefix: "/v1/chat".to_string(),
            fail_closed: false,
            scan_timeout_ms: 10,
        });

        let policy_chat = config.get_policy("/v1/chat/completions");
        assert!(!policy_chat.fail_closed);
        assert_eq!(policy_chat.scan_timeout_ms, 10);

        let policy_default = config.get_policy("/v1/embeddings");
        assert!(policy_default.fail_closed);
        assert_eq!(policy_default.scan_timeout_ms, 15);
    }
}
