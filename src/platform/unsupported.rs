use crate::core::{AppError, NetworkSnapshot, RateLimitPolicy, TrafficCounters};

pub fn collect_counters() -> TrafficCounters {
    TrafficCounters::default()
}

pub fn collect_network_snapshot() -> NetworkSnapshot {
    NetworkSnapshot {
        note: Some("network monitoring is not implemented for this platform".to_owned()),
        ..NetworkSnapshot::default()
    }
}

pub fn apply_rate_limits(policies: &[RateLimitPolicy]) -> Result<(), AppError> {
    if policies.is_empty() {
        Ok(())
    } else {
        Err(AppError::Runtime(
            "rate limiting is not implemented for this platform".to_owned(),
        ))
    }
}
