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

pub fn replace_rate_limits(
    _previous: &[RateLimitPolicy],
    next: &[RateLimitPolicy],
) -> Result<(), AppError> {
    if next.iter().all(|policy| !policy.enabled) {
        Ok(())
    } else {
        Err(AppError::Runtime(
            "rate limiting is not implemented for this platform".to_owned(),
        ))
    }
}

pub fn clear_rate_limits(_policies: &[RateLimitPolicy]) -> Result<(), AppError> {
    Ok(())
}

pub fn clear_interface_rate_limit_by_name(_interface: &str) -> Result<(), AppError> {
    Ok(())
}
