use std::fmt;

use crate::core::{AppError, NetworkSnapshot, RateLimitPolicy, TrafficCounters};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod unsupported;
#[cfg(target_os = "windows")]
mod windows;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlatformKind {
    Linux,
    Windows,
    Unsupported,
}

impl fmt::Display for PlatformKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Linux => formatter.write_str("linux"),
            Self::Windows => formatter.write_str("windows"),
            Self::Unsupported => formatter.write_str("unsupported"),
        }
    }
}

pub fn known_kinds_text() -> String {
    [
        PlatformKind::Linux,
        PlatformKind::Windows,
        PlatformKind::Unsupported,
    ]
    .into_iter()
    .map(|kind| kind.to_string())
    .collect::<Vec<_>>()
    .join(", ")
}

pub fn current_kind() -> PlatformKind {
    #[cfg(target_os = "linux")]
    {
        PlatformKind::Linux
    }

    #[cfg(target_os = "windows")]
    {
        PlatformKind::Windows
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        PlatformKind::Unsupported
    }
}

pub fn collect_counters() -> TrafficCounters {
    #[cfg(target_os = "linux")]
    {
        linux::collect_counters()
    }

    #[cfg(target_os = "windows")]
    {
        windows::collect_counters()
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        unsupported::collect_counters()
    }
}

pub fn collect_network_snapshot() -> NetworkSnapshot {
    #[cfg(target_os = "linux")]
    {
        linux::collect_network_snapshot()
    }

    #[cfg(target_os = "windows")]
    {
        windows::collect_network_snapshot()
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        unsupported::collect_network_snapshot()
    }
}

pub fn apply_rate_limits(policies: &[RateLimitPolicy]) -> Result<(), AppError> {
    #[cfg(target_os = "linux")]
    {
        linux::apply_rate_limits(policies)
    }

    #[cfg(target_os = "windows")]
    {
        windows::apply_rate_limits(policies)
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        unsupported::apply_rate_limits(policies)
    }
}
