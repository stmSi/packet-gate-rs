use std::fmt;

use crate::{
    core::{Config, TrafficCounters},
    platform::PlatformKind,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    GetStatus,
    ApplyConfig(Config),
    Shutdown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Response {
    Status(Status),
    Accepted,
    Rejected(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Status {
    pub running: bool,
    pub platform: PlatformKind,
    pub counters: TrafficCounters,
    pub enabled_policies: usize,
}

impl fmt::Display for Status {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = if self.running { "running" } else { "stopped" };
        write!(
            formatter,
            "state={state}, platform={}, enabled_policies={}, {}",
            self.platform, self.enabled_policies, self.counters
        )
    }
}
