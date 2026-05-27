use std::time::Duration;

use crate::{
    core::{AppError, Config},
    ipc::{Request, Response, Status},
    platform,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaemonMode {
    Once,
    Foreground,
}

#[derive(Debug)]
struct DaemonState {
    config: Config,
    running: bool,
}

impl DaemonState {
    fn status(&self) -> Status {
        Status {
            running: self.running,
            platform: platform::current_kind(),
            counters: platform::collect_counters(),
            enabled_policies: self
                .config
                .policies
                .iter()
                .filter(|policy| policy.enabled)
                .count(),
        }
    }

    fn apply_config(&mut self, config: Config) -> Result<(), AppError> {
        config.validate()?;
        platform::apply_rate_limits(&config.policies)?;
        self.config = config;
        Ok(())
    }
}

pub fn run(mode: DaemonMode) -> Result<(), AppError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|error| AppError::Runtime(format!("failed to start async runtime: {error}")))?;

    runtime.block_on(run_async(mode))
}

pub fn status_snapshot() -> Status {
    Status {
        running: false,
        platform: platform::current_kind(),
        counters: platform::collect_counters(),
        enabled_policies: 0,
    }
}

async fn run_async(mode: DaemonMode) -> Result<(), AppError> {
    let mut state = DaemonState {
        config: Config::default(),
        running: true,
    };

    if let Response::Rejected(message) =
        handle_request(&mut state, Request::ApplyConfig(Config::default()))
    {
        return Err(AppError::Runtime(message));
    }

    let response = handle_request(&mut state, Request::GetStatus);
    if let Response::Status(status) = response {
        println!("{status}");
    }

    if mode == DaemonMode::Once {
        let _response = handle_request(&mut state, Request::Shutdown);
        return Ok(());
    }

    let mut interval = tokio::time::interval(Duration::from_secs(5));
    loop {
        interval.tick().await;
        let status = state.status();
        println!("{status}");
    }
}

fn handle_request(state: &mut DaemonState, request: Request) -> Response {
    match request {
        Request::GetStatus => Response::Status(state.status()),
        Request::ApplyConfig(config) => match state.apply_config(config) {
            Ok(()) => Response::Accepted,
            Err(error) => Response::Rejected(error.to_string()),
        },
        Request::Shutdown => {
            state.running = false;
            Response::Accepted
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        core::{Config, RateLimitPolicy},
        ipc::{Request, Response},
    };

    use super::DaemonState;

    #[test]
    fn applies_valid_config() {
        let mut state = DaemonState {
            config: Config::default(),
            running: true,
        };
        let response = super::handle_request(
            &mut state,
            Request::ApplyConfig(Config {
                policies: vec![RateLimitPolicy {
                    name: "Browser".to_owned(),
                    enabled: true,
                    interface: None,
                    process_name: Some("firefox".to_owned()),
                    app_path: None,
                    remote_ip: None,
                    remote_port: None,
                    protocol: None,
                    download_bps: Some(1_000_000),
                    upload_bps: None,
                }],
                ..Config::default()
            }),
        );

        assert_eq!(response, Response::Accepted);
        assert_eq!(state.config.policies.len(), 1);
    }
}
