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
        platform::replace_rate_limits(&self.config.policies, &config.policies)?;
        self.config = config;
        Ok(())
    }

    fn shutdown(&mut self) -> Result<(), AppError> {
        if self.config.cleanup_on_exit {
            platform::clear_rate_limits(&self.config.policies)?;
        }
        self.running = false;
        Ok(())
    }

    fn refresh_rate_limits(&self) -> Result<(), AppError> {
        if self.config.policies.iter().any(|policy| policy.enabled) {
            platform::replace_rate_limits(&self.config.policies, &self.config.policies)?;
        }
        Ok(())
    }
}

impl Drop for DaemonState {
    fn drop(&mut self) {
        if self.running && self.config.cleanup_on_exit {
            let _result = platform::clear_rate_limits(&self.config.policies);
        }
    }
}

pub fn run(mode: DaemonMode) -> Result<(), AppError> {
    run_with_config(mode, Config::default())
}

pub fn run_with_config(mode: DaemonMode, config: Config) -> Result<(), AppError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| AppError::Runtime(format!("failed to start async runtime: {error}")))?;

    runtime.block_on(run_async(mode, config))
}

pub fn status_snapshot() -> Status {
    Status {
        running: false,
        platform: platform::current_kind(),
        counters: platform::collect_counters(),
        enabled_policies: 0,
    }
}

async fn run_async(mode: DaemonMode, config: Config) -> Result<(), AppError> {
    let mut state = DaemonState {
        config: Config::default(),
        running: true,
    };

    if let Response::Rejected(message) = handle_request(&mut state, Request::ApplyConfig(config)) {
        return Err(AppError::Runtime(message));
    }

    let response = handle_request(&mut state, Request::GetStatus);
    if let Response::Status(status) = response {
        println!("{status}");
    }

    if mode == DaemonMode::Once {
        if let Response::Rejected(message) = handle_request(&mut state, Request::Shutdown) {
            return Err(AppError::Runtime(message));
        }
        return Ok(());
    }

    let mut interval = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            _ = interval.tick() => {
                if let Err(error) = state.refresh_rate_limits() {
                    eprintln!("rate limit refresh failed: {error}");
                }
                let status = state.status();
                println!("{status}");
            }
            signal = tokio::signal::ctrl_c() => {
                signal.map_err(|error| AppError::Runtime(format!("failed to listen for shutdown signal: {error}")))?;
                if let Response::Rejected(message) = handle_request(&mut state, Request::Shutdown) {
                    return Err(AppError::Runtime(message));
                }
                return Ok(());
            }
        }
    }
}

fn handle_request(state: &mut DaemonState, request: Request) -> Response {
    match request {
        Request::GetStatus => Response::Status(state.status()),
        Request::ApplyConfig(config) => match state.apply_config(config) {
            Ok(()) => Response::Accepted,
            Err(error) => Response::Rejected(error.to_string()),
        },
        Request::Shutdown => match state.shutdown() {
            Ok(()) => Response::Accepted,
            Err(error) => Response::Rejected(error.to_string()),
        },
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
                    name: "Interface cap".to_owned(),
                    enabled: false,
                    block: false,
                    allow: false,
                    interface: None,
                    process_name: None,
                    app_path: None,
                    remote_ip: None,
                    remote_port: None,
                    protocol: None,
                    download_bps: None,
                    upload_bps: None,
                }],
                ..Config::default()
            }),
        );

        assert_eq!(response, Response::Accepted);
        assert_eq!(state.config.policies.len(), 1);
    }
}
