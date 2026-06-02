use std::{
    fmt,
    net::IpAddr,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MAX_RATE_BPS: u64 = 100_000_000_000;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub cleanup_on_exit: bool,
    pub sample_interval_ms: u64,
    pub policies: Vec<RateLimitPolicy>,
}

impl Config {
    pub fn from_toml(input: &str) -> Result<Self, AppError> {
        let config = toml::from_str::<Self>(input)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), AppError> {
        validate_sample_interval_ms(self.sample_interval_ms)?;

        for policy in &self.policies {
            policy.validate()?;
        }

        Ok(())
    }

    pub fn summary(&self) -> String {
        let enabled = self.policies.iter().filter(|policy| policy.enabled).count();
        format!(
            "cleanup_on_exit={}, sample_interval_ms={}, policies={}, enabled={enabled}",
            self.cleanup_on_exit,
            self.sample_interval_ms,
            self.policies.len()
        )
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            cleanup_on_exit: default_cleanup_on_exit(),
            sample_interval_ms: default_sample_interval_ms(),
            policies: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitPolicy {
    pub name: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub block: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow: bool,
    pub interface: Option<String>,
    pub process_name: Option<String>,
    pub app_path: Option<PathBuf>,
    pub remote_ip: Option<IpAddr>,
    pub remote_port: Option<u16>,
    pub protocol: Option<Protocol>,
    pub download_bps: Option<u64>,
    pub upload_bps: Option<u64>,
}

impl RateLimitPolicy {
    pub fn validate(&self) -> Result<(), AppError> {
        validate_policy_name(&self.name)?;

        if let Some(interface) = &self.interface {
            validate_interface_name(interface)?;
        }

        if let Some(process_name) = &self.process_name {
            validate_process_name(process_name)?;
        }

        if let Some(app_path) = &self.app_path {
            validate_app_path(app_path)?;
        }

        if let Some(download_bps) = self.download_bps {
            validate_rate("download_bps", download_bps)?;
        }

        if let Some(upload_bps) = self.upload_bps {
            validate_rate("upload_bps", upload_bps)?;
        }

        if self.block && self.allow {
            return Err(ValidationError::ConflictingPolicyActions {
                policy: self.name.clone(),
            }
            .into());
        }

        if self.enabled {
            if self.allow && self.process_name.is_none() && self.app_path.is_none() {
                return Err(ValidationError::AllowRequiresApplication {
                    policy: self.name.clone(),
                }
                .into());
            }

            if !self.has_target() {
                return Err(ValidationError::MissingTarget {
                    policy: self.name.clone(),
                }
                .into());
            }

            if !self.has_action() {
                return Err(ValidationError::MissingRate {
                    policy: self.name.clone(),
                }
                .into());
            }
        }

        Ok(())
    }

    pub fn has_target(&self) -> bool {
        self.interface
            .as_ref()
            .is_some_and(|value| !value.is_empty())
            || self
                .process_name
                .as_ref()
                .is_some_and(|value| !value.is_empty())
            || self.app_path.is_some()
            || self.remote_ip.is_some()
            || self.remote_port.is_some()
            || self.protocol.is_some()
    }

    pub fn has_rate(&self) -> bool {
        self.download_bps.is_some() || self.upload_bps.is_some()
    }

    pub fn has_action(&self) -> bool {
        self.block || self.allow || self.has_rate()
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Any,
}

impl fmt::Display for Protocol {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => formatter.write_str("tcp"),
            Self::Udp => formatter.write_str("udp"),
            Self::Icmp => formatter.write_str("icmp"),
            Self::Any => formatter.write_str("any"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TrafficCounters {
    pub observed_flows: u64,
    pub bytes_per_second: u64,
    pub packets_per_second: u64,
}

impl fmt::Display for TrafficCounters {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "flows={}, bps={}, pps={}",
            self.observed_flows, self.bytes_per_second, self.packets_per_second
        )
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NetworkSnapshot {
    pub interfaces: Vec<InterfaceCounters>,
    pub applications: Vec<ApplicationNetworkUsage>,
    pub permission_denied_processes: usize,
    pub requires_elevation: bool,
    pub packet_metering_available: bool,
    pub note: Option<String>,
}

impl NetworkSnapshot {
    pub fn observed_sockets(&self) -> u64 {
        self.applications
            .iter()
            .map(|application| application.active_sockets as u64)
            .sum()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterfaceCounters {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplicationNetworkUsage {
    pub name: String,
    pub program_kind: ProgramKind,
    pub pids: Vec<u32>,
    pub app_path: Option<PathBuf>,
    pub interfaces: Vec<String>,
    pub active_sockets: usize,
    pub download_bytes: u64,
    pub upload_bytes: u64,
    pub download_bps: Option<u64>,
    pub upload_bps: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProgramKind {
    User,
    System,
}

impl fmt::Display for ProgramKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::User => formatter.write_str("user"),
            Self::System => formatter.write_str("system"),
        }
    }
}

#[derive(Debug, Error)]
pub enum AppError {
    #[error("configuration parse error: {0}")]
    ConfigParse(#[from] toml::de::Error),
    #[error("configuration validation error: {0}")]
    Validation(#[from] ValidationError),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("runtime error: {0}")]
    Runtime(String),
    #[error("ui error: {0}")]
    Ui(String),
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ValidationError {
    #[error("sample_interval_ms must be between 100 and 10000")]
    InvalidSampleInterval,
    #[error("policy name must be 1 to 64 characters: {name:?}")]
    InvalidPolicyNameLength { name: String },
    #[error(
        "policy name may contain only ASCII letters, numbers, spaces, hyphen, underscore, and dot: {name:?}"
    )]
    InvalidPolicyNameCharacters { name: String },
    #[error(
        "interface may contain only ASCII letters, numbers, underscore, hyphen, dot, and colon: {interface:?}"
    )]
    InvalidInterfaceName { interface: String },
    #[error("process_name must not contain slash or backslash: {process_name:?}")]
    InvalidProcessName { process_name: String },
    #[error("app_path must be absolute: {path:?}")]
    InvalidAppPath { path: PathBuf },
    #[error("{field} must be greater than 0 and less than or equal to 100 Gbps")]
    InvalidRate { field: &'static str },
    #[error("enabled policy {policy:?} must set at least one target")]
    MissingTarget { policy: String },
    #[error("enabled policy {policy:?} must set at least one action")]
    MissingRate { policy: String },
    #[error("policy {policy:?} cannot be both block and allow")]
    ConflictingPolicyActions { policy: String },
    #[error("allow policy {policy:?} must set process_name or app_path")]
    AllowRequiresApplication { policy: String },
}

pub fn validate_sample_interval_ms(sample_interval_ms: u64) -> Result<(), ValidationError> {
    if (100..=10_000).contains(&sample_interval_ms) {
        Ok(())
    } else {
        Err(ValidationError::InvalidSampleInterval)
    }
}

pub fn validate_policy_name(name: &str) -> Result<(), ValidationError> {
    let length = name.chars().count();
    if !(1..=64).contains(&length) {
        return Err(ValidationError::InvalidPolicyNameLength {
            name: name.to_owned(),
        });
    }

    if name.chars().all(is_valid_policy_name_character) {
        Ok(())
    } else {
        Err(ValidationError::InvalidPolicyNameCharacters {
            name: name.to_owned(),
        })
    }
}

pub fn validate_interface_name(interface: &str) -> Result<(), ValidationError> {
    if !interface.is_empty() && interface.chars().all(is_valid_interface_character) {
        Ok(())
    } else {
        Err(ValidationError::InvalidInterfaceName {
            interface: interface.to_owned(),
        })
    }
}

pub fn validate_process_name(process_name: &str) -> Result<(), ValidationError> {
    if process_name.is_empty() || process_name.contains('/') || process_name.contains('\\') {
        Err(ValidationError::InvalidProcessName {
            process_name: process_name.to_owned(),
        })
    } else {
        Ok(())
    }
}

pub fn validate_app_path(path: &Path) -> Result<(), ValidationError> {
    if path.is_absolute() {
        Ok(())
    } else {
        Err(ValidationError::InvalidAppPath {
            path: path.to_path_buf(),
        })
    }
}

pub fn validate_rate(field: &'static str, bps: u64) -> Result<(), ValidationError> {
    if (1..=MAX_RATE_BPS).contains(&bps) {
        Ok(())
    } else {
        Err(ValidationError::InvalidRate { field })
    }
}

fn default_cleanup_on_exit() -> bool {
    true
}

fn default_sample_interval_ms() -> u64 {
    1_000
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_valid_policy_name_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, ' ' | '-' | '_' | '.')
}

fn is_valid_interface_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.' | ':')
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{
        AppError, Config, Protocol, RateLimitPolicy, ValidationError, validate_app_path,
        validate_interface_name, validate_policy_name, validate_rate,
    };

    const VALID_CONFIG: &str = r#"
cleanup_on_exit = true
sample_interval_ms = 1000

[[policies]]
name = "Browser downloads"
enabled = true
interface = "eth0"
process_name = "firefox"
remote_ip = "203.0.113.10"
remote_port = 443
protocol = "tcp"
download_bps = 50000000
upload_bps = 10000000
"#;

    #[test]
    fn parses_valid_config() {
        let config = Config::from_toml(VALID_CONFIG).expect("valid config");

        assert!(config.cleanup_on_exit);
        assert_eq!(config.sample_interval_ms, 1_000);
        assert_eq!(config.policies.len(), 1);

        let policy = &config.policies[0];
        assert_eq!(policy.name, "Browser downloads");
        assert_eq!(policy.protocol, Some(Protocol::Tcp));
        assert_eq!(policy.remote_port, Some(443));
    }

    #[test]
    fn rejects_invalid_policy_names() {
        let long_name = "x".repeat(65);
        for name in ["", "bad/name", "bad@name", long_name.as_str()] {
            assert!(validate_policy_name(name).is_err(), "{name:?} should fail");
        }
    }

    #[test]
    fn rejects_invalid_interface_names() {
        for interface in ["", "eth 0", "eth/0", "eth@0"] {
            assert!(
                validate_interface_name(interface).is_err(),
                "{interface:?} should fail"
            );
        }
    }

    #[test]
    fn rejects_relative_app_paths() {
        let error = validate_app_path(PathBuf::from("apps/browser").as_path())
            .expect_err("relative path must fail");

        assert!(matches!(error, ValidationError::InvalidAppPath { .. }));
    }

    #[test]
    fn rejects_invalid_rates() {
        assert!(validate_rate("download_bps", 0).is_err());
        assert!(validate_rate("download_bps", super::MAX_RATE_BPS + 1).is_err());
    }

    #[test]
    fn disabled_policies_do_not_need_targets_or_rates() {
        let config = Config {
            cleanup_on_exit: true,
            sample_interval_ms: 1_000,
            policies: vec![RateLimitPolicy {
                name: "Disabled placeholder".to_owned(),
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
        };

        config.validate().expect("disabled policy should validate");
    }

    #[test]
    fn enabled_policies_need_target_and_rate() {
        let config = Config::from_toml(
            r#"
sample_interval_ms = 1000
cleanup_on_exit = true

[[policies]]
name = "Missing target"
enabled = true
download_bps = 1000
"#,
        );

        assert!(matches!(
            config,
            Err(AppError::Validation(ValidationError::MissingTarget { .. }))
        ));
    }

    #[test]
    fn allow_policies_need_application_target() {
        let config = Config::from_toml(
            r#"
sample_interval_ms = 1000
cleanup_on_exit = true

[[policies]]
name = "Allow interface only"
enabled = true
allow = true
interface = "eth0"
"#,
        );

        assert!(matches!(
            config,
            Err(AppError::Validation(
                ValidationError::AllowRequiresApplication { .. }
            ))
        ));
    }

    #[test]
    fn allow_policy_is_an_action() {
        let config = Config::from_toml(
            r#"
sample_interval_ms = 1000
cleanup_on_exit = true

[[policies]]
name = "Allow browser"
enabled = true
allow = true
interface = "eth0"
process_name = "firefox"
"#,
        )
        .expect("allow policy should validate");

        assert!(config.policies[0].has_action());
    }
}
