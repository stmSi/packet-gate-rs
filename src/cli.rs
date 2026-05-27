use std::path::{Path, PathBuf};

use crate::core::{AppError, Config};

pub const HELP: &str = "\
packet-gate-rs

Usage:
  packet-gate-rs ui
  packet-gate-rs daemon [--once]
  packet-gate-rs status
  packet-gate-rs validate-config <path>
";

#[derive(Debug, Eq, PartialEq)]
pub enum Command {
    Ui,
    Daemon { once: bool },
    Status,
    ValidateConfig { path: PathBuf },
    Help,
}

impl Command {
    pub fn parse<I>(args: I) -> Result<Self, AppError>
    where
        I: IntoIterator<Item = String>,
    {
        let mut args = args.into_iter();
        let _binary = args.next();

        match args.next().as_deref() {
            None | Some("ui") => Ok(Self::Ui),
            Some("daemon") => parse_daemon(args),
            Some("status") => no_extra_args(args, Self::Status),
            Some("validate-config") => parse_validate_config(args),
            Some("help" | "--help" | "-h") => no_extra_args(args, Self::Help),
            Some(command) => Err(AppError::Config(format!("unknown command: {command}"))),
        }
    }
}

pub fn validate_config_file(path: &Path) -> Result<(), AppError> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        AppError::Config(format!(
            "failed to read config '{}': {error}",
            path.display()
        ))
    })?;
    let config = Config::from_toml(&text)?;
    println!("config valid: {}", config.summary());
    Ok(())
}

fn parse_daemon(args: impl Iterator<Item = String>) -> Result<Command, AppError> {
    let mut once = false;

    for arg in args {
        if arg == "--once" {
            once = true;
        } else {
            return Err(AppError::Config(format!("unknown daemon option: {arg}")));
        }
    }

    Ok(Command::Daemon { once })
}

fn parse_validate_config(mut args: impl Iterator<Item = String>) -> Result<Command, AppError> {
    let path = args
        .next()
        .map(PathBuf::from)
        .ok_or_else(|| AppError::Config("missing config path".to_owned()))?;
    no_extra_args(args, Command::ValidateConfig { path })
}

fn no_extra_args(
    mut args: impl Iterator<Item = String>,
    command: Command,
) -> Result<Command, AppError> {
    match args.next() {
        None => Ok(command),
        Some(arg) => Err(AppError::Config(format!("unexpected argument: {arg}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::Command;

    #[test]
    fn defaults_to_ui() {
        assert_eq!(
            Command::parse(["packet-gate-rs".to_owned()]).expect("command"),
            Command::Ui
        );
    }

    #[test]
    fn parses_daemon_once() {
        assert_eq!(
            Command::parse([
                "packet-gate-rs".to_owned(),
                "daemon".to_owned(),
                "--once".to_owned(),
            ])
            .expect("command"),
            Command::Daemon { once: true }
        );
    }
}
