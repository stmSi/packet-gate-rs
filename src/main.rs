mod cli;
mod core;
mod daemon;
mod ipc;
mod platform;
mod ui;

use std::process::ExitCode;

fn main() -> ExitCode {
    match cli::Command::parse(std::env::args()) {
        Ok(command) => run(command),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

fn run(command: cli::Command) -> ExitCode {
    let result = match command {
        cli::Command::Ui => ui::run(),
        cli::Command::Daemon { once, config_path } => {
            let mode = if once {
                daemon::DaemonMode::Once
            } else {
                daemon::DaemonMode::Foreground
            };
            match config_path {
                Some(path) => cli::load_config_file(&path)
                    .and_then(|config| daemon::run_with_config(mode, config)),
                None => daemon::run(mode),
            }
        }
        cli::Command::ClearLimits { interface } => platform::clear_interface_rate_limit(&interface),
        cli::Command::Status => {
            let status = daemon::status_snapshot();
            println!("{status}");
            Ok(())
        }
        cli::Command::ValidateConfig { path } => cli::validate_config_file(&path),
        cli::Command::Help => {
            println!("{}", cli::HELP);
            println!("Platforms: {}", platform::known_kinds_text());
            Ok(())
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
