use std::{collections::HashMap, path::Path, process::Command};

use sysinfo::{Networks, Pid, System};

use crate::core::{
    AppError, ApplicationNetworkUsage, InterfaceCounters, NetworkSnapshot, ProgramKind,
    RateLimitPolicy, TrafficCounters,
};

pub fn collect_counters() -> TrafficCounters {
    let snapshot = collect_network_snapshot();
    TrafficCounters {
        observed_flows: snapshot.observed_sockets(),
        bytes_per_second: 0,
        packets_per_second: 0,
    }
}

pub fn collect_network_snapshot() -> NetworkSnapshot {
    let interfaces = read_interface_counters();
    let socket_owners = read_socket_owners();
    let mut snapshot = NetworkSnapshot {
        interfaces,
        applications: socket_owners
            .as_ref()
            .map(|socket_owners| build_applications(socket_owners))
            .unwrap_or_default(),
        permission_denied_processes: 0,
        requires_elevation: true,
        packet_metering_available: false,
        note: Some(
            "Windows per-application speed requires an elevated ETW/WFP collector; showing socket ownership only"
                .to_owned(),
        ),
    };

    if let Err(error) = socket_owners {
        snapshot.note = Some(format!("failed to read Windows socket ownership: {error}"));
    }

    snapshot
}

pub fn replace_rate_limits(
    _previous: &[RateLimitPolicy],
    next: &[RateLimitPolicy],
) -> Result<(), AppError> {
    for policy in next {
        policy.validate()?;
    }

    if next.iter().all(|policy| !policy.enabled) {
        Ok(())
    } else {
        Err(AppError::Runtime(
            "Windows rate limiting is not implemented yet; it needs an elevated WFP/QoS provider"
                .to_owned(),
        ))
    }
}

pub fn clear_rate_limits(_policies: &[RateLimitPolicy]) -> Result<(), AppError> {
    Ok(())
}

pub fn clear_interface_rate_limit_by_name(_interface: &str) -> Result<(), AppError> {
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SocketOwner {
    protocol: String,
    pid: u32,
}

fn read_interface_counters() -> Vec<InterfaceCounters> {
    Networks::new_with_refreshed_list()
        .iter()
        .map(|(name, network)| InterfaceCounters {
            name: name.clone(),
            rx_bytes: network.total_received(),
            tx_bytes: network.total_transmitted(),
        })
        .collect()
}

fn read_socket_owners() -> Result<Vec<SocketOwner>, String> {
    let mut sockets = Vec::new();
    for protocol in ["tcp", "udp"] {
        let output = Command::new("netstat")
            .args(["-ano", "-p", protocol])
            .output()
            .map_err(|error| format!("failed to run netstat: {error}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("netstat exited with {}: {stderr}", output.status));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        sockets.extend(parse_netstat_output(&stdout));
    }

    Ok(sockets)
}

fn parse_netstat_output(output: &str) -> Vec<SocketOwner> {
    output
        .lines()
        .filter_map(parse_netstat_line)
        .collect::<Vec<_>>()
}

fn parse_netstat_line(line: &str) -> Option<SocketOwner> {
    let fields = line.split_whitespace().collect::<Vec<_>>();
    let protocol = fields.first()?.to_ascii_uppercase();
    if protocol != "TCP" && protocol != "UDP" {
        return None;
    }

    let pid = fields.last()?.parse::<u32>().ok()?;
    Some(SocketOwner { protocol, pid })
}

fn build_applications(sockets: &[SocketOwner]) -> Vec<ApplicationNetworkUsage> {
    let system = System::new_all();
    let mut applications = HashMap::<String, ApplicationAccumulator>::new();

    for socket in sockets {
        let Some(process) = system.process(Pid::from_u32(socket.pid)) else {
            continue;
        };
        let name = process.name().to_string_lossy().into_owned();
        let app_path = process.exe().map(Path::to_path_buf);
        let program_kind = classify_program(&name, app_path.as_deref());
        let key = app_path
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| format!("{program_kind}:{name}"));
        let application = applications
            .entry(key)
            .or_insert_with(|| ApplicationAccumulator {
                name,
                program_kind,
                pids: Vec::new(),
                app_path,
                active_sockets: 0,
            });

        if !application.pids.contains(&socket.pid) {
            application.pids.push(socket.pid);
        }
        application.active_sockets += 1;
    }

    applications
        .into_values()
        .map(Into::into)
        .collect::<Vec<_>>()
}

#[derive(Clone, Debug)]
struct ApplicationAccumulator {
    name: String,
    program_kind: ProgramKind,
    pids: Vec<u32>,
    app_path: Option<std::path::PathBuf>,
    active_sockets: usize,
}

impl From<ApplicationAccumulator> for ApplicationNetworkUsage {
    fn from(mut value: ApplicationAccumulator) -> Self {
        value.pids.sort_unstable();
        Self {
            name: value.name,
            program_kind: value.program_kind,
            pids: value.pids,
            app_path: value.app_path,
            interfaces: Vec::new(),
            active_sockets: value.active_sockets,
            download_bytes: 0,
            upload_bytes: 0,
            download_bps: None,
            upload_bps: None,
        }
    }
}

fn classify_program(name: &str, path: Option<&Path>) -> ProgramKind {
    if is_system_process_name(name) || path.is_some_and(is_windows_system_path) {
        ProgramKind::System
    } else {
        ProgramKind::User
    }
}

fn is_system_process_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "idle"
            | "system"
            | "registry"
            | "services.exe"
            | "lsass.exe"
            | "svchost.exe"
            | "wininit.exe"
            | "csrss.exe"
            | "smss.exe"
    )
}

fn is_windows_system_path(path: &Path) -> bool {
    let path = path.display().to_string().to_ascii_lowercase();
    path.contains("\\windows\\system32\\")
        || path.contains("\\windows\\syswow64\\")
        || path.ends_with("\\windows\\explorer.exe")
}

#[cfg(test)]
mod tests {
    use super::{SocketOwner, parse_netstat_line};

    #[test]
    fn parses_tcp_netstat_line() {
        let line = "  TCP    127.0.0.1:49720    93.184.216.34:443    ESTABLISHED    4242";

        assert_eq!(
            parse_netstat_line(line),
            Some(SocketOwner {
                protocol: "TCP".to_owned(),
                pid: 4242
            })
        );
    }

    #[test]
    fn parses_udp_netstat_line() {
        let line = "  UDP    0.0.0.0:5353    *:*    1200";

        assert_eq!(
            parse_netstat_line(line),
            Some(SocketOwner {
                protocol: "UDP".to_owned(),
                pid: 1200
            })
        );
    }
}
