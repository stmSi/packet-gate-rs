use std::{
    collections::HashMap,
    fs, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    thread,
    time::Duration,
};

use pnet::{
    datalink::{self, Channel, Config as DatalinkConfig, NetworkInterface},
    packet::{
        Packet,
        ethernet::{EtherTypes, EthernetPacket},
        ip::IpNextHeaderProtocols,
        ipv4::Ipv4Packet,
        ipv6::Ipv6Packet,
        tcp::TcpPacket,
        udp::UdpPacket,
    },
};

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
    let (interfaces, interface_error) = match read_interface_counters() {
        Ok(interfaces) => (interfaces, None),
        Err(error) => (
            Vec::new(),
            Some(format!("failed to read /proc/net/dev: {error}")),
        ),
    };
    let sampler_status = packet_sampler().status();
    let mut snapshot = NetworkSnapshot {
        interfaces,
        applications: Vec::new(),
        permission_denied_processes: 0,
        requires_elevation: sampler_status.requires_elevation,
        packet_metering_available: sampler_status.available,
        note: interface_error.or(sampler_status.note),
    };

    let socket_table = read_socket_table();
    if socket_table.by_inode.is_empty() {
        snapshot.note = Some("no active TCP/UDP sockets found".to_owned());
        return snapshot;
    }

    let mut process_scan = read_processes_with_sockets(&socket_table);
    snapshot.permission_denied_processes = process_scan.permission_denied_processes;
    snapshot.requires_elevation |= process_scan.permission_denied_processes > 0;

    if snapshot.packet_metering_available {
        apply_packet_totals(
            &mut process_scan.applications,
            &process_scan.flow_owners,
            &packet_sampler().traffic(),
        );
    }

    snapshot.applications = process_scan
        .applications
        .into_values()
        .map(Into::into)
        .collect();
    snapshot.applications.sort_by(|left, right| {
        right
            .download_bytes
            .saturating_add(right.upload_bytes)
            .cmp(&left.download_bytes.saturating_add(left.upload_bytes))
            .then_with(|| right.active_sockets.cmp(&left.active_sockets))
            .then_with(|| left.name.cmp(&right.name))
    });

    if process_scan.permission_denied_processes > 0 {
        snapshot.note = Some(format!(
            "{} process entries were hidden by OS permissions",
            process_scan.permission_denied_processes
        ));
    }

    snapshot
}

pub fn apply_rate_limits(policies: &[RateLimitPolicy]) -> Result<(), AppError> {
    for policy in policies {
        policy.validate()?;
    }

    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum TransportProtocol {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Endpoint {
    ip: IpAddr,
    port: u16,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct PacketTuple {
    protocol: TransportProtocol,
    source: Endpoint,
    destination: Endpoint,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct SocketFlow {
    protocol: TransportProtocol,
    local: Endpoint,
    remote: Option<Endpoint>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct PacketTotals {
    bytes: u64,
}

#[derive(Clone, Debug)]
struct SamplerStatus {
    available: bool,
    requires_elevation: bool,
    note: Option<String>,
}

struct PacketSampler {
    traffic: Arc<Mutex<HashMap<PacketTuple, PacketTotals>>>,
    status: Arc<Mutex<SamplerStatus>>,
}

impl PacketSampler {
    fn start() -> Self {
        let traffic = Arc::new(Mutex::new(HashMap::new()));
        let status = Arc::new(Mutex::new(SamplerStatus {
            available: false,
            requires_elevation: false,
            note: None,
        }));

        let interfaces = datalink::interfaces()
            .into_iter()
            .filter(capturable_interface)
            .collect::<Vec<_>>();

        if interfaces.is_empty() {
            replace_status(
                &status,
                false,
                false,
                Some("no capturable network interfaces found".to_owned()),
            );
        }

        for interface in interfaces {
            start_capture_thread(interface, Arc::clone(&traffic), Arc::clone(&status));
        }

        Self { traffic, status }
    }

    fn traffic(&self) -> HashMap<PacketTuple, PacketTotals> {
        self.traffic
            .lock()
            .map(|traffic| traffic.clone())
            .unwrap_or_default()
    }

    fn status(&self) -> SamplerStatus {
        self.status
            .lock()
            .map(|status| status.clone())
            .unwrap_or_else(|_| SamplerStatus {
                available: false,
                requires_elevation: false,
                note: Some("packet sampler status unavailable".to_owned()),
            })
    }
}

#[derive(Default)]
struct SocketTable {
    by_inode: HashMap<u64, SocketFlow>,
}

#[derive(Default)]
struct ProcessScan {
    applications: HashMap<String, ApplicationAccumulator>,
    flow_owners: HashMap<SocketFlow, String>,
    permission_denied_processes: usize,
}

struct ApplicationAccumulator {
    name: String,
    program_kind: ProgramKind,
    pids: Vec<u32>,
    app_path: Option<PathBuf>,
    active_sockets: usize,
    download_bytes: u64,
    upload_bytes: u64,
}

#[derive(Clone)]
struct ProcessInfo {
    name: String,
    program_kind: ProgramKind,
    app_path: Option<PathBuf>,
}

fn packet_sampler() -> &'static PacketSampler {
    static SAMPLER: OnceLock<PacketSampler> = OnceLock::new();
    SAMPLER.get_or_init(PacketSampler::start)
}

fn start_capture_thread(
    interface: NetworkInterface,
    traffic: Arc<Mutex<HashMap<PacketTuple, PacketTotals>>>,
    status: Arc<Mutex<SamplerStatus>>,
) {
    let config = DatalinkConfig {
        read_timeout: Some(Duration::from_millis(100)),
        promiscuous: false,
        read_buffer_size: 65_536,
        ..DatalinkConfig::default()
    };

    match datalink::channel(&interface, config) {
        Ok(Channel::Ethernet(_sender, mut receiver)) => {
            replace_status(&status, true, false, None);
            thread::spawn(move || {
                loop {
                    match receiver.next() {
                        Ok(frame) => {
                            if let Some(packet) = parse_packet(frame)
                                && let Ok(mut traffic) = traffic.lock()
                            {
                                traffic
                                    .entry(packet.tuple)
                                    .and_modify(|totals| {
                                        totals.bytes = totals.bytes.saturating_add(packet.bytes);
                                    })
                                    .or_insert(PacketTotals {
                                        bytes: packet.bytes,
                                    });
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
                        Err(error) => {
                            replace_status(
                                &status,
                                false,
                                is_permission_error(&error),
                                Some(format!(
                                    "packet capture stopped on {}: {error}",
                                    interface.name
                                )),
                            );
                            break;
                        }
                    }
                }
            });
        }
        Ok(_) => {
            replace_status(
                &status,
                false,
                false,
                Some(format!("unsupported packet channel for {}", interface.name)),
            );
        }
        Err(error) => {
            replace_status(
                &status,
                false,
                is_permission_error(&error),
                Some(format!(
                    "packet capture needs elevated access on {}: {error}",
                    interface.name
                )),
            );
        }
    }
}

fn is_permission_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::PermissionDenied
        || error
            .raw_os_error()
            .is_some_and(|code| code == 1 || code == 13)
}

fn replace_status(
    status: &Arc<Mutex<SamplerStatus>>,
    available: bool,
    requires_elevation: bool,
    note: Option<String>,
) {
    if let Ok(mut status) = status.lock() {
        if available {
            status.available = true;
            status.requires_elevation = false;
            status.note = None;
        } else if !status.available {
            status.requires_elevation |= requires_elevation;
            status.note = note;
        }
    }
}

fn capturable_interface(interface: &NetworkInterface) -> bool {
    interface.is_up() && !interface.is_loopback() && !interface.ips.is_empty()
}

struct ParsedPacket {
    tuple: PacketTuple,
    bytes: u64,
}

fn parse_packet(frame: &[u8]) -> Option<ParsedPacket> {
    let ethernet = EthernetPacket::new(frame)?;
    match ethernet.get_ethertype() {
        EtherTypes::Ipv4 => parse_ipv4_packet(ethernet.payload()),
        EtherTypes::Ipv6 => parse_ipv6_packet(ethernet.payload()),
        _ => None,
    }
}

fn parse_ipv4_packet(packet: &[u8]) -> Option<ParsedPacket> {
    let ipv4 = Ipv4Packet::new(packet)?;
    let source = IpAddr::V4(ipv4.get_source());
    let destination = IpAddr::V4(ipv4.get_destination());
    let bytes = u64::from(ipv4.get_total_length());

    match ipv4.get_next_level_protocol() {
        IpNextHeaderProtocols::Tcp => {
            let tcp = TcpPacket::new(ipv4.payload())?;
            Some(ParsedPacket {
                tuple: PacketTuple {
                    protocol: TransportProtocol::Tcp,
                    source: Endpoint {
                        ip: source,
                        port: tcp.get_source(),
                    },
                    destination: Endpoint {
                        ip: destination,
                        port: tcp.get_destination(),
                    },
                },
                bytes,
            })
        }
        IpNextHeaderProtocols::Udp => {
            let udp = UdpPacket::new(ipv4.payload())?;
            Some(ParsedPacket {
                tuple: PacketTuple {
                    protocol: TransportProtocol::Udp,
                    source: Endpoint {
                        ip: source,
                        port: udp.get_source(),
                    },
                    destination: Endpoint {
                        ip: destination,
                        port: udp.get_destination(),
                    },
                },
                bytes,
            })
        }
        _ => None,
    }
}

fn parse_ipv6_packet(packet: &[u8]) -> Option<ParsedPacket> {
    let ipv6 = Ipv6Packet::new(packet)?;
    let source = IpAddr::V6(ipv6.get_source());
    let destination = IpAddr::V6(ipv6.get_destination());
    let bytes = u64::from(ipv6.get_payload_length()) + 40;

    match ipv6.get_next_header() {
        IpNextHeaderProtocols::Tcp => {
            let tcp = TcpPacket::new(ipv6.payload())?;
            Some(ParsedPacket {
                tuple: PacketTuple {
                    protocol: TransportProtocol::Tcp,
                    source: Endpoint {
                        ip: source,
                        port: tcp.get_source(),
                    },
                    destination: Endpoint {
                        ip: destination,
                        port: tcp.get_destination(),
                    },
                },
                bytes,
            })
        }
        IpNextHeaderProtocols::Udp => {
            let udp = UdpPacket::new(ipv6.payload())?;
            Some(ParsedPacket {
                tuple: PacketTuple {
                    protocol: TransportProtocol::Udp,
                    source: Endpoint {
                        ip: source,
                        port: udp.get_source(),
                    },
                    destination: Endpoint {
                        ip: destination,
                        port: udp.get_destination(),
                    },
                },
                bytes,
            })
        }
        _ => None,
    }
}

fn read_interface_counters() -> io::Result<Vec<InterfaceCounters>> {
    let content = fs::read_to_string("/proc/net/dev")?;
    let mut interfaces = Vec::new();

    for line in content.lines().skip(2) {
        let Some((name, counters)) = line.split_once(':') else {
            continue;
        };
        let fields = counters.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 16 {
            continue;
        }

        let Some(rx_bytes) = parse_u64(fields[0]) else {
            continue;
        };
        let Some(tx_bytes) = parse_u64(fields[8]) else {
            continue;
        };

        interfaces.push(InterfaceCounters {
            name: name.trim().to_owned(),
            rx_bytes,
            tx_bytes,
        });
    }

    Ok(interfaces)
}

fn read_socket_table() -> SocketTable {
    let mut table = SocketTable::default();
    for (path, protocol, ipv6) in [
        ("/proc/net/tcp", TransportProtocol::Tcp, false),
        ("/proc/net/tcp6", TransportProtocol::Tcp, true),
        ("/proc/net/udp", TransportProtocol::Udp, false),
        ("/proc/net/udp6", TransportProtocol::Udp, true),
    ] {
        if let Ok(content) = fs::read_to_string(path) {
            for (inode, flow) in parse_socket_table(&content, protocol, ipv6) {
                table.by_inode.insert(inode, flow);
            }
        }
    }

    table
}

fn parse_socket_table(
    content: &str,
    protocol: TransportProtocol,
    ipv6: bool,
) -> Vec<(u64, SocketFlow)> {
    content
        .lines()
        .skip(1)
        .filter_map(|line| parse_socket_line(line, protocol, ipv6))
        .collect()
}

fn parse_socket_line(
    line: &str,
    protocol: TransportProtocol,
    ipv6: bool,
) -> Option<(u64, SocketFlow)> {
    let fields = line.split_whitespace().collect::<Vec<_>>();
    let local = parse_proc_endpoint(fields.get(1).copied()?, ipv6)?;
    let remote = parse_proc_endpoint(fields.get(2).copied()?, ipv6)?;
    let inode = parse_u64(fields.get(9).copied()?)?;
    let remote = (!is_unspecified_endpoint(remote)).then_some(remote);

    Some((
        inode,
        SocketFlow {
            protocol,
            local,
            remote,
        },
    ))
}

fn parse_proc_endpoint(value: &str, ipv6: bool) -> Option<Endpoint> {
    let (address, port) = value.split_once(':')?;
    Some(Endpoint {
        ip: if ipv6 {
            IpAddr::V6(parse_proc_ipv6(address)?)
        } else {
            IpAddr::V4(parse_proc_ipv4(address)?)
        },
        port: u16::from_str_radix(port, 16).ok()?,
    })
}

fn parse_proc_ipv4(value: &str) -> Option<Ipv4Addr> {
    let raw = u32::from_str_radix(value, 16).ok()?;
    Some(Ipv4Addr::from(raw.to_le_bytes()))
}

fn parse_proc_ipv6(value: &str) -> Option<Ipv6Addr> {
    if value.len() != 32 {
        return None;
    }

    let mut bytes = [0_u8; 16];
    for chunk_index in 0..4 {
        let text_start = chunk_index * 8;
        let byte_start = chunk_index * 4;
        let word = u32::from_str_radix(&value[text_start..text_start + 8], 16).ok()?;
        let word_bytes = word.to_le_bytes();
        bytes[byte_start..byte_start + 4].copy_from_slice(&word_bytes);
    }

    Some(Ipv6Addr::from(bytes))
}

fn is_unspecified_endpoint(endpoint: Endpoint) -> bool {
    endpoint.port == 0 && endpoint.ip.is_unspecified()
}

fn read_processes_with_sockets(socket_table: &SocketTable) -> ProcessScan {
    let mut scan = ProcessScan::default();

    let Ok(entries) = fs::read_dir("/proc") else {
        return scan;
    };

    for entry in entries.filter_map(Result::ok) {
        let file_name = entry.file_name();
        let Some(pid) = file_name
            .to_str()
            .and_then(|value| value.parse::<u32>().ok())
        else {
            continue;
        };

        match read_process_socket_flows(pid, socket_table) {
            Ok(flows) if flows.is_empty() => {}
            Ok(flows) => {
                let info = read_process_info(pid);
                let key = process_key(&info);
                let entry = scan.applications.entry(key.clone()).or_insert_with(|| {
                    ApplicationAccumulator {
                        name: info.name.clone(),
                        program_kind: info.program_kind,
                        pids: Vec::new(),
                        app_path: info.app_path.clone(),
                        active_sockets: 0,
                        download_bytes: 0,
                        upload_bytes: 0,
                    }
                });

                entry.pids.push(pid);
                entry.active_sockets += flows.len();
                if entry.app_path.is_none() {
                    entry.app_path = info.app_path;
                }

                for flow in flows {
                    scan.flow_owners.entry(flow).or_insert_with(|| key.clone());
                }
            }
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                scan.permission_denied_processes += 1;
            }
            Err(_) => {}
        }
    }

    for entry in scan.applications.values_mut() {
        entry.pids.sort_unstable();
    }

    scan
}

fn read_process_socket_flows(pid: u32, socket_table: &SocketTable) -> io::Result<Vec<SocketFlow>> {
    let fd_path = PathBuf::from("/proc").join(pid.to_string()).join("fd");
    let mut flows = Vec::new();

    for entry in fs::read_dir(fd_path)? {
        let entry = entry?;
        let target = fs::read_link(entry.path())?;
        if let Some(inode) = socket_inode_from_link(&target)
            && let Some(flow) = socket_table.by_inode.get(&inode)
        {
            flows.push(*flow);
        }
    }

    Ok(flows)
}

fn socket_inode_from_link(path: &Path) -> Option<u64> {
    let text = path.to_str()?;
    text.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse::<u64>()
        .ok()
}

fn read_process_info(pid: u32) -> ProcessInfo {
    let proc_path = PathBuf::from("/proc").join(pid.to_string());
    let status = fs::read_to_string(proc_path.join("status")).unwrap_or_default();
    let name = read_process_name(pid, &status);
    let uid = read_uid_from_status(&status);
    let app_path = fs::read_link(proc_path.join("exe")).ok();

    ProcessInfo {
        name,
        program_kind: uid.map_or(ProgramKind::System, |uid| {
            if uid == current_uid() {
                ProgramKind::User
            } else {
                ProgramKind::System
            }
        }),
        app_path,
    }
}

fn read_process_name(pid: u32, status: &str) -> String {
    if let Ok(name) = fs::read_to_string(PathBuf::from("/proc").join(pid.to_string()).join("comm"))
    {
        let name = name.trim();
        if !name.is_empty() {
            return name.to_owned();
        }
    }

    status
        .lines()
        .find_map(|line| line.strip_prefix("Name:"))
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or("unknown")
        .to_owned()
}

fn read_uid_from_status(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|line| line.split_whitespace().next())
        .and_then(|uid| uid.parse::<u32>().ok())
}

fn current_uid() -> u32 {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    read_uid_from_status(&status).unwrap_or(u32::MAX)
}

fn process_key(info: &ProcessInfo) -> String {
    match &info.app_path {
        Some(path) => path.display().to_string(),
        None => format!("{}:{}", info.program_kind, info.name),
    }
}

fn apply_packet_totals(
    applications: &mut HashMap<String, ApplicationAccumulator>,
    flow_owners: &HashMap<SocketFlow, String>,
    traffic: &HashMap<PacketTuple, PacketTotals>,
) {
    for (packet, totals) in traffic {
        let Some((owner_key, direction)) = flow_owner(packet, flow_owners) else {
            continue;
        };
        let Some(application) = applications.get_mut(owner_key) else {
            continue;
        };

        match direction {
            TrafficDirection::Download => {
                application.download_bytes =
                    application.download_bytes.saturating_add(totals.bytes);
            }
            TrafficDirection::Upload => {
                application.upload_bytes = application.upload_bytes.saturating_add(totals.bytes);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TrafficDirection {
    Download,
    Upload,
}

fn flow_owner<'a>(
    packet: &PacketTuple,
    flow_owners: &'a HashMap<SocketFlow, String>,
) -> Option<(&'a String, TrafficDirection)> {
    let upload_exact = SocketFlow {
        protocol: packet.protocol,
        local: packet.source,
        remote: Some(packet.destination),
    };
    if let Some(owner) = flow_owners.get(&upload_exact) {
        return Some((owner, TrafficDirection::Upload));
    }

    let download_exact = SocketFlow {
        protocol: packet.protocol,
        local: packet.destination,
        remote: Some(packet.source),
    };
    if let Some(owner) = flow_owners.get(&download_exact) {
        return Some((owner, TrafficDirection::Download));
    }

    let upload_wildcard = SocketFlow {
        protocol: packet.protocol,
        local: packet.source,
        remote: None,
    };
    if let Some(owner) = flow_owners.get(&upload_wildcard) {
        return Some((owner, TrafficDirection::Upload));
    }

    let download_wildcard = SocketFlow {
        protocol: packet.protocol,
        local: packet.destination,
        remote: None,
    };
    flow_owners
        .get(&download_wildcard)
        .map(|owner| (owner, TrafficDirection::Download))
}

impl From<ApplicationAccumulator> for ApplicationNetworkUsage {
    fn from(mut value: ApplicationAccumulator) -> Self {
        value.pids.sort_unstable();
        Self {
            name: value.name,
            program_kind: value.program_kind,
            pids: value.pids,
            app_path: value.app_path,
            active_sockets: value.active_sockets,
            download_bytes: value.download_bytes,
            upload_bytes: value.upload_bytes,
            download_bps: None,
            upload_bps: None,
        }
    }
}

fn parse_u64(value: &str) -> Option<u64> {
    value.parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, net::IpAddr};

    use super::{
        Endpoint, PacketTotals, PacketTuple, SocketFlow, TrafficDirection, TransportProtocol,
        flow_owner, parse_proc_endpoint, parse_proc_ipv6, parse_socket_table,
    };

    #[test]
    fn parses_proc_net_socket_entry() {
        let input = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n\
             0: 0100007F:0035 0200007F:9C40 01 00000000:00000000 00:00000000 00000000 1000 0 12345 1";

        let sockets = parse_socket_table(input, TransportProtocol::Tcp, false);

        assert_eq!(sockets.len(), 1);
        assert_eq!(sockets[0].0, 12345);
        assert_eq!(
            sockets[0].1.local,
            Endpoint {
                ip: "127.0.0.1".parse::<IpAddr>().expect("ip"),
                port: 53
            }
        );
    }

    #[test]
    fn matches_packet_to_download_owner() {
        let local = parse_proc_endpoint("0100007F:0035", false).expect("local");
        let remote = parse_proc_endpoint("0200007F:9C40", false).expect("remote");
        let mut owners = HashMap::new();
        owners.insert(
            SocketFlow {
                protocol: TransportProtocol::Tcp,
                local,
                remote: Some(remote),
            },
            "app".to_owned(),
        );
        let packet = PacketTuple {
            protocol: TransportProtocol::Tcp,
            source: remote,
            destination: local,
        };

        assert_eq!(
            flow_owner(&packet, &owners).map(|(owner, direction)| (owner.as_str(), direction)),
            Some(("app", TrafficDirection::Download))
        );
    }

    #[test]
    fn parses_proc_ipv6_without_panicking() {
        let address = parse_proc_ipv6("00000000000000000000000000000000");

        assert_eq!(address, Some("::".parse().expect("ipv6")));
    }

    #[test]
    fn packet_totals_default_to_zero() {
        assert_eq!(PacketTotals::default().bytes, 0);
    }
}
