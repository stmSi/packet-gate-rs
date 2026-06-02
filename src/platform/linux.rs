use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    process::Command,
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
    AppError, ApplicationNetworkUsage, InterfaceCounters, MAX_RATE_BPS, NetworkSnapshot,
    ProgramKind, Protocol, RateLimitPolicy, TrafficCounters, validate_interface_name,
};

const TC: &str = "tc";
const ROOT_QDISC_HANDLE: &str = "1:";
const DEFAULT_CLASS_ID: &str = "1:1";
const DEFAULT_CLASS_MINOR: &str = "1";
const INGRESS_QDISC_HANDLE: &str = "ffff:";
const MATCHALL_DROP_PRIO: u32 = 60_000;
const MIN_BURST_BYTES: u64 = 16 * 1024;
const MAX_BURST_BYTES: u64 = 64 * 1024 * 1024;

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

pub fn replace_rate_limits(
    previous: &[RateLimitPolicy],
    next: &[RateLimitPolicy],
) -> Result<(), AppError> {
    let next_plan = collect_rate_limit_plan(next)?;
    let interfaces = interfaces_to_clear(previous, &next_plan);

    for interface in interfaces {
        clear_interface_rate_limit(&interface)?;
    }

    for (interface, plan) in &next_plan.interfaces {
        if let Err(error) = apply_interface_rate_limit_plan(interface, plan) {
            for cleanup_interface in next_plan.interfaces.keys() {
                let _result = clear_interface_rate_limit(cleanup_interface);
            }
            return Err(error);
        }
    }

    Ok(())
}

pub fn clear_rate_limits(policies: &[RateLimitPolicy]) -> Result<(), AppError> {
    for interface in policy_interfaces(policies) {
        clear_interface_rate_limit(&interface)?;
    }

    Ok(())
}

pub fn clear_interface_rate_limit_by_name(interface: &str) -> Result<(), AppError> {
    validate_interface_name(interface)?;
    clear_interface_rate_limit(interface)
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
    interfaces: BTreeSet<String>,
    active_sockets: usize,
    download_bytes: u64,
    upload_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct InterfaceLimit {
    block: bool,
    download_bps: Option<u64>,
    upload_bps: Option<u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct RateLimitPlan {
    interfaces: BTreeMap<String, InterfacePlan>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct InterfacePlan {
    interface_limit: InterfaceLimit,
    app_rules: Vec<AppLimitRule>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AppLimitRule {
    name: String,
    block: bool,
    allow: bool,
    download_bps: Option<u64>,
    upload_bps: Option<u64>,
    flows: Vec<SocketFlow>,
}

#[derive(Clone)]
struct ProcessInfo {
    name: String,
    program_kind: ProgramKind,
    app_path: Option<PathBuf>,
}

#[cfg(test)]
fn collect_interface_limits(
    policies: &[RateLimitPolicy],
) -> Result<BTreeMap<String, InterfaceLimit>, AppError> {
    Ok(collect_rate_limit_plan(policies)?
        .interfaces
        .into_iter()
        .map(|(interface, plan)| (interface, plan.interface_limit))
        .collect())
}

fn collect_rate_limit_plan(policies: &[RateLimitPolicy]) -> Result<RateLimitPlan, AppError> {
    let mut plan = RateLimitPlan::default();
    let process_scan = if policies
        .iter()
        .any(|policy| policy.enabled && is_process_aware_policy(policy))
    {
        let socket_table = read_socket_table();
        Some(read_processes_with_sockets(&socket_table))
    } else {
        None
    };

    for policy in policies {
        policy.validate()?;
        if !policy.enabled {
            continue;
        }

        validate_linux_rate_limit_policy(policy)?;

        let Some(interface) = &policy.interface else {
            continue;
        };
        let interface_plan = plan.interfaces.entry(interface.clone()).or_default();

        if is_process_aware_policy(policy) {
            if let Some(process_scan) = &process_scan {
                interface_plan
                    .app_rules
                    .push(build_app_limit_rule(policy, process_scan));
            }
        } else {
            interface_plan.interface_limit.block |= policy.block;
            interface_plan.interface_limit.download_bps = stricter_rate(
                interface_plan.interface_limit.download_bps,
                policy.download_bps,
            );
            interface_plan.interface_limit.upload_bps =
                stricter_rate(interface_plan.interface_limit.upload_bps, policy.upload_bps);
        }
    }

    Ok(plan)
}

fn is_process_aware_policy(policy: &RateLimitPolicy) -> bool {
    policy.process_name.is_some()
        || policy.app_path.is_some()
        || policy.remote_ip.is_some()
        || policy.remote_port.is_some()
        || matches!(policy.protocol, Some(Protocol::Tcp | Protocol::Udp))
}

fn build_app_limit_rule(policy: &RateLimitPolicy, process_scan: &ProcessScan) -> AppLimitRule {
    let mut flows = Vec::new();

    for (flow, owner_key) in &process_scan.flow_owners {
        let Some(application) = process_scan.applications.get(owner_key) else {
            continue;
        };
        if policy_matches_application(policy, application) && policy_matches_flow(policy, flow) {
            push_unique_flow(&mut flows, *flow);
        }
    }

    AppLimitRule {
        name: policy.name.clone(),
        block: policy.block,
        allow: policy.allow,
        download_bps: policy.download_bps,
        upload_bps: policy.upload_bps,
        flows,
    }
}

fn push_unique_flow(flows: &mut Vec<SocketFlow>, flow: SocketFlow) {
    if !flows.contains(&flow) {
        flows.push(flow);
    }
}

fn policy_matches_application(
    policy: &RateLimitPolicy,
    application: &ApplicationAccumulator,
) -> bool {
    if let Some(process_name) = &policy.process_name
        && process_name != &application.name
    {
        return false;
    }

    if let Some(app_path) = &policy.app_path
        && application.app_path.as_ref() != Some(app_path)
    {
        return false;
    }

    policy.process_name.is_some() || policy.app_path.is_some()
}

fn policy_matches_flow(policy: &RateLimitPolicy, flow: &SocketFlow) -> bool {
    if let Some(protocol) = policy.protocol {
        match (protocol, flow.protocol) {
            (Protocol::Tcp | Protocol::Any, TransportProtocol::Tcp)
            | (Protocol::Udp | Protocol::Any, TransportProtocol::Udp) => {}
            _ => return false,
        }
    }

    if let Some(remote_ip) = policy.remote_ip
        && flow.remote.map(|remote| remote.ip) != Some(remote_ip)
    {
        return false;
    }

    if let Some(remote_port) = policy.remote_port
        && flow.remote.map(|remote| remote.port) != Some(remote_port)
    {
        return false;
    }

    true
}

fn validate_linux_rate_limit_policy(policy: &RateLimitPolicy) -> Result<(), AppError> {
    if policy.interface.is_none() {
        return Err(AppError::Runtime(format!(
            "rate limit policy {:?} must set interface for Linux tc limiting",
            policy.name
        )));
    }

    if matches!(policy.protocol, Some(Protocol::Icmp)) {
        return Err(AppError::Runtime(format!(
            "rate limit policy {:?} uses icmp; Linux app-specific limiting currently supports tcp, udp, and any",
            policy.name
        )));
    }

    if (policy.remote_ip.is_some() || policy.remote_port.is_some())
        && policy.process_name.is_none()
        && policy.app_path.is_none()
    {
        return Err(AppError::Runtime(format!(
            "rate limit policy {:?} uses remote selectors without an app target",
            policy.name
        )));
    }

    if matches!(policy.protocol, Some(Protocol::Tcp | Protocol::Udp))
        && policy.process_name.is_none()
        && policy.app_path.is_none()
    {
        return Err(AppError::Runtime(format!(
            "rate limit policy {:?} uses protocol selectors without an app target",
            policy.name
        )));
    }

    if policy.allow && policy.process_name.is_none() && policy.app_path.is_none() {
        return Err(AppError::Runtime(format!(
            "allow policy {:?} must target an app on Linux",
            policy.name
        )));
    }

    Ok(())
}

fn stricter_rate(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(left), None) => Some(left),
        (None, Some(right)) => Some(right),
        (None, None) => None,
    }
}

fn interfaces_to_clear(
    previous: &[RateLimitPolicy],
    next_plan: &RateLimitPlan,
) -> BTreeSet<String> {
    policy_interfaces(previous)
        .into_iter()
        .chain(next_plan.interfaces.keys().cloned())
        .collect()
}

fn policy_interfaces(policies: &[RateLimitPolicy]) -> BTreeSet<String> {
    policies
        .iter()
        .filter(|policy| policy.enabled)
        .filter_map(|policy| policy.interface.clone())
        .collect()
}

fn apply_interface_rate_limit_plan(interface: &str, plan: &InterfacePlan) -> Result<(), AppError> {
    let needs_egress = plan.interface_limit.block
        || plan.interface_limit.upload_bps.is_some()
        || plan
            .app_rules
            .iter()
            .any(|rule| rule.block || rule.allow || rule.upload_bps.is_some());
    let needs_ingress = plan.interface_limit.block
        || plan.interface_limit.download_bps.is_some()
        || plan
            .app_rules
            .iter()
            .any(|rule| rule.block || rule.allow || rule.download_bps.is_some());

    if needs_egress {
        apply_egress_plan(interface, plan)?;
    }

    if needs_ingress {
        apply_ingress_plan(interface, plan)?;
    }

    Ok(())
}

fn apply_egress_plan(interface: &str, plan: &InterfacePlan) -> Result<(), AppError> {
    run_tc(vec![
        "qdisc".to_owned(),
        "replace".to_owned(),
        "dev".to_owned(),
        interface.to_owned(),
        "root".to_owned(),
        "handle".to_owned(),
        ROOT_QDISC_HANDLE.to_owned(),
        "htb".to_owned(),
        "default".to_owned(),
        DEFAULT_CLASS_MINOR.to_owned(),
    ])?;

    let has_allow_rules = plan.app_rules.iter().any(|rule| rule.allow);
    let default_bps = if plan.interface_limit.block && !has_allow_rules {
        1
    } else {
        plan.interface_limit.upload_bps.unwrap_or(MAX_RATE_BPS)
    };
    replace_htb_class(interface, DEFAULT_CLASS_ID, default_bps)?;

    for (index, rule) in plan.app_rules.iter().enumerate() {
        add_egress_app_rule(interface, rule, index)?;
    }

    if plan.interface_limit.block {
        add_egress_matchall_drop(interface, MATCHALL_DROP_PRIO)?;
    }

    Ok(())
}

fn replace_htb_class(interface: &str, class_id: &str, bps: u64) -> Result<(), AppError> {
    let rate = tc_rate(bps);
    let burst = tc_burst(bps);
    run_tc(vec![
        "class".to_owned(),
        "replace".to_owned(),
        "dev".to_owned(),
        interface.to_owned(),
        "parent".to_owned(),
        ROOT_QDISC_HANDLE.to_owned(),
        "classid".to_owned(),
        class_id.to_owned(),
        "htb".to_owned(),
        "rate".to_owned(),
        rate.clone(),
        "ceil".to_owned(),
        rate,
        "burst".to_owned(),
        burst.clone(),
        "cburst".to_owned(),
        burst,
    ])
}

fn apply_ingress_plan(interface: &str, plan: &InterfacePlan) -> Result<(), AppError> {
    run_tc(vec![
        "qdisc".to_owned(),
        "replace".to_owned(),
        "dev".to_owned(),
        interface.to_owned(),
        "handle".to_owned(),
        INGRESS_QDISC_HANDLE.to_owned(),
        "ingress".to_owned(),
    ])?;

    if let Some(download_bps) = plan.interface_limit.download_bps {
        add_ingress_matchall_police(interface, 1, download_bps)?;
    }

    for (index, rule) in plan.app_rules.iter().enumerate() {
        add_ingress_app_rule(interface, rule, index)?;
    }

    if plan.interface_limit.block {
        add_ingress_matchall_drop(interface, MATCHALL_DROP_PRIO)?;
    }

    Ok(())
}

fn add_egress_app_rule(interface: &str, rule: &AppLimitRule, index: usize) -> Result<(), AppError> {
    let class_id = app_class_id(index);
    if !rule.block
        && let Some(upload_bps) = rule.upload_bps
    {
        replace_htb_class(interface, &class_id, upload_bps)?;
    }

    for (flow_index, flow) in rule.flows.iter().enumerate() {
        let priority = egress_prio(index, flow_index);
        if rule.block {
            add_flower_drop(interface, ROOT_QDISC_HANDLE, priority, flow, "src_port")?;
        } else if rule.upload_bps.is_some() {
            add_flower_class(
                interface,
                ROOT_QDISC_HANDLE,
                priority,
                flow,
                "src_port",
                &class_id,
            )?;
        } else if rule.allow {
            add_flower_class(
                interface,
                ROOT_QDISC_HANDLE,
                priority,
                flow,
                "src_port",
                DEFAULT_CLASS_ID,
            )?;
        }
    }

    Ok(())
}

fn add_ingress_app_rule(
    interface: &str,
    rule: &AppLimitRule,
    index: usize,
) -> Result<(), AppError> {
    for (flow_index, flow) in rule.flows.iter().enumerate() {
        let priority = ingress_prio(index, flow_index);
        if rule.block {
            add_flower_drop(interface, INGRESS_QDISC_HANDLE, priority, flow, "dst_port")?;
        } else if let Some(download_bps) = rule.download_bps {
            add_flower_police(
                interface,
                INGRESS_QDISC_HANDLE,
                priority,
                flow,
                "dst_port",
                download_bps,
            )?;
        } else if rule.allow {
            add_flower_pass(interface, INGRESS_QDISC_HANDLE, priority, flow, "dst_port")?;
        }
    }

    Ok(())
}

fn add_egress_matchall_drop(interface: &str, prio: u32) -> Result<(), AppError> {
    run_tc(vec![
        "filter".to_owned(),
        "add".to_owned(),
        "dev".to_owned(),
        interface.to_owned(),
        "parent".to_owned(),
        ROOT_QDISC_HANDLE.to_owned(),
        "protocol".to_owned(),
        "all".to_owned(),
        "prio".to_owned(),
        prio.to_string(),
        "matchall".to_owned(),
        "action".to_owned(),
        "drop".to_owned(),
    ])
}

fn add_ingress_matchall_drop(interface: &str, prio: u32) -> Result<(), AppError> {
    run_tc(vec![
        "filter".to_owned(),
        "add".to_owned(),
        "dev".to_owned(),
        interface.to_owned(),
        "parent".to_owned(),
        INGRESS_QDISC_HANDLE.to_owned(),
        "protocol".to_owned(),
        "all".to_owned(),
        "prio".to_owned(),
        prio.to_string(),
        "matchall".to_owned(),
        "action".to_owned(),
        "drop".to_owned(),
    ])
}

fn add_ingress_matchall_police(interface: &str, prio: u32, bps: u64) -> Result<(), AppError> {
    run_tc(vec![
        "filter".to_owned(),
        "add".to_owned(),
        "dev".to_owned(),
        interface.to_owned(),
        "parent".to_owned(),
        INGRESS_QDISC_HANDLE.to_owned(),
        "protocol".to_owned(),
        "all".to_owned(),
        "prio".to_owned(),
        prio.to_string(),
        "matchall".to_owned(),
        "action".to_owned(),
        "police".to_owned(),
        "rate".to_owned(),
        tc_rate(bps),
        "burst".to_owned(),
        tc_burst(bps),
        "conform-exceed".to_owned(),
        "drop".to_owned(),
    ])
}

fn add_flower_class(
    interface: &str,
    parent: &str,
    prio: u32,
    flow: &SocketFlow,
    port_field: &str,
    class_id: &str,
) -> Result<(), AppError> {
    let mut args = flower_filter_args(interface, parent, prio, flow, port_field);
    args.extend(["classid".to_owned(), class_id.to_owned()]);
    run_tc(args)
}

fn add_flower_drop(
    interface: &str,
    parent: &str,
    prio: u32,
    flow: &SocketFlow,
    port_field: &str,
) -> Result<(), AppError> {
    let mut args = flower_filter_args(interface, parent, prio, flow, port_field);
    args.extend(["action".to_owned(), "drop".to_owned()]);
    run_tc(args)
}

fn add_flower_pass(
    interface: &str,
    parent: &str,
    prio: u32,
    flow: &SocketFlow,
    port_field: &str,
) -> Result<(), AppError> {
    let mut args = flower_filter_args(interface, parent, prio, flow, port_field);
    args.extend(["action".to_owned(), "pass".to_owned()]);
    run_tc(args)
}

fn add_flower_police(
    interface: &str,
    parent: &str,
    prio: u32,
    flow: &SocketFlow,
    port_field: &str,
    bps: u64,
) -> Result<(), AppError> {
    let mut args = flower_filter_args(interface, parent, prio, flow, port_field);
    args.extend([
        "action".to_owned(),
        "police".to_owned(),
        "rate".to_owned(),
        tc_rate(bps),
        "burst".to_owned(),
        tc_burst(bps),
        "conform-exceed".to_owned(),
        "drop".to_owned(),
    ]);
    run_tc(args)
}

fn flower_filter_args(
    interface: &str,
    parent: &str,
    prio: u32,
    flow: &SocketFlow,
    port_field: &str,
) -> Vec<String> {
    vec![
        "filter".to_owned(),
        "add".to_owned(),
        "dev".to_owned(),
        interface.to_owned(),
        "parent".to_owned(),
        parent.to_owned(),
        "protocol".to_owned(),
        tc_network_protocol(flow.local.ip).to_owned(),
        "prio".to_owned(),
        prio.to_string(),
        "flower".to_owned(),
        "ip_proto".to_owned(),
        tc_transport_protocol(flow.protocol).to_owned(),
        port_field.to_owned(),
        flow.local.port.to_string(),
    ]
}

fn app_class_id(index: usize) -> String {
    format!("1:{}", 100 + index)
}

fn egress_prio(rule_index: usize, flow_index: usize) -> u32 {
    100 + rule_index as u32 * 1_000 + flow_index as u32
}

fn ingress_prio(rule_index: usize, flow_index: usize) -> u32 {
    10_000 + rule_index as u32 * 1_000 + flow_index as u32
}

fn tc_network_protocol(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "ip",
        IpAddr::V6(_) => "ipv6",
    }
}

fn tc_transport_protocol(protocol: TransportProtocol) -> &'static str {
    match protocol {
        TransportProtocol::Tcp => "tcp",
        TransportProtocol::Udp => "udp",
    }
}

fn clear_interface_rate_limit(interface: &str) -> Result<(), AppError> {
    run_tc_delete(vec![
        "qdisc".to_owned(),
        "delete".to_owned(),
        "dev".to_owned(),
        interface.to_owned(),
        "root".to_owned(),
    ])?;
    run_tc_delete(vec![
        "qdisc".to_owned(),
        "delete".to_owned(),
        "dev".to_owned(),
        interface.to_owned(),
        "ingress".to_owned(),
    ])
}

fn tc_rate(bps: u64) -> String {
    format!("{bps}bit")
}

fn tc_burst(bps: u64) -> String {
    burst_bytes(bps).to_string()
}

fn burst_bytes(bps: u64) -> u64 {
    bps.saturating_div(8)
        .saturating_div(20)
        .clamp(MIN_BURST_BYTES, MAX_BURST_BYTES)
}

fn run_tc(args: Vec<String>) -> Result<(), AppError> {
    let output = Command::new(TC)
        .args(&args)
        .output()
        .map_err(|error| AppError::Runtime(format!("failed to execute {TC}: {error}")))?;

    if output.status.success() {
        Ok(())
    } else {
        Err(tc_error(args, output.status, &output.stderr))
    }
}

fn run_tc_delete(args: Vec<String>) -> Result<(), AppError> {
    let output = Command::new(TC)
        .args(&args)
        .output()
        .map_err(|error| AppError::Runtime(format!("failed to execute {TC}: {error}")))?;

    if output.status.success() || is_absent_qdisc_error(&output.stderr) {
        Ok(())
    } else {
        Err(tc_error(args, output.status, &output.stderr))
    }
}

fn tc_error(args: Vec<String>, status: std::process::ExitStatus, stderr: &[u8]) -> AppError {
    let stderr = String::from_utf8_lossy(stderr);
    AppError::Runtime(format!(
        "{TC} {} failed with {status}: {}",
        args.join(" "),
        stderr.trim()
    ))
}

fn is_absent_qdisc_error(stderr: &[u8]) -> bool {
    let stderr = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    [
        "cannot find",
        "cannot delete qdisc with handle of zero",
        "invalid handle",
        "no such file",
        "no such qdisc",
        "invalid argument",
    ]
    .iter()
    .any(|pattern| stderr.contains(pattern))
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
    let interface_names = interface_names_by_ip();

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
                        interfaces: BTreeSet::new(),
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
                    if let Some(names) = interface_names.get(&flow.local.ip) {
                        entry.interfaces.extend(names.iter().cloned());
                    }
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

fn interface_names_by_ip() -> HashMap<IpAddr, Vec<String>> {
    let mut names = HashMap::<IpAddr, Vec<String>>::new();
    for interface in datalink::interfaces() {
        for network in interface.ips {
            names
                .entry(network.ip())
                .or_default()
                .push(interface.name.clone());
        }
    }

    names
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
            interfaces: value.interfaces.into_iter().collect(),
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

    use crate::core::{Protocol, RateLimitPolicy};

    use super::{
        Endpoint, PacketTotals, PacketTuple, SocketFlow, TrafficDirection, TransportProtocol,
        burst_bytes, collect_interface_limits, egress_prio, flow_owner, ingress_prio,
        is_absent_qdisc_error, parse_proc_endpoint, parse_proc_ipv6, parse_socket_table, tc_rate,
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

    #[test]
    fn builds_interface_limits_from_enabled_policies() {
        let limits = collect_interface_limits(&[
            RateLimitPolicy {
                name: "Interface cap".to_owned(),
                enabled: true,
                block: false,
                allow: false,
                interface: Some("eth0".to_owned()),
                process_name: None,
                app_path: None,
                remote_ip: None,
                remote_port: None,
                protocol: Some(Protocol::Any),
                download_bps: Some(5_000_000),
                upload_bps: Some(1_000_000),
            },
            RateLimitPolicy {
                name: "Stricter upload".to_owned(),
                enabled: true,
                block: false,
                allow: false,
                interface: Some("eth0".to_owned()),
                process_name: None,
                app_path: None,
                remote_ip: None,
                remote_port: None,
                protocol: None,
                download_bps: None,
                upload_bps: Some(750_000),
            },
        ])
        .expect("limits");

        let eth0 = limits.get("eth0").expect("eth0 limit");
        assert_eq!(eth0.download_bps, Some(5_000_000));
        assert_eq!(eth0.upload_bps, Some(750_000));
    }

    #[test]
    fn accepts_process_specific_linux_limits() {
        let limits = collect_interface_limits(&[RateLimitPolicy {
            name: "Browser cap".to_owned(),
            enabled: true,
            block: false,
            allow: false,
            interface: Some("eth0".to_owned()),
            process_name: Some("firefox".to_owned()),
            app_path: None,
            remote_ip: None,
            remote_port: None,
            protocol: None,
            download_bps: None,
            upload_bps: Some(1_000_000),
        }])
        .expect("process policy should be accepted");

        assert!(limits.contains_key("eth0"));
    }

    #[test]
    fn formats_tc_rate_and_burst() {
        assert_eq!(tc_rate(50_000_000), "50000000bit");
        assert!(burst_bytes(50_000_000) >= super::MIN_BURST_BYTES);
    }

    #[test]
    fn ignores_default_qdisc_delete_error() {
        assert!(is_absent_qdisc_error(
            b"Error: Cannot delete qdisc with handle of zero."
        ));
        assert!(is_absent_qdisc_error(b"Error: Invalid handle."));
    }

    #[test]
    fn app_filter_priorities_are_unique_per_flow() {
        assert_ne!(egress_prio(0, 0), egress_prio(0, 1));
        assert_ne!(ingress_prio(0, 0), ingress_prio(0, 1));
        assert_ne!(egress_prio(0, 0), egress_prio(1, 0));
    }
}
