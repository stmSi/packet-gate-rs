# packet-gate-rs

`packet-gate-rs` is a single-binary Rust prototype for lightweight network
monitoring and rate limiting with a native `egui`/`eframe` desktop UI using the
`wgpu` renderer.

## Commands

```sh
cargo run -- ui
cargo run -- daemon --once
cargo run -- status
cargo run -- validate-config examples/packet-gate.toml
```

Running without a command starts the UI.

## Layout

- `src/core`: shared models, validation, config parsing, errors, and policy
  types.
- `src/cli.rs`: command-line routing.
- `src/daemon.rs`: privileged service boundary.
- `src/ui.rs`: unprivileged desktop UI.
- `src/ipc.rs`: request and response types.
- `src/platform`: platform-specific monitoring and rate-limiting boundaries.

## Security Model

- The UI is unprivileged.
- Privileged operations are isolated to `daemon` and `platform` modules.
- Packet payloads are not captured.
- Secrets, packet contents, cookies, tokens, and HTTP bodies must not be logged.
- Unsafe Rust is forbidden by the crate lint configuration.
- External processes, when added, must be invoked with argument arrays rather
  than shell strings.

## Monitoring

Linux reads `/proc/net/dev` for interface byte counters, maps TCP/UDP socket
inodes back to processes through `/proc/<pid>/fd`, and attributes captured IP
packet lengths to process-owned flows. Packet payloads are not read or stored.

Windows reads interface counters through safe system APIs and maps sockets to
processes with `netstat -ano` invoked as a process argument array. Windows
per-application speed still needs an elevated ETW/WFP collector.

Per-application speed requires elevated packet metering: root or `CAP_NET_RAW`
on Linux, administrator privileges for the future Windows ETW/WFP collector. If
the OS denies access, the UI shows a platform-specific privileged command with a
copy button.

## Minimal Config

```toml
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
```
