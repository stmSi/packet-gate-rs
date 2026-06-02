# packet-gate-rs

`packet-gate-rs` is a single-binary Rust prototype for lightweight network
monitoring and rate limiting with a native `egui`/`eframe` desktop UI using the
`wgpu` renderer.

## Commands

```sh
cargo run -- ui
cargo run -- daemon --config examples/packet-gate.toml
cargo run -- clear-limits wlan0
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

## Rate Limiting

Linux rate limiting is implemented through `tc`. Interface-wide `upload_bps`
uses egress HTB shaping, and `download_bps` uses ingress policing.
Application-specific limit/block rules are generated from active TCP/UDP socket
ownership and installed as `flower` filters; the daemon refreshes rules while it
runs so newly observed app sockets are picked up. Commands are invoked directly
with argument arrays; no shell strings are executed.

Windows validates policies but reports rate limiting as not implemented until an
elevated WFP/QoS backend is added.

The UI can start, stop, and show logs for a daemon process that it launched. For
privileged limiting, start the daemon with elevated privileges using the
copyable command shown by the UI or run the daemon command from an elevated
terminal.

Application rows include a search box above the table, a rule indicator
(`none`, `allowed`, `limited`, or `blocked`), and row actions for `Limit`,
`Block`, `Only`, and `Undo`. `Only` creates an allowlist config: block the
selected interface, then allow the selected app's observed TCP/UDP sockets. The
daemon refreshes those app filters while it runs. On Linux, `Undo` clears
Packet Gate `tc` rules for the app's target interface, so other Packet Gate
rules on that same interface are cleared too. If the UI is not privileged, use
the copied undo command.

## Minimal Config

```toml
cleanup_on_exit = true
sample_interval_ms = 1000

[[policies]]
name = "Interface cap"
enabled = true
interface = "eth0"
protocol = "any"
download_bps = 50000000
upload_bps = 10000000
```

## Allow One App

```toml
cleanup_on_exit = true
sample_interval_ms = 1000

[[policies]]
name = "Block interface"
enabled = true
block = true
interface = "wlan0"
protocol = "any"

[[policies]]
name = "Allow browser"
enabled = true
allow = true
interface = "wlan0"
process_name = "waterfox-g"
protocol = "any"
```

## App Rule Test Helper

For app-specific limit/block testing, run the example traffic generator:

```sh
cargo run --example net-test -- --host example.com --port 80 --interval-ms 1000
```

It appears as process `net-test` in the Applications table. Select that row and
click `Block`, `Limit`, or `Only`. A working block should make the helper print
connection or read errors instead of `ok bytes=...`. Stop the daemon or click
`Undo` to restore traffic.
