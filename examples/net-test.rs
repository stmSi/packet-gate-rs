use std::{
    env,
    io::{self, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    thread,
    time::{Duration, Instant},
};

const DEFAULT_HOST: &str = "example.com";
const DEFAULT_PORT: u16 = 80;
const DEFAULT_PATH: &str = "/";
const DEFAULT_INTERVAL_MS: u64 = 1_000;
const DEFAULT_TIMEOUT_MS: u64 = 3_000;

#[derive(Clone, Debug, Eq, PartialEq)]
struct Options {
    host: String,
    port: u16,
    path: String,
    interval: Duration,
    timeout: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            host: DEFAULT_HOST.to_owned(),
            port: DEFAULT_PORT,
            path: DEFAULT_PATH.to_owned(),
            interval: Duration::from_millis(DEFAULT_INTERVAL_MS),
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
        }
    }
}

fn main() {
    let options = match parse_args(env::args().skip(1)) {
        Ok(options) => options,
        Err(error) => {
            if error.is_empty() {
                println!("{}", usage());
                return;
            }
            eprintln!("{error}");
            eprintln!("{}", usage());
            std::process::exit(2);
        }
    };

    println!(
        "packet-gate net-test: host={}, port={}, path={}, interval_ms={}, timeout_ms={}",
        options.host,
        options.port,
        options.path,
        options.interval.as_millis(),
        options.timeout.as_millis()
    );

    loop {
        let started = Instant::now();
        match run_once(&options) {
            Ok(bytes) => {
                println!(
                    "ok bytes={bytes} elapsed_ms={}",
                    started.elapsed().as_millis()
                );
            }
            Err(error) => {
                println!(
                    "error elapsed_ms={}: {error}",
                    started.elapsed().as_millis()
                );
            }
        }

        thread::sleep(options.interval);
    }
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Options, String> {
    let mut options = Options::default();
    let mut args = args.into_iter();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--host" => {
                options.host = args
                    .next()
                    .ok_or_else(|| "missing value after --host".to_owned())?;
            }
            "--port" => {
                let value = args
                    .next()
                    .ok_or_else(|| "missing value after --port".to_owned())?;
                options.port = value
                    .parse::<u16>()
                    .map_err(|error| format!("invalid --port value {value:?}: {error}"))?;
            }
            "--path" => {
                options.path = args
                    .next()
                    .ok_or_else(|| "missing value after --path".to_owned())?;
                if !options.path.starts_with('/') {
                    options.path.insert(0, '/');
                }
            }
            "--interval-ms" => {
                options.interval = parse_duration_ms(args.next(), "--interval-ms")?;
            }
            "--timeout-ms" => {
                options.timeout = parse_duration_ms(args.next(), "--timeout-ms")?;
            }
            "--help" | "-h" => return Err(String::new()),
            _ => return Err(format!("unknown option: {arg}")),
        }
    }

    Ok(options)
}

fn parse_duration_ms(value: Option<String>, name: &str) -> Result<Duration, String> {
    let value = value.ok_or_else(|| format!("missing value after {name}"))?;
    let millis = value
        .parse::<u64>()
        .map_err(|error| format!("invalid {name} value {value:?}: {error}"))?;
    Ok(Duration::from_millis(millis))
}

fn run_once(options: &Options) -> io::Result<u64> {
    let address = (options.host.as_str(), options.port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::other("host resolved to no socket addresses"))?;

    let mut stream = TcpStream::connect_timeout(&address, options.timeout)?;
    stream.set_read_timeout(Some(options.timeout))?;
    stream.set_write_timeout(Some(options.timeout))?;

    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: packet-gate-net-test\r\nConnection: close\r\n\r\n",
        options.path, options.host
    );
    stream.write_all(request.as_bytes())?;

    let mut total = 0_u64;
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => return Ok(total),
            Ok(read) => total = total.saturating_add(read as u64),
            Err(error) => return Err(error),
        }
    }
}

fn usage() -> &'static str {
    "Usage: cargo run --example net-test -- [--host example.com] [--port 80] [--path /] [--interval-ms 1000] [--timeout-ms 3000]"
}
