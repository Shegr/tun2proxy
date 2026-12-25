use crate::Result;
use socks5_impl::ProxyParameters;
use std::net::IpAddr;
use std::str::FromStr;
use tproxy_config::IpCidr;

#[macro_export]
macro_rules! version_info {
    () => {
        concat!(env!("CARGO_PKG_VERSION"), " (", env!("GIT_HASH"), " ", env!("BUILD_TIME"), ")")
    };
}

fn about_info() -> &'static str {
    concat!("Tunnel interface to proxy.\nVersion: ", version_info!())
}

#[derive(Debug, Clone, clap::Parser, serde::Serialize, serde::Deserialize)]
#[command(author, version = version_info!(), about = about_info(), long_about = None)]
pub struct Args {
    /// Proxy URL in the form proto://[username[:password]@]host:port,
    /// where proto is one of socks4, socks5, http.
    /// Username and password are encoded in percent encoding. For example:
    /// socks5://myname:pass%40word@127.0.0.1:1080
    #[arg(short, long, value_parser = |s: &str| ProxyParameters::try_from(s), value_name = "URL")]
    pub proxy: ProxyParameters,

    /// Name of the tun interface, such as tun0, utun4, etc.
    /// If this option is not provided, the OS will generate a random one.
    #[arg(short, long, value_name = "name", value_parser = validate_tun)]
    #[cfg_attr(unix, arg(conflicts_with = "tun_fd"))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun: Option<String>,

    /// File descriptor of the tun interface
    #[cfg(unix)]
    #[arg(long, value_name = "fd", conflicts_with = "tun")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun_fd: Option<i32>,

    /// Close the received file descriptor on drop (requires --tun-fd).
    #[cfg(unix)]
    #[arg(long, value_name = "BOOL", conflicts_with = "tun", requires = "tun_fd")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub close_fd_on_drop: Option<bool>,

    /// Create a tun interface in a newly created unprivileged namespace
    /// while maintaining proxy connectivity via the global network namespace.
    #[cfg(all(target_os = "linux", feature = "unshare"))]
    #[arg(long)]
    pub unshare: bool,

    /// Create a pidfile of `unshare` process when using `--unshare`.
    #[cfg(all(target_os = "linux", feature = "unshare"))]
    #[arg(long, value_name = "path")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unshare_pidfile: Option<String>,

    /// File descriptor for UNIX datagram socket meant to transfer
    /// network sockets from global namespace to the new one.
    /// See `unshare(1)`, `namespaces(7)`, `sendmsg(2)`, `unix(7)`.
    #[cfg(all(target_os = "linux", feature = "unshare"))]
    #[arg(long, value_name = "fd", hide(true))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket_transfer_fd: Option<i32>,

    /// Specify a command to run with root-like capabilities in the new namespace
    /// when using `--unshare`.
    /// This could be useful to start additional daemons, e.g. `openvpn` instance.
    #[cfg(all(target_os = "linux", feature = "unshare"))]
    #[arg(requires = "unshare")]
    pub admin_command: Vec<std::ffi::OsString>,

    /// IPv6 enabled
    #[arg(short = '6', long)]
    pub ipv6_enabled: bool,

    /// Routing and system setup, which decides whether to setup the routing and system configuration.
    /// This option requires root-like privileges on every platform.
    /// It is very important on Linux, see `capabilities(7)`.
    #[arg(short, long)]
    pub setup: bool,

    /// DNS handling strategy
    #[arg(short, long, value_name = "strategy", value_enum, default_value = "direct")]
    pub dns: ArgDns,

    /// DNS resolver address
    #[arg(long, value_name = "IP", default_value = "8.8.8.8")]
    pub dns_addr: IpAddr,

    /// IP address pool to be used by virtual DNS in CIDR notation.
    #[arg(long, value_name = "CIDR", default_value = "198.18.0.0/15")]
    pub virtual_dns_pool: IpCidr,

    /// IPs used in routing setup which should bypass the tunnel,
    /// in the form of IP or IP/CIDR. Multiple IPs can be specified,
    /// e.g. --bypass 3.4.5.0/24 --bypass 5.6.7.8
    #[arg(short, long, value_name = "IP/CIDR")]
    pub bypass: Vec<IpCidr>,

    /// MTU of the TUN device. Userspace TCP stack uses (MTU - 40) as the
    /// effective MSS for synthesized segments going to the kernel side, so
    /// lower this when the kernel forwards the traffic onwards through a
    /// link with a smaller MTU (e.g. a WireGuard tunnel at 1420) to avoid
    /// having the bigger segments silently dropped.
    #[arg(long, value_name = "bytes", default_value_t = tun::DEFAULT_MTU)]
    pub mtu: u16,

    /// TCP timeout in seconds
    #[arg(long, value_name = "seconds", default_value = "600")]
    pub tcp_timeout: u64,

    /// MSS advertised in the SYN-ACK to the kernel side. By default the userspace
    /// stack sends no MSS option, so the peer OS falls back to its own default
    /// (e.g. 512 on macOS), fragmenting large first segments such as a TLS
    /// ClientHello. Set this to the tunnel's (MTU - 40) to let the peer send big
    /// segments. `None` keeps the previous behaviour (no option advertised).
    #[arg(long, value_name = "bytes")]
    pub tcp_mss: Option<u16>,

    /// UDP timeout in seconds
    #[arg(long, value_name = "seconds", default_value = "10")]
    pub udp_timeout: u64,

    /// Daemonize for unix family or run as Windows service
    #[cfg(feature = "daemonize")]
    #[arg(long)]
    pub daemonize: bool,

    /// Exit immediately when fatal error occurs, useful for running as a service
    #[arg(long)]
    pub exit_on_fatal_error: bool,

    /// Maximum number of sessions to be handled concurrently
    #[arg(long, value_name = "number", default_value = "200")]
    pub max_sessions: usize,

    /// UDP gateway server address, forwards UDP packets via specified TCP server
    #[cfg(feature = "udpgw")]
    #[arg(long, value_name = "IP:PORT")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udpgw_server: Option<std::net::SocketAddr>,

    /// Max connections for the UDP gateway, default value is 5
    #[cfg(feature = "udpgw")]
    #[arg(long, value_name = "number", requires = "udpgw_server")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udpgw_connections: Option<usize>,

    /// Keepalive interval in seconds for the UDP gateway, default value is 30
    #[cfg(feature = "udpgw")]
    #[arg(long, value_name = "seconds", requires = "udpgw_server")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udpgw_keepalive: Option<u64>,

    /// Verbosity level, possible values [off, error, warn, info, debug, trace]
    #[arg(short, long, value_name = "level", default_value = "info")]
    pub verbosity: log::LevelFilter,
}

fn validate_tun(p: &str) -> Result<String> {
    #[cfg(target_os = "macos")]
    if p.len() <= 4 || &p[..4] != "utun" {
        return Err(crate::Error::from("Invalid tun interface name, please use utunX"));
    }
    Ok(p.to_string())
}

impl Default for Args {
    fn default() -> Self {
        #[cfg(target_os = "linux")]
        let setup = false;
        #[cfg(not(target_os = "linux"))]
        let setup = true;
        Args {
            proxy: ProxyParameters::default(),
            tun: None,
            #[cfg(unix)]
            tun_fd: None,
            #[cfg(unix)]
            close_fd_on_drop: None,
            #[cfg(all(target_os = "linux", feature = "unshare"))]
            unshare: false,
            #[cfg(all(target_os = "linux", feature = "unshare"))]
            unshare_pidfile: None,
            #[cfg(all(target_os = "linux", feature = "unshare"))]
            socket_transfer_fd: None,
            #[cfg(all(target_os = "linux", feature = "unshare"))]
            admin_command: Vec::new(),
            ipv6_enabled: false,
            setup,
            dns: ArgDns::default(),
            dns_addr: "8.8.8.8".parse().unwrap(),
            bypass: vec![],
            mtu: tun::DEFAULT_MTU,
            tcp_timeout: 600,
            tcp_mss: None,
            udp_timeout: 10,
            verbosity: log::LevelFilter::Info,
            virtual_dns_pool: IpCidr::from_str("198.18.0.0/15").unwrap(),
            #[cfg(feature = "daemonize")]
            daemonize: false,
            exit_on_fatal_error: false,
            max_sessions: 200,
            #[cfg(feature = "udpgw")]
            udpgw_server: None,
            #[cfg(feature = "udpgw")]
            udpgw_connections: None,
            #[cfg(feature = "udpgw")]
            udpgw_keepalive: None,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
mod desktop {
    use super::*;
    /// Command-line options for the standalone binary. Keep adapter options out of
    /// the public Args struct so existing struct literals and FFI callers still work.
    #[derive(Debug, Clone, clap::Parser)]
    #[command(author, version = version_info!(), about = about_info(), long_about = None)]
    #[non_exhaustive]
    pub struct Cli {
        #[command(flatten)]
        pub args: Args,
        #[command(flatten)]
        pub(crate) adapter: AdapterOptions,
    }

    #[derive(Debug, Clone, Default, clap::Args)]
    pub(crate) struct AdapterOptions {
        /// Use this JSON file instead of the optional tun2proxy.json beside the executable.
        #[arg(long, value_name = "FILE", conflicts_with_all = ["tun_ip","tun_gateway","tun_netmask"])]
        pub tun_config: Option<std::path::PathBuf>,

        /// IPv4 address of the TUN adapter.
        #[arg(long, value_name = "IP", requires = "tun_gateway")]
        pub tun_ip: Option<std::net::Ipv4Addr>,

        /// IPv4 gateway of the TUN adapter.
        #[arg(long, value_name = "IP", requires = "tun_ip")]
        pub tun_gateway: Option<std::net::Ipv4Addr>,

        /// IPv4 netmask for --tun-ip (default: 255.255.255.0).
        #[arg(long, value_name = "MASK", requires = "tun_ip")]
        pub tun_netmask: Option<std::net::Ipv4Addr>,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AdapterFile {
        tun_ip: std::net::Ipv4Addr,
        tun_gateway: std::net::Ipv4Addr,
        #[serde(default)]
        tun_netmask: Option<std::net::Ipv4Addr>,
    }

    impl AdapterOptions {
        // Resolve only for the standalone binary, before daemonization. Library
        // callers must never pick up settings from their host application.
        pub(crate) fn load_config(&mut self, executable: impl FnOnce() -> std::io::Result<std::path::PathBuf>) -> std::io::Result<()> {
            use std::io::{Error, ErrorKind, Read};
            if self.tun_ip.is_some() || self.tun_gateway.is_some() || self.tun_netmask.is_some() {
                return Ok(());
            }
            let explicit = self.tun_config.is_some();
            let path = match &self.tun_config {
                Some(path) => path.clone(),
                None => executable()?.with_file_name("tun2proxy.json"),
            };
            let context = |err: Error| Error::new(err.kind(), format!("{}: {err}", path.display()));
            let meta = match std::fs::symlink_metadata(&path) {
                Err(err) if !explicit && err.kind() == ErrorKind::NotFound => return Ok(()),
                result => result.map_err(context)?,
            };
            if !meta.is_file() {
                return Err(context(Error::new(ErrorKind::InvalidInput, "expected a regular file")));
            }
            let mut bytes = Vec::new();
            std::fs::File::open(&path)
                .map_err(context)?
                .take(4097)
                .read_to_end(&mut bytes)
                .map_err(context)?;
            if bytes.len() > 4096 {
                return Err(context(Error::new(ErrorKind::InvalidData, "file exceeds 4096 bytes")));
            }
            let data = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
            let file: AdapterFile = serde_json::from_slice(data).map_err(|err| context(Error::new(ErrorKind::InvalidData, err)))?;
            self.tun_ip = Some(file.tun_ip);
            self.tun_gateway = Some(file.tun_gateway);
            self.tun_netmask = file.tun_netmask;
            Ok(())
        }
    }

    impl From<Args> for Cli {
        fn from(args: Args) -> Self {
            Self {
                args,
                adapter: AdapterOptions::default(),
            }
        }
    }

    impl Cli {
        pub fn parse_args() -> Self {
            let mut cli = <Self as clap::Parser>::parse();
            cli.args.check_setup();
            if let Err(err) = cli.adapter.load_config(std::env::current_exe) {
                eprintln!("Cannot load TUN configuration: {err}");
                std::process::exit(1);
            }
            cli
        }
    }
}
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
pub(crate) use desktop::AdapterOptions;
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
pub use desktop::Cli;
impl Args {
    pub fn parse_args() -> Self {
        let args = <Self as ::clap::Parser>::parse();
        args.check_setup();
        args
    }

    fn check_setup(&self) {
        #[cfg(target_os = "linux")]
        if !self.setup && self.tun.is_none() {
            eprintln!("Missing required argument, '--tun' must present when '--setup' is not used.");
            std::process::exit(-1);
        }
    }

    pub fn proxy(&mut self, proxy: ProxyParameters) -> &mut Self {
        self.proxy = proxy;
        self
    }

    pub fn dns(&mut self, dns: ArgDns) -> &mut Self {
        self.dns = dns;
        self
    }

    #[cfg(feature = "udpgw")]
    pub fn udpgw_server(&mut self, udpgw: std::net::SocketAddr) -> &mut Self {
        self.udpgw_server = Some(udpgw);
        self
    }

    #[cfg(feature = "udpgw")]
    pub fn udpgw_connections(&mut self, udpgw_connections: usize) -> &mut Self {
        self.udpgw_connections = Some(udpgw_connections);
        self
    }

    #[cfg(unix)]
    pub fn tun_fd(&mut self, tun_fd: Option<i32>) -> &mut Self {
        self.tun_fd = tun_fd;
        self
    }

    #[cfg(unix)]
    pub fn close_fd_on_drop(&mut self, close_fd_on_drop: bool) -> &mut Self {
        self.close_fd_on_drop = Some(close_fd_on_drop);
        self
    }

    pub fn verbosity(&mut self, verbosity: log::LevelFilter) -> &mut Self {
        self.verbosity = verbosity;
        self
    }

    pub fn tun(&mut self, tun: String) -> &mut Self {
        self.tun = Some(tun);
        self
    }

    pub fn dns_addr(&mut self, dns_addr: IpAddr) -> &mut Self {
        self.dns_addr = dns_addr;
        self
    }

    pub fn bypass(&mut self, bypass: IpCidr) -> &mut Self {
        self.bypass.push(bypass);
        self
    }

    pub fn ipv6_enabled(&mut self, ipv6_enabled: bool) -> &mut Self {
        self.ipv6_enabled = ipv6_enabled;
        self
    }

    pub fn setup(&mut self, setup: bool) -> &mut Self {
        self.setup = setup;
        self
    }
}

/// DNS query handling strategy
/// - Virtual: Use a virtual DNS server to handle DNS queries, also known as Fake-IP mode
/// - OverTcp: Use TCP to send DNS queries to the DNS server
/// - Direct: Do not handle DNS by relying on DNS server bypassing
#[repr(C)]
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum, serde::Serialize, serde::Deserialize)]
pub enum ArgDns {
    Virtual = 0,
    OverTcp,
    #[default]
    Direct,
}

#[cfg(target_os = "android")]
impl TryFrom<jni::sys::jint> for ArgDns {
    type Error = crate::Error;
    fn try_from(value: jni::sys::jint) -> Result<Self> {
        match value {
            0 => Ok(ArgDns::Virtual),
            1 => Ok(ArgDns::OverTcp),
            2 => Ok(ArgDns::Direct),
            _ => Err(crate::Error::from("Invalid DNS strategy")),
        }
    }
}

#[cfg(test)]
mod cli_tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn adapter_flags_are_desktop_cli_only() {
        let argv = [
            "tun2proxy-bin",
            "--proxy",
            "socks5://localhost:1080",
            "--tun-ip",
            "192.0.2.2",
            "--tun-gateway",
            "192.0.2.1",
        ];
        // The library and JNI entry points parse Args directly.
        assert_eq!(
            Args::try_parse_from(argv).unwrap_err().kind(),
            clap::error::ErrorKind::UnknownArgument
        );
        assert_eq!(
            Args::try_parse_from(["bin", "--tun-config", "adapter.json"]).unwrap_err().kind(),
            clap::error::ErrorKind::UnknownArgument
        );
        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        assert!(Cli::try_parse_from(argv).is_ok());
    }
}
