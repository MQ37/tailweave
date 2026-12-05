//! Narrow root broker; never trusts the unprivileged profile store.
use crate::Result;
pub fn login_url(value: &str) -> Result<String> {
    if value.contains('#')
        || value.len() > 2048
        || value.bytes().any(|c| c.is_ascii_control() || c == b' ')
    {
        return Err("invalid login URL".into());
    }
    let uri: http::Uri = value.parse().map_err(|_| "invalid login URL")?;
    if uri.scheme_str() != Some("https")
        || uri.authority().map(|a| a.as_str()) != Some("login.tailscale.com")
        || uri.query().is_some()
        || !uri.path().starts_with("/a/")
        || uri.path().len() <= 3
        || !uri.path()[3..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("unsupported login origin or path".into());
    }
    Ok(value.into())
}

use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::{IpAddr, SocketAddr},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
const RUN: &str = "/run/tailweave";
const STATE: &str = "/var/lib/tailweave";
const IP: &str = "/usr/bin/ip";
const NFT: &str = "/usr/sbin/nft";
const TS: &str = "/usr/bin/tailscale";
const TSD: &str = "/usr/sbin/tailscaled";
const DNS: &str = "/usr/sbin/dnsmasq";
const RESOLVECTL: &str = "/usr/bin/resolvectl";
const GUARD_TABLE: u32 = 52100;
const IPTABLES: &str = "/usr/sbin/iptables";
/// Host listener that systemd-resolved queries for the owned DNS link; the
/// owned `inet tailweave_dns` table keeps it unreachable from other hosts.
const DNS_LINK_ADDRESS: &str = "169.254.253.53";
const DNS_FIREWALL: &str = "tailweave_dns";
/// Every dnsmasq drops root to this user after binding its sockets.
const DNS_USER: &str = "nobody";
const TS_INPUT_EXCEPTION: &[&str] = &[
    "-i",
    "twh+",
    "-s",
    "100.64.0.0/10",
    "-m",
    "conntrack",
    "--ctstate",
    "RELATED,ESTABLISHED",
    "-m",
    "comment",
    "--comment",
    "tailweave-owned",
    "-j",
    "RETURN",
];
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
pub enum Operation {
    Connect {
        id: String,
    },
    Status {
        id: String,
    },
    Login {
        id: String,
    },
    Refresh {
        id: String,
    },
    Disconnect {
        id: String,
    },
    Diagnose {
        id: String,
    },
    SetClientLogging {
        id: String,
        enabled: bool,
    },
    SetAcceptRoutes {
        id: String,
        enabled: bool,
    },
    /// Drop a disconnected profile's retained guards and DNS negatives (like
    /// native `tailscale down`), keeping its slot and owner settings.
    Release {
        id: String,
    },
    /// Remove a disconnected, released profile and its login state from
    /// this computer, freeing its slot (the TUI's remove).
    Forget {
        id: String,
    },
    /// Liveness check without a profile.
    Hello {},
    /// Release every profile, remove global host state and exit.
    Shutdown {},
}
impl Operation {
    fn id(&self) -> &str {
        match self {
            Self::Hello {} | Self::Shutdown {} => "",
            Self::Connect { id }
            | Self::Status { id }
            | Self::Login { id }
            | Self::Refresh { id }
            | Self::Disconnect { id }
            | Self::Diagnose { id }
            | Self::SetClientLogging { id, .. }
            | Self::SetAcceptRoutes { id, .. }
            | Self::Release { id }
            | Self::Forget { id } => id,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Allocation {
    namespace_inode: u64,
    namespace_device: u64,
    generation: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    slot: u8,
    peers: Vec<IpAddr>,
    suffix: Option<String>,
    #[serde(default)]
    allocation: Option<Allocation>,
    #[serde(default)]
    extra_suffixes: Vec<String>,
    /// Owner opt-in: allow official client log upload for this profile only
    /// (some tailnets require it). Off by default and for older journals.
    #[serde(default)]
    client_logging: bool,
    /// Whether the broker last enabled --accept-routes in this namespace;
    /// recorded before enabling so a later Refresh can always revert it.
    #[serde(default)]
    routes_accepted: bool,
    /// Owner opt-in, like native `tailscale up --accept-routes` (off by
    /// default): route advertised subnets from host applications.
    #[serde(default)]
    accept_routes: bool,
    /// Advertised subnets this profile currently owns on the host
    /// (canonical prefixes; recorded before installation for cleanup).
    #[serde(default)]
    subnets: Vec<String>,
}
fn daemon_args(e: &Entry) -> Vec<String> {
    let mut args = strings(&[
        "--tun=tw0",
        &format!("--state={STATE}/{}/tailscaled.state", e.id),
        &format!("--socket={RUN}/{}/tailscaled.sock", e.id),
        &format!("--statedir={STATE}/{}", e.id),
        "--port=41641",
    ]);
    if !e.client_logging {
        args.push("--no-logs-no-support".into());
    }
    args
}
fn spawn_env(e: &Entry) -> Vec<(&'static str, &'static str)> {
    let mut env = vec![
        ("PATH", "/usr/bin:/bin"),
        ("SSL_CERT_FILE", "/etc/ca-certificates.crt"),
    ];
    if !e.client_logging {
        env.push(("TS_NO_LOGS_NO_SUPPORT", "true"));
    }
    env
}
impl Entry {
    fn suffixes(&self) -> impl Iterator<Item = &String> {
        self.suffix.iter().chain(self.extra_suffixes.iter())
    }
    fn ns(&self) -> String {
        format!("tw-{}", self.id)
    }
    fn host(&self) -> String {
        format!("twh{}", self.slot)
    }
    fn net(&self) -> String {
        format!("172.31.240.{}", self.slot as u16 * 4 + 2)
    }
    fn gateway(&self) -> String {
        format!("172.31.240.{}", self.slot as u16 * 4 + 1)
    }
    fn v6(&self, host: bool) -> String {
        format!(
            "fdfe:7461:696c:{:x}::{}",
            self.slot,
            if host { 1 } else { 2 }
        )
    }
    fn table(&self) -> u32 {
        52200 + self.slot as u32
    }
    fn firewall(&self) -> String {
        format!("tw_{}", self.slot)
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    owner: u32,
    uplink: String,
    bootstrap: IpAddr,
    entries: BTreeMap<String, Entry>,
    /// Destinations kept on the main table while any subnet is routed
    /// (own host links, bootstrap resolver, uplink gateways).
    #[serde(default)]
    pins: Vec<String>,
}
fn retained_entry(
    original: &Entry,
    peers: &[IpAddr],
    dns: &str,
    domains: &[String],
) -> Result<Entry> {
    let mut e = original.clone();
    for p in peers {
        if !e.peers.contains(p) {
            e.peers.push(*p);
        }
    }
    if e.peers.len() > 4096 {
        return Err("4096 retained-destination safety ceiling reached for this instance".into());
    }
    for d in domains {
        if d != dns && !e.extra_suffixes.contains(d) {
            e.extra_suffixes.push(d.clone());
        }
    }
    if e.extra_suffixes.len() > 256 {
        return Err("retained DNS domain safety ceiling exceeded".into());
    }
    e.suffix = Some(dns.into());
    Ok(e)
}
fn resolved_domain_budget(journal: &Journal) -> Result<()> {
    // systemd-resolved 257 rejects >256 per-link domains and may clear its
    // previous list on that failed SetLinkDomains call. Never send that call.
    if journal
        .entries
        .values()
        .map(|e| e.suffixes().count())
        .sum::<usize>()
        > 256
    {
        return Err(
            "resolved DNS domain safety ceiling exceeded; existing runtime unchanged".into(),
        );
    }
    Ok(())
}
fn journal_bytes(journal: &Journal) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(journal).map_err(error)?;
    if bytes.len() > 1024 * 1024 {
        return Err("root journal 1 MiB safety ceiling reached; existing runtime unchanged".into());
    }
    Ok(bytes)
}
fn error(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn root_path(path: &Path, directory: bool) -> Result<()> {
    let mut p = std::path::PathBuf::new();
    for component in path.components() {
        if matches!(component, std::path::Component::ParentDir) {
            return Err("parent path refused".into());
        }
        p.push(component);
        let m = fs::symlink_metadata(&p).map_err(error)?;
        if m.file_type().is_symlink() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(format!("unsafe root-owned path {}", p.display()));
        }
    }
    let m = fs::metadata(path).map_err(error)?;
    if directory && !m.is_dir() || !directory && (!m.is_file() || m.nlink() != 1) {
        return Err("wrong root path kind".into());
    }
    Ok(())
}
/// Fixed executables: root-owned, not group/other-writable regular files on a
/// root-owned path. Distribution multi-call binaries (e.g. coreutils) are
/// hard-linked, so the single-link rule for broker data files does not apply.
fn root_executable(binary: &str) -> Result<()> {
    let path = fs::canonicalize(binary).map_err(error)?;
    if let Some(parent) = path.parent() {
        root_path(parent, true)?;
    }
    let m = fs::symlink_metadata(&path).map_err(error)?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(format!("unsafe executable {}", path.display()));
    }
    Ok(())
}
// Only the standard resolved stub symlink is supported; never rewrite it or its target.
fn resolver_path() -> Result<()> {
    let path = Path::new("/etc/resolv.conf");
    let m = fs::symlink_metadata(path).map_err(error)?;
    if !m.file_type().is_symlink() {
        return root_path(path, false);
    }
    root_path(Path::new("/etc"), true)?;
    if m.uid() != 0
        || fs::canonicalize(path).map_err(error)?
            != Path::new("/run/systemd/resolve/stub-resolv.conf")
    {
        return Err("unsupported resolver symlink; expected the systemd-resolved stub".into());
    }
    root_path(Path::new("/run/systemd"), true)?;
    // resolved legitimately owns its runtime directory and stub as its dedicated service UID.
    let name = c"systemd-resolve";
    let user = unsafe { libc::getpwnam(name.as_ptr()) };
    let resolved_uid = if user.is_null() {
        0
    } else {
        unsafe { (*user).pw_uid }
    };
    for (path, directory) in [
        ("/run/systemd/resolve", true),
        ("/run/systemd/resolve/stub-resolv.conf", false),
    ] {
        let m = fs::symlink_metadata(path).map_err(error)?;
        if m.file_type().is_symlink()
            || (m.uid() != 0 && m.uid() != resolved_uid)
            || m.mode() & 0o022 != 0
            || (directory && !m.is_dir())
            || (!directory && (!m.is_file() || m.nlink() != 1))
        {
            return Err("unsafe resolved runtime path".into());
        }
    }
    Ok(())
}
/// Tailscale's address ranges (100.64.0.0/10, fd7a:115c:a1e0::/48).
fn overlay(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => u32::from(v) & 0xffc00000 == 0x64400000,
        IpAddr::V6(v) => u128::from(v) >> 80 == 0xfd7a115ca1e0,
    }
}
/// Primary group of the unprivileged DNS user (`nogroup` on Debian and
/// Ubuntu, `nobody` on Arch); passed by name, as dnsmasq expects.
fn dns_group() -> Result<String> {
    let user = unsafe { libc::getpwnam(c"nobody".as_ptr()) };
    if user.is_null() {
        return Err(format!(
            "user {DNS_USER} is missing; the DNS service cannot drop root"
        ));
    }
    let (uid, gid) = unsafe { ((*user).pw_uid, (*user).pw_gid) };
    let group = unsafe { libc::getgrgid(gid) };
    if uid == 0 || gid == 0 || group.is_null() {
        return Err(format!("user {DNS_USER} is privileged or has no group"));
    }
    let name = unsafe { std::ffi::CStr::from_ptr((*group).gr_name) }
        .to_str()
        .map_err(error)?
        .to_string();
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!("unsupported group of user {DNS_USER}"));
    }
    Ok(name)
}
/// Root-owned private PID record of an owned child (dnsmasq writes none:
/// it would hand its file to the unprivileged user).
fn write_pid(path: &str, pid: u32) -> Result<()> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(error)?
        .write_all(format!("{pid}\n").as_bytes())
        .map_err(error)
}
/// The owned DNS firewall table: None when absent, Some(false) when the
/// name is taken by a table Tailweave did not create.
fn dns_firewall() -> Result<Option<bool>> {
    let tables: serde_json::Value =
        serde_json::from_slice(&run(NFT, &strings(&["-j", "list", "tables"]), None, 5)?)
            .map_err(error)?;
    if !tables["nftables"]
        .as_array()
        .ok_or("invalid nft table snapshot")?
        .iter()
        .any(|t| t["table"]["family"] == "inet" && t["table"]["name"] == DNS_FIREWALL)
    {
        return Ok(None);
    }
    let table: serde_json::Value = serde_json::from_slice(&run(
        NFT,
        &strings(&["-j", "list", "table", "inet", DNS_FIREWALL]),
        None,
        5,
    )?)
    .map_err(error)?;
    Ok(Some(
        table["nftables"]
            .as_array()
            .ok_or("invalid nft table schema")?
            .iter()
            .any(|v| {
                v["table"]["name"] == DNS_FIREWALL && v["table"]["comment"] == "tailweave:dns"
            }),
    ))
}
/// Before the host resolver listens on the DNS link address: answer only
/// this host (systemd-resolved's queries arrive on `lo`), never the LAN.
fn ensure_dns_firewall() -> Result<()> {
    match dns_firewall()? {
        Some(true) => return Ok(()),
        Some(false) => return Err("DNS firewall table occupied; refusing foreign takeover".into()),
        None => {}
    }
    nft(
        None,
        &format!(
            "table inet {DNS_FIREWALL} {{\n comment \"tailweave:dns\"\n chain input {{ type filter hook input priority -20; policy accept;\n iifname != \"lo\" ip daddr {DNS_LINK_ADDRESS} counter drop\n }}\n}}\n"
        ),
    )?;
    if dns_firewall()? != Some(true) {
        return Err("DNS firewall readback missing".into());
    }
    Ok(())
}
fn remove_dns_firewall() -> Result<()> {
    if dns_firewall()? == Some(true) {
        nft(None, &format!("delete table inet {DNS_FIREWALL}\n"))?;
    }
    Ok(())
}
fn private_root_dir(path: &str, mode: u32) -> Result<()> {
    if !Path::new(path).exists() {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(mode)
            .create(path)
            .map_err(error)?;
    }
    root_path(Path::new(path), true)?;
    if fs::metadata(path).map_err(error)?.mode() & 0o777 != mode {
        return Err(format!("expected mode {mode:o} on {path}"));
    }
    Ok(())
}
/// Bounded fixed executable invocation. No shell, inherited environment, or pipe reader threads.
fn run(binary: &str, args: &[String], input: Option<&str>, seconds: u64) -> Result<Vec<u8>> {
    use std::os::unix::process::CommandExt;
    let mut command = Command::new(binary);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("SSL_CERT_FILE", "/etc/ca-certificates.crt")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(error)?;
    // Feed input on a helper thread so a wedged child cannot block the
    // broker before the timeout below starts; the pipe closes when the
    // child exits or is killed.
    let mut writer = match input {
        Some(input) => {
            let Some(mut stdin) = child.stdin.take() else {
                let _ = child.kill();
                let _ = child.wait();
                return Err("missing stdin".into());
            };
            let data = input.as_bytes().to_vec();
            Some(thread::spawn(move || stdin.write_all(&data).is_ok()))
        }
        None => None,
    };
    let mut out = child.stdout.take().ok_or("missing stdout")?;
    unsafe {
        libc::fcntl(out.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK);
    }
    // The first stderr line explains a failure (owner-only status); the
    // rest is drained so the child never blocks on a full pipe.
    let (said, complaint) = std::sync::mpsc::channel();
    if let Some(mut stderr) = child.stderr.take() {
        thread::spawn(move || {
            let mut first = Vec::new();
            let _ = (&mut stderr).take(4096).read_to_end(&mut first);
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
            let line = String::from_utf8_lossy(&first)
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or_default()
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect::<String>();
            let _ = said.send(line);
        });
    }
    let start = Instant::now();
    let mut bytes = Vec::new();
    loop {
        let mut buffer = [0u8; 8192];
        loop {
            match out.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    bytes.extend_from_slice(&buffer[..n]);
                    if bytes.len() > 1024 * 1024 {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        if bytes.len() > 1024 * 1024 || start.elapsed() > Duration::from_secs(seconds) {
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            let _ = child.wait();
            let _ = writer.take().is_none_or(|w| w.join().unwrap_or(false));
            return Err(format!("bounded command failed: {binary}"));
        }
        if let Some(status) = child.try_wait().map_err(error)? {
            if !writer.take().is_none_or(|w| w.join().unwrap_or(false)) {
                return Err("command input failed".into());
            }
            if status.success() {
                let mut remaining = Vec::new();
                out.take(1024 * 1024 + 1)
                    .read_to_end(&mut remaining)
                    .map_err(error)?;
                bytes.extend_from_slice(&remaining);
                if bytes.len() > 1024 * 1024 {
                    return Err("command output exceeded 1 MiB".into());
                }
                return Ok(bytes);
            }
            let why = complaint
                .recv_timeout(Duration::from_millis(500))
                .unwrap_or_default();
            return Err(if why.is_empty() {
                format!("fixed command failed: {binary} (exit {status})")
            } else {
                format!("fixed command failed: {binary} (exit {status}): {why}")
            });
        }
        thread::sleep(Duration::from_millis(10));
    }
}
fn strings(a: &[&str]) -> Vec<String> {
    a.iter().map(|x| (*x).into()).collect()
}
fn ip(a: &[&str]) -> Result<Vec<u8>> {
    run(IP, &strings(a), None, 5)
}
/// Exact host destination as printed by iproute2 (`ADDR` or `ADDR/32|128`).
fn host_destination(dst: &str) -> Option<IpAddr> {
    let (addr, len) = match dst.split_once('/') {
        Some((a, l)) => (a, Some(l)),
        None => (dst, None),
    };
    let ip: IpAddr = addr.parse().ok()?;
    match len {
        None => Some(ip),
        Some(l) if l == if ip.is_ipv4() { "32" } else { "128" } => Some(ip),
        Some(_) => None,
    }
}
/// Owned host destination -> owning runtime tables (one index, not a scan
/// of every retained peer per kernel rule/route).
fn owned_index(journal: &Journal) -> BTreeMap<IpAddr, Vec<u64>> {
    let mut index: BTreeMap<IpAddr, Vec<u64>> = BTreeMap::new();
    for e in journal.entries.values() {
        for p in &e.peers {
            index.entry(*p).or_default().push(u64::from(e.table()));
        }
    }
    index
}
fn owns(index: &BTreeMap<IpAddr, Vec<u64>>, dst: &str, table: u64, guard: bool) -> bool {
    host_destination(dst)
        .and_then(|ip| index.get(&ip))
        .is_some_and(|tables| {
            if guard {
                table == u64::from(GUARD_TABLE)
            } else {
                tables.contains(&table)
            }
        })
}
/// Per-family peer groups; `ip -batch` lines cannot carry -4/-6 themselves.
fn by_family(peers: &[IpAddr]) -> [(&'static str, Vec<IpAddr>); 2] {
    [
        (
            "-4",
            peers.iter().copied().filter(IpAddr::is_ipv4).collect(),
        ),
        (
            "-6",
            peers.iter().copied().filter(IpAddr::is_ipv6).collect(),
        ),
    ]
}
/// One `ip` process for many fixed, broker-generated lines instead of one
/// process per peer. `force` continues past individual failures (cleanup).
fn ip_batch(family: &str, lines: &[String], force: bool) -> Result<()> {
    if lines.is_empty() {
        return Ok(());
    }
    let mut args = vec![family];
    if force {
        args.push("-force");
    }
    args.extend(["-batch", "-"]);
    let input = lines.join("\n") + "\n";
    run(
        IP,
        &strings(&args),
        Some(&input),
        30 + lines.len() as u64 / 20,
    )
    .map(|_| ())
}
/// Canonical "network/len" with host bits cleared.
fn canonical_prefix((ip, bits): (IpAddr, u8)) -> String {
    match ip {
        IpAddr::V4(a) => {
            let mask = u32::MAX.checked_shl(32 - bits as u32).unwrap_or(0);
            format!("{}/{bits}", std::net::Ipv4Addr::from(u32::from(a) & mask))
        }
        IpAddr::V6(a) => {
            let mask = u128::MAX.checked_shl(128 - bits as u32).unwrap_or(0);
            format!("{}/{bits}", std::net::Ipv6Addr::from(u128::from(a) & mask))
        }
    }
}
const MAX_SUBNETS: usize = 512;
/// Advertised subnets for native-style `--accept-routes`: every peer's
/// primary route except exit-node defaults (exit nodes are unsupported).
/// Any unacceptable route refuses the whole set, because accepting routes
/// in the namespace installs all of them.
fn advertised_subnets(status: &serde_json::Value) -> std::result::Result<Vec<String>, String> {
    let mut subnets = std::collections::BTreeSet::new();
    for peer in status["Peer"]
        .as_object()
        .into_iter()
        .flat_map(|p| p.values())
    {
        let Some(routes) = peer.get("PrimaryRoutes").filter(|r| !r.is_null()) else {
            continue;
        };
        // Native skips routes of expired peers.
        if peer["Expired"] == true {
            continue;
        }
        for route in routes
            .as_array()
            .ok_or("invalid advertised subnet routes")?
        {
            let prefix = route
                .as_str()
                .and_then(parse_prefix)
                .ok_or("advertised subnet route refused: invalid")?;
            if prefix.1 == 0 {
                continue;
            }
            if let Some(category) = unsafe_route_category(prefix) {
                return Err(format!("advertised subnet route refused: {category}"));
            }
            // Native skips prefixes with host bits set.
            let canonical = canonical_prefix(prefix);
            if parse_prefix(&canonical) != Some(prefix) {
                continue;
            }
            subnets.insert(canonical);
        }
    }
    if subnets.len() > MAX_SUBNETS {
        return Err("advertised subnet routes exceed the safety ceiling".into());
    }
    Ok(subnets.into_iter().collect())
}
/// Kernel readback: `iif lo` subnet rules, table routes, main-table pins.
type SubnetState = (Vec<String>, Vec<String>, Vec<String>);
/// Drop prefixes covered by another one: nft interval sets reject
/// overlapping elements, while kernel policy rules handle nesting natively.
fn collapse_covered(subnets: &[String]) -> Vec<String> {
    let parsed: Vec<(IpAddr, u8)> = subnets.iter().filter_map(|s| parse_prefix(s)).collect();
    parsed
        .iter()
        .filter(|&&(ip, bits)| {
            !parsed
                .iter()
                .any(|&(o, ob)| ob < bits && prefixes_overlap((o, ob), (ip, bits)))
        })
        .map(|&p| canonical_prefix(p))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}
fn prefix_family(prefix: &str) -> &'static str {
    if prefix.contains(':') {
        "-6"
    } else {
        "-4"
    }
}
/// Host routing for advertised subnets, native Linux precedence: the
/// profile table is consulted before the main table (pref 5263), as official
/// table 52 is, for locally generated traffic. Pins (5258) and the namespace
/// bypass (5257) come first.
fn subnet_rule_line(e: &Entry, dest: &str, verb: &str) -> String {
    format!("rule {verb} pref 5263 to {dest} iif lo table {}", e.table())
}
fn subnet_route_line(e: &Entry, dest: &str) -> String {
    let via = if dest.contains(':') {
        e.v6(false).to_string()
    } else {
        e.net().to_string()
    };
    format!(
        "route replace {dest} via {via} dev {} table {}",
        e.host(),
        e.table()
    )
}
fn pin_lines(pins: &[String], verb: &str) -> Vec<String> {
    pins.iter()
        .map(|dest| format!("rule {verb} pref 5258 to {dest} lookup main"))
        .collect()
}
/// iproute2 prints host prefixes without a length; compare canonically.
fn same_prefix(owned: &str, printed: &str) -> bool {
    let full = |t: &str| {
        if t.contains('/') {
            t.to_string()
        } else if t.contains(':') {
            format!("{t}/128")
        } else {
            format!("{t}/32")
        }
    };
    match (parse_prefix(&full(owned)), parse_prefix(&full(printed))) {
        (Some(a), Some(b)) => canonical_prefix(a) == canonical_prefix(b),
        _ => false,
    }
}
fn prefixes_conflict(a: &str, b: &str) -> bool {
    match (parse_prefix(a), parse_prefix(b)) {
        (Some(a), Some(b)) => prefixes_overlap(a, b),
        _ => true,
    }
}
fn owned_route_lines(e: &Entry, peers: &[IpAddr], verb: &str) -> Vec<String> {
    let table = e.table();
    peers
        .iter()
        .flat_map(|p| {
            let dest = prefix(*p);
            if verb == "del" {
                vec![
                    format!("rule del pref 5260 to {dest} table {table}"),
                    format!("route del {dest} table {table}"),
                ]
            } else {
                let via = if p.is_ipv4() { e.net() } else { e.v6(false) };
                vec![
                    format!(
                        "route replace {dest} via {via} dev {} table {table}",
                        e.host()
                    ),
                    format!("rule add pref 5260 to {dest} table {table}"),
                ]
            }
        })
        .collect()
}
fn nip(e: &Entry, a: &[&str]) -> Result<Vec<u8>> {
    let mut args = strings(&["netns", "exec", &e.ns(), IP]);
    args.extend(strings(a));
    run(IP, &args, None, 5)
}
fn nft(e: Option<&Entry>, script: &str) -> Result<()> {
    let args = strings(&["-f", "-"]);
    if let Some(e) = e {
        let mut all = strings(&["netns", "exec", &e.ns(), NFT]);
        all.extend(args);
        run(IP, &all, Some(script), 5)?;
    } else {
        run(NFT, &args, Some(script), 5)?;
    }
    Ok(())
}
fn ts(e: &Entry, a: &[&str], timeout: u64) -> Result<Vec<u8>> {
    let mut args = strings(&[
        "netns",
        "exec",
        &e.ns(),
        TS,
        &format!("--socket={RUN}/{}/tailscaled.sock", e.id),
    ]);
    args.extend(strings(a));
    run(IP, &args, None, timeout)
}
// Absence is a positive observation, never a generic inspection failure.
fn optional_metadata(result: std::io::Result<fs::Metadata>) -> Result<Option<fs::Metadata>> {
    match result {
        Ok(metadata) => Ok(Some(metadata)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(error(e)),
    }
}
struct Resources {
    namespace: Option<fs::Metadata>,
    interface: Option<serde_json::Value>,
    firewall: bool,
}
impl Resources {
    fn any(&self) -> bool {
        self.namespace.is_some() || self.interface.is_some() || self.firewall
    }
}
fn resources(e: &Entry) -> Result<Resources> {
    let namespace = optional_metadata(fs::symlink_metadata(format!("/run/netns/{}", e.ns())))?;
    let links: serde_json::Value =
        serde_json::from_slice(&ip(&["-j", "link", "show"])?).map_err(error)?;
    let mut interface = None;
    for link in links.as_array().ok_or("invalid link snapshot")? {
        let name = link["ifname"].as_str().ok_or("invalid link name")?;
        if name == e.host() {
            if interface.is_some() {
                return Err("duplicate interface in snapshot".into());
            }
            interface = Some(link.clone());
        }
    }
    let tables: serde_json::Value =
        serde_json::from_slice(&run(NFT, &strings(&["-j", "list", "tables"]), None, 5)?)
            .map_err(error)?;
    let mut firewall = false;
    for item in tables["nftables"]
        .as_array()
        .ok_or("invalid nft table snapshot")?
    {
        if item.get("metainfo").is_some() {
            continue;
        }
        let family = item["table"]["family"]
            .as_str()
            .ok_or("invalid nft family")?;
        let name = item["table"]["name"].as_str().ok_or("invalid nft name")?;
        if family == "inet" && name == e.firewall() {
            if firewall {
                return Err("duplicate nft table in snapshot".into());
            }
            firewall = true;
        }
    }
    Ok(Resources {
        namespace,
        interface,
        firewall,
    })
}
fn prefix(ip: IpAddr) -> String {
    format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 })
}
fn suffix(s: &str) -> Result<String> {
    let s = s.trim_end_matches('.').to_ascii_lowercase();
    if s.len() > 253
        || !s.contains('.')
        || s.split('.').any(|x| {
            x.is_empty()
                || x.len() > 63
                || x.starts_with('-')
                || x.ends_with('-')
                || !x.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err("invalid observed DNS suffix".into());
    }
    Ok(s)
}
fn stop_previous_host_dns() -> Result<()> {
    let path = Path::new("/run/tailweave/host-dns.pid");
    if !path.exists() {
        return Ok(());
    }
    root_path(path, false)?;
    let pid: i32 = fs::read_to_string(path)
        .map_err(error)?
        .trim()
        .parse()
        .map_err(error)?;
    if pid <= 1 {
        return Err("invalid resolver PID".into());
    }
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 };
    if fd < 0 {
        return Ok(());
    }
    let executable = fs::read_link(format!("/proc/{pid}/exe"));
    let args = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let safe = executable.is_ok_and(|p| fs::canonicalize(DNS).is_ok_and(|expected| p == expected))
        && args
            .split(|b| *b == 0)
            .any(|a| a == b"--conf-file=/run/tailweave/dns.conf");
    if safe {
        unsafe {
            libc::syscall(libc::SYS_pidfd_send_signal, fd, libc::SIGKILL, 0usize, 0);
        }
    }
    unsafe {
        libc::close(fd);
    }
    if !safe {
        return Err("stale resolver PID does not identify the owned DNS process".into());
    }
    thread::sleep(Duration::from_millis(50));
    Ok(())
}
struct External {
    addresses: Vec<IpAddr>,
    suffixes: Vec<String>,
}
/// Official clients add a built-in `ts.net` route (Tailscale public
/// nameservers) above every `*.ts.net` MagicDNS suffix. It names no tailnet
/// authority, so it is neither forwarded nor guarded. Only that exact parent of
/// a `.ts.net` MagicDNS suffix is ignored; every other overlap still fails.
fn builtin_ts_net_route(domain: &str, dns: &serde_json::Value) -> bool {
    domain == "ts.net"
        && dns["CurrentTailnet"]["MagicDNSSuffix"]
            .as_str()
            .and_then(|m| suffix(m).ok())
            .is_some_and(|m| m.ends_with(".ts.net"))
}
/// Fixed-category login/health summary. Never forwards official strings,
/// URLs, hostnames or addresses.
fn status_diagnostics(raw: &serde_json::Value) -> serde_json::Value {
    let mut health: Vec<&str> = raw["Health"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .take(64)
                .map(|item| {
                    let text = item.as_str().unwrap_or_default().to_ascii_lowercase();
                    if text.contains("locked out") || text.contains("tailnet lock") {
                        "locked_out"
                    } else if text.contains("expired") {
                        "key_expired"
                    } else if text.contains("approv") {
                        "approval_required"
                    } else if text.contains("logged out") || text.contains("not logged in") {
                        "logged_out"
                    } else {
                        "other"
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    health.sort();
    health.dedup();
    serde_json::json!({
        "have_node_key": raw["HaveNodeKey"].as_bool().unwrap_or(false),
        "auth_url_pending": raw["AuthURL"].as_str().is_some_and(|u| !u.is_empty()),
        "user_assigned": raw["Self"]["UserID"].as_u64().is_some_and(|u| u > 0),
        "self_online": raw["Self"]["Online"].as_bool().unwrap_or(false),
        "health": health,
    })
}
/// Namespace firewall. Tailnet-only split resolvers (overlay, private or
/// covered by an advertised route) are dropped on the uplink, by address and
/// port, so a withdrawn route fails closed instead of leaking. Exactly the
/// public split resolvers of the admitted plan, and the bootstrap resolver,
/// may receive DNS over the uplink; all other DNS/DoT there is dropped.
/// Host connections are forwarded from the 1500-byte veth into the
/// tailnet's 1280-byte tun: clamp TCP MSS both ways, as a native client's own
/// sockets would see the tun MTU (oversized segments are otherwise dropped).
fn namespace_firewall(gateway: &str, bootstrap: IpAddr) -> String {
    format!(
        r#"table inet tw {{
 set peers4 {{ type ipv4_addr; }}
 set peers6 {{ type ipv6_addr; }}
 set resolvers4 {{ type ipv4_addr . inet_service; }}
 set resolvers6 {{ type ipv6_addr . inet_service; }}
 set uplink_dns4 {{ type ipv4_addr . inet_service; }}
 set uplink_dns6 {{ type ipv6_addr . inet_service; }}
 set subnets4 {{ type ipv4_addr; flags interval; }}
 set subnets6 {{ type ipv6_addr; flags interval; }}
 chain input {{ type filter hook input priority -20; policy drop;
 iifname "lo" accept
 iifname {{ "tw-u", "tw0" }} icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} ip6 hoplimit 255 accept
 iifname {{ "tw-u", "tw0" }} ct state established,related accept
 iifname "tw-u" udp dport 41641 accept
 iifname "tw-u" ip saddr {gateway} udp dport 53 accept
 iifname "tw-u" ip saddr {gateway} tcp dport 53 accept
 }}
 chain output {{ type filter hook output priority -20; policy accept;
 oifname "tw-u" ip daddr 100.64.0.0/10 counter drop
 oifname "tw-u" ip6 daddr fd7a:115c:a1e0::/48 counter drop
 oifname "tw-u" meta l4proto {{ tcp, udp }} ip daddr . th dport @resolvers4 counter drop
 oifname "tw-u" meta l4proto {{ tcp, udp }} ip6 daddr . th dport @resolvers6 counter drop
 oifname "tw-u" meta l4proto {{ tcp, udp }} ip daddr . th dport @uplink_dns4 counter accept
 oifname "tw-u" meta l4proto {{ tcp, udp }} ip6 daddr . th dport @uplink_dns6 counter accept
 oifname "tw-u" ip daddr != {bootstrap} meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} counter drop
 oifname "tw-u" meta nfproto ipv6 meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} counter drop
 }}
 chain forward {{ type filter hook forward priority -20; policy drop;
 iifname "tw-u" oifname "tw0" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu
 iifname "tw0" oifname "tw-u" meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > 1240 tcp option maxseg size set 1240
 iifname "tw0" oifname "tw-u" meta nfproto ipv6 tcp flags & (syn | rst) == syn tcp option maxseg size > 1220 tcp option maxseg size set 1220
 iifname "tw-u" oifname "tw0" ip daddr @peers4 ct state new,established accept
 iifname "tw-u" oifname "tw0" ip6 daddr @peers6 ct state new,established accept
 iifname "tw-u" oifname "tw0" ip daddr @subnets4 ct state new,established accept
 iifname "tw-u" oifname "tw0" ip6 daddr @subnets6 ct state new,established accept
 iifname "tw0" oifname "tw-u" ct state established,related accept
 }}
 chain nat {{ type nat hook postrouting priority srcnat; policy accept;
 oifname "tw0" masquerade
 }}
}}
"#,
    )
}
/// Admitted split-DNS plan plus the resolver addresses that must only be
/// reached through the tailnet.
type Forwarding = (
    BTreeMap<String, Vec<SocketAddr>>,
    std::collections::BTreeSet<IpAddr>,
);
/// Whether a split resolver must only be reached through the tailnet:
/// overlay, private/ULA, or covered by an advertised (non-default) route.
fn tailnet_only(status: &serde_json::Value, ip: IpAddr) -> bool {
    overlay(ip)
        || routable_private((ip, if ip.is_ipv4() { 32 } else { 128 }))
        // An unacceptable advertised route anywhere means acceptance can never
        // be enabled, so a public resolver then stays on the uplink.
        || covered_by_safe_subnet_route(status, ip).unwrap_or(false)
}
/// One classification for both decisions: which split resolvers are
/// tailnet-only (dropped on the uplink), and whether subnet routes must be
/// accepted for them (any tailnet-only resolver outside the overlay).
fn split_resolver_paths(
    status: &serde_json::Value,
    plan: &BTreeMap<String, Vec<SocketAddr>>,
) -> (std::collections::BTreeSet<IpAddr>, bool) {
    let via: std::collections::BTreeSet<IpAddr> = plan
        .values()
        .flatten()
        .map(|t| t.ip())
        .filter(|ip| tailnet_only(status, *ip))
        .collect();
    let accept = via.iter().any(|ip| !overlay(*ip));
    (via, accept)
}
/// nft updates for the resolver sets. `replace` flushes first (exactly
/// `plan`); otherwise elements are only added, so an old and a new plan are
/// both covered while dnsmasq is being replaced.
fn resolver_set_rules(
    plan: &BTreeMap<String, Vec<SocketAddr>>,
    via_tailnet: &std::collections::BTreeSet<IpAddr>,
    replace: bool,
) -> String {
    let mut sets: BTreeMap<&str, std::collections::BTreeSet<SocketAddr>> = BTreeMap::new();
    for target in plan.values().flatten().filter(|t| !t.ip().is_loopback()) {
        let set = match (target.is_ipv4(), via_tailnet.contains(&target.ip())) {
            (true, true) => "resolvers4",
            (false, true) => "resolvers6",
            (true, false) => "uplink_dns4",
            (false, false) => "uplink_dns6",
        };
        sets.entry(set).or_default().insert(*target);
    }
    let mut rules = String::new();
    if replace {
        for set in ["resolvers4", "resolvers6", "uplink_dns4", "uplink_dns6"] {
            rules += &format!("flush set inet tw {set}\n");
        }
    }
    for (set, targets) in sets {
        let joined = targets
            .iter()
            .map(|t| format!("{} . {}", t.ip(), t.port()))
            .collect::<Vec<_>>()
            .join(", ");
        rules += &format!("add element inet tw {set} {{ {joined} }}\n");
    }
    rules
}
/// A split resolver at the bootstrap address would have to be both allowed
/// and blocked on the uplink; refuse that plan.
fn forwarders_avoid_bootstrap(
    plan: &BTreeMap<String, Vec<SocketAddr>>,
    bootstrap: IpAddr,
) -> Result<()> {
    if plan.values().flatten().any(|t| t.ip() == bootstrap) {
        return Err("split DNS resolver equals the bootstrap resolver".into());
    }
    Ok(())
}
/// Owner-only sample of online peer MagicDNS names (sensitive diagnose
/// only): bounded, sorted, strict hostname characters.
fn online_peer_names(status: &serde_json::Value) -> Vec<String> {
    let mut names: Vec<String> = status["Peer"]
        .as_object()
        .into_iter()
        .flat_map(|peers| peers.values())
        .filter(|p| p["Online"].as_bool() == Some(true))
        .filter_map(|p| p["DNSName"].as_str())
        .map(|n| n.trim_end_matches('.').to_ascii_lowercase())
        .filter(|n| {
            !n.is_empty()
                && n.len() <= 253
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        })
        .collect();
    names.sort();
    names.dedup();
    names.truncate(64);
    names
}
/// Owner-only sensitive readout: bounded official health text and a fixed
/// whitelist of boolean/enum preferences. Never keys, URLs or hostnames
/// from preferences; health text may still name devices, so callers must
/// keep it behind an explicit sensitive readout.
fn diagnose_report(
    id: &str,
    status: &serde_json::Value,
    prefs: &serde_json::Value,
) -> serde_json::Value {
    let health: Vec<String> = status["Health"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .take(16)
                .map(|h| h.as_str().unwrap_or_default().chars().take(300).collect())
                .collect()
        })
        .unwrap_or_default();
    let mut kept = serde_json::Map::new();
    for key in [
        "WantRunning",
        "LoggedOut",
        "ShieldsUp",
        "RouteAll",
        "CorpDNS",
        "NetfilterMode",
    ] {
        if let Some(value) = prefs.get(key).filter(|v| v.is_boolean() || v.is_number()) {
            kept.insert(key.into(), value.clone());
        }
    }
    serde_json::json!({"id":id,"sensitive":true,"backend_state":status["BackendState"].as_str().filter(|s| s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric())).unwrap_or("unknown"),
        "health":health,"prefs":kept,"diagnostics":status_diagnostics(status),
        "online_peer_names":online_peer_names(status)})
}
fn managed_dns(status: &serde_json::Value, dns: &serde_json::Value) -> Result<Vec<String>> {
    managed_forwarders(status, dns)?;
    let domains = observed_dns(status, dns)?;
    Ok(domains)
}
/// Which fixed internal DNS admission rule refused, for the sensitive
/// owner diagnose readout only.
fn dns_refusal(status: &serde_json::Value, dns: &serde_json::Value) -> Option<String> {
    managed_dns(status, dns).err()
}
fn parse_prefix(text: &str) -> Option<(IpAddr, u8)> {
    let (addr, len) = text.split_once('/')?;
    let addr: IpAddr = addr.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    (len <= if addr.is_ipv4() { 32 } else { 128 }).then_some((addr, len))
}
fn prefix_bits(addr: IpAddr) -> (u128, u8) {
    match addr {
        IpAddr::V4(v) => (u128::from(u32::from(v)) << 96, 32),
        IpAddr::V6(v) => (u128::from(v), 128),
    }
}
/// True when `inner` (address/prefix) lies wholly inside `outer`.
fn prefix_within(inner: (IpAddr, u8), outer: (IpAddr, u8)) -> bool {
    let ((a, wa), (b, wb)) = (prefix_bits(inner.0), prefix_bits(outer.0));
    if wa != wb || inner.1 < outer.1 {
        return false;
    }
    let shift = 128 - u32::from(outer.1);
    let mask = if shift >= 128 { 0 } else { u128::MAX << shift };
    a & mask == b & mask
}
fn prefixes_overlap(a: (IpAddr, u8), b: (IpAddr, u8)) -> bool {
    prefix_within(a, b) || prefix_within(b, a)
}
/// Private space a namespace may route through an advertised subnet route:
/// RFC 1918 / ULA, never Tailscale overlay or Tailweave's own allocations.
fn routable_private(prefix: (IpAddr, u8)) -> bool {
    let p = |s: &str| parse_prefix(s).expect("fixed prefix");
    let allowed = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];
    let reserved = [
        "172.31.240.0/24",
        "fdfe:7461:696c::/48",
        "fd7a:115c:a1e0::/48",
    ];
    allowed.iter().any(|a| prefix_within(prefix, p(a)))
        && !reserved.iter().any(|r| prefixes_overlap(prefix, p(r)))
}
/// Category of an advertised route that accepting would install, or None
/// when acceptable (owner-approved: private and public routes, inside the
/// isolated namespace only). Tailweave's own host-link allocations and the
/// bootstrap resolver are pinned to the main table (pref 5200).
fn unsafe_route_category(prefix: (IpAddr, u8)) -> Option<&'static str> {
    let p = |s: &str| parse_prefix(s).expect("fixed prefix");
    if ["100.64.0.0/10", "fd7a:115c:a1e0::/48", "100.100.100.100/32"]
        .iter()
        .any(|r| prefixes_overlap(prefix, p(r)))
    {
        return Some("overlaps the Tailscale overlay");
    }
    let special = [
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/3",
        "::/8",
        "fe80::/10",
        "ff00::/8",
    ];
    if special.iter().any(|r| prefixes_overlap(prefix, p(r))) {
        return Some("special-purpose (loopback, link-local, multicast or reserved)");
    }
    None
}
/// Accepting routes in a namespace installs every advertised subnet, so all
/// of them must be acceptable; returns whether `target` is covered.
fn covered_by_safe_subnet_route(status: &serde_json::Value, target: IpAddr) -> Result<bool> {
    let host = (target, if target.is_ipv4() { 32 } else { 128 });
    let mut covered = false;
    for peer in status["Peer"]
        .as_object()
        .into_iter()
        .flat_map(|p| p.values())
    {
        let Some(routes) = peer.get("PrimaryRoutes").filter(|r| !r.is_null()) else {
            continue;
        };
        for route in routes
            .as_array()
            .ok_or("invalid advertised subnet routes")?
        {
            let prefix = route
                .as_str()
                .and_then(parse_prefix)
                .ok_or("advertised subnet route refused: invalid")?;
            // Exit-node defaults are never installed by --accept-routes.
            if prefix.1 == 0 {
                continue;
            }
            if let Some(category) = unsafe_route_category(prefix) {
                return Err(format!("advertised subnet route refused: {category}"));
            }
            covered |= prefix_within(host, prefix);
        }
    }
    Ok(covered)
}
/// Literal resolver endpoint: an IP, or IP:port / [IPv6]:port. URL
/// resolvers (DoH/DoT) cannot be forwarded by the namespace endpoint and
/// yield None: their suffix stays guarded and locally unresolvable.
fn resolver_endpoint(addr: &str) -> Result<Option<SocketAddr>> {
    if let Ok(ip) = addr.parse::<IpAddr>() {
        return Ok(Some(SocketAddr::new(ip, 53)));
    }
    // Any URL-form resolver (DoH, DoT, peer HTTP endpoints) is not forwarded.
    if addr.split_once("://").is_some_and(|(scheme, rest)| {
        !scheme.is_empty()
            && !rest.is_empty()
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    }) {
        return Ok(None);
    }
    match addr.parse::<SocketAddr>() {
        Ok(endpoint) if endpoint.port() != 0 => Ok(Some(endpoint)),
        _ => Err("unsupported split DNS address: malformed".into()),
    }
}
/// HTTP split resolvers (native peer DNS-over-HTTP) per suffix: only literal
/// `http://` URLs at an observed peer's overlay address, which the namespace
/// can reach only through the tailnet. Every other URL form stays locally
/// negative. Call after `managed_forwarders` admitted the configuration.
fn managed_http_resolvers(
    status: &serde_json::Value,
    dns: &serde_json::Value,
) -> Result<BTreeMap<String, Vec<crate::doh::HttpResolver>>> {
    let mut plan = BTreeMap::new();
    let Some(routes) = dns.get("SplitDNSRoutes").and_then(|r| r.as_object()) else {
        return Ok(plan);
    };
    for (domain, resolvers) in routes {
        let domain = suffix(domain)?;
        if builtin_ts_net_route(&domain, dns) {
            continue;
        }
        let mut targets: Vec<crate::doh::HttpResolver> = resolvers
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r["Addr"].as_str())
            .filter_map(crate::doh::parse_http_resolver)
            .filter(|r| observed_overlay_peer(status, r.addr.ip()))
            .collect();
        targets.sort();
        targets.dedup();
        if !targets.is_empty() {
            plan.insert(domain, targets);
        }
    }
    Ok(plan)
}
fn observed_overlay_peer(status: &serde_json::Value, target: IpAddr) -> bool {
    overlay(target)
        && status["Peer"].as_object().is_some_and(|peers| {
            peers.values().any(|peer| {
                peer["TailscaleIPs"].as_array().is_some_and(|ips| {
                    ips.iter().any(|ip| {
                        ip.as_str().and_then(|s| s.parse::<IpAddr>().ok()) == Some(target)
                    })
                })
            })
        })
}
fn dnsmasq_server(domain: &str, target: SocketAddr) -> String {
    if target.port() == 53 {
        format!("server=/{domain}/{}\n", target.ip())
    } else {
        format!("server=/{domain}/{}#{}\n", target.ip(), target.port())
    }
}
/// Only explicit per-suffix literal-IP forwarding; never inherit system/default DNS.
fn managed_forwarders(
    status: &serde_json::Value,
    dns: &serde_json::Value,
) -> Result<BTreeMap<String, Vec<SocketAddr>>> {
    for field in ["Resolvers", "FallbackResolvers", "Nameservers"] {
        if let Some(value) = dns.get(field) {
            if !value.is_null() && !value.as_array().is_some_and(Vec::is_empty) {
                return Err("global managed DNS resolvers unsupported".into());
            }
        }
    }
    let mut plan = BTreeMap::new();
    if let Some(routes) = dns.get("SplitDNSRoutes") {
        for (domain, resolvers) in routes
            .as_object()
            .ok_or("invalid managed split DNS routes; expected an object")?
        {
            let domain = suffix(domain)?;
            if builtin_ts_net_route(&domain, dns) {
                continue;
            }
            let magic = suffix(
                dns["CurrentTailnet"]["MagicDNSSuffix"]
                    .as_str()
                    .ok_or("missing MagicDNS suffix")?,
            )?;
            if suffix_overlap(&domain, &magic) {
                return Err("split DNS overlaps managed MagicDNS authority".into());
            }
            let resolvers = resolvers
                .as_array()
                .filter(|r| !r.is_empty() && r.len() <= 16)
                .ok_or("unsupported split DNS resolver list")?;
            let mut targets = Vec::new();
            for resolver in resolvers {
                let fields = resolver
                    .as_object()
                    .ok_or("unsupported split DNS resolver")?;
                if fields.len() != 1 || !fields.contains_key("Addr") {
                    return Err("unsupported split DNS resolver fields".into());
                }
                let Some(endpoint) = resolver_endpoint(
                    resolver["Addr"]
                        .as_str()
                        .ok_or("unsupported split DNS address: malformed")?,
                )?
                else {
                    continue;
                };
                let target = endpoint.ip();
                let overlay = overlay(target);
                let observed_peer = status["Peer"].as_object().is_some_and(|peers| {
                    peers.values().any(|peer| {
                        peer["TailscaleIPs"].as_array().is_some_and(|ips| {
                            ips.iter().any(|ip| {
                                ip.as_str().and_then(|s| s.parse::<IpAddr>().ok()) == Some(target)
                            })
                        })
                    })
                });
                let public = match target {
                    IpAddr::V4(v) => {
                        let [a, b, _, _] = v.octets();
                        !v.is_private()
                            && !v.is_loopback()
                            && !v.is_link_local()
                            && !v.is_multicast()
                            && !v.is_unspecified()
                            && a != 0
                            && a < 224
                            && !(a == 100 && (64..128).contains(&b))
                            && !(a == 192 && b == 0)
                            && !(a == 198 && (18..=19).contains(&b))
                            && !(a == 192 && b == 88)
                            && !v.is_documentation()
                    }
                    IpAddr::V6(v) => {
                        v.octets()[0] & 0xe0 == 0x20
                            && !v.is_unicast_link_local()
                            && (u128::from(v) >> 96 != 0x20010db8)
                            && (u128::from(v) >> 112 != 0x2002)
                            && (u128::from(v) >> 105 != 0x100080)
                            && (u128::from(v) >> 108 != 0x3fff0)
                    }
                };
                let routed = !public
                    && !overlay
                    && routable_private((target, if target.is_ipv4() { 32 } else { 128 }))
                    && covered_by_safe_subnet_route(status, target)?;
                if !(public || overlay && observed_peer || routed) {
                    return Err(if overlay {
                        "unsupported split DNS resolver reachability: overlay address is not an observed peer"
                    } else if routable_private((target, if target.is_ipv4() { 32 } else { 128 })) {
                        "unsupported split DNS resolver reachability: private resolver without an advertised covering subnet route"
                    } else {
                        "unsupported split DNS resolver reachability: non-routable resolver address"
                    }
                    .into());
                }
                targets.push(endpoint);
            }
            targets.sort();
            targets.dedup();
            if targets.is_empty() {
                // Only URL resolvers: suffix stays guarded and locally blocked.
                continue;
            }
            if plan.insert(domain, targets).is_some() {
                return Err("duplicate normalized split DNS suffix".into());
            }
        }
    }
    Ok(plan)
}

fn observed_dns(status: &serde_json::Value, dns: &serde_json::Value) -> Result<Vec<String>> {
    let allowed = [
        "TailscaleDNS",
        "CurrentTailnet",
        "Resolvers",
        "SplitDNSRoutes",
        "FallbackResolvers",
        "SearchDomains",
        "Nameservers",
        "CertDomains",
        "ExtraRecords",
        "ExitNodeFilteredSet",
        "SystemDNS",
        "SystemDNSError",
    ];
    if dns
        .as_object()
        .ok_or("invalid official DNS schema")?
        .keys()
        .any(|k| !allowed.contains(&k.as_str()))
        || dns["TailscaleDNS"].as_bool().is_none()
        || dns["CurrentTailnet"]["MagicDNSEnabled"] != true
        || dns["CurrentTailnet"]["MagicDNSSuffix"] != status["CurrentTailnet"]["MagicDNSSuffix"]
    {
        return Err("unsupported/incomplete official DNS configuration".into());
    }
    let mut domains = vec![suffix(
        dns["CurrentTailnet"]["MagicDNSSuffix"]
            .as_str()
            .ok_or("missing MagicDNS suffix")?,
    )?];
    if let Some(routes) = dns.get("SplitDNSRoutes") {
        for key in routes
            .as_object()
            .ok_or("invalid official split DNS routes")?
            .keys()
        {
            let key = suffix(key)?;
            if !builtin_ts_net_route(&key, dns) {
                domains.push(key);
            }
        }
    }
    if let Some(search) = dns.get("SearchDomains") {
        for value in search.as_array().ok_or("invalid official search domains")? {
            domains.push(suffix(value.as_str().ok_or("invalid search domain")?)?);
        }
    }
    if let Some(records) = dns.get("ExtraRecords") {
        for value in records.as_array().ok_or("invalid official DNS records")? {
            domains.push(suffix(
                value["Name"].as_str().ok_or("invalid DNS record name")?,
            )?);
        }
    }
    domains.sort();
    domains.dedup();
    if domains.len() > 256 {
        return Err("official DNS domain safety ceiling exceeded".into());
    }
    Ok(domains)
}
pub(crate) fn supported_external_version(version: &str) -> bool {
    let core = version.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<u32> = core.split('.').map_while(|p| p.parse().ok()).collect();
    parts.len() == 3 && parts[0] == 1 && (parts[1], parts[2]) >= (104, 6)
}
fn external_snapshot() -> Result<Option<External>> {
    let path = Path::new("/run/tailscale/tailscaled.sock");
    let m = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(error(e)),
    };
    use std::os::unix::fs::FileTypeExt;
    root_path(Path::new("/run/tailscale"), true)?;
    if !m.file_type().is_socket() || m.uid() != 0 {
        return Err("untrusted external Tailscale socket".into());
    }
    let call = |args: &[&str]| -> Result<serde_json::Value> {
        let mut all = strings(&["--socket=/run/tailscale/tailscaled.sock"]);
        all.extend(strings(args));
        serde_json::from_slice(&run(TS, &all, None, 5)?).map_err(error)
    };
    let status = call(&["status", "--json"])?;
    let version = status["Version"]
        .as_str()
        .ok_or("missing external Tailscale version")?;
    // Tested from 1.104.6; newer releases are accepted because unknown
    // policy rules or table changes still fail closed in check_policy.
    if !supported_external_version(version) {
        return Err(format!(
            "system Tailscale {version} is older than 1.104.6; update it"
        ));
    }
    if status["BackendState"] != "Running" {
        return Err(format!(
            "system Tailscale is {}; start it (tailscale up) or stop its daemon",
            status["BackendState"]
                .as_str()
                .unwrap_or("in an unknown state")
        ));
    }
    let mut addresses = vec![];
    let peers = status["Peer"]
        .as_object()
        .ok_or("incomplete external peer schema")?;
    for node in std::iter::once(&status["Self"]).chain(peers.values()) {
        for address in node["TailscaleIPs"]
            .as_array()
            .ok_or("incomplete external Self/peer IPs")?
        {
            addresses.push(
                address
                    .as_str()
                    .ok_or("invalid external IP")?
                    .parse::<IpAddr>()
                    .map_err(error)?,
            );
        }
    }
    if status["Self"]["TailscaleIPs"]
        .as_array()
        .is_none_or(Vec::is_empty)
    {
        return Err("external Self IPs unavailable".into());
    }
    let links: serde_json::Value =
        serde_json::from_slice(&ip(&["-j", "addr", "show", "dev", "tailscale0"])?)
            .map_err(error)?;
    for own in status["Self"]["TailscaleIPs"]
        .as_array()
        .ok_or("missing external Self IPs")?
    {
        if !links[0]["addr_info"]
            .as_array()
            .ok_or("missing external interface addresses")?
            .iter()
            .any(|a| a["local"] == *own)
        {
            return Err("external Self IP/interface mismatch".into());
        }
    }
    let dns = call(&["dns", "status", "--json", "--all"])?;
    Ok(Some(External {
        addresses,
        suffixes: observed_dns(&status, &dns)?,
    }))
}
fn suffix_overlap(a: &str, b: &str) -> bool {
    a == b || a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}"))
}
struct Children {
    daemon: Child,
    resolver: Child,
    /// DNS-to-HTTP bridge for the tailnet's HTTP split resolvers.
    bridge: Option<crate::doh::Bridge>,
    /// The bridge replaced by the Refresh in progress, restored if that
    /// Refresh is refused (dnsmasq still points at its ports).
    previous_bridge: Option<crate::doh::Bridge>,
    // Allocation/login is not successful DNS publication; never persisted.
    dns_published: bool,
}
pub struct Runtime {
    journal: Journal,
    children: BTreeMap<String, Children>,
    dns: Option<Child>,
    resolved: bool,
    /// Last internal Refresh failure per profile, for the owner-only
    /// sensitive diagnose readout; never sent through ordinary replies.
    refresh_errors: BTreeMap<String, String>,
    /// Per profile: reason of the last failed action (owner-only socket).
    last_errors: BTreeMap<String, String>,
    /// Per profile: tailnet devices in the last applied Refresh.
    device_counts: BTreeMap<String, usize>,
    /// Per profile: last Refresh (explicit or automatic) after the first
    /// successful one; the service keeps these accounts up to date itself.
    refreshed_at: BTreeMap<String, Instant>,
    /// Phase timings of the last Refresh (milliseconds), for diagnose only.
    timings: (Option<Instant>, Vec<(&'static str, u128)>),
    /// Last Refresh phase timings per journal profile (diagnose only).
    refresh_timings: BTreeMap<String, Vec<(&'static str, u128)>>,
    /// Why subnet routing is off for an opted-in profile (status only).
    subnet_notes: BTreeMap<String, String>,
    /// Per profile: why HTTP split resolvers are not bridged.
    http_dns_notes: BTreeMap<String, String>,
    /// Per profile: DNS domains and subnet routes left to another account.
    conflict_notes: BTreeMap<String, serde_json::Value>,
    /// Set by Shutdown; the socket loop exits after replying.
    stopping: bool,
    /// Last failure to ensure the external client firewall exception.
    compat_error: Option<String>,
    /// Per profile: peer addresses outside Tailscale's ranges, not routed.
    ignored_peers: BTreeMap<String, usize>,
    /// Group of the unprivileged DNS user.
    dns_group: String,
    _lock: File,
}
impl Runtime {
    fn mark(&mut self, phase: &'static str) {
        if let Some(start) = self.timings.0.replace(Instant::now()) {
            self.timings.1.push((phase, start.elapsed().as_millis()));
        }
    }
    pub fn new(owner: u32, uplink: &str, bootstrap: IpAddr) -> Result<Self> {
        if (unsafe { libc::geteuid() }) != 0 || owner == 0 {
            return Err("broker requires root and an explicitly non-root owner UID".into());
        }
        if uplink.is_empty()
            || uplink.len() > 15
            || !uplink
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            || uplink.starts_with("twh")
            || !bootstrap.is_ipv4()
            || bootstrap.is_loopback()
            || bootstrap.is_unspecified()
        {
            return Err("unsupported uplink/bootstrap".into());
        }
        for path in [IP, NFT, TS, TSD, DNS, "/usr/sbin/sysctl", "/usr/bin/cat"] {
            root_executable(path)?;
        }
        resolver_path()?;
        let resolved = fs::symlink_metadata("/etc/resolv.conf")
            .map_err(error)?
            .file_type()
            .is_symlink();
        if resolved {
            root_executable(RESOLVECTL)?;
            run(RESOLVECTL, &strings(&["--no-pager", "status"]), None, 5)?;
        }
        ip(&["link", "show", "dev", uplink])?;
        private_root_dir(RUN, 0o711)?;
        private_root_dir(STATE, 0o700)?;
        if !Path::new("/etc/netns").exists() {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .mode(0o755)
                .create("/etc/netns")
                .map_err(error)?;
        }
        root_path(Path::new("/etc/netns"), true)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(format!("{RUN}/broker.lock"))
            .map_err(error)?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("broker already running".into());
        }
        let path = format!("{STATE}/journal.json");
        let journal = if Path::new(&path).exists() {
            root_path(Path::new(&path), false)?;
            let f = File::open(&path).map_err(error)?;
            let mut bytes = Vec::new();
            f.take(1024 * 1024 + 1)
                .read_to_end(&mut bytes)
                .map_err(error)?;
            if bytes.len() > 1024 * 1024 {
                return Err("journal too large".into());
            }
            let j: Journal = serde_json::from_slice(&bytes).map_err(error)?;
            if j.owner != owner {
                return Err("root journal administrative policy mismatch".into());
            }
            // A laptop's uplink and resolver change between networks. Recovery
            // below tears down every allocation first (it does not depend on
            // them); the new uplink/bootstrap apply only to later activations.
            j
        } else {
            Journal {
                owner,
                uplink: uplink.into(),
                bootstrap,
                entries: BTreeMap::new(),
                pins: Vec::new(),
            }
        };
        let mut used = std::collections::HashSet::new();
        for (id, e) in &journal.entries {
            if !crate::valid_id(id)
                || e.id != *id
                || e.slot >= 60
                || !used.insert(e.slot)
                || e.peers.len() > 4096
                || e.allocation
                    .as_ref()
                    .is_some_and(|a| !crate::valid_id(&a.generation) || a.namespace_inode == 0)
            {
                return Err("invalid root journal".into());
            }
            if e.extra_suffixes.len() > 256 {
                return Err("invalid root journal DNS ceiling".into());
            }
            for s in e.suffixes() {
                suffix(s)?;
            }
        }
        // Foreign policy blocks activation (Connect/Login/Refresh validate it),
        // never recovery of owned state.
        let mut rt = Self {
            journal,
            children: BTreeMap::new(),
            dns: None,
            resolved,
            refresh_errors: BTreeMap::new(),
            last_errors: BTreeMap::new(),
            device_counts: BTreeMap::new(),
            refreshed_at: BTreeMap::new(),
            timings: (None, Vec::new()),
            refresh_timings: BTreeMap::new(),
            subnet_notes: BTreeMap::new(),
            http_dns_notes: BTreeMap::new(),
            conflict_notes: BTreeMap::new(),
            stopping: false,
            compat_error: None,
            ignored_peers: BTreeMap::new(),
            dns_group: dns_group()?,
            _lock: lock,
        };
        // Routing into the namespaces needs IPv4 forwarding: turned on while
        // Tailweave runs, never turned off (VMs and containers on this host may
        // rely on it too). A reboot restores the system's own setting.
        let forwarding = "/proc/sys/net/ipv4/ip_forward";
        if fs::read_to_string(forwarding).map_err(error)?.trim() != "1" {
            fs::write(forwarding, "1\n").map_err(error)?;
            if fs::read_to_string(forwarding).map_err(error)?.trim() != "1" {
                return Err("IPv4 forwarding could not be turned on".into());
            }
        }
        // Restart recovery trusts only the fixed root journal, never a user's Store.
        let old: Vec<_> = rt.journal.entries.values().cloned().collect();
        for e in old {
            rt.install_guards(&e)?;
            rt.deactivate(&e)?;
        }
        rt.journal.uplink = uplink.into();
        rt.journal.bootstrap = bootstrap;
        rt.save()?;
        stop_previous_host_dns()?;
        rt.rebuild_dns()?;
        Ok(rt)
    }
    fn check_policy(journal: &Journal) -> Result<Option<External>> {
        let external = external_snapshot()?;
        if let Some(external) = &external {
            for entry in journal.entries.values() {
                if entry.peers.iter().any(|p| external.addresses.contains(p))
                    || entry
                        .suffixes()
                        .any(|d| external.suffixes.iter().any(|s| suffix_overlap(d, s)))
                {
                    return Err("external configuration conflicts with retained destination/DNS guards; administrative review required".into());
                }
            }
        }
        let index = owned_index(journal);
        for af in ["-4", "-6"] {
            let rules: serde_json::Value =
                serde_json::from_slice(&ip(&[af, "-j", "rule", "show"])?).map_err(error)?;
            let mut official = Vec::new();
            for rule in rules.as_array().ok_or("invalid rule schema")? {
                let p = rule["priority"].as_u64().ok_or("invalid rule priority")?;
                let table = rule["table"]
                    .as_u64()
                    .map(|n| n.to_string())
                    .or_else(|| rule["table"].as_str().map(str::to_string));
                let allowed: &[&str] = if [5210, 5230, 5250].contains(&p) {
                    &[
                        "priority", "src", "fwmark", "fwmask", "table", "action", "protocol",
                    ]
                } else if p == 5257 {
                    // A rule whose link vanished prints `iif_detached`.
                    &[
                        "priority",
                        "src",
                        "iif",
                        "iif_detached",
                        "table",
                        "protocol",
                    ]
                } else if p == 5258 {
                    // iproute2 prints a non-host prefix length separately.
                    &["priority", "src", "dst", "dstlen", "table", "protocol"]
                } else if p == 5263 {
                    &[
                        "priority", "src", "dst", "dstlen", "iif", "table", "protocol",
                    ]
                } else {
                    &["priority", "src", "dst", "table", "protocol"]
                };
                if rule["src"] != "all"
                    || rule
                        .as_object()
                        .ok_or("invalid policy object")?
                        .keys()
                        .any(|k| !allowed.contains(&k.as_str()))
                {
                    return Err("unknown policy selector; activation refused".into());
                }
                if [5210, 5230, 5250, 5270].contains(&p) {
                    let valid = external.is_some()
                        && match p {
                            5210 => {
                                table.as_deref() == Some("main")
                                    && rule["fwmark"] == "0x80000"
                                    && rule["fwmask"] == "0xff0000"
                                    && rule.get("action").is_none()
                            }
                            5230 => {
                                table.as_deref() == Some("default")
                                    && rule["fwmark"] == "0x80000"
                                    && rule["fwmask"] == "0xff0000"
                                    && rule.get("action").is_none()
                            }
                            5250 => {
                                table.is_none()
                                    && rule["fwmark"] == "0x80000"
                                    && rule["fwmask"] == "0xff0000"
                                    && rule["action"] == "unreachable"
                            }
                            5270 => table.as_deref() == Some("52") && rule.get("dst").is_none(),
                            _ => false,
                        };
                    if !valid || official.contains(&p) {
                        return Err(
                            "external policy differs from recognized official Tailscale rules"
                                .into(),
                        );
                    }
                    official.push(p);
                    continue;
                }
                if [0, 32766, 32767].contains(&p) {
                    let expected = match p {
                        0 => "local",
                        32766 => "main",
                        _ => "default",
                    };
                    if table.as_deref() != Some(expected) || rule.get("dst").is_some() {
                        return Err("nonstandard base policy rule".into());
                    }
                    continue;
                }
                // Owned subnet-routing rules: namespace bypass by host link,
                // main-table pins and per-profile subnets (exact journal state).
                if p == 5257 {
                    let iif = rule["iif"].as_str().unwrap_or_default();
                    if table.as_deref() == Some("main")
                        && rule.get("dst").is_none()
                        && journal.entries.values().any(|e| iif == e.host())
                    {
                        continue;
                    }
                    return Err("reserved policy priority occupied by an unowned rule".into());
                }
                let rule_dst = match (rule["dst"].as_str(), rule["dstlen"].as_u64()) {
                    (Some(d), Some(l)) => format!("{d}/{l}"),
                    (Some(d), None) => d.to_string(),
                    _ => String::new(),
                };
                if p == 5258 {
                    let dst = rule_dst.as_str();
                    if table.as_deref() == Some("main")
                        && journal.pins.iter().any(|pin| same_prefix(pin, dst))
                    {
                        continue;
                    }
                    return Err("reserved policy priority occupied by an unowned rule".into());
                }
                if p == 5263 {
                    let dst = rule_dst.as_str();
                    // Locally generated traffic only (forwarded traffic keeps main).
                    let owned = rule["iif"] == "lo"
                        && journal.entries.values().any(|e| {
                            table.as_deref() == Some(e.table().to_string().as_str())
                                && e.subnets.iter().any(|s| same_prefix(s, dst))
                        });
                    if owned {
                        continue;
                    }
                    return Err("reserved policy priority occupied by an unowned rule".into());
                }
                if [5260, 5265].contains(&p) {
                    let table: u64 = table
                        .ok_or("missing owned rule table")?
                        .parse()
                        .map_err(error)?;
                    let dst = rule["dst"].as_str().ok_or("unscoped reserved rule")?;
                    if owns(&index, dst, table, p == 5265) {
                        continue;
                    }
                    return Err("reserved policy priority occupied by an unowned rule".into());
                }
                return Err("foreign policy rules unsupported; no resources changed".into());
            }
            if external.is_some() && official.len() != 4 {
                return Err("incomplete official external Tailscale policy".into());
            }
        }
        Ok(external)
    }
    fn save(&self) -> Result<()> {
        let bytes = journal_bytes(&self.journal)?;
        let temp = format!("{STATE}/journal.new");
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temp)
            .map_err(error)?;
        f.write_all(&bytes).map_err(error)?;
        f.sync_all().map_err(error)?;
        fs::rename(temp, format!("{STATE}/journal.json")).map_err(error)?;
        File::open(STATE).map_err(error)?.sync_all().map_err(error)
    }
    fn entry(&self, id: &str) -> Result<Entry> {
        if !crate::valid_id(id) {
            return Err("invalid opaque ID".into());
        }
        self.journal
            .entries
            .get(id)
            .cloned()
            .ok_or_else(|| "instance has no broker-owned runtime".into())
    }
    fn install_guards(&self, e: &Entry) -> Result<()> {
        let table = GUARD_TABLE.to_string();
        for (f, group) in by_family(&e.peers) {
            if group.is_empty() {
                continue;
            }
            ip_batch(
                f,
                &group
                    .iter()
                    .map(|p| format!("route replace unreachable {} table {table}", prefix(*p)))
                    .collect::<Vec<_>>(),
                false,
            )?;
            // One rule snapshot per family, not one per peer.
            let present = || -> Result<std::collections::BTreeSet<String>> {
                let rules: serde_json::Value =
                    serde_json::from_slice(&ip(&[f, "-j", "rule", "show"])?).map_err(error)?;
                Ok(rules
                    .as_array()
                    .ok_or("invalid rule schema")?
                    .iter()
                    .filter(|r| {
                        r["priority"].as_u64() == Some(5265)
                            && (r["table"].as_u64() == Some(u64::from(GUARD_TABLE))
                                || r["table"].as_str() == Some(table.as_str()))
                    })
                    .filter_map(|r| r["dst"].as_str().map(str::to_string))
                    .collect())
            };
            let guarded = |have: &std::collections::BTreeSet<String>, p: &IpAddr| {
                have.contains(&prefix(*p)) || have.contains(&p.to_string())
            };
            // Never delete the only protective rule before a fallible replacement.
            let have = present()?;
            let missing: Vec<String> = group
                .iter()
                .filter(|p| !guarded(&have, p))
                .map(|p| format!("rule add pref 5265 to {} table {table}", prefix(*p)))
                .collect();
            ip_batch(f, &missing, false)?;
            let have = present()?;
            if group.iter().any(|p| !guarded(&have, p)) {
                return Err("guard rule readback missing; active state unchanged".into());
            }
        }
        Ok(())
    }
    fn spawn_ns(&self, e: &Entry, binary: &str, args: &[String]) -> Result<Child> {
        let mut all = strings(&["netns", "exec", &e.ns(), binary]);
        all.extend_from_slice(args);
        Command::new(IP)
            .args(all)
            .env_clear()
            .envs(spawn_env(e))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(error)
    }
    #[cfg(feature = "vm-fixtures")]
    pub fn fixture_stop_daemon(&mut self, id: &str) -> Result<()> {
        let child = &mut self
            .children
            .get_mut(id)
            .ok_or("fixture runtime absent")?
            .daemon;
        let _ = child.kill();
        let _ = child.wait();
        Ok(())
    }
    /// The profile's journal entry, allocating a free slot on first use
    /// (also for settings changed before the first connect).
    fn ensure_entry(&mut self, id: &str) -> Result<Entry> {
        if !crate::valid_id(id) {
            return Err("invalid opaque ID".into());
        }
        if let Some(e) = self.journal.entries.get(id) {
            return Ok(e.clone());
        }
        let slot = (0..60)
            .find(|s| !self.journal.entries.values().any(|e| e.slot == *s))
            .ok_or("60-runtime resource safety ceiling reached")?;
        let e = Entry {
            id: id.into(),
            slot,
            peers: vec![],
            suffix: None,
            allocation: None,
            extra_suffixes: vec![],
            client_logging: false,
            routes_accepted: false,
            accept_routes: false,
            subnets: Vec::new(),
        };
        if resources(&e)?.any() {
            return Err("derived network resource already exists; refusing takeover".into());
        }
        // Reject any pre-existing routes overlapping reserved veth/ULA allocations.
        self.check_foreign(&[
            e.net().parse().map_err(error)?,
            e.v6(false).parse().map_err(error)?,
        ])?;
        self.journal.entries.insert(id.into(), e.clone());
        if let Err(error) = self.save() {
            self.journal.entries.remove(id);
            return Err(error);
        }
        Ok(e)
    }
    pub fn connect(&mut self, id: &str) -> Result<serde_json::Value> {
        Self::check_policy(&self.journal)?;
        if !crate::valid_id(id) {
            return Err("invalid opaque ID".into());
        }
        if self.children.contains_key(id) {
            return self.status(id);
        }
        let e = self.ensure_entry(id)?;
        if e.allocation.is_some() || resources(&e)?.any() {
            return Err("runtime resource names occupied; refusing reconnect takeover".into());
        }
        self.install_guards(&e)?;
        let result = self.start(&e);
        if let Err(error) = result {
            if let Err(cleanup) = self.deactivate(&e) {
                return Err(format!(
                    "activation failed: {error}; cleanup incomplete: {cleanup}; guards retained"
                ));
            }
            return Err(format!("activation rolled back; guards retained: {error}"));
        }
        self.status(id)
    }
    fn start(&mut self, e: &Entry) -> Result<()> {
        let private = format!("{RUN}/{}", e.id);
        private_root_dir(&private, 0o700)?;
        let state = format!("{STATE}/{}", e.id);
        private_root_dir(&state, 0o700)?;
        let etc = format!("/etc/netns/{}", e.ns());
        private_root_dir(&etc, 0o700)?;
        fs::write(
            format!("{etc}/resolv.conf"),
            format!(
                "nameserver {}\noptions timeout:2 attempts:1\n",
                self.journal.bootstrap
            ),
        )
        .map_err(error)?;
        let generation = crate::random_id()?;
        ip(&["netns", "add", &e.ns()])?;
        let ns_metadata = fs::metadata(format!("/run/netns/{}", e.ns())).map_err(error)?;
        self.journal
            .entries
            .get_mut(&e.id)
            .ok_or("missing allocation entry")?
            .allocation = Some(Allocation {
            namespace_inode: ns_metadata.ino(),
            namespace_device: ns_metadata.dev(),
            generation: generation.clone(),
        });
        self.save()?;
        // ip-netns can print a bind-mount error yet return success: check the actual view.
        let view = run(
            IP,
            &strings(&["netns", "exec", &e.ns(), "/usr/bin/cat", "/etc/resolv.conf"]),
            None,
            5,
        )?;
        if String::from_utf8(view).map_err(error)?
            != format!(
                "nameserver {}\noptions timeout:2 attempts:1\n",
                self.journal.bootstrap
            )
        {
            return Err("namespace bootstrap resolver bind mount was not applied".into());
        }
        ip(&[
            "link",
            "add",
            &e.host(),
            "type",
            "veth",
            "peer",
            "name",
            "tw-u",
        ])?;
        ip(&[
            "link",
            "set",
            &e.host(),
            "alias",
            &format!("tailweave:{}:{generation}", e.id),
        ])?;
        ip(&["link", "set", "tw-u", "netns", &e.ns()])?;
        ip(&[
            "addr",
            "add",
            &format!("{}/30", e.gateway()),
            "dev",
            &e.host(),
        ])?;
        ip(&[
            "-6",
            "addr",
            "add",
            &format!("{}/64", e.v6(true)),
            "dev",
            &e.host(),
            "nodad",
        ])?;
        ip(&["link", "set", &e.host(), "up"])?;
        // Like official tailscaled's own-traffic bypass: traffic arriving from
        // this namespace always uses the main table, never tailnet subnet or
        // peer rules (no loops, no cross-tailnet transit).
        for f in ["-4", "-6"] {
            ip(&[
                f,
                "rule",
                "add",
                "pref",
                "5257",
                "iif",
                &e.host(),
                "lookup",
                "main",
            ])?;
        }
        nip(e, &["link", "set", "lo", "up"])?;
        nip(
            e,
            &["addr", "add", &format!("{}/30", e.net()), "dev", "tw-u"],
        )?;
        nip(
            e,
            &[
                "-6",
                "addr",
                "add",
                &format!("{}/64", e.v6(false)),
                "dev",
                "tw-u",
                "nodad",
            ],
        )?;
        nip(e, &["link", "set", "tw-u", "up"])?;
        nip(e, &["route", "add", "default", "via", &e.gateway()])?;
        // Accepted subnet routes (table 52) can never capture Tailweave's own
        // host-link allocations or the namespace bootstrap resolver.
        let bootstrap = self.journal.bootstrap;
        nip(
            e,
            &[
                if bootstrap.is_ipv4() { "-4" } else { "-6" },
                "rule",
                "add",
                "pref",
                "5200",
                "to",
                &bootstrap.to_string(),
                "lookup",
                "main",
            ],
        )?;
        nip(
            e,
            &[
                "rule",
                "add",
                "pref",
                "5200",
                "to",
                "172.31.240.0/24",
                "lookup",
                "main",
            ],
        )?;
        nip(
            e,
            &[
                "-6",
                "rule",
                "add",
                "pref",
                "5200",
                "to",
                "fdfe:7461:696c::/48",
                "lookup",
                "main",
            ],
        )?;
        // Only namespace-local sysctls; no host-global mutation.
        // /usr/sbin/sysctl is fixed and checked at start; it changes only this netns.
        run(
            IP,
            &strings(&[
                "netns",
                "exec",
                &e.ns(),
                "/usr/sbin/sysctl",
                "-w",
                "net.ipv4.ip_forward=1",
                "net.ipv6.conf.all.forwarding=1",
            ]),
            None,
            5,
        )?;
        nft(
            None,
            &format!(
                r#"table inet {table} {{
 comment "tailweave:{id}:{generation}"
 chain input {{ type filter hook input priority -20; policy accept;
 iifname "{host}" icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} ip6 hoplimit 255 accept
 iifname "{host}" ct state established,related accept
 iifname "{host}" drop
 }}
 chain forward {{ type filter hook forward priority -20; policy accept;
 iifname "{host}" oifname "{uplink}" ip saddr {net} ct state new,established accept
 oifname "{host}" iifname "{uplink}" ip daddr {net} ct state established,related accept
 iifname "{host}" drop
 oifname "{host}" drop
 }}
 chain nat {{ type nat hook postrouting priority srcnat; policy accept;
 oifname "{uplink}" ip saddr {net} masquerade
 }}
}}
"#,
                id = e.id,
                table = e.firewall(),
                host = e.host(),
                uplink = self.journal.uplink,
                net = e.net()
            ),
        )?;
        nft(
            Some(e),
            &namespace_firewall(&e.gateway().to_string(), self.journal.bootstrap),
        )?;
        let mut daemon = self.spawn_ns(e, TSD, &daemon_args(e))?;
        let start = Instant::now();
        while !Path::new(&format!("{RUN}/{}/tailscaled.sock", e.id)).exists() {
            if daemon.try_wait().map_err(error)?.is_some()
                || start.elapsed() > Duration::from_secs(8)
            {
                let _ = daemon.kill();
                let _ = daemon.wait();
                return Err("official isolated daemon failed to start".into());
            }
            thread::sleep(Duration::from_millis(50));
        }
        let mut resolver = self.spawn_ns(
            e,
            DNS,
            &strings(&[
                "--keep-in-foreground",
                "--conf-file=/dev/null",
                &format!("--user={DNS_USER}"),
                &format!("--group={}", self.dns_group),
                "--no-hosts",
                "--no-resolv",
                "--bind-interfaces",
                &format!("--listen-address={}", e.net()),
                "--local=/#/",
                "--pid-file=",
                "--cache-size=0",
            ]),
        )?;
        thread::sleep(Duration::from_millis(100));
        if resolver.try_wait().map_err(error)?.is_some()
            || daemon.try_wait().map_err(error)?.is_some()
        {
            let _ = resolver.kill();
            let _ = resolver.wait();
            let _ = daemon.kill();
            let _ = daemon.wait();
            return Err("isolated daemon/resolver exited during startup".into());
        }
        let resolver_pid = resolver.id();
        self.children.insert(
            e.id.clone(),
            Children {
                daemon,
                resolver,
                bridge: None,
                previous_bridge: None,
                dns_published: false,
            },
        );
        // A failure from here on is rolled back by Connect's deactivation.
        write_pid(&format!("{RUN}/{}/dns.pid", e.id), resolver_pid)?;
        // tailscaled persists accepted routes and would install newly
        // advertised ones at start, before any admission. Start with them
        // off; Refresh re-enables them only after checking every route.
        if e.routes_accepted {
            let _ = self.set_route_acceptance(&e.id, false);
        }
        Ok(())
    }
    pub fn status(&self, id: &str) -> Result<serde_json::Value> {
        if !self.journal.entries.contains_key(id) {
            return Ok(serde_json::json!({"id":id,"state":"NotConnected"}));
        }
        let e = self.entry(id)?;
        if !self.children.contains_key(id) {
            return Ok(
                serde_json::json!({"id":id,"state":"Disconnected","allocated":e.allocation.is_some(),"guarded_destinations":e.peers,"dns_guards":e.suffixes().collect::<Vec<_>>(),"system_dns":self.resolved,"client_logging":e.client_logging,"routes_accepted":e.routes_accepted,"accept_routes":e.accept_routes,"subnet_routes":e.subnets,"subnet_routing":self.subnet_notes.get(id),"last_error":self.last_errors.get(id),"exit_node":"unsupported"}),
            );
        }
        let bytes = ts(&e, &["status", "--json"], 5)?;
        self.status_reply(id, &bytes)
    }
    /// Status reply from an already fetched official snapshot.
    fn status_reply(&self, id: &str, bytes: &[u8]) -> Result<serde_json::Value> {
        let e = self.entry(id)?;
        let value = crate::parse_official_status(bytes)?;
        let raw: serde_json::Value = serde_json::from_slice(bytes).map_err(error)?;
        let diagnostics = status_diagnostics(&raw);
        Ok(
            serde_json::json!({"id":id,"state":value["backend_state"],"identity":value["identity"],"diagnostics":diagnostics,"namespace":e.ns(),"bootstrap":self.journal.bootstrap,"dns_endpoint":"127.0.0.153","guarded_destinations":e.peers,"system_dns":self.resolved,"dns_guards":e.suffixes().collect::<Vec<_>>(),"client_logging":e.client_logging,"routes_accepted":e.routes_accepted,"accept_routes":e.accept_routes,"subnet_routes":e.subnets,"subnet_routing":self.subnet_notes.get(id),"http_dns_resolvers":self.children.get(id).and_then(|c| c.bridge.as_ref()).map_or(0, |b| b.resolvers.len()),"http_dns":self.http_dns_notes.get(id),"used_by_another_account":self.conflict_notes.get(id),"devices":self.device_counts.get(id),"ignored_peer_addresses":self.ignored_peers.get(id),"last_error":self.last_errors.get(id),"exit_node":"unsupported"}),
        )
    }
    /// Owner opt-in like `tailscale set --accept-routes`; applied by the next
    /// Refresh (admission first), removed by Disconnect.
    pub fn set_accept_routes(&mut self, id: &str, enabled: bool) -> Result<serde_json::Value> {
        let previous = self.ensure_entry(id)?.accept_routes;
        if let Some(e) = self.journal.entries.get_mut(id) {
            e.accept_routes = enabled;
        }
        if let Err(error) = self.save() {
            if let Some(e) = self.journal.entries.get_mut(id) {
                e.accept_routes = previous;
            }
            return Err(error);
        }
        Ok(serde_json::json!({"id":id,"accept_routes":enabled,"applies":"next refresh"}))
    }
    pub fn set_client_logging(&mut self, id: &str, enabled: bool) -> Result<serde_json::Value> {
        if self.children.contains_key(id) {
            return Err("disconnect before changing client logging".into());
        }
        let previous = self.ensure_entry(id)?.client_logging;
        if let Some(e) = self.journal.entries.get_mut(id) {
            e.client_logging = enabled;
        }
        if let Err(error) = self.save() {
            if let Some(e) = self.journal.entries.get_mut(id) {
                e.client_logging = previous;
            }
            return Err(error);
        }
        Ok(serde_json::json!({"id":id,"client_logging":enabled}))
    }
    pub fn diagnose(&self, id: &str) -> Result<serde_json::Value> {
        let e = self.entry(id)?;
        if !self.children.contains_key(id) {
            return Err("connect before diagnose".into());
        }
        let status: serde_json::Value =
            serde_json::from_slice(&ts(&e, &["status", "--json"], 5)?).map_err(error)?;
        let prefs: serde_json::Value = ts(&e, &["debug", "prefs"], 5)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let mut report = diagnose_report(id, &status, &prefs);
        report["last_refresh_error"] = serde_json::json!(self.refresh_errors.get(id));
        report["last_error"] = serde_json::json!(self.last_errors.get(id));
        report["last_refresh_timings_ms"] = serde_json::json!(self.refresh_timings.get(id));
        if status["BackendState"] == "Running" {
            report["dns_refusal"] = match ts(&e, &["dns", "status", "--json", "--all"], 5)
                .and_then(|b| serde_json::from_slice(&b).map_err(error))
            {
                Ok(dns) => serde_json::json!(dns_refusal(&status, &dns)),
                Err(_) => serde_json::json!("official DNS status unavailable"),
            };
        }
        Ok(report)
    }
    pub fn login(&mut self, id: &str) -> Result<serde_json::Value> {
        let e = self.entry(id)?;
        if !self.children.contains_key(id) {
            return Err("connect before browser login".into());
        }
        Self::check_policy(&self.journal)?;
        // `up` resets namespace acceptance: withdraw host subnet routing first.
        if !e.subnets.is_empty() {
            self.replace_subnets(&e, &e.subnets, &[])?;
        }
        let _ = ts(
            &e,
            &[
                "up",
                "--accept-dns=false",
                "--accept-routes=false",
                "--shields-up",
                "--netfilter-mode=off",
                "--timeout=2s",
            ],
            4,
        );
        // `up` may have turned subnet acceptance off; Refresh re-enables it
        // only after admission. Keep the journal honest (never under-report).
        if e.routes_accepted && ts(&e, &["set", "--accept-routes=false"], 5).is_ok() {
            if let Some(entry) = self.journal.entries.get_mut(id) {
                entry.routes_accepted = false;
                self.save()?;
            }
        }
        // The daemon publishes the login URL shortly after `up` returns; an
        // empty AuthURL means "not yet", not an invalid URL.
        let mut value = serde_json::Value::Null;
        for attempt in 0..20 {
            if attempt > 0 {
                thread::sleep(Duration::from_millis(500));
            }
            let bytes = ts(&e, &["status", "--json"], 5)?;
            value = serde_json::from_slice(&bytes).map_err(error)?;
            if value["BackendState"] == "Running"
                || value["AuthURL"].as_str().is_some_and(|u| !u.is_empty())
            {
                break;
            }
        }
        if value["BackendState"] == "Running" {
            return self.refresh(id);
        }
        let url = login_url(
            value["AuthURL"]
                .as_str()
                .filter(|u| !u.is_empty())
                .ok_or("the Tailscale client has no login link yet; try again in a moment")?,
        )?;
        Ok(
            serde_json::json!({"id":id,"login_url":url,"sensitive":true,"instruction":"Open using an unprivileged browser only. Never complete authentication without owner approval."}),
        )
    }
    fn check_foreign(&self, peers: &[IpAddr]) -> Result<()> {
        let external = Self::check_policy(&self.journal)?;
        self.check_foreign_with(&external, peers)
    }
    /// Same check with an already validated policy snapshot (one per publish).
    fn check_foreign_with(&self, external: &Option<External>, peers: &[IpAddr]) -> Result<()> {
        let index = owned_index(&self.journal);
        if external
            .as_ref()
            .is_some_and(|e| peers.iter().any(|p| e.addresses.contains(p)))
        {
            return Err("duplicate external Self/peer destination".into());
        }
        for af in ["-4", "-6"] {
            let routes: serde_json::Value =
                serde_json::from_slice(&ip(&[af, "-j", "route", "show", "table", "all"])?)
                    .map_err(error)?;
            for route in routes.as_array().ok_or("invalid route JSON")? {
                let table = route["table"]
                    .as_u64()
                    .or_else(|| route["table"].as_str().and_then(|s| s.parse::<u64>().ok()))
                    .unwrap_or(254);
                if table == u64::from(GUARD_TABLE) || (52200..52260).contains(&table) {
                    let dest = route["dst"]
                        .as_str()
                        .ok_or("unscoped reserved table route")?;
                    let subnet = self.journal.entries.values().any(|e| {
                        table == u64::from(e.table())
                            && e.subnets.iter().any(|s| same_prefix(s, dest))
                    });
                    if !subnet && !owns(&index, dest, table, table == u64::from(GUARD_TABLE)) {
                        return Err("reserved route table occupied by unowned route".into());
                    }
                    continue;
                }
                if route["dev"]
                    .as_str()
                    .is_some_and(|name| self.journal.entries.values().any(|e| name == e.host()))
                {
                    continue;
                }

                let Some(dest) = route["dst"].as_str() else {
                    continue;
                };
                if dest == "default" {
                    continue;
                }
                // Official IPv6 overlay summary is not an individual peer assignment.
                // No other broad prefix/table/interface is exempt from conflict checking.
                if external.is_some()
                    && table == 52
                    && dest == "fd7a:115c:a1e0::/48"
                    && route["dev"] == "tailscale0"
                    && route.get("gateway").is_none()
                    && route.get("type").is_none_or(|t| t == "unicast")
                {
                    continue;
                }
                let (address, bits) = if let Some((a, b)) = dest.split_once('/') {
                    (a, b.parse::<u8>().map_err(error)?)
                } else {
                    (dest, if af == "-4" { 32 } else { 128 })
                };
                let address: IpAddr = address.parse().map_err(error)?;
                for peer in peers {
                    let overlaps = match (address, *peer) {
                        (IpAddr::V4(a), IpAddr::V4(b)) if bits <= 32 => {
                            let mask = u32::MAX.checked_shl((32 - bits) as u32).unwrap_or(0);
                            u32::from(a) & mask == u32::from(b) & mask
                        }
                        (IpAddr::V6(a), IpAddr::V6(b)) if bits <= 128 => {
                            let mask = u128::MAX.checked_shl((128 - bits) as u32).unwrap_or(0);
                            u128::from(a) & mask == u128::from(b) & mask
                        }
                        _ => false,
                    };
                    if overlaps {
                        return Err(format!("foreign/local route conflicts with {peer}: {dest}"));
                    }
                }
            }
        }
        Ok(())
    }
    /// VM fixtures only: publish fictional peers without a daemon. Never a
    /// broker request: clients cannot submit peer lists or DNS plans.
    #[cfg(feature = "vm-fixtures")]
    pub fn publish_observed(
        &mut self,
        id: &str,
        peers: Vec<IpAddr>,
        observed_suffix: &str,
    ) -> Result<()> {
        self.publish_domains(
            id,
            peers,
            observed_suffix,
            vec![observed_suffix.to_string()],
            None,
            Vec::new(),
        )
    }
    /// Explicit fictional multi-domain packet fixture, never a broker request.
    #[cfg(feature = "vm-fixtures")]
    pub fn publish_fixture_domains(
        &mut self,
        id: &str,
        peers: Vec<IpAddr>,
        magic_suffix: &str,
        domains: Vec<String>,
    ) -> Result<()> {
        self.publish_domains(id, peers, magic_suffix, domains, None, Vec::new())
    }
    fn publish_domains(
        &mut self,
        id: &str,
        mut peers: Vec<IpAddr>,
        observed_suffix: &str,
        observed_domains: Vec<String>,
        forwarders: Option<Forwarding>,
        subnets: Vec<String>,
    ) -> Result<()> {
        let external = Self::check_policy(&self.journal)?;
        let mut e = self.entry(id)?;
        let original = e.clone();
        peers.sort_unstable();
        peers.dedup();
        if !self.children.contains_key(id) {
            return Err("runtime disconnected".into());
        }
        if peers.len() > 4096
            || peers
                .iter()
                .any(|p| p.is_loopback() || p.is_unspecified() || p.is_multicast())
        {
            return Err("invalid observed peer set".into());
        }
        let dns = suffix(observed_suffix)?;
        let mut domains = observed_domains
            .iter()
            .map(|d| suffix(d))
            .collect::<Result<Vec<_>>>()?;
        domains.push(dns.clone());
        domains.sort();
        domains.dedup();
        if domains.len() > 256 {
            return Err("observed DNS domain safety ceiling exceeded".into());
        }
        if external.as_ref().is_some_and(|x| {
            x.suffixes
                .iter()
                .any(|s| domains.iter().any(|d| suffix_overlap(s, d)))
        }) {
            return Err("ambiguous external MagicDNS/split DNS suffix".into());
        }
        if e.suffix.as_ref().is_some_and(|s| s != &dns) {
            return Err(
                "observed DNS suffix changed; retained guard requires administrative review".into(),
            );
        }
        if self
            .journal
            .entries
            .values()
            .any(|other| other.id != id && peers.iter().any(|p| other.peers.contains(p)))
        {
            return Err("duplicate managed destination".into());
        }
        // Owner decision: when two tailnets claim the same DNS domain or
        // subnet, the account that already holds it (connected first, or
        // retained until released) keeps it; this one skips only those.
        let taken = |d: &str| {
            self.journal
                .entries
                .values()
                .any(|other| other.id != id && other.suffixes().any(|s| suffix_overlap(s, d)))
        };
        let skipped_domains: Vec<String> = domains.iter().filter(|d| taken(d)).cloned().collect();
        if skipped_domains.contains(&dns) {
            return Err("ambiguous managed DNS suffix".into());
        }
        domains.retain(|d| !skipped_domains.contains(d));
        let mut subnets = subnets;
        let mut held: Vec<String> = self
            .journal
            .entries
            .values()
            .filter(|x| x.id != id)
            .flat_map(|x| x.subnets.iter().cloned())
            .collect();
        if !subnets.is_empty() && external.is_some() {
            for af in ["-4", "-6"] {
                let routes: serde_json::Value =
                    serde_json::from_slice(&ip(&[af, "-j", "route", "show", "table", "52"])?)
                        .map_err(error)?;
                for route in routes.as_array().ok_or("invalid route JSON")? {
                    if let Some(dest) = route["dst"].as_str() {
                        let dest = if dest.contains('/') {
                            dest.to_string()
                        } else if dest.contains(':') {
                            format!("{dest}/128")
                        } else {
                            format!("{dest}/32")
                        };
                        if dest != "fd7a:115c:a1e0::/48" {
                            held.push(dest);
                        }
                    }
                }
            }
        }
        let offered = subnets.len();
        subnets.retain(|s| !held.iter().any(|o| prefixes_conflict(o, s)));
        if skipped_domains.is_empty() && subnets.len() == offered {
            self.conflict_notes.remove(id);
        } else {
            self.conflict_notes.insert(
                id.into(),
                serde_json::json!({"dns_domains":skipped_domains,"subnet_routes":offered - subnets.len()}),
            );
        }
        self.mark("admission");
        self.check_foreign_with(&external, &peers)?;
        self.mark("foreign_route_check");
        e = retained_entry(&e, &peers, &dns, &domains)?;
        let mut prospective = self.journal.clone();
        prospective.entries.insert(id.into(), e.clone());
        // Admit the complete retained union and serialized journal before any
        // external mutation, not just the smaller current daemon snapshot.
        journal_bytes(&prospective)?;
        if self.resolved {
            resolved_domain_budget(&prospective)?;
        }
        self.journal = prospective;
        if let Err(error) = self.save() {
            self.journal.entries.insert(id.into(), original);
            return Err(error);
        }
        self.mark("journal_save");
        // Persist retained authority before activation. Withdraw all host DNS
        // forwarding while the namespace plan/routes are being replaced.
        self.children
            .get_mut(id)
            .ok_or("runtime disconnected")?
            .dns_published = false;
        let mutation = (|| -> Result<()> {
            self.rebuild_dns()?;
            self.mark("host_dns_withdraw");
            self.install_guards(&e)?;
            self.mark("guards");
            // Retired destinations retain guards, never active fallback routes.
            for (f, group) in by_family(&e.peers) {
                let _ = ip_batch(f, &owned_route_lines(&e, &group, "del"), true);
            }
            let p4 = peers
                .iter()
                .filter(|p| p.is_ipv4())
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            let p6 = peers
                .iter()
                .filter(|p| p.is_ipv6())
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            let mut rules = String::from("flush set inet tw peers4\nflush set inet tw peers6\n");
            if !p4.is_empty() {
                rules += &format!("add element inet tw peers4 {{ {p4} }}\n");
            }
            if !p6.is_empty() {
                rules += &format!("add element inet tw peers6 {{ {p6} }}\n");
            }
            rules += "flush set inet tw subnets4\nflush set inet tw subnets6\n";
            let collapsed = collapse_covered(&subnets);
            for (set, family) in [("subnets4", "-4"), ("subnets6", "-6")] {
                let group: Vec<&str> = collapsed
                    .iter()
                    .filter(|s| prefix_family(s) == family)
                    .map(String::as_str)
                    .collect();
                if !group.is_empty() {
                    rules += &format!("add element inet tw {set} {{ {} }}\n", group.join(", "));
                }
            }
            self.mark("retire_routes");
            nft(Some(&e), &rules)?;
            self.mark("namespace_firewall_set");
            for (f, group) in by_family(&peers) {
                ip_batch(f, &owned_route_lines(&e, &group, "add"), false)?;
            }
            self.mark("routes");
            let owned = self.entry(id)?.subnets;
            self.replace_subnets(&e, &owned, &subnets)?;
            self.mark("subnet_routes");
            let (forwarders, via_tailnet) = forwarders.unwrap_or_else(|| {
                let quad100: SocketAddr = "100.100.100.100:53".parse().expect("fixed Quad100");
                (
                    domains
                        .iter()
                        .filter(|d| *d != &dns)
                        .map(|d| (d.clone(), vec![quad100]))
                        .collect(),
                    [quad100.ip()].into(),
                )
            });
            self.configure_namespace_dns(&e, &dns, &domains, &forwarders, &via_tailnet)?;
            self.mark("namespace_dns");
            self.children
                .get_mut(id)
                .ok_or("runtime disconnected")?
                .dns_published = true;
            self.rebuild_dns()?;
            self.mark("host_dns_publish");
            Ok(())
        })();
        if let Err(failure) = mutation {
            if let Some(children) = self.children.get_mut(id) {
                children.dns_published = false;
                // Also close the namespace endpoint if rebuilding host negative
                // authority fails; a rejected operation cannot serve a new plan.
                let _ = children.resolver.kill();
                let _ = children.resolver.wait();
            }
            return match self.rebuild_dns() {
                Ok(()) => Err(failure),
                Err(_) => Err("DNS publication rejected; namespace endpoint stopped; retained host negative rebuild failed".into()),
            };
        }
        Ok(())
    }
    /// Refresh, recording its outcome and timings for known profiles only
    /// (also when Login runs it), bounded by the journal's profile count.
    pub fn refresh(&mut self, id: &str) -> Result<serde_json::Value> {
        let result = self.refresh_once(id);
        if result.is_err()
            && self.children.contains_key(id)
            && self
                .journal
                .entries
                .get(id)
                .is_some_and(|e| e.routes_accepted)
        {
            // Any refusal or failure leaves subnet acceptance off.
            let _ = self.set_route_acceptance(id, false);
        }
        // Like native when tailscale0 goes away: on any failure host traffic
        // falls back to the main table instead of a namespace that may no
        // longer route it.
        if result.is_err() {
            if let Some(e) = self.journal.entries.get(id).cloned() {
                if !e.subnets.is_empty() {
                    let _ = self.replace_subnets(&e, &e.subnets, &[]);
                }
            }
        }
        let known = |s: &Self| s.journal.entries.contains_key(id);
        self.refresh_errors
            .retain(|k, _| self.journal.entries.contains_key(k));
        self.refresh_timings
            .retain(|k, _| self.journal.entries.contains_key(k));
        if known(self) {
            match &result {
                Ok(_) => {
                    self.refresh_errors.remove(id);
                }
                Err(error) => {
                    self.refresh_errors
                        .insert(id.into(), error.chars().take(300).collect());
                }
            }
            self.refresh_timings
                .insert(id.into(), std::mem::take(&mut self.timings.1));
        }
        self.timings = (None, Vec::new());
        result
    }
    fn refresh_once(&mut self, id: &str) -> Result<serde_json::Value> {
        self.timings = (Some(Instant::now()), Vec::new());
        let e = self.entry(id)?;
        let bytes = ts(&e, &["status", "--json"], 5)?;
        self.mark("official_status");
        let status: serde_json::Value = serde_json::from_slice(&bytes).map_err(error)?;
        if status["BackendState"] != "Running" {
            self.disconnect(id)?;
            return Err("daemon not Running; runtime disconnected with guards retained".into());
        }
        let parsed = crate::parse_official_status(&bytes)?;
        if parsed["identity"].is_null() {
            return Err("official identity incomplete".into());
        }
        // Only Tailscale's own address ranges become host routes; anything
        // else a control plane reports is skipped (and counted in Status).
        let (peers, ignored): (Vec<IpAddr>, Vec<IpAddr>) = parsed["peer_addresses"]
            .as_array()
            .ok_or("missing peers")?
            .iter()
            .map(|v| {
                v.as_str()
                    .ok_or("invalid peer")?
                    .parse::<IpAddr>()
                    .map_err(error)
            })
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .partition(|p| overlay(*p));
        let observed_devices = peers.iter().filter(|p| p.is_ipv4()).count();
        let dns = status["CurrentTailnet"]["MagicDNSSuffix"]
            .as_str()
            .ok_or("unsupported official DNS schema; MagicDNS suffix unavailable")?;
        let dns_config: serde_json::Value =
            serde_json::from_slice(&ts(&e, &["dns", "status", "--json", "--all"], 5)?)
                .map_err(error)?;
        self.mark("official_dns_status");
        let bootstrap = self.journal.bootstrap;
        let plan = managed_dns(&status, &dns_config).and_then(|domains| {
            let forwarders = managed_forwarders(&status, &dns_config)?;
            forwarders_avoid_bootstrap(&forwarders, bootstrap)?;
            let (via_tailnet, accept) = split_resolver_paths(&status, &forwarders);
            let http = managed_http_resolvers(&status, &dns_config)?;
            Ok((domains, forwarders, via_tailnet, accept, http))
        });
        // Subnet routes are accepted only inside this namespace, only when a
        // private split resolver needs them (all advertised routes checked),
        // and only after the plan was admitted and published. Turning them
        // off happens after the plan that needed them was withdrawn, or on
        // any refusal (fail closed).
        let published = match plan {
            Err(_) => {
                Err("DNS_CONFIGURATION_UNSUPPORTED: Unsupported managed DNS configuration.".into())
            }
            Ok((domains, mut forwarders, via_tailnet, resolver_accept, http)) => {
                // HTTP split resolvers: dnsmasq forwards those suffixes to the
                // profile's loopback bridge. If it cannot run they stay
                // locally negative, as before.
                match self.ensure_bridge(id, &http) {
                    Ok(listeners) => {
                        self.http_dns_notes.remove(id);
                        for (domain, resolvers) in &http {
                            let targets = forwarders.entry(domain.clone()).or_default();
                            targets.extend(resolvers.iter().filter_map(|r| listeners.get(r)));
                            targets.sort();
                            targets.dedup();
                        }
                    }
                    Err(refusal) => {
                        self.http_dns_notes.insert(id.into(), refusal);
                    }
                }
                self.mark("http_dns_bridge");
                // Owner opt-in subnet routing, native `--accept-routes`.
                self.subnet_notes.remove(id);
                let subnets = if e.accept_routes {
                    advertised_subnets(&status).unwrap_or_else(|category| {
                        self.subnet_notes.insert(id.into(), category);
                        Vec::new()
                    })
                } else {
                    Vec::new()
                };
                let opted = e.accept_routes && !self.subnet_notes.contains_key(id);
                self.mark("plan");
                self.publish_domains(
                    id,
                    peers,
                    dns,
                    domains,
                    Some((forwarders, via_tailnet)),
                    subnets,
                )
                .map(|()| resolver_accept || (opted && !self.subnet_notes.contains_key(id)))
            }
        };
        if let Some(c) = self.children.get_mut(id) {
            if let Some(previous) = c.previous_bridge.take() {
                if published.is_err() && previous.healthy() {
                    c.bridge = Some(previous);
                }
            }
        }
        if published.is_ok() {
            self.device_counts.insert(id.into(), observed_devices);
            if ignored.is_empty() {
                self.ignored_peers.remove(id);
            } else {
                self.ignored_peers.insert(id.into(), ignored.len());
            }
            self.compat_error = self
                .external_input_exception()
                .err()
                .map(|_| "system Tailscale firewall exception could not be added; replies from tailnet peers may be dropped".to_string());
            self.mark("external_input_exception");
        }
        match published {
            Ok(accept) => self.set_route_acceptance(id, accept)?,
            Err(refusal) => {
                // Best effort; the refusal itself is what the caller needs.
                let _ = self.set_route_acceptance(id, false);
                return Err(refusal);
            }
        }
        self.mark("route_acceptance");
        // Reuse the snapshot this publication was admitted from; no second
        // official status round trip.
        let reply = if self.children.contains_key(id) {
            self.status_reply(id, &bytes)
        } else {
            self.status(id)
        };
        self.mark("final_status");
        reply
    }
    /// Persist the flag before enabling and clear it only after disabling, so
    /// the journal never under-reports accepted routes.
    fn set_route_acceptance(&mut self, id: &str, accept: bool) -> Result<()> {
        let e = self.entry(id)?;
        // The flag is cleared whenever the daemon may have reset it (start,
        // Login), so an unchanged value needs no official call.
        if accept == e.routes_accepted {
            return Ok(());
        }
        if accept && !e.routes_accepted {
            self.journal
                .entries
                .get_mut(id)
                .ok_or("runtime disconnected")?
                .routes_accepted = true;
            self.save()?;
        }
        ts(&e, &["set", &format!("--accept-routes={accept}")], 5)?;
        if !accept {
            self.journal
                .entries
                .get_mut(id)
                .ok_or("runtime disconnected")?
                .routes_accepted = false;
            self.save()?;
        }
        Ok(())
    }
    /// Start, keep or replace the profile's HTTP DNS bridge; returns the
    /// loopback listener for each resolver. An empty plan stops it.
    fn ensure_bridge(
        &mut self,
        id: &str,
        http: &BTreeMap<String, Vec<crate::doh::HttpResolver>>,
    ) -> Result<BTreeMap<crate::doh::HttpResolver, SocketAddr>> {
        let mut wanted: Vec<_> = http.values().flatten().cloned().collect();
        wanted.sort();
        wanted.dedup();
        let e = self.entry(id)?;
        let children = self.children.get_mut(id).ok_or("runtime disconnected")?;
        let same = children
            .bridge
            .as_ref()
            .is_some_and(|b| b.resolvers == wanted && b.healthy());
        if !same {
            children.previous_bridge = children.bridge.take();
            if wanted.len() > crate::doh::MAX_RESOLVERS {
                return Err("too many HTTP DNS resolvers".into());
            }
            if !wanted.is_empty() {
                let a = e.allocation.as_ref().ok_or("runtime disconnected")?;
                children.bridge = Some(crate::doh::start(
                    &format!("/run/netns/{}", e.ns()),
                    a.namespace_device,
                    a.namespace_inode,
                    wanted,
                )?);
            }
        }
        Ok(children
            .bridge
            .as_ref()
            .map(|b| {
                b.resolvers
                    .iter()
                    .cloned()
                    .zip(b.listeners.iter().copied())
                    .collect()
            })
            .unwrap_or_default())
    }
    fn configure_namespace_dns(
        &mut self,
        e: &Entry,
        magic: &str,
        domains: &[String],
        forwarders: &BTreeMap<String, Vec<SocketAddr>>,
        via_tailnet: &std::collections::BTreeSet<IpAddr>,
    ) -> Result<()> {
        // Fail closed first: cover the new plan before the new forwarder
        // starts, keeping the old entries until the old one is gone.
        let cover = resolver_set_rules(forwarders, via_tailnet, false);
        if !cover.is_empty() {
            nft(Some(e), &cover)?;
        }
        let mut config = format!("no-resolv\nno-hosts\ncache-size=0\nbind-interfaces\nlisten-address={}\npid-file=\nuser={DNS_USER}\ngroup={}\nserver=/{magic}/100.100.100.100\n", e.net(), self.dns_group);
        for (domain, targets) in forwarders {
            for target in targets {
                config += &dnsmasq_server(domain, *target);
            }
        }
        // Retired protected suffixes remain locally authoritative, even when
        // their former parent still has a live, explicitly configured upstream.
        let retained: std::collections::BTreeSet<_> = e.suffixes().chain(domains.iter()).collect();
        for domain in retained {
            if domain != magic
                && !domain.ends_with(&format!(".{magic}"))
                && !forwarders.contains_key(domain)
            {
                config += &format!("local=/{domain}/\n");
            }
        }
        let path = format!("{RUN}/{}/managed-dns.conf", e.id);
        root_path(Path::new(&format!("{RUN}/{}", e.id)), true)?;
        if optional_metadata(fs::symlink_metadata(&path))?.is_some() {
            root_path(Path::new(&path), false)?;
        }
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(error)?
            .write_all(config.as_bytes())
            .map_err(error)?;
        // dnsmasq does NOT reread server directives on SIGHUP. Restart the
        // owned child in its verified namespace; no process-name signalling.
        let children = self.children.get_mut(&e.id).ok_or("runtime disconnected")?;
        let _ = children.resolver.kill();
        children.resolver.wait().map_err(error)?;
        let mut replacement = self.spawn_ns(
            e,
            DNS,
            &strings(&["--keep-in-foreground", &format!("--conf-file={path}")]),
        )?;
        thread::sleep(Duration::from_millis(100));
        if replacement.try_wait().map_err(error)?.is_some() {
            return Err("scoped namespace DNS endpoint failed to start".into());
        }
        let pid = replacement.id();
        self.children
            .get_mut(&e.id)
            .ok_or("runtime disconnected")?
            .resolver = replacement;
        write_pid(&format!("{RUN}/{}/dns.pid", e.id), pid)?;
        nft(Some(e), &resolver_set_rules(forwarders, via_tailnet, true))?;
        Ok(())
    }
    // A separate persistent owned link, never an existing uplink/Tailscale link.
    // Keeping its route-only domains on disconnect retains negative DNS authority.
    fn register_resolved(&self) -> Result<()> {
        if !self.resolved {
            return Ok(());
        }
        resolved_domain_budget(&self.journal)?;
        let domains: Vec<String> = self
            .journal
            .entries
            .values()
            .flat_map(|e| e.suffixes().map(|s| format!("~{s}")))
            .collect();
        if domains.is_empty() {
            // Nothing left to route: drop the owned link's stale domains.
            if Path::new("/sys/class/net/twdns").exists() {
                let links: serde_json::Value =
                    serde_json::from_slice(&ip(&["-j", "link", "show", "dev", "twdns"])?)
                        .map_err(error)?;
                if links[0]["ifalias"] == "tailweave:dns" {
                    run(RESOLVECTL, &strings(&["revert", "twdns"]), None, 5)?;
                }
            }
            return Ok(());
        }
        if Path::new("/sys/class/net/twdns").exists() {
            let links: serde_json::Value =
                serde_json::from_slice(&ip(&["-j", "link", "show", "dev", "twdns"])?)
                    .map_err(error)?;
            if links[0]["ifalias"] != "tailweave:dns" {
                return Err("DNS link occupied; refusing foreign resolver overwrite".into());
            }
        } else {
            // Route conflicts only: recovery must not be blocked by an
            // unrelated foreign policy rule (e.g. a VPN) at startup.
            self.check_foreign_with(
                &external_snapshot().unwrap_or(None),
                &["169.254.253.53".parse().map_err(error)?],
            )?;
            ip(&["link", "add", "twdns", "type", "dummy"])?;
            ip(&["link", "set", "twdns", "alias", "tailweave:dns"])?;
        }
        ip(&["addr", "replace", "169.254.253.53/32", "dev", "twdns"])?;
        ip(&["link", "set", "twdns", "up"])?;
        // Already registered and read back identically: no resolver writes.
        if self.resolved_link_matches(&domains)? {
            return Ok(());
        }
        for args in [
            strings(&["dns", "twdns", "169.254.253.53"]),
            strings(&["default-route", "twdns", "no"]),
            strings(&["llmnr", "twdns", "no"]),
            strings(&["mdns", "twdns", "no"]),
        ] {
            run(RESOLVECTL, &args, None, 5)?;
        }
        let mut args = strings(&["domain", "twdns"]);
        args.extend(domains.iter().cloned());
        run(RESOLVECTL, &args, None, 5)?;
        if !self.resolved_link_matches(&domains)? {
            return Err("resolved link readback mismatch".into());
        }
        Ok(())
    }
    /// Read back the owned link's DNS server, routing domains, default-route
    /// and LLMNR/mDNS flags from systemd-resolved.
    fn resolved_link_matches(&self, domains: &[String]) -> Result<bool> {
        for (command, mut expected) in [
            ("dns", vec!["169.254.253.53".to_string()]),
            ("domain", domains.to_vec()),
            ("default-route", vec!["no".to_string()]),
            ("llmnr", vec!["no".to_string()]),
            ("mdns", vec!["no".to_string()]),
        ] {
            let bytes = run(
                RESOLVECTL,
                &strings(&["--no-pager", command, "twdns"]),
                None,
                5,
            )?;
            let text = String::from_utf8(bytes).map_err(error)?;
            // A link without values prints no ": " separator: unregistered.
            let values = text
                .trim()
                .split_once(": ")
                .map_or("", |(_, values)| values);
            let mut actual: Vec<String> = values.split_whitespace().map(str::to_string).collect();
            expected.sort();
            actual.sort();
            if actual != expected {
                return Ok(false);
            }
        }
        Ok(true)
    }
    fn rebuild_dns(&mut self) -> Result<()> {
        self.register_resolved()?;
        if let Some(mut c) = self.dns.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let mut config = format!("no-resolv\nno-hosts\ncache-size=0\nbind-interfaces\nlisten-address=127.0.0.153\npid-file=\nuser={DNS_USER}\ngroup={}\n", self.dns_group);
        for e in self.journal.entries.values() {
            for s in e.suffixes() {
                if self.children.get(&e.id).is_some_and(|c| c.dns_published) {
                    config += &format!("server=/{s}/{}\n", e.net());
                } else {
                    config += &format!("local=/{s}/\n");
                }
            }
        }
        if self.resolved && self.journal.entries.values().any(|e| e.suffix.is_some()) {
            ensure_dns_firewall()?;
            config += &format!("listen-address={DNS_LINK_ADDRESS}\n");
        }
        fs::write(format!("{RUN}/dns.conf"), config).map_err(error)?;
        let child = Command::new(DNS)
            .args([
                "--keep-in-foreground",
                &format!("--conf-file={RUN}/dns.conf"),
            ])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(error)?;
        let pid = child.id();
        self.dns = Some(child);
        write_pid(&format!("{RUN}/host-dns.pid"), pid)?;
        thread::sleep(Duration::from_millis(100));
        if self
            .dns
            .as_mut()
            .ok_or("missing resolver child")?
            .try_wait()
            .map_err(error)?
            .is_some()
        {
            return Err("owned DNS endpoint failed to start (possible foreign listener); no resolver takeover".into());
        }
        self.register_resolved()?;
        Ok(())
    }
    /// Main-table pins kept ahead of every subnet rule: own host links, the
    /// bootstrap resolver and the uplink's default gateways.
    fn subnet_pins(&self) -> Result<Vec<String>> {
        let mut pins = vec![
            "172.31.240.0/24".to_string(),
            "fdfe:7461:696c::/48".to_string(),
            format!("{}/32", self.journal.bootstrap),
        ];
        for f in ["-4", "-6"] {
            let routes: serde_json::Value = serde_json::from_slice(&ip(&[
                f, "-j", "route", "show", "default", "table", "main",
            ])?)
            .map_err(error)?;
            for route in routes.as_array().ok_or("invalid route JSON")? {
                if let Some(gateway) = route["gateway"]
                    .as_str()
                    .and_then(|g| g.parse::<IpAddr>().ok())
                {
                    pins.push(canonical_prefix((
                        gateway,
                        if gateway.is_ipv4() { 32 } else { 128 },
                    )));
                }
            }
        }
        pins.sort();
        pins.dedup();
        Ok(pins)
    }
    /// Kernel readback of this profile's subnet rules and table routes and of
    /// the shared main-table pins (prefix strings as printed, normalized).
    /// Subnet rules into this profile's own table left by an older build
    /// (without `iif lo`) are not part of the readback; remove them too.
    fn sweep_subnet_rules(&self, e: &Entry) -> Result<()> {
        let table = e.table().to_string();
        for f in ["-4", "-6"] {
            let find = || -> Result<Vec<String>> {
                let shown: serde_json::Value =
                    serde_json::from_slice(&ip(&[f, "-j", "rule", "show", "pref", "5263"])?)
                        .map_err(error)?;
                Ok(shown
                    .as_array()
                    .ok_or("invalid rule JSON")?
                    .iter()
                    .filter(|r| {
                        r["table"].as_u64().map(|n| n.to_string()).as_deref() == Some(&table)
                            || r["table"].as_str() == Some(&table)
                    })
                    .filter_map(|r| {
                        let dst = r["dst"].as_str()?;
                        let len = r["dstlen"].as_u64();
                        let iif = r["iif"].as_str();
                        let mut line = String::from("rule del pref 5263");
                        if let Some(i) = iif {
                            let name = |c: u8| c.is_ascii_alphanumeric() || b"_-.".contains(&c);
                            if i.is_empty() || i.len() > 15 || !i.bytes().all(name) {
                                return None;
                            }
                            line += &format!(" iif {i}");
                        }
                        let dst = match len {
                            Some(l) => format!("{dst}/{l}"),
                            None => dst.to_string(),
                        };
                        let p = canonical_prefix(parse_prefix(&dst)?);
                        Some(format!("{line} to {p} table {table}"))
                    })
                    .collect())
            };
            let lines = find()?;
            if lines.is_empty() {
                continue;
            }
            let _ = ip_batch(f, &lines, true);
            if !find()?.is_empty() {
                return Err("subnet rule removal incomplete; guards retained".into());
            }
        }
        Ok(())
    }
    fn installed_subnet_state(&self, e: &Entry) -> Result<SubnetState> {
        let printed =
            |rule: &serde_json::Value| match (rule["dst"].as_str(), rule["dstlen"].as_u64()) {
                (Some(d), Some(l)) => Some(format!("{d}/{l}")),
                (Some(d), None) if d.contains(':') => Some(format!("{d}/128")),
                (Some(d), None) => Some(format!("{d}/32")),
                _ => None,
            };
        let normal = |t: String| parse_prefix(&t).map(canonical_prefix);
        let table = e.table().to_string();
        let (mut rules, mut routes, mut pins) = (Vec::new(), Vec::new(), Vec::new());
        for f in ["-4", "-6"] {
            let shown: serde_json::Value =
                serde_json::from_slice(&ip(&[f, "-j", "rule", "show"])?).map_err(error)?;
            for rule in shown.as_array().ok_or("invalid rule JSON")? {
                let p = rule["priority"].as_u64();
                let t = rule["table"]
                    .as_u64()
                    .map(|n| n.to_string())
                    .or_else(|| rule["table"].as_str().map(str::to_string));
                if p == Some(5263) && t.as_deref() == Some(table.as_str()) && rule["iif"] == "lo" {
                    rules.extend(printed(rule).and_then(normal));
                } else if p == Some(5258) {
                    pins.extend(printed(rule).and_then(normal));
                }
            }
            let shown: serde_json::Value =
                // `table all` and a filter: showing an absent table fails.
                serde_json::from_slice(&ip(&[f, "-j", "route", "show", "table", "all"])?)
                    .map_err(error)?;
            for route in shown.as_array().ok_or("invalid route JSON")? {
                let t = route["table"]
                    .as_u64()
                    .map(|n| n.to_string())
                    .or_else(|| route["table"].as_str().map(str::to_string));
                if t.as_deref() != Some(table.as_str()) {
                    continue;
                }
                if let Some(dst) = route["dst"].as_str() {
                    let full = if dst.contains('/') {
                        dst.to_string()
                    } else if dst.contains(':') {
                        format!("{dst}/128")
                    } else {
                        format!("{dst}/32")
                    };
                    routes.extend(normal(full));
                }
            }
        }
        Ok((rules, routes, pins))
    }
    /// Move this profile's host subnet routing to `new`, driven by kernel
    /// readback (idempotent retries). The journal records everything that may
    /// be installed before any change, and afterwards keeps whatever readback
    /// still shows, so every installed rule/route stays owned and removable.
    fn replace_subnets(&mut self, e: &Entry, old: &[String], new: &[String]) -> Result<()> {
        let others = self
            .journal
            .entries
            .values()
            .any(|x| x.id != e.id && !x.subnets.is_empty());
        if old.is_empty()
            && new.is_empty()
            && self.entry(&e.id)?.subnets.is_empty()
            && (self.journal.pins.is_empty() || others)
        {
            return Ok(());
        }
        let (rules, routes, kernel_pins) = self.installed_subnet_state(e)?;
        // Subnet routes are identified only by previous journal ownership:
        // the table also holds this profile's per-peer routes.
        let journaled: Vec<String> = old
            .iter()
            .chain(self.entry(&e.id)?.subnets.iter())
            .cloned()
            .collect();
        let present =
            |x: &String| rules.contains(x) || (journaled.contains(x) && routes.contains(x));
        let union: Vec<String> = journaled
            .iter()
            .chain(new.iter())
            .chain(rules.iter())
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let any_other = self
            .journal
            .entries
            .values()
            .any(|x| x.id != e.id && !x.subnets.is_empty());
        let pins = if new.is_empty() && !any_other {
            Vec::new()
        } else {
            self.subnet_pins()?
        };
        let pin_union: Vec<String> = self
            .journal
            .pins
            .iter()
            .chain(pins.iter())
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        if union != self.entry(&e.id)?.subnets || pin_union != self.journal.pins {
            self.journal
                .entries
                .get_mut(&e.id)
                .ok_or("missing subnet entry")?
                .subnets = union.clone();
            self.journal.pins = pin_union.clone();
            self.save()?;
        }
        let family = |list: &[String], f: &str| -> Vec<String> {
            list.iter()
                .filter(|p| prefix_family(p) == f)
                .cloned()
                .collect()
        };
        // Pins first (they must precede any new subnet rule).
        let add_pins: Vec<String> = pins
            .iter()
            .filter(|p| !kernel_pins.contains(p))
            .cloned()
            .collect();
        for f in ["-4", "-6"] {
            ip_batch(f, &pin_lines(&family(&add_pins, f), "add"), false)?;
        }
        let gone: Vec<String> = union
            .iter()
            .filter(|s| !new.contains(s) && present(s))
            .cloned()
            .collect();
        let table = e.table();
        for f in ["-4", "-6"] {
            let mut lines = Vec::new();
            for dest in family(&gone, f) {
                if rules.contains(&dest) {
                    lines.push(subnet_rule_line(e, &dest, "del"));
                }
                if routes.contains(&dest) {
                    lines.push(format!("route del {dest} table {table}"));
                }
            }
            let _ = ip_batch(f, &lines, true);
            // Routes are replaced idempotently; rules are added only if absent.
            let mut lines = Vec::new();
            for dest in family(new, f) {
                lines.push(subnet_route_line(e, &dest));
                if !rules.contains(&dest) {
                    lines.push(subnet_rule_line(e, &dest, "add"));
                }
            }
            ip_batch(f, &lines, false)?;
        }
        let drop_pins: Vec<String> = pin_union
            .iter()
            .filter(|p| !pins.contains(p) && kernel_pins.contains(p))
            .cloned()
            .collect();
        for f in ["-4", "-6"] {
            let _ = ip_batch(f, &pin_lines(&family(&drop_pins, f), "del"), true);
        }
        // Keep ownership of anything a failed delete left behind.
        let (rules, routes, kernel_pins) = self.installed_subnet_state(e)?;
        let left: Vec<String> = union
            .iter()
            .filter(|s| new.contains(s) || rules.contains(s) || routes.contains(s))
            .cloned()
            .collect();
        let left_pins: Vec<String> = pin_union
            .iter()
            .filter(|p| pins.contains(p) || kernel_pins.contains(p))
            .cloned()
            .collect();
        let missing = new
            .iter()
            .any(|s| !rules.contains(s) || !routes.contains(s))
            || pins.iter().any(|p| !kernel_pins.contains(p));
        self.journal
            .entries
            .get_mut(&e.id)
            .ok_or("missing subnet entry")?
            .subnets = left.clone();
        self.journal.pins = left_pins.clone();
        self.save()?;
        if missing {
            return Err("subnet routing incomplete after installation".into());
        }
        if left.len() != new.len() || left_pins.len() != pins.len() {
            return Err("subnet routing cleanup incomplete; ownership retained".into());
        }
        Ok(())
    }
    fn deactivate(&mut self, e: &Entry) -> Result<()> {
        let allocation = self.entry(&e.id)?.allocation;
        // Complete discovery and ownership validation precede every kill/delete.
        let observed = resources(e)?;
        let socket = format!("{RUN}/{}/tailscaled.sock", e.id);
        let socket_metadata = optional_metadata(fs::symlink_metadata(&socket))?;
        if let Some(m) = &socket_metadata {
            use std::os::unix::fs::FileTypeExt;
            if !m.file_type().is_socket() || m.uid() != 0 {
                return Err("unsafe stale daemon socket".into());
            }
        }
        if observed.any() {
            let a = allocation
                .as_ref()
                .ok_or("disconnected entry does not own reused resource names")?;
            if let Some(m) = &observed.namespace {
                if !m.is_file()
                    || m.uid() != 0
                    || m.ino() != a.namespace_inode
                    || m.dev() != a.namespace_device
                {
                    return Err(
                        "namespace generation/kind mismatch; refusing destructive cleanup".into(),
                    );
                }
            }
            let marker = format!("tailweave:{}:{}", e.id, a.generation);
            if let Some(link) = &observed.interface {
                if link["ifalias"] != marker {
                    return Err(
                        "interface generation mismatch; refusing destructive cleanup".into(),
                    );
                }
            }
            if observed.firewall {
                let bytes = run(
                    NFT,
                    &strings(&["-j", "list", "table", "inet", &e.firewall()]),
                    None,
                    5,
                )?;
                let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(error)?;
                if !value["nftables"]
                    .as_array()
                    .ok_or("invalid nft table schema")?
                    .iter()
                    .any(|v| {
                        v["table"]["family"] == "inet"
                            && v["table"]["name"] == e.firewall()
                            && v["table"]["comment"] == marker
                    })
                {
                    return Err("firewall generation mismatch; refusing destructive cleanup".into());
                }
            }
        }
        // Pin and validate every recovery process before signalling any of them.
        let mut processes = Vec::new();
        if let Some(expected) = &observed.namespace {
            use std::os::fd::FromRawFd;
            let pids = ip(&["netns", "pids", &e.ns()])?;
            for pid in String::from_utf8(pids).map_err(error)?.split_whitespace() {
                let pid: i32 = pid.parse().map_err(error)?;
                if pid <= 1 {
                    return Err("invalid namespace PID".into());
                }
                let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 };
                if fd < 0 {
                    let failure = std::io::Error::last_os_error();
                    if failure.raw_os_error() == Some(libc::ESRCH) {
                        continue;
                    }
                    return Err(error(failure));
                }
                let pinned = unsafe { File::from_raw_fd(fd) };
                let ns = fs::metadata(format!("/proc/{pid}/ns/net")).map_err(error)?;
                let executable = fs::read_link(format!("/proc/{pid}/exe")).map_err(error)?;
                if ns.ino() != expected.ino()
                    || ns.dev() != expected.dev()
                    || (executable != fs::canonicalize(TSD).map_err(error)?
                        && executable != fs::canonicalize(DNS).map_err(error)?)
                {
                    return Err(
                        "unexpected process in owned netns; refusing destructive recovery".into(),
                    );
                }
                processes.push(pinned);
            }
        }
        for process in processes {
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    process.as_raw_fd(),
                    libc::SIGKILL,
                    0usize,
                    0,
                );
            }
        }
        self.http_dns_notes.remove(&e.id);
        self.conflict_notes.remove(&e.id);
        self.device_counts.remove(&e.id);
        self.ignored_peers.remove(&e.id);
        if let Some(mut c) = self.children.remove(&e.id) {
            c.bridge = None;
            let _ = c.resolver.kill();
            let _ = c.resolver.wait();
            let _ = c.daemon.kill();
            let _ = c.daemon.wait();
        }
        for (f, group) in by_family(&e.peers) {
            let _ = ip_batch(f, &owned_route_lines(e, &group, "del"), true);
        }
        // Native `tailscale down` removes subnet routes: no retained subnet guards.
        let owned = self.entry(&e.id)?.subnets;
        self.replace_subnets(e, &owned, &[])?;
        self.sweep_subnet_rules(e)?;
        self.subnet_notes.remove(&e.id);
        for f in ["-4", "-6"] {
            let _ = ip_batch(
                f,
                &[format!("rule del pref 5257 iif {} lookup main", e.host())],
                true,
            );
            // Verify before the link goes away (a detached leftover would
            // still be owned by this retained entry and retried).
            let rules: serde_json::Value =
                serde_json::from_slice(&ip(&[f, "-j", "rule", "show", "pref", "5257"])?)
                    .map_err(error)?;
            if rules
                .as_array()
                .ok_or("invalid rule JSON")?
                .iter()
                .any(|r| r["iif"] == e.host().as_str())
            {
                return Err("namespace bypass rule removal incomplete; guards retained".into());
            }
        }
        // Never issue a name-based delete for an object observed absent/unowned.
        if observed.interface.is_some() {
            ip(&["link", "del", &e.host()])?;
        }
        if observed.namespace.is_some() {
            ip(&["netns", "del", &e.ns()])?;
        }
        // Owned per-namespace resolver view and runtime directory.
        let etc = format!("/etc/netns/{}", e.ns());
        if let Some(m) = optional_metadata(fs::symlink_metadata(&etc))? {
            if !m.is_dir() || m.uid() != 0 {
                return Err("unexpected namespace resolver directory; guards retained".into());
            }
            match fs::remove_file(format!("{etc}/resolv.conf")) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(error(e)),
                _ => {}
            }
            fs::remove_dir(&etc).map_err(error)?;
        }
        if observed.firewall {
            nft(None, &format!("delete table inet {}\n", e.firewall()))?;
        }
        if socket_metadata.is_some() {
            fs::remove_file(socket).map_err(error)?;
        }
        if resources(e)?.any() {
            return Err(
                "cleanup incomplete; owned resources still present; guards retained".into(),
            );
        }
        self.journal
            .entries
            .get_mut(&e.id)
            .ok_or("missing cleanup entry")?
            .allocation = None;
        self.save()?;
        Ok(())
    }
    /// Native `tailscale down` keeps no host state: remove this disconnected
    /// profile's guard routes/rules and DNS negatives. Kernel first, journal
    /// after readback, so a failure leaves everything owned and retryable.
    pub fn release(&mut self, id: &str) -> Result<serde_json::Value> {
        if self.children.contains_key(id) {
            return Err("disconnect before release".into());
        }
        let e = self.entry(id)?;
        if e.allocation.is_some() {
            return Err("runtime resources still allocated; disconnect first".into());
        }
        let shared: std::collections::BTreeSet<IpAddr> = self
            .journal
            .entries
            .values()
            .filter(|x| x.id != e.id)
            .flat_map(|x| x.peers.iter().copied())
            .collect();
        let table = GUARD_TABLE.to_string();
        let mine: Vec<IpAddr> = e
            .peers
            .iter()
            .copied()
            .filter(|p| !shared.contains(p))
            .collect();
        for (f, group) in by_family(&mine) {
            let lines: Vec<String> = group
                .iter()
                .flat_map(|p| {
                    [
                        format!("rule del pref 5265 to {} table {table}", prefix(*p)),
                        format!("route del unreachable {} table {table}", prefix(*p)),
                    ]
                })
                .collect();
            let _ = ip_batch(f, &lines, true);
            let rules: serde_json::Value =
                serde_json::from_slice(&ip(&[f, "-j", "rule", "show", "pref", "5265"])?)
                    .map_err(error)?;
            let left = rules
                .as_array()
                .ok_or("invalid rule JSON")?
                .iter()
                .any(|r| {
                    r["dst"].as_str().is_some_and(|d| {
                        group.iter().any(|p| d == p.to_string() || d == prefix(*p))
                    })
                });
            if left {
                return Err("guard removal incomplete; guards retained".into());
            }
        }
        // Per-peer rules (5260) and routes in the guard/profile tables must be
        // gone too, or forgetting the peers would leave unowned state.
        for (f, group) in by_family(&e.peers) {
            let _ = ip_batch(f, &owned_route_lines(&e, &group, "del"), true);
            let rules: serde_json::Value =
                serde_json::from_slice(&ip(&[f, "-j", "rule", "show"])?).map_err(error)?;
            let routes: serde_json::Value =
                serde_json::from_slice(&ip(&[f, "-j", "route", "show", "table", "all"])?)
                    .map_err(error)?;
            let tables = [e.table().to_string(), GUARD_TABLE.to_string()];
            let mine = |d: &str| group.iter().any(|p| d == p.to_string() || d == prefix(*p));
            let rule_left = rules
                .as_array()
                .ok_or("invalid rule JSON")?
                .iter()
                .any(|r| {
                    [5260, 5265].contains(&r["priority"].as_u64().unwrap_or(0))
                        && r["dst"].as_str().is_some_and(mine)
                        && !shared
                            .iter()
                            .any(|s| r["dst"].as_str() == Some(prefix(*s).as_str()))
                });
            let route_left = routes
                .as_array()
                .ok_or("invalid route JSON")?
                .iter()
                .any(|r| {
                    let t = r["table"]
                        .as_u64()
                        .map(|n| n.to_string())
                        .or_else(|| r["table"].as_str().map(str::to_string))
                        .unwrap_or_default();
                    tables.contains(&t)
                        && r["dst"].as_str().is_some_and(mine)
                        && (t != tables[1]
                            || !shared.iter().any(|s| {
                                r["dst"].as_str() == Some(prefix(*s).as_str())
                                    || r["dst"].as_str() == Some(s.to_string().as_str())
                            }))
                });
            if rule_left || route_left {
                return Err("peer route removal incomplete; guards retained".into());
            }
        }
        let entry = self
            .journal
            .entries
            .get_mut(id)
            .ok_or("missing release entry")?;
        entry.peers.clear();
        entry.suffix = None;
        entry.extra_suffixes.clear();
        self.save()?;
        self.rebuild_dns()?;
        Ok(serde_json::json!({"id":id,"released":true}))
    }
    /// Remove a released profile's journal entry and official state. A
    /// profile the broker never ran has nothing to remove.
    pub fn forget(&mut self, id: &str) -> Result<serde_json::Value> {
        if !crate::valid_id(id) {
            return Err("invalid opaque ID".into());
        }
        if let Some(e) = self.journal.entries.get(id) {
            if self.children.contains_key(id)
                || e.allocation.is_some()
                || !e.peers.is_empty()
                || e.suffixes().next().is_some()
                || !e.subnets.is_empty()
            {
                return Err("disconnect and release before removing".into());
            }
            self.journal.entries.remove(id);
            self.save()?;
        }
        let dir = format!("{STATE}/{id}");
        if let Some(m) = optional_metadata(fs::symlink_metadata(&dir))? {
            if !m.is_dir() || m.uid() != 0 {
                return Err("unexpected profile state directory".into());
            }
            fs::remove_dir_all(&dir).map_err(error)?;
        }
        for notes in [
            &mut self.subnet_notes,
            &mut self.http_dns_notes,
            &mut self.refresh_errors,
            &mut self.last_errors,
        ] {
            notes.remove(id);
        }
        self.conflict_notes.remove(id);
        self.ignored_peers.remove(id);
        Ok(serde_json::json!({"id":id,"forgotten":true}))
    }
    /// Disconnect and release every profile, then remove the shared DNS link,
    /// resolver and external-client compatibility rule. The socket loop exits.
    pub fn shutdown(&mut self) -> Result<serde_json::Value> {
        let ids: Vec<String> = self.journal.entries.keys().cloned().collect();
        for id in &ids {
            if self.children.contains_key(id)
                || self
                    .journal
                    .entries
                    .get(id)
                    .is_some_and(|e| e.allocation.is_some())
            {
                self.disconnect(id)?;
            }
            if let Ok(e) = self.entry(id) {
                self.sweep_subnet_rules(&e)?;
            }
            self.release(id)?;
        }
        self.remove_external_input_exception()?;
        if let Some(mut c) = self.dns.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        match fs::remove_file(format!("{RUN}/host-dns.pid")) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(error(e)),
            _ => {}
        }
        remove_dns_firewall()?;
        if Path::new("/sys/class/net/twdns").exists() {
            let links: serde_json::Value =
                serde_json::from_slice(&ip(&["-j", "link", "show", "dev", "twdns"])?)
                    .map_err(error)?;
            if links[0]["ifalias"] == "tailweave:dns" {
                ip(&["link", "del", "twdns"])?;
            }
        }
        self.stopping = true;
        Ok(serde_json::json!({"shutdown":true,"profiles":ids.len()}))
    }
    /// The official client's iptables `ts-input` chain drops overlay-sourced
    /// packets that do not arrive on tailscale0, which includes replies from
    /// managed peers returning over Tailweave host links. Owner-approved: one
    /// owned, comment-tagged exception for established/related replies on
    /// `twh+` only, re-ensured at Refresh and removed at shutdown.
    fn external_input_exception(&self) -> Result<()> {
        if !Path::new(IPTABLES).exists() {
            return Ok(());
        }
        root_executable(IPTABLES)?;
        if run(IPTABLES, &strings(&["-w", "5", "-S", "ts-input"]), None, 5).is_err() {
            return Ok(());
        }
        let mut check = strings(&["-w", "5", "-C", "ts-input"]);
        check.extend(strings(TS_INPUT_EXCEPTION));
        if run(IPTABLES, &check, None, 5).is_ok() {
            return Ok(());
        }
        let mut add = strings(&["-w", "5", "-I", "ts-input", "1"]);
        add.extend(strings(TS_INPUT_EXCEPTION));
        run(IPTABLES, &add, None, 5)?;
        run(IPTABLES, &check, None, 5).map(|_| ())
    }
    fn remove_external_input_exception(&self) -> Result<()> {
        if !Path::new(IPTABLES).exists() {
            return Ok(());
        }
        root_executable(IPTABLES)?;
        let mut delete = strings(&["-w", "5", "-D", "ts-input"]);
        delete.extend(strings(TS_INPUT_EXCEPTION));
        for _ in 0..8 {
            // A full-table listing succeeds unless iptables itself fails, so a
            // lock timeout is never mistaken for absence.
            let listing = run(IPTABLES, &strings(&["-w", "5", "-S"]), None, 10)?;
            if !String::from_utf8_lossy(&listing).contains("tailweave-owned") {
                return Ok(());
            }
            let _ = run(IPTABLES, &delete, None, 10);
        }
        Err("external compatibility rule removal incomplete".into())
    }
    pub fn disconnect(&mut self, id: &str) -> Result<serde_json::Value> {
        let e = self.entry(id)?;
        // Teardown of owned state never depends on foreign policy staying
        // recognizable (a VPN rule appearing must not block Disconnect/Quit).
        self.install_guards(&e)?;
        self.deactivate(&e)?;
        self.rebuild_dns()?;
        self.status(id)
    }
    fn apply(&mut self, op: Operation) -> Result<serde_json::Value> {
        match op {
            Operation::Hello {} => {
                return Ok(serde_json::json!({
                    "broker":"tailweave",
                    "uplink":self.journal.uplink,
                    "bootstrap":self.journal.bootstrap,
                    "connected":self.children.len(),
                    "warning":self.compat_error,
                    "executable_inode":fs::metadata("/proc/self/exe").map(|m| m.ino()).ok(),
                }))
            }
            Operation::Shutdown {} => return self.shutdown(),
            _ => {}
        }
        if !crate::valid_id(op.id()) {
            return Err("invalid opaque ID".into());
        }
        let id = op.id().to_string();
        // Only actions record or clear the reason; reads never hide it.
        let action = !matches!(op, Operation::Diagnose { .. } | Operation::Status { .. });
        let refresh = matches!(op, Operation::Refresh { .. });
        let result = self.dispatch(op);
        // Once asked to route an account, keep it current (and retry a
        // failed first attempt, e.g. while its network map is still loading).
        if refresh && self.children.contains_key(&id) {
            self.refreshed_at.insert(id.clone(), Instant::now());
        }
        if action {
            match &result {
                Err(e) if self.journal.entries.contains_key(&id) => {
                    if self.last_errors.len() < 256 || self.last_errors.contains_key(&id) {
                        self.last_errors.insert(id, e.chars().take(300).collect());
                    }
                }
                Err(_) => {}
                Ok(_) => {
                    self.last_errors.remove(&id);
                }
            }
        }
        result
    }
    /// Keep connected accounts current (new devices, subnet routes, DNS)
    /// without a front end: every account refreshed once is refreshed
    /// again every `AUTO_REFRESH`. Accounts without a client are dropped.
    pub fn auto_refresh(&mut self, now: Instant) {
        let live: BTreeSet<String> = self.children.keys().cloned().collect();
        for id in due_for_refresh(&mut self.refreshed_at, &live, now) {
            let _ = self.apply(Operation::Refresh { id });
        }
    }
    fn dispatch(&mut self, op: Operation) -> Result<serde_json::Value> {
        match op {
            Operation::Hello {} | Operation::Shutdown {} => Err("unreachable".into()),
            Operation::Release { id } => self.release(&id),
            Operation::Forget { id } => self.forget(&id),
            Operation::Connect { id } => self.connect(&id),
            Operation::Status { id } => self.status(&id),
            Operation::Login { id } => self.login(&id),
            Operation::Refresh { id } => self.refresh(&id),
            Operation::Disconnect { id } => self.disconnect(&id),
            Operation::Diagnose { id } => self.diagnose(&id),
            Operation::SetClientLogging { id, enabled } => self.set_client_logging(&id, enabled),
            Operation::SetAcceptRoutes { id, enabled } => self.set_accept_routes(&id, enabled),
        }
    }
}
const AUTO_REFRESH: Duration = Duration::from_secs(30);
/// Accounts due for an automatic Refresh; marks them attempted so a
/// failing one retries after the interval, not on every tick.
fn due_for_refresh(
    refreshed_at: &mut BTreeMap<String, Instant>,
    live: &BTreeSet<String>,
    now: Instant,
) -> Vec<String> {
    refreshed_at.retain(|id, _| live.contains(id));
    let due: Vec<String> = refreshed_at
        .iter()
        .filter(|(_, at)| now.saturating_duration_since(**at) >= AUTO_REFRESH)
        .map(|(id, _)| id.clone())
        .collect();
    for id in &due {
        refreshed_at.insert(id.clone(), now);
    }
    due
}
fn safe_failure(code: &str) -> (&'static str, &'static str) {
    match code {
        "DNS_CONFIGURATION_UNSUPPORTED" => (
            "DNS_CONFIGURATION_UNSUPPORTED",
            "Unsupported managed DNS configuration.",
        ),
        _ => ("OPERATION_REJECTED", "Operation rejected."),
    }
}
fn failure_reply(error: &str) -> serde_json::Value {
    let category = if error.starts_with("DNS_CONFIGURATION_UNSUPPORTED: ") {
        "DNS_CONFIGURATION_UNSUPPORTED"
    } else {
        "OPERATION_REJECTED"
    };
    let (code, message) = safe_failure(category);
    serde_json::json!({"error_code":code, "error":message})
}
/// Dedicated authenticated broker socket. Never opens a user's configuration path.
pub fn serve(owner: u32, uplink: &str, bootstrap: IpAddr) -> Result<()> {
    let mut runtime = Runtime::new(owner, uplink, bootstrap)?;
    let socket = format!("{RUN}/broker.sock");
    if let Ok(m) = fs::symlink_metadata(&socket) {
        use std::os::unix::fs::FileTypeExt;
        if !m.file_type().is_socket() || m.uid() != owner {
            return Err("unsafe stale broker socket".into());
        }
        fs::remove_file(&socket).map_err(error)?;
    }
    let listener = UnixListener::bind(&socket).map_err(error)?;
    let c = std::ffi::CString::new(socket.as_str()).map_err(error)?;
    if unsafe { libc::chown(c.as_ptr(), owner, u32::MAX) } != 0 {
        return Err("socket chown failed".into());
    }
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).map_err(error)?;
    listener.set_nonblocking(true).map_err(error)?;
    let mut last = Instant::now();
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let result = (|| {
                    if crate::ipc::peer(&stream)? != owner {
                        return Err("unauthorized broker peer".into());
                    }
                    let bytes = crate::ipc::receive(&mut stream, 8192)?;
                    let op: Operation = serde_json::from_slice(&bytes).map_err(error)?;
                    runtime.apply(op)
                })();
                let value = match result {
                    Ok(ok) => serde_json::json!({"ok":ok}),
                    Err(error) => failure_reply(&error),
                };
                let _ = crate::ipc::send(&mut stream, &value);
                if runtime.stopping {
                    let _ = fs::remove_file(&socket);
                    return Ok(());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(error(e)),
        }
        if last.elapsed() > Duration::from_secs(2) {
            let ids: Vec<String> = runtime.children.keys().cloned().collect();
            for id in ids {
                let dead = runtime.children.get_mut(&id).is_some_and(|c| {
                    c.daemon.try_wait().ok().flatten().is_some()
                        || c.resolver.try_wait().ok().flatten().is_some()
                });
                if dead {
                    let _ = runtime.disconnect(&id);
                }
            }
            runtime.auto_refresh(Instant::now());
            last = Instant::now();
        }
        thread::sleep(Duration::from_millis(20));
    }
}
pub fn call(operation: Operation) -> Result<serde_json::Value> {
    let socket = format!("{RUN}/broker.sock");
    root_path(Path::new(RUN), true)?;
    let m = fs::symlink_metadata(&socket).map_err(error)?;
    use std::os::unix::fs::FileTypeExt;
    if !m.file_type().is_socket()
        || m.uid() != (unsafe { libc::geteuid() })
        || m.mode() & 0o077 != 0
    {
        return Err("broker socket is not private to this owner".into());
    }
    let mut stream = UnixStream::connect(socket).map_err(error)?;
    if crate::ipc::peer(&stream)? != 0 {
        return Err("broker peer is not root".into());
    }
    crate::ipc::send(
        &mut stream,
        &serde_json::to_value(operation).map_err(error)?,
    )?;
    let bytes =
        crate::ipc::receive_with_timeout(&mut stream, 2 * 1024 * 1024, Duration::from_secs(180))?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(error)?;
    decode_reply(value)
}
fn decode_reply(value: serde_json::Value) -> Result<serde_json::Value> {
    if value.get("error").is_some() || value.get("error_code").is_some() {
        let (code, message) = safe_failure(value["error_code"].as_str().unwrap_or_default());
        return Err(format!("{code}: {message}"));
    }
    value
        .get("ok")
        .cloned()
        .ok_or_else(|| "invalid broker reply".into())
}
#[cfg(test)]
mod tests {
    #[test]
    fn auto_refresh_schedule() {
        use std::collections::{BTreeMap, BTreeSet};
        use std::time::{Duration, Instant};
        let t = Instant::now();
        let mut at = BTreeMap::from([
            ("a".to_string(), t),
            ("b".to_string(), t),
            ("gone".to_string(), t),
        ]);
        let live = BTreeSet::from(["a".to_string(), "b".to_string()]);
        assert!(super::due_for_refresh(&mut at, &live, t + Duration::from_secs(10)).is_empty());
        assert!(
            !at.contains_key("gone"),
            "disconnected accounts are dropped"
        );
        at.insert("b".into(), t + Duration::from_secs(20));
        let later = t + Duration::from_secs(31);
        assert_eq!(
            super::due_for_refresh(&mut at, &live, later),
            vec!["a".to_string()]
        );
        // Attempted: a failing account waits another interval.
        assert!(super::due_for_refresh(&mut at, &live, later + Duration::from_secs(2)).is_empty());
        assert_eq!(
            super::due_for_refresh(&mut at, &live, later + Duration::from_secs(31)),
            vec!["a".to_string(), "b".to_string()]
        );
    }
    #[test]
    fn external_versions() {
        for v in ["1.104.6", "1.104.7-t1234", "1.106.0", "1.110.2+abc"] {
            assert!(super::supported_external_version(v), "{v}");
        }
        for v in ["1.104.5", "1.98.0", "2.0.0", "1.104", "", "x.y.z"] {
            assert!(!super::supported_external_version(v), "{v}");
        }
    }
    #[test]
    fn retained_peer_admission_is_pure_and_checks_the_union() {
        let original = super::Entry {
            id: "a".repeat(32),
            slot: 0,
            peers: (0..4096u32)
                .map(|n| std::net::IpAddr::V4((0x64400000 + n).into()))
                .collect(),
            suffix: Some("a.example.test".into()),
            allocation: None,
            extra_suffixes: vec![],
            client_logging: false,
            routes_accepted: false,
            accept_routes: false,
            subnets: Vec::new(),
        };
        let same =
            super::retained_entry(&original, &[original.peers[0]], "a.example.test", &[]).unwrap();
        assert_eq!(same.peers.len(), 4096);
        let error = super::retained_entry(
            &original,
            &["100.65.0.1".parse().unwrap()],
            "a.example.test",
            &[],
        )
        .unwrap_err();
        assert!(error.contains("retained-destination"));
        assert_eq!(original.peers.len(), 4096);
    }
    #[test]
    fn journal_size_admission_checks_the_complete_prospective_serialization() {
        let mut journal = super::Journal {
            owner: 1000,
            uplink: "eth0".into(),
            bootstrap: "9.9.9.9".parse().unwrap(),
            entries: std::collections::BTreeMap::new(),
            pins: Vec::new(),
        };
        assert!(super::journal_bytes(&journal).is_ok());
        for n in 0..20 {
            let id = format!("{n:032x}");
            let domains = (0..256)
                .map(|i| {
                    super::suffix(&format!(
                        "{}.{}.{}.{}.{n}-{i}.test",
                        "a".repeat(59),
                        "b".repeat(59),
                        "c".repeat(59),
                        "d".repeat(59)
                    ))
                    .unwrap()
                })
                .collect();
            journal.entries.insert(
                id.clone(),
                super::Entry {
                    id,
                    slot: n,
                    peers: vec![],
                    suffix: Some(format!("profile{n}.example.test")),
                    allocation: None,
                    extra_suffixes: domains,
                    client_logging: false,
                    routes_accepted: false,
                    accept_routes: false,
                    subnets: Vec::new(),
                },
            );
        }
        assert!(super::journal_bytes(&journal)
            .unwrap_err()
            .contains("1 MiB"));
    }
    #[test]
    fn managed_resolver_validation_preserves_unsupported_negatives() {
        let status = serde_json::json!({"CurrentTailnet":{"MagicDNSSuffix":"a.example.test"}, "Peer":{"fixture":{"TailscaleIPs":["100.64.0.2","fd7a:115c:a1e0::2"]}}});
        let base = serde_json::json!({"TailscaleDNS":false,"CurrentTailnet":{"MagicDNSEnabled":true,"MagicDNSSuffix":"a.example.test"}});
        for target in [
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "169.254.1.1",
            "fe80::1",
            "::ffff:9.9.9.9",
            "10.0.0.53",
            "192.168.0.53",
            "172.16.0.53",
            "fd00::53",
            "100.64.0.53",
            "fd7a:115c:a1e0::53",
            "9.9.9.9:0",
            "://dns.example.test",
            "dns.example.test",
        ] {
            let mut dns = base.clone();
            dns["SplitDNSRoutes"] = serde_json::json!({"corp.example.test":[{"Addr":target}]});
            assert!(
                super::managed_dns(&status, &dns).is_err(),
                "unsafe resolver accepted: {target}"
            );
        }
        for target in ["9.9.9.9", "2620:fe::fe", "100.64.0.2", "fd7a:115c:a1e0::2"] {
            let mut dns = base.clone();
            dns["SplitDNSRoutes"] = serde_json::json!({"corp.example.test":[{"Addr":target}]});
            assert!(
                super::managed_dns(&status, &dns).is_ok(),
                "supported resolver rejected: {target}"
            );
        }
        for field in ["BootstrapResolution", "Port", "Unknown"] {
            let mut dns = base.clone();
            dns["SplitDNSRoutes"] =
                serde_json::json!({"corp.example.test":[{"Addr":"9.9.9.9",field:[]}]});
            assert!(super::managed_dns(&status, &dns).is_err());
        }
        for domain in [
            ".",
            "com",
            "*.example.test",
            "-bad.example.test",
            "a..example.test",
            "a/example.test",
            "a\nexample.test",
        ] {
            let mut dns = base.clone();
            dns["SplitDNSRoutes"] = serde_json::json!({domain:[{"Addr":"9.9.9.9"}]});
            assert!(super::managed_dns(&status, &dns).is_err());
        }
        for field in ["Resolvers", "FallbackResolvers", "Nameservers"] {
            let mut dns = base.clone();
            dns[field] = serde_json::json!([{"Addr":"9.9.9.9"}]);
            assert!(super::managed_dns(&status, &dns).is_err());
        }
    }
    #[test]
    fn namespace_uplink_drops_split_resolvers_and_other_dns() {
        let script = super::namespace_firewall("172.31.240.9", "192.0.2.53".parse().unwrap());
        let order = [
            "set resolvers4 { type ipv4_addr . inet_service; }",
            "set resolvers6 { type ipv6_addr . inet_service; }",
            "set uplink_dns4 { type ipv4_addr . inet_service; }",
            "set uplink_dns6 { type ipv6_addr . inet_service; }",
            "oifname \"tw-u\" ip daddr 100.64.0.0/10 counter drop",
            "oifname \"tw-u\" meta l4proto { tcp, udp } ip daddr . th dport @resolvers4 counter drop",
            "oifname \"tw-u\" meta l4proto { tcp, udp } ip6 daddr . th dport @resolvers6 counter drop",
            "oifname \"tw-u\" meta l4proto { tcp, udp } ip daddr . th dport @uplink_dns4 counter accept",
            "oifname \"tw-u\" meta l4proto { tcp, udp } ip6 daddr . th dport @uplink_dns6 counter accept",
            "oifname \"tw-u\" ip daddr != 192.0.2.53 meta l4proto { tcp, udp } th dport { 53, 853 } counter drop",
            "oifname \"tw-u\" meta nfproto ipv6 meta l4proto { tcp, udp } th dport { 53, 853 } counter drop",
        ];
        let mut at = 0;
        for needle in order {
            let found = script[at..]
                .find(needle)
                .unwrap_or_else(|| panic!("{needle}"));
            at += found + needle.len();
        }
        let mut plan = std::collections::BTreeMap::new();
        plan.insert(
            "corp.example".to_string(),
            vec![
                "10.1.2.3:53".parse().unwrap(),
                "10.1.2.3:5353".parse().unwrap(),
                "[fd00::53]:53".parse().unwrap(),
                "8.8.8.8:53".parse().unwrap(),
                "203.0.113.9:53".parse().unwrap(),
            ],
        );
        let tailnet: std::collections::BTreeSet<std::net::IpAddr> = [
            "10.1.2.3".parse().unwrap(),
            "fd00::53".parse().unwrap(),
            "203.0.113.9".parse().unwrap(),
        ]
        .into();
        assert_eq!(
            super::resolver_set_rules(&plan, &tailnet, true),
            "flush set inet tw resolvers4\nflush set inet tw resolvers6\nflush set inet tw uplink_dns4\nflush set inet tw uplink_dns6\n\
add element inet tw resolvers4 { 10.1.2.3 . 53, 10.1.2.3 . 5353, 203.0.113.9 . 53 }\n\
add element inet tw resolvers6 { fd00::53 . 53 }\n\
add element inet tw uplink_dns4 { 8.8.8.8 . 53 }\n"
        );
        assert_eq!(
            super::resolver_set_rules(&plan, &tailnet, false),
            "add element inet tw resolvers4 { 10.1.2.3 . 53, 10.1.2.3 . 5353, 203.0.113.9 . 53 }\n\
add element inet tw resolvers6 { fd00::53 . 53 }\n\
add element inet tw uplink_dns4 { 8.8.8.8 . 53 }\n"
        );
        assert!(super::resolver_set_rules(&Default::default(), &tailnet, false).is_empty());
        assert!(super::forwarders_avoid_bootstrap(&plan, "192.0.2.53".parse().unwrap()).is_ok());
        assert!(super::forwarders_avoid_bootstrap(&plan, "10.1.2.3".parse().unwrap()).is_err());
        // Overlay, private and subnet-route-covered resolvers are tailnet-only.
        let status = serde_json::json!({"Peer":{"r":{"PrimaryRoutes":["203.0.113.0/24"]}}});
        for (ip, expected) in [
            ("100.64.0.5", true),
            ("10.1.2.3", true),
            ("fd00::53", true),
            ("203.0.113.9", true),
            ("8.8.8.8", false),
        ] {
            assert_eq!(
                super::tailnet_only(&status, ip.parse().unwrap()),
                expected,
                "{ip}"
            );
        }
        // Review B1: one classification decides both the drop set and route
        // acceptance. A covered public resolver needs acceptance; an
        // unacceptable advertised route elsewhere leaves public resolvers on
        // the uplink instead of black-holing them.
        let public = |ip: &str| {
            let mut plan = std::collections::BTreeMap::new();
            plan.insert(
                "corp.example".to_string(),
                vec![format!("{ip}:53").parse().unwrap()],
            );
            plan
        };
        let covered = serde_json::json!({"Peer":{"r":{"PrimaryRoutes":["9.9.9.0/24"]}}});
        let (via, accept) = super::split_resolver_paths(&covered, &public("9.9.9.9"));
        assert!(via.contains(&"9.9.9.9".parse().unwrap()) && accept);
        let refused = serde_json::json!({"Peer":{"r":{"PrimaryRoutes":["169.254.169.254/32"]}}});
        let (via, accept) = super::split_resolver_paths(&refused, &public("8.8.8.8"));
        assert!(via.is_empty() && !accept);
        let (via, accept) =
            super::split_resolver_paths(&serde_json::json!({}), &public("100.64.0.9"));
        assert!(
            via.contains(&"100.64.0.9".parse().unwrap()) && !accept,
            "overlay needs no subnet route"
        );
    }
    #[test]
    fn http_split_resolvers_are_bridged_only_at_observed_peers() {
        let status = serde_json::json!({"CurrentTailnet":{"MagicDNSSuffix":"a.example.test"},
            "Peer":{"k":{"TailscaleIPs":["100.64.0.7","fd7a:115c:a1e0::7"]}}});
        let dns = serde_json::json!({"TailscaleDNS":false,"CurrentTailnet":{"MagicDNSEnabled":true,"MagicDNSSuffix":"a.example.test"},
            "SplitDNSRoutes":{
                "corp.example.test":[{"Addr":"http://100.64.0.7:45604/dns-query"},{"Addr":"10.0.0.53"}],
                "v6.example.test":[{"Addr":"http://[fd7a:115c:a1e0::7]:45604/dns-query"}],
                "unobserved.example.test":[{"Addr":"http://100.64.0.8:45604/dns-query"}],
                "public.example.test":[{"Addr":"http://9.9.9.9/dns-query"}],
                "tls.example.test":[{"Addr":"https://100.64.0.7/dns-query"}],
                "ts.net":[{"Addr":"199.247.155.53"}]}});
        let plan = super::managed_http_resolvers(&status, &dns).unwrap();
        assert_eq!(
            plan.keys().map(String::as_str).collect::<Vec<_>>(),
            ["corp.example.test", "v6.example.test"]
        );
        assert_eq!(plan["corp.example.test"][0].path, "/dns-query");
        // Bridge listeners are loopback: never added to uplink admission sets.
        let mut forwarders = std::collections::BTreeMap::new();
        forwarders.insert(
            "corp.example.test".to_string(),
            vec!["127.0.0.1:40000".parse().unwrap()],
        );
        assert!(super::resolver_set_rules(&forwarders, &Default::default(), false).is_empty());
    }
    #[test]
    fn subnet_routing_matches_native_accept_routes_semantics() {
        let status = |routes: serde_json::Value| serde_json::json!({"Peer":{"a":{"PrimaryRoutes":routes},"b":{"PrimaryRoutes":["10.20.0.0/16"]},"c":{}}});
        // Exit-node defaults skipped (unsupported), deduplicated.
        assert_eq!(
            super::advertised_subnets(&status(serde_json::json!([
                "0.0.0.0/0",
                "::/0",
                "10.30.1.9/16",
                "192.168.1.0/24",
                "2001:db8::1/48",
                "2001:db8::/48"
            ])))
            .unwrap(),
            vec!["10.20.0.0/16", "192.168.1.0/24", "2001:db8::/48"]
        );
        // Expired peers' routes and host-bit prefixes are skipped, as natively.
        assert!(super::advertised_subnets(
            &serde_json::json!({"Peer":{"x":{"Expired":true,"PrimaryRoutes":["10.9.0.0/16"]}}})
        )
        .unwrap()
        .is_empty());
        // Public ranges are accepted like native; overlay/special refuse all.
        assert!(super::advertised_subnets(&status(serde_json::json!(["8.8.8.0/24"]))).is_ok());
        for bad in [
            "100.64.0.0/24",
            "169.254.0.0/16",
            "127.0.0.0/8",
            "224.0.0.0/4",
            "fe80::/64",
        ] {
            assert!(
                super::advertised_subnets(&status(serde_json::json!([bad]))).is_err(),
                "{bad}"
            );
        }
        let many: Vec<String> = (0..600)
            .map(|i| format!("10.{}.{}.0/24", i / 256, i % 256))
            .collect();
        assert!(super::advertised_subnets(&status(serde_json::json!(many))).is_err());
        let e = super::Entry {
            id: "a".repeat(32),
            slot: 2,
            peers: vec![],
            suffix: None,
            allocation: None,
            extra_suffixes: vec![],
            client_logging: false,
            routes_accepted: false,
            accept_routes: true,
            subnets: vec![],
        };
        assert_eq!(
            super::subnet_route_line(&e, "10.20.0.0/16"),
            "route replace 10.20.0.0/16 via 172.31.240.10 dev twh2 table 52202"
        );
        assert_eq!(
            super::subnet_route_line(&e, "2001:db8::/48"),
            "route replace 2001:db8::/48 via fdfe:7461:696c:2::2 dev twh2 table 52202"
        );
        assert_eq!(
            super::subnet_rule_line(&e, "10.20.0.0/16", "add"),
            "rule add pref 5263 to 10.20.0.0/16 iif lo table 52202"
        );
        assert_eq!(
            super::subnet_rule_line(&e, "10.20.0.0/16", "del"),
            "rule del pref 5263 to 10.20.0.0/16 iif lo table 52202"
        );
        // nft interval sets cannot hold nested prefixes: collapse covered ones.
        assert_eq!(
            super::collapse_covered(&[
                "10.0.0.0/8".into(),
                "10.20.0.0/16".into(),
                "192.168.1.0/24".into(),
                "2001:db8::/32".into(),
                "2001:db8:1::/48".into(),
            ]),
            vec!["10.0.0.0/8", "192.168.1.0/24", "2001:db8::/32"]
        );
        assert_eq!(
            super::pin_lines(&["10.0.2.2/32".into()], "add"),
            vec!["rule add pref 5258 to 10.0.2.2/32 lookup main"]
        );
        assert!(super::same_prefix("10.0.2.2/32", "10.0.2.2"));
        assert!(super::same_prefix("10.20.0.0/16", "10.20.0.0/16"));
        assert!(!super::same_prefix("10.20.0.0/16", "10.20.0.0/17"));
        assert!(super::prefixes_conflict("10.0.0.0/8", "10.20.0.0/16"));
        assert!(!super::prefixes_conflict("10.0.0.0/16", "10.1.0.0/16"));
        let fw = super::namespace_firewall("172.31.240.9", "192.0.2.53".parse().unwrap());
        assert!(fw.contains("set subnets4 { type ipv4_addr; flags interval; }"));
        assert!(fw.contains(
            "iifname \"tw-u\" oifname \"tw0\" ip daddr @subnets4 ct state new,established accept"
        ));
    }
    #[test]
    fn builtin_ts_net_exemption_requires_a_ts_net_magicdns_suffix() {
        let dns = |m: &str| serde_json::json!({"CurrentTailnet":{"MagicDNSSuffix":m}});
        assert!(super::builtin_ts_net_route(
            "ts.net",
            &dns("tail1234.ts.net")
        ));
        for (domain, magic) in [
            ("ts.net", "corp.example"),
            ("ts.net", "ts.net.evil.example"),
            ("a.ts.net", "tail1234.ts.net"),
            ("tail1234.ts.net", "tail1234.ts.net"),
        ] {
            assert!(
                !super::builtin_ts_net_route(domain, &dns(magic)),
                "{domain} {magic}"
            );
        }
        assert!(!super::builtin_ts_net_route(
            "ts.net",
            &serde_json::json!({})
        ));
    }
    #[test]
    fn diagnose_report_bounds_backend_state() {
        let report = super::diagnose_report(
            &"a".repeat(32),
            &serde_json::json!({"BackendState":"X".repeat(5000)}),
            &serde_json::json!({}),
        );
        assert!(report["backend_state"].as_str().unwrap().len() <= 32);
        let report = super::diagnose_report(
            &"a".repeat(32),
            &serde_json::json!({"BackendState":"Running"}),
            &serde_json::json!({}),
        );
        assert_eq!(report["backend_state"], "Running");
    }
    #[test]
    fn diagnose_samples_only_valid_online_peer_names() {
        let status = serde_json::json!({"Peer":{
            "a":{"DNSName":"web-1.example.ts.net.","Online":true},
            "b":{"DNSName":"off.example.ts.net.","Online":false},
            "c":{"DNSName":"bad name;rm.example.","Online":true},
            "d":{"Online":true}
        }});
        assert_eq!(
            super::online_peer_names(&status),
            vec!["web-1.example.ts.net"]
        );
        let many: serde_json::Map<String, serde_json::Value> = (0..300)
            .map(|i| {
                (
                    format!("k{i}"),
                    serde_json::json!({"DNSName":format!("h{i}.x.ts.net."),"Online":true}),
                )
            })
            .collect();
        assert_eq!(
            super::online_peer_names(&serde_json::json!({"Peer":many})).len(),
            64
        );
    }
    #[test]
    fn ownership_index_matches_exact_host_destinations_only() {
        let mut journal = super::Journal {
            owner: 1000,
            uplink: "eth0".into(),
            bootstrap: "9.9.9.9".parse().unwrap(),
            entries: std::collections::BTreeMap::new(),
            pins: Vec::new(),
        };
        journal.entries.insert(
            "a".repeat(32),
            super::Entry {
                id: "a".repeat(32),
                slot: 3,
                peers: vec![
                    "100.64.0.2".parse().unwrap(),
                    "fd7a:115c:a1e0::2".parse().unwrap(),
                ],
                suffix: None,
                allocation: None,
                extra_suffixes: vec![],
                client_logging: false,
                routes_accepted: false,
                accept_routes: false,
                subnets: Vec::new(),
            },
        );
        let index = super::owned_index(&journal);
        let guard = u64::from(super::GUARD_TABLE);
        for dst in ["100.64.0.2", "100.64.0.2/32", "fd7a:115c:a1e0::2/128"] {
            assert!(super::owns(&index, dst, 52203, false), "{dst}");
            assert!(super::owns(&index, dst, guard, true), "{dst}");
            assert!(!super::owns(&index, dst, 52204, false), "{dst}");
            assert!(!super::owns(&index, dst, 52203, true), "{dst}");
        }
        for dst in [
            "100.64.0.2/24",
            "100.64.0.3",
            "100.64.0.0/10",
            "default",
            "",
        ] {
            assert!(!super::owns(&index, dst, 52203, false), "{dst}");
            assert!(!super::owns(&index, dst, guard, true), "{dst}");
        }
    }
    #[test]
    fn batched_route_lines_are_family_split_and_fixed_form() {
        let e = super::Entry {
            id: "a".repeat(32),
            slot: 2,
            peers: vec![],
            suffix: None,
            allocation: None,
            extra_suffixes: vec![],
            client_logging: false,
            routes_accepted: false,
            accept_routes: false,
            subnets: Vec::new(),
        };
        let peers: Vec<std::net::IpAddr> = vec![
            "100.64.0.2".parse().unwrap(),
            "fd7a:115c:a1e0::2".parse().unwrap(),
        ];
        let [(f4, v4), (f6, v6)] = super::by_family(&peers);
        assert_eq!((f4, v4.len(), f6, v6.len()), ("-4", 1, "-6", 1));
        assert_eq!(
            super::owned_route_lines(&e, &v4, "add"),
            vec![
                "route replace 100.64.0.2/32 via 172.31.240.10 dev twh2 table 52202",
                "rule add pref 5260 to 100.64.0.2/32 table 52202",
            ]
        );
        assert_eq!(
            super::owned_route_lines(&e, &v6, "del"),
            vec![
                "rule del pref 5260 to fd7a:115c:a1e0::2/128 table 52202",
                "route del fd7a:115c:a1e0::2/128 table 52202",
            ]
        );
    }
    #[test]
    fn split_resolver_addresses_accept_explicit_ports_and_refuse_urls() {
        let status = serde_json::json!({"CurrentTailnet":{"MagicDNSSuffix":"tail1234.ts.net"}});
        let dns = |addr: &str| {
            serde_json::json!({"TailscaleDNS":true,
                "CurrentTailnet":{"MagicDNSSuffix":"tail1234.ts.net","MagicDNSEnabled":true},
                "SplitDNSRoutes":{"corp.example.test.":[{"Addr":addr}]}})
        };
        for (addr, line) in [
            ("9.9.9.9", "server=/corp.example.test/9.9.9.9\n"),
            ("9.9.9.9:53", "server=/corp.example.test/9.9.9.9\n"),
            ("9.9.9.9:5353", "server=/corp.example.test/9.9.9.9#5353\n"),
            (
                "[2620:fe::fe]:5353",
                "server=/corp.example.test/2620:fe::fe#5353\n",
            ),
        ] {
            let plan = super::managed_forwarders(&status, &dns(addr)).unwrap();
            let target = plan["corp.example.test"][0];
            assert_eq!(
                super::dnsmasq_server("corp.example.test", target),
                line,
                "{addr}"
            );
        }
        for addr in [
            "https://dns.example.test/dns-query",
            "tls://dns.example.test",
            "http://100.64.0.7:8080/dns-query",
        ] {
            // URL resolvers are not forwarded; the suffix stays guarded.
            assert!(super::managed_forwarders(&status, &dns(addr))
                .unwrap()
                .is_empty());
            let domains = super::managed_dns(&status, &dns(addr)).unwrap();
            assert!(
                domains.contains(&"corp.example.test".to_string()),
                "{domains:?}"
            );
        }
        let mixed = serde_json::json!({"TailscaleDNS":true,
            "CurrentTailnet":{"MagicDNSSuffix":"tail1234.ts.net","MagicDNSEnabled":true},
            "SplitDNSRoutes":{"corp.example.test.":[{"Addr":"https://dns.example.test/q"},{"Addr":"9.9.9.9"}]}});
        assert_eq!(
            super::managed_forwarders(&status, &mixed).unwrap()["corp.example.test"],
            vec!["9.9.9.9:53".parse::<std::net::SocketAddr>().unwrap()]
        );
        for (addr, category) in [
            ("://dns.example.test", "malformed"),
            ("9.9.9.9:0", "malformed"),
            ("dns.example.test", "malformed"),
        ] {
            let err = super::managed_forwarders(&status, &dns(addr)).unwrap_err();
            assert!(err.contains(category), "{addr}: {err}");
        }
    }
    #[test]
    fn private_split_resolver_needs_safe_advertised_subnet_route() {
        let dns = serde_json::json!({"TailscaleDNS":true,
            "CurrentTailnet":{"MagicDNSSuffix":"tail1234.ts.net","MagicDNSEnabled":true},
            "SplitDNSRoutes":{"corp.example.test.":[{"Addr":"10.1.2.3"}]}});
        let status = |routes: serde_json::Value| {
            serde_json::json!({"CurrentTailnet":{"MagicDNSSuffix":"tail1234.ts.net"},
                "Peer":{"k":{"TailscaleIPs":["100.64.0.7"],"PrimaryRoutes":routes}}})
        };
        let ok = status(serde_json::json!(["10.1.0.0/16"]));
        let plan = super::managed_forwarders(&ok, &dns).unwrap();
        assert_eq!(
            plan["corp.example.test"],
            vec!["10.1.2.3:53".parse::<std::net::SocketAddr>().unwrap()]
        );
        assert!(super::split_resolver_paths(&ok, &plan).1);
        assert!(super::managed_dns(&ok, &dns).is_ok());
        let none = super::managed_forwarders(&status(serde_json::json!([])), &dns).unwrap_err();
        assert!(none.contains("covering"), "{none}");
        let exit = status(serde_json::json!(["10.1.0.0/16", "0.0.0.0/0", "::/0"]));
        assert!(super::managed_forwarders(&exit, &dns).is_ok());
        // Own host-link allocations are pinned to the main table in-namespace.
        for pinned in [
            "172.16.0.0/12",
            "172.31.0.0/16",
            "fdfe:7461:696c::/48",
            "8.8.8.0/24",
            "10.0.0.0/7",
            "2600::/16",
        ] {
            let routes = serde_json::json!(["10.1.0.0/16", pinned]);
            assert!(
                super::managed_forwarders(&status(routes), &dns).is_ok(),
                "{pinned}"
            );
        }
        for (unsafe_route, category) in [
            ("100.64.0.0/10", "overlay"),
            ("100.100.0.0/16", "overlay"),
            ("fd7a:115c:a1e0::/48", "overlay"),
            ("127.0.0.0/8", "special"),
            ("169.254.0.0/16", "special"),
            ("224.0.0.0/4", "special"),
            ("fe80::/10", "special"),
            ("128.0.0.0/1", "special"),
            ("bogus", "invalid"),
        ] {
            let routes = serde_json::json!(["10.1.0.0/16", unsafe_route]);
            let err = super::managed_forwarders(&status(routes), &dns).unwrap_err();
            assert!(err.contains(category), "{unsafe_route}: {err}");
        }
        let reserved = serde_json::json!({"TailscaleDNS":true,
            "CurrentTailnet":{"MagicDNSSuffix":"tail1234.ts.net","MagicDNSEnabled":true},
            "SplitDNSRoutes":{"corp.example.test.":[{"Addr":"172.31.240.9"}]}});
        assert!(super::managed_forwarders(
            &status(serde_json::json!(["172.31.0.0/16"])),
            &reserved
        )
        .is_err());
        let public = super::managed_forwarders(
            &status(serde_json::json!([])),
            &serde_json::json!({"TailscaleDNS":true,
            "CurrentTailnet":{"MagicDNSSuffix":"tail1234.ts.net","MagicDNSEnabled":true},
            "SplitDNSRoutes":{"corp.example.test.":[{"Addr":"9.9.9.9"}]}}),
        )
        .unwrap();
        assert!(!super::split_resolver_paths(&status(serde_json::json!([])), &public).1);
    }
    #[test]
    fn dns_refusal_reports_only_the_first_internal_rule() {
        let status = serde_json::json!({"CurrentTailnet":{"MagicDNSSuffix":"tail1234.ts.net"}});
        let ok = serde_json::json!({"TailscaleDNS":true,"CurrentTailnet":{"MagicDNSSuffix":"tail1234.ts.net","MagicDNSEnabled":true}});
        assert_eq!(super::dns_refusal(&status, &ok), None);
        let global = serde_json::json!({"TailscaleDNS":true,"CurrentTailnet":{"MagicDNSSuffix":"tail1234.ts.net","MagicDNSEnabled":true},
            "Resolvers":[{"Addr":"9.9.9.9"}]});
        assert!(super::dns_refusal(&status, &global).is_some());
    }
    #[test]
    fn client_logging_is_off_unless_profile_opted_in() {
        let mut e = super::Entry {
            id: "a".repeat(32),
            slot: 1,
            peers: vec![],
            suffix: None,
            allocation: None,
            extra_suffixes: vec![],
            client_logging: false,
            routes_accepted: false,
            accept_routes: false,
            subnets: Vec::new(),
        };
        assert!(super::daemon_args(&e).contains(&"--no-logs-no-support".to_string()));
        assert!(super::spawn_env(&e).contains(&("TS_NO_LOGS_NO_SUPPORT", "true")));
        e.client_logging = true;
        assert!(!super::spawn_env(&e)
            .iter()
            .any(|(k, _)| k.contains("NO_LOGS")));
        assert!(super::spawn_env(&e).contains(&("PATH", "/usr/bin:/bin")));
        let args = super::daemon_args(&e);
        assert!(!args.iter().any(|a| a.contains("no-logs")));
        assert!(args.contains(&"--tun=tw0".to_string()));
        let old: super::Entry = serde_json::from_value(serde_json::json!({
            "id":"b".repeat(32),"slot":2,"peers":[],"suffix":null}))
        .unwrap();
        assert!(!old.client_logging);
    }
    #[test]
    fn sensitive_diagnose_report_keeps_health_and_whitelisted_prefs_only() {
        let status = serde_json::json!({"BackendState":"Stopped","AuthURL":"https://login.tailscale.com/a/SECRET",
            "Health":["Tailscale is stopped.", "x".repeat(900)]});
        let prefs = serde_json::json!({"WantRunning":false,"LoggedOut":false,"ShieldsUp":true,"RouteAll":false,
            "CorpDNS":false,"NetfilterMode":0,"ControlURL":"https://controlplane.tailscale.com",
            "Persist":{"PrivateNodeKey":"privkey:SECRETKEY"},"Hostname":"private-host"});
        let r = super::diagnose_report("a".repeat(32).as_str(), &status, &prefs);
        assert_eq!(r["sensitive"], true);
        assert_eq!(r["backend_state"], "Stopped");
        assert_eq!(r["health"][0], "Tailscale is stopped.");
        assert_eq!(r["health"][1].as_str().unwrap().chars().count(), 300);
        assert_eq!(r["prefs"]["WantRunning"], false);
        assert_eq!(r["prefs"]["ShieldsUp"], true);
        let text = r.to_string();
        for secret in ["SECRET", "privkey", "private-host", "login.tailscale"] {
            assert!(!text.contains(secret), "{secret}");
        }
        let many = serde_json::json!({"BackendState":"Running","Health":vec!["h"; 40]});
        assert_eq!(
            super::diagnose_report("b", &many, &serde_json::json!({}))["health"]
                .as_array()
                .unwrap()
                .len(),
            16
        );
    }
    #[test]
    fn status_diagnostics_expose_only_fixed_categories() {
        let raw = serde_json::json!({
            "BackendState":"NeedsLogin","HaveNodeKey":true,"AuthURL":"https://login.tailscale.com/a/SECRET",
            "Self":{"UserID":42,"Online":false,"HostName":"private-host"},
            "Health":["This node is locked out; it will not have connectivity until it is signed. private-host 100.64.0.9",
                      "node key expired","waiting for admin approval","some unrelated private-host message"]
        });
        let d = super::status_diagnostics(&raw);
        assert_eq!(
            d,
            serde_json::json!({"have_node_key":true,"auth_url_pending":true,"user_assigned":true,"self_online":false,
                "health":["approval_required","key_expired","locked_out","other"]})
        );
        let text = d.to_string();
        for secret in ["SECRET", "private-host", "100.64.0.9", "login.tailscale"] {
            assert!(!text.contains(secret), "{secret}");
        }
        assert_eq!(
            super::status_diagnostics(&serde_json::json!({"BackendState":"Running"})),
            serde_json::json!({"have_node_key":false,"auth_url_pending":false,"user_assigned":false,"self_online":false,"health":[]})
        );
    }
    #[test]
    fn official_builtin_ts_net_parent_route_is_not_a_tailnet_authority() {
        // Real official 1.104 clients report a built-in `ts.net` split route
        // with Tailscale's public nameservers above every *.ts.net MagicDNS
        // suffix. It is neither a corporate route nor this tailnet's authority.
        let status = serde_json::json!({"CurrentTailnet":{"MagicDNSSuffix":"tail1234.ts.net"}});
        let dns = serde_json::json!({"TailscaleDNS":true,"CurrentTailnet":{"MagicDNSEnabled":true,"MagicDNSSuffix":"tail1234.ts.net"},"SplitDNSRoutes":{"ts.net.":[{"Addr":"9.9.9.9"},{"Addr":"2620:fe::fe"}]},"SearchDomains":["tail1234.ts.net."]});
        assert_eq!(
            super::managed_dns(&status, &dns).unwrap(),
            vec!["tail1234.ts.net"]
        );
        assert!(super::managed_forwarders(&status, &dns).unwrap().is_empty());
        assert_eq!(
            super::observed_dns(&status, &dns).unwrap(),
            vec!["tail1234.ts.net"]
        );
        // Only that exact built-in parent is ignored; other parents still fail.
        let other =
            serde_json::json!({"CurrentTailnet":{"MagicDNSSuffix":"tail1234.example.test"}});
        let parent = serde_json::json!({"TailscaleDNS":true,"CurrentTailnet":{"MagicDNSEnabled":true,"MagicDNSSuffix":"tail1234.example.test"},"SplitDNSRoutes":{"example.test":[{"Addr":"9.9.9.9"}]}});
        assert!(super::managed_dns(&other, &parent).is_err());
        let child = serde_json::json!({"TailscaleDNS":true,"CurrentTailnet":{"MagicDNSEnabled":true,"MagicDNSSuffix":"tail1234.ts.net"},"SplitDNSRoutes":{"x.tail1234.ts.net":[{"Addr":"9.9.9.9"}]}});
        assert!(super::managed_dns(&status, &child).is_err());
    }
    #[test]
    fn managed_split_dns_cannot_override_magic_or_use_transition_targets() {
        let status = serde_json::json!({"CurrentTailnet":{"MagicDNSSuffix":"a.example.test"}});
        for (domain, target) in [
            ("a.example.test", "9.9.9.9"),
            ("example.test", "9.9.9.9"),
            ("child.a.example.test", "9.9.9.9"),
            ("corp.example.test", "2002:7f00:1::"),
            ("corp.example.test", "2001::1"),
        ] {
            let dns = serde_json::json!({"TailscaleDNS":false, "CurrentTailnet":{"MagicDNSEnabled":true,"MagicDNSSuffix":"a.example.test"},"SplitDNSRoutes":{domain:[{"Addr":target}]}});
            assert!(
                super::managed_dns(&status, &dns).is_err(),
                "unsafe override/transition accepted: {domain} {target}"
            );
        }
    }
    #[test]
    fn broker_error_codes_are_whitelisted_and_remote_text_is_never_forwarded() {
        assert_eq!(
            super::failure_reply("DNS_CONFIGURATION_UNSUPPORTED: secret"),
            serde_json::json!({"error_code":"DNS_CONFIGURATION_UNSUPPORTED", "error":"Unsupported managed DNS configuration."})
        );
        assert_eq!(
            super::failure_reply("arbitrary secret"),
            serde_json::json!({"error_code":"OPERATION_REJECTED", "error":"Operation rejected."})
        );
        for (code, expected) in [
            (
                "DNS_CONFIGURATION_UNSUPPORTED",
                "DNS_CONFIGURATION_UNSUPPORTED",
            ),
            ("OPERATION_REJECTED", "OPERATION_REJECTED"),
            ("EVIL", "OPERATION_REJECTED"),
        ] {
            let error = super::decode_reply(
                serde_json::json!({"error_code":code,"error":"sensitive dynamic secret"}),
            )
            .unwrap_err();
            assert!(error.starts_with(&format!("{expected}: ")), "{error}");
            assert!(!error.contains("secret"));
        }
    }
    #[test]
    fn managed_refresh_accepts_scoped_public_resolvers_without_changing_external_observation() {
        let status = serde_json::json!({"CurrentTailnet":{"MagicDNSSuffix":"a.example.test"}});
        let dns = serde_json::json!({"TailscaleDNS":false,"CurrentTailnet":{"MagicDNSEnabled":true,"MagicDNSSuffix":"a.example.test"},"SplitDNSRoutes":{"corp.example.test":[{"Addr":"9.9.9.9"}]},"SearchDomains":["a.example.test"]});
        assert_eq!(
            super::observed_dns(&status, &dns).unwrap(),
            vec!["a.example.test", "corp.example.test"]
        );
        assert_eq!(
            super::managed_dns(&status, &dns).unwrap(),
            vec!["a.example.test", "corp.example.test"]
        );
    }

    #[test]
    fn managed_magic_dns_accepts_official_omitted_or_empty_split_routes() {
        let status = serde_json::json!({"CurrentTailnet":{"MagicDNSSuffix":"a.example.test"}});
        // The official CLI drops DNSConfig.Routes entries with no resolvers,
        // including the ordinary MagicDNS self-suffix route.
        let mut dns = serde_json::json!({"TailscaleDNS":false,"CurrentTailnet":{"MagicDNSEnabled":true,"MagicDNSSuffix":"a.example.test"},"SearchDomains":["a.example.test"]});
        assert_eq!(
            super::managed_dns(&status, &dns).unwrap(),
            vec!["a.example.test"]
        );
        dns["SplitDNSRoutes"] = serde_json::json!({});
        assert_eq!(
            super::managed_dns(&status, &dns).unwrap(),
            vec!["a.example.test"]
        );
    }

    #[test]
    fn managed_split_dns_refuses_malformed_shapes_and_unexpected_resolvers() {
        let status = serde_json::json!({"CurrentTailnet":{"MagicDNSSuffix":"a.example.test"}});
        let mut dns = serde_json::json!({"TailscaleDNS":false,"CurrentTailnet":{"MagicDNSEnabled":true,"MagicDNSSuffix":"a.example.test"}});
        for routes in [
            serde_json::Value::Null,
            serde_json::json!([]),
            serde_json::json!(true),
            serde_json::json!("corp.example.test"),
            serde_json::json!(42),
        ] {
            dns["SplitDNSRoutes"] = routes;
            let error = super::managed_dns(&status, &dns).unwrap_err();
            assert!(error.contains("expected an object"), "{error}");
        }
        for routes in [
            serde_json::json!({"corp.example.test":null}),
            serde_json::json!({"corp.example.test":[]}),
            serde_json::json!({"a.example.test":[{"Addr":"unexpected"}]}),
            serde_json::json!({"corp.example.test":{"new_shape":true}}),
        ] {
            dns["SplitDNSRoutes"] = routes;
            let error = super::managed_dns(&status, &dns).unwrap_err();
            assert!(!error.is_empty(), "{error}");
        }
    }

    #[test]
    fn ownership_metadata_only_not_found_is_absence() {
        use std::io::{Error, ErrorKind};
        assert!(
            super::optional_metadata(Err(Error::from(ErrorKind::NotFound)))
                .unwrap()
                .is_none()
        );
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::NotADirectory,
            ErrorKind::InvalidData,
            ErrorKind::Other,
        ] {
            assert!(
                super::optional_metadata(Err(Error::from(kind))).is_err(),
                "inspection error became absence: {kind:?}"
            );
        }
        assert!(super::optional_metadata(Err(Error::from_raw_os_error(libc::ELOOP))).is_err());
    }

    #[test]
    fn observed_dns_includes_corporate_domains_and_refuses_unknown_or_root_scope() {
        let status = serde_json::json!({"CurrentTailnet":{"MagicDNSSuffix":"a.example.test"}});
        let dns = serde_json::json!({"TailscaleDNS":false,"CurrentTailnet":{"MagicDNSEnabled":true,"MagicDNSSuffix":"a.example.test"},"SplitDNSRoutes":{"corp.example.test":[]},"SearchDomains":["a.example.test"]});
        assert_eq!(
            super::observed_dns(&status, &dns).unwrap(),
            vec!["a.example.test", "corp.example.test"]
        );
        for field in ["unknown_policy", "NewDefaultRouting"] {
            let mut bad = dns.clone();
            bad[field] = serde_json::json!(true);
            assert!(super::observed_dns(&status, &bad).is_err());
        }
        let mut root = dns.clone();
        root["SplitDNSRoutes"] = serde_json::json!({".":[]});
        assert!(super::observed_dns(&status, &root).is_err());
        let mut mismatch = dns.clone();
        mismatch["CurrentTailnet"]["MagicDNSSuffix"] = serde_json::json!("b.example.test");
        assert!(super::observed_dns(&status, &mismatch).is_err());
        let mut disabled = dns;
        disabled["CurrentTailnet"]["MagicDNSEnabled"] = serde_json::json!(false);
        assert!(super::observed_dns(&status, &disabled).is_err());
    }
    #[test]
    fn broker_schema_has_no_path_command_or_plan_authority() {
        for op in ["Connect", "Status", "Login", "Refresh", "Disconnect"] {
            let request = serde_json::json!({"op":op,"id":"11111111111111111111111111111111"});
            assert!(serde_json::from_value::<super::Operation>(request.clone()).is_ok());
            for key in ["path", "uid", "command", "peers", "dns_suffix", "config"] {
                let mut bad = request.clone();
                bad[key] = serde_json::json!("/tmp/attacker");
                assert!(
                    serde_json::from_value::<super::Operation>(bad).is_err(),
                    "{op}:{key}"
                );
            }
        }
    }
    #[test]
    fn login_origin_is_parsed_not_prefix_matched() {
        assert_eq!(
            super::login_url("https://login.tailscale.com/a/123456").unwrap(),
            "https://login.tailscale.com/a/123456"
        );
        for bad in [
            "http://login.tailscale.com/a/1",
            "https://login.tailscale.com.evil/a/1",
            "https://evil@login.tailscale.com/a/1",
            "https://login.tailscale.com:443/a/1",
            "https://login.tailscale.com/a/1\n",
            "https://login.tailscale.com/other",
            "https://login.tailscale.com/a/1#secret",
            "https://login.tailscale.com/a/1?redirect=evil",
        ] {
            assert!(super::login_url(bad).is_err(), "{bad}");
        }
    }
}
