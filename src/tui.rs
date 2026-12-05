//! Full-screen terminal front end for the root broker (the owner's own
//! terminal only). Single-key controls; broker work runs on a background
//! thread so the screen never freezes. Standard library and libc only.
use crate::broker::Operation;
use crate::{Request, Result, Store};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use crate::setup::BROKER;
const AUTO_REFRESH: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_secs(2);
const LOGIN_WAIT: Duration = Duration::from_secs(300);
const SPINNER: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

static HANGUP: AtomicBool = AtomicBool::new(false);
static COLOR: AtomicBool = AtomicBool::new(true);
/// Quit requested: queued jobs are skipped until the quit job.
static CANCEL: AtomicBool = AtomicBool::new(false);
static SAVED_TERMINAL: OnceLock<libc::termios> = OnceLock::new();
extern "C" fn on_hangup(_: libc::c_int) {
    HANGUP.store(true, Ordering::SeqCst);
}

fn json_run(binary: &str, args: &[&str]) -> Result<serde_json::Value> {
    let out = Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("{binary} failed"));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())
}

/// Default-route interface with the lowest metric, excluding tailnet links.
pub fn pick_uplink(routes: &serde_json::Value) -> Option<String> {
    routes
        .as_array()?
        .iter()
        .filter_map(|r| {
            let dev = r["dev"].as_str()?;
            if dev.starts_with("tailscale") || dev.starts_with("tw") {
                return None;
            }
            Some((r["metric"].as_u64().unwrap_or(0), dev.to_string()))
        })
        .min()
        .map(|(_, dev)| dev)
}
pub fn valid_interface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && !name.starts_with("twh")
}
/// First usable IPv4 resolver printed by `resolvectl dns IFACE`.
pub fn pick_bootstrap(resolvectl: &str) -> Option<std::net::Ipv4Addr> {
    let (_, values) = resolvectl.trim().split_once(": ")?;
    values
        .split_whitespace()
        .filter_map(|v| v.parse::<std::net::Ipv4Addr>().ok())
        .find(|a| !a.is_loopback() && !a.is_unspecified())
}
/// First usable IPv4 `nameserver` of a resolver file (not the local stub).
pub fn pick_nameserver(resolv_conf: &str) -> Option<std::net::Ipv4Addr> {
    resolv_conf
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|v| v.trim().parse::<std::net::Ipv4Addr>().ok())
        .find(|a| !a.is_loopback() && !a.is_unspecified())
}

fn uplink_and_bootstrap() -> Result<(String, std::net::Ipv4Addr)> {
    let routes = json_run("/usr/bin/ip", &["-j", "-4", "route", "show", "default"])?;
    let uplink = pick_uplink(&routes).ok_or("no network connection (no IPv4 default route)")?;
    // Same rule as the broker; the name is passed through a root shell.
    if !valid_interface(&uplink) {
        return Err("unsupported network interface name".into());
    }
    // systemd-resolved's server for the uplink, else the system resolver
    // file (computers without resolved), else the gateway.
    let text = Command::new("/usr/bin/resolvectl")
        .args(["--no-pager", "dns", &uplink])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).to_string())
        .unwrap_or_default();
    let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let bootstrap = pick_bootstrap(&text)
        .or_else(|| pick_nameserver(&resolv))
        .or_else(|| {
            routes.as_array()?.iter().find_map(|r| {
                (r["dev"] == uplink.as_str())
                    .then(|| r["gateway"].as_str()?.parse().ok())
                    .flatten()
            })
        })
        .ok_or("no IPv4 DNS server or gateway on the network")?;
    Ok((uplink, bootstrap))
}

/// Broker action. A failure carries the broker's own reason for this
/// account (owner-only socket) instead of the bare public category.
pub(crate) fn call(op: Operation) -> Result<serde_json::Value> {
    let id = match &op {
        Operation::Hello {} | Operation::Shutdown {} | Operation::Diagnose { .. } => None,
        Operation::Connect { id }
        | Operation::Status { id }
        | Operation::Login { id }
        | Operation::Refresh { id }
        | Operation::Disconnect { id }
        | Operation::Release { id }
        | Operation::Forget { id }
        | Operation::SetClientLogging { id, .. }
        | Operation::SetAcceptRoutes { id, .. } => Some(id.clone()),
    };
    crate::broker::call(op).map_err(|e| {
        id.and_then(|id| crate::broker::call(Operation::Status { id }).ok())
            .and_then(|s| s["last_error"].as_str().map(str::to_string))
            .unwrap_or(e)
    })
}
pub(crate) fn status(id: &str) -> Option<serde_json::Value> {
    crate::broker::call(Operation::Status { id: id.into() })
        .ok()
        .filter(|s| s["state"] != "NotConnected")
}
pub(crate) fn state_of(id: &str) -> String {
    status(id)
        .and_then(|s| s["state"].as_str().map(str::to_string))
        .unwrap_or_default()
}
/// Disconnect (idempotent) and drop the account's routes and DNS names.
pub(crate) fn disconnect(id: &str) -> Result<()> {
    let Some(st) = status(id) else {
        return Ok(());
    };
    if st["state"] != "Disconnected" || st["allocated"] == true {
        call(Operation::Disconnect { id: id.into() })?;
    }
    call(Operation::Release { id: id.into() }).map(|_| ())
}
/// State once the client has finished starting (or `limit` passed).
pub(crate) fn wait_state(id: &str, limit: Duration) -> String {
    let start = Instant::now();
    loop {
        let st = state_of(id);
        if !matches!(st.as_str(), "NoState" | "Starting" | "") || start.elapsed() > limit {
            return st;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}
fn broker_inode() -> Option<u64> {
    std::fs::metadata(BROKER).map(|m| m.ino()).ok()
}

/// The owner's profile list (`$XDG_DATA_HOME/tailweave/profiles`).
pub fn profile_dir() -> Result<PathBuf> {
    let home = std::env::var("HOME").map_err(|_| "HOME unset")?;
    let data = std::env::var("XDG_DATA_HOME").unwrap_or_else(|_| format!("{home}/.local/share"));
    Ok(PathBuf::from(format!("{data}/tailweave/profiles")))
}
pub(crate) fn load_profiles(dir: &Path) -> Result<Vec<(String, String)>> {
    let list = change_profiles(dir, || Request::List)?;
    Ok(list["instances"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| Some((i["id"].as_str()?.into(), i["label"].as_str()?.into())))
        .collect())
}
/// Profile change; retried briefly while another `tailweave` holds the lock.
fn change_profiles(dir: &Path, request: impl Fn() -> Request) -> Result<serde_json::Value> {
    let mut last = String::new();
    for _ in 0..10 {
        match Store::open(dir).and_then(|mut s| s.apply(request())) {
            Ok(v) => return Ok(v),
            Err(e) if e.contains("busy") => {
                last = e;
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// Starts and stops the root broker through the non-interactive root
/// launcher set up by `tailweave setup` (`sudo -n` with a rule for it).
pub(crate) struct Launcher {
    /// None without `XDG_RUNTIME_DIR` and `HOME`.
    log: Option<PathBuf>,
    child: Option<Child>,
}
impl Launcher {
    /// Broker output goes to the file `log_location` picks.
    pub(crate) fn new() -> Self {
        let var = |name| std::env::var(name).ok();
        Launcher {
            log: log_location(var("XDG_RUNTIME_DIR"), var("XDG_STATE_HOME"), var("HOME")),
            child: None,
        }
    }
    /// Why the running broker no longer fits (network changed, updated
    /// program), or None when it does.
    pub(crate) fn mismatch(hello: &serde_json::Value) -> Option<String> {
        let (uplink, bootstrap) = uplink_and_bootstrap().ok()?;
        if hello["executable_inode"].as_u64() != broker_inode() {
            return Some(
                "Tailweave was updated: press n to restart it (connected accounts reconnect)."
                    .into(),
            );
        }
        let used = hello["uplink"].as_str().unwrap_or("?");
        if used != uplink || hello["bootstrap"] != bootstrap.to_string().as_str() {
            return Some(format!(
                "The network changed ({used} → {uplink}): press n to reconnect on the new network."
            ));
        }
        None
    }
    pub(crate) fn alive() -> bool {
        crate::broker::call(Operation::Hello {}).is_ok()
    }
    pub(crate) fn stop_running(&mut self) -> Result<()> {
        crate::broker::call(Operation::Shutdown {})?;
        let start = Instant::now();
        while Self::alive() && start.elapsed() < Duration::from_secs(15) {
            std::thread::sleep(Duration::from_millis(200));
        }
        if Self::alive() {
            return Err("the Tailweave service did not stop within 15 s".into());
        }
        if let Some(mut c) = self.child.take() {
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(5) && c.try_wait().ok().flatten().is_none()
            {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        std::thread::sleep(Duration::from_millis(300));
        Ok(())
    }
    pub(crate) fn spawn(&mut self) -> Result<()> {
        let (uplink, bootstrap) = uplink_and_bootstrap()?;
        let uid = unsafe { libc::getuid() }.to_string();
        let root = crate::setup::require_ready()?;
        let mut parts = root.split_whitespace();
        let program = parts.next().ok_or("no root launcher")?;
        let log_path = self
            .log
            .clone()
            .ok_or("no place for the service log: set XDG_RUNTIME_DIR or HOME")?;
        if let Some(dir) = log_path.parent() {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        use std::os::unix::fs::OpenOptionsExt;
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&log_path)
            .map_err(|e| format!("{}: {e}", log_path.display()))?;
        use std::os::unix::process::CommandExt;
        let mut command = Command::new(program);
        command
            .args(parts)
            .args([
                BROKER,
                "--owner-uid",
                &uid,
                "--uplink",
                &uplink,
                "--bootstrap",
                &bootstrap.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log);
        // Own session: no terminal, so Ctrl-C, a closed window or sudo's
        // pseudo-terminal never reach the root service.
        unsafe {
            command.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let child = command.spawn().map_err(|e| e.to_string())?;
        self.child = Some(child);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(30) {
            if Self::alive() {
                return Ok(());
            }
            if let Some(c) = self.child.as_mut() {
                if c.try_wait().ok().flatten().is_some() {
                    self.child = None;
                    return Err(format!(
                        "the root service did not start; see {}",
                        log_path.display()
                    ));
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Err(format!(
            "the root service did not become ready; see {}",
            log_path.display()
        ))
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Tone {
    Info,
    Good,
    Warn,
    Bad,
}
#[derive(Clone, Default)]
struct Account {
    id: String,
    label: String,
    /// Broker status; None when the broker has never run this account.
    status: Option<serde_json::Value>,
    error: Option<String>,
}
#[derive(Clone)]
struct Login {
    id: String,
    url: String,
    since: Instant,
    opened: bool,
}
#[derive(Default)]
struct Shared {
    accounts: Vec<Account>,
    hello: Option<serde_json::Value>,
    broker_down: bool,
    uplink: Option<String>,
    /// Running broker that no longer fits (network change, update).
    mismatch: Option<String>,
    start_error: Option<String>,
    /// Account the current job works on, its description, and whether it
    /// is a quiet background update.
    busy: Option<(String, String, bool)>,
    /// Accounts with a queued job.
    pending: BTreeSet<String>,
    queued: usize,
    message: Option<(Tone, String, Instant)>,
    login: Option<Login>,
    /// Last failure per account and when it happened.
    failures: BTreeMap<String, (String, Instant)>,
    /// Last identity seen per account (shown while it is off).
    identities: BTreeMap<String, serde_json::Value>,
    refreshed: BTreeMap<String, Instant>,
    /// Accounts whose first route/DNS setup was requested this session.
    setup_requested: BTreeSet<String>,
    /// Accounts connected when the service was last seen.
    was_connected: BTreeSet<String>,
    quitting: bool,
    quit_result: Option<std::result::Result<String, String>>,
    poll_now: bool,
    stop: bool,
}
type State = Arc<Mutex<Shared>>;
fn lock(s: &State) -> MutexGuard<'_, Shared> {
    s.lock().unwrap_or_else(|p| p.into_inner())
}
fn label_of(s: &State, id: &str) -> String {
    lock(s)
        .accounts
        .iter()
        .find(|a| a.id == id)
        .map_or_else(|| "account".into(), |a| a.label.clone())
}
fn say(s: &State, tone: Tone, text: impl Into<String>) {
    let mut g = lock(s);
    g.message = Some((tone, text.into(), Instant::now()));
    g.poll_now = true;
}
fn fail(s: &State, id: &str, text: String) {
    let mut g = lock(s);
    g.failures.insert(id.into(), (text.clone(), Instant::now()));
    g.message = Some((Tone::Bad, text, Instant::now()));
    g.poll_now = true;
}

enum Job {
    Connect(String),
    Disconnect(String),
    Login(String),
    Refresh(String, bool),
    AutoRefresh,
    Routes(String, bool),
    Logging(String, bool),
    Remove(String),
    Restart,
    Quit,
}
impl Job {
    fn account(&self) -> Option<&str> {
        match self {
            Job::Connect(id)
            | Job::Disconnect(id)
            | Job::Login(id)
            | Job::Refresh(id, _)
            | Job::Routes(id, _)
            | Job::Logging(id, _)
            | Job::Remove(id) => Some(id),
            _ => None,
        }
    }
    fn describe(&self, s: &State) -> String {
        let l = |id: &String| label_of(s, id);
        match self {
            Job::Connect(id) => format!("Connecting {}", l(id)),
            Job::Disconnect(id) => format!("Disconnecting {}", l(id)),
            Job::Login(id) => format!("Preparing the login for {}", l(id)),
            Job::Refresh(id, _) => format!("Applying routes and DNS of {}", l(id)),
            Job::AutoRefresh => "Updating routes and DNS".into(),
            Job::Routes(id, _) => format!("Changing subnet routes of {}", l(id)),
            Job::Logging(id, _) => format!("Changing client logging of {}", l(id)),
            Job::Remove(id) => format!("Removing {}", l(id)),
            Job::Restart => "Starting the Tailweave service".into(),
            Job::Quit => "Disconnecting everything and removing every Tailweave rule".into(),
        }
    }
}

struct Worker {
    state: State,
    launcher: Launcher,
    store_dir: PathBuf,
}
impl Worker {
    fn run(mut self, jobs: mpsc::Receiver<Job>) {
        for job in jobs {
            let quit = matches!(job, Job::Quit);
            let id = job.account().unwrap_or_default().to_string();
            {
                let mut g = lock(&self.state);
                g.queued = g.queued.saturating_sub(1);
                g.pending.remove(&id);
            }
            if CANCEL.load(Ordering::SeqCst) && !quit {
                continue;
            }
            let quiet = matches!(job, Job::AutoRefresh);
            let busy = job.describe(&self.state);
            lock(&self.state).busy = Some((id.clone(), busy, quiet));
            self.perform(job);
            // Fresh status before the job counts as done, so the main loop
            // never acts on the state from before it (e.g. a stale Running
            // after Disconnect).
            let fresh = if id.is_empty() || quit {
                None
            } else {
                Some(status(&id))
            };
            let mut g = lock(&self.state);
            if let Some(st) = fresh {
                if let Some(a) = g.accounts.iter_mut().find(|a| a.id == id) {
                    a.status = st;
                    a.error = None;
                }
            }
            g.busy = None;
            g.poll_now = true;
            if quit {
                return;
            }
        }
    }
    fn forget_progress(&self, id: &str) {
        let mut g = lock(&self.state);
        g.refreshed.remove(id);
        g.failures.remove(id);
        g.setup_requested.remove(id);
    }
    fn perform(&mut self, job: Job) {
        let s = self.state.clone();
        match job {
            Job::Connect(id) => {
                self.forget_progress(&id);
                self.connect(&id)
            }
            Job::Login(id) => self.login(&id),
            Job::Disconnect(id) => {
                self.forget_progress(&id);
                let label = label_of(&s, &id);
                {
                    let mut g = lock(&s);
                    if g.login.as_ref().is_some_and(|l| l.id == id) {
                        g.login = None;
                    }
                }
                match disconnect(&id) {
                    Ok(()) => say(&s, Tone::Good, format!("{label} disconnected.")),
                    Err(e) => fail(&s, &id, format!("{label}: disconnect failed: {e}")),
                }
            }
            Job::Refresh(id, loud) => self.refresh(&id, loud),
            Job::AutoRefresh => {
                let ids: Vec<String> = lock(&s).accounts.iter().map(|a| a.id.clone()).collect();
                for id in ids {
                    if CANCEL.load(Ordering::SeqCst) {
                        break;
                    }
                    if state_of(&id) == "Running" {
                        self.refresh(&id, false);
                    }
                }
            }
            Job::Routes(id, on) => {
                let label = label_of(&s, &id);
                if let Err(e) = call(Operation::SetAcceptRoutes {
                    id: id.clone(),
                    enabled: on,
                }) {
                    return fail(
                        &s,
                        &id,
                        format!("{label}: could not change subnet routes: {e}"),
                    );
                }
                let what = if on { "on" } else { "off" };
                say(&s, Tone::Good, format!("{label}: subnet routes {what}."));
                if state_of(&id) == "Running" {
                    self.refresh(&id, true);
                }
            }
            Job::Logging(id, on) => {
                let label = label_of(&s, &id);
                let running = !matches!(state_of(&id).as_str(), "" | "Disconnected");
                if running {
                    self.forget_progress(&id);
                    if let Err(e) = disconnect(&id) {
                        return fail(&s, &id, format!("{label}: {e}"));
                    }
                }
                if let Err(e) = call(Operation::SetClientLogging {
                    id: id.clone(),
                    enabled: on,
                }) {
                    return fail(
                        &s,
                        &id,
                        format!("{label}: could not change client logging: {e}"),
                    );
                }
                let what = if on { "on" } else { "off" };
                say(&s, Tone::Good, format!("{label}: client logging {what}."));
                if running {
                    self.connect(&id);
                }
            }
            Job::Remove(id) => {
                self.forget_progress(&id);
                let label = label_of(&s, &id);
                {
                    let mut g = lock(&s);
                    if g.login.as_ref().is_some_and(|l| l.id == id) {
                        g.login = None;
                    }
                }
                let result = disconnect(&id)
                    .and_then(|()| call(Operation::Forget { id: id.clone() }).map(|_| ()))
                    .and_then(|()| {
                        change_profiles(&self.store_dir, || Request::Remove { id: id.clone() })
                    });
                match result {
                    Ok(_) => {
                        lock(&s).identities.remove(&id);
                        say(
                            &s,
                            Tone::Good,
                            format!("{label} removed from this computer."),
                        )
                    }
                    Err(e) => fail(&s, &id, format!("{label}: remove failed: {e}")),
                }
            }
            Job::Restart => self.restart(),
            Job::Quit => {
                let result = self.quit();
                lock(&s).quit_result = Some(result);
            }
        }
    }
    fn connect(&mut self, id: &str) {
        let s = self.state.clone();
        let label = label_of(&s, id);
        // Leftovers of an interrupted teardown are cleaned up first.
        if status(id).is_some_and(|st| st["allocated"] == true && st["state"] == "Disconnected") {
            let _ = call(Operation::Disconnect { id: id.into() });
        }
        if let Err(e) = call(Operation::Connect { id: id.into() }) {
            return fail(&s, id, format!("{label}: could not connect: {e}"));
        }
        match wait_state(id, Duration::from_secs(25)).as_str() {
            "Running" => self.refresh(id, true),
            "NeedsLogin" => self.login(id),
            "NeedsMachineAuth" => say(
                &s,
                Tone::Warn,
                format!("{label}: waiting for a tailnet admin to approve this device."),
            ),
            "Stopped" => fail(
                &s,
                id,
                format!(
                    "{label}: the Tailscale client stopped; press d, then Enter to connect again."
                ),
            ),
            "" => fail(
                &s,
                id,
                format!("{label}: no answer from the Tailweave service; try again."),
            ),
            _ => say(
                &s,
                Tone::Warn,
                format!("{label}: still starting; the status updates automatically."),
            ),
        }
    }
    fn login(&mut self, id: &str) {
        let s = self.state.clone();
        let label = label_of(&s, id);
        if matches!(state_of(id).as_str(), "" | "Disconnected") {
            if let Err(e) = call(Operation::Connect { id: id.into() }) {
                return fail(&s, id, format!("{label}: could not connect: {e}"));
            }
            wait_state(id, Duration::from_secs(15));
        }
        let reply = match call(Operation::Login { id: id.into() }) {
            Ok(r) => r,
            Err(e) => return fail(&s, id, format!("{label}: login failed: {e}")),
        };
        let Some(url) = reply["login_url"].as_str() else {
            say(&s, Tone::Good, format!("{label} is logged in."));
            return self.refresh(id, true);
        };
        let opened = open_in_browser(url);
        let mut g = lock(&s);
        g.login = Some(Login {
            id: id.into(),
            url: url.into(),
            since: Instant::now(),
            opened,
        });
        g.message = None;
    }
    fn refresh(&mut self, id: &str, loud: bool) {
        let s = self.state.clone();
        let label = label_of(&s, id);
        match call(Operation::Refresh { id: id.into() }) {
            Ok(st) => {
                let mut g = lock(&s);
                g.failures.remove(id);
                g.refreshed.insert(id.into(), Instant::now());
                if loud {
                    let mut text = format!("{label} is connected");
                    if let Some(n) = st["devices"].as_u64() {
                        text += &format!(": {}", plural(n as usize, "device", "devices"));
                    }
                    let subnets = st["subnet_routes"].as_array().map_or(0, Vec::len);
                    if subnets > 0 {
                        text += &format!(", {}", plural(subnets, "subnet route", "subnet routes"));
                    }
                    g.message = Some((Tone::Good, text + ".", Instant::now()));
                }
            }
            Err(e) => {
                let applied_before = lock(&s).refreshed.contains_key(id);
                let what = if applied_before {
                    "update failed (the previous routes and DNS stay)"
                } else {
                    "routes and DNS not applied"
                };
                fail(&s, id, format!("{label}: {what}: {e}"))
            }
        }
    }
    fn restart(&mut self) {
        let s = self.state.clone();
        let running: Vec<String> = {
            let g = lock(&s);
            let now: Vec<String> = g
                .accounts
                .iter()
                .filter(|a| {
                    a.status
                        .as_ref()
                        .is_some_and(|st| st["state"] != "Disconnected")
                })
                .map(|a| a.id.clone())
                .collect();
            if g.broker_down {
                g.was_connected.iter().cloned().collect()
            } else {
                now
            }
        };
        if Launcher::alive() {
            if let Err(e) = self.launcher.stop_running() {
                return say(&s, Tone::Bad, format!("Restart failed: {e}"));
            }
        }
        if let Err(e) = self.launcher.spawn() {
            let mut g = lock(&s);
            g.start_error = Some(e.clone());
            g.message = Some((
                Tone::Bad,
                format!("Could not start the Tailweave service: {e}"),
                Instant::now(),
            ));
            return;
        }
        {
            let mut g = lock(&s);
            g.mismatch = None;
            g.broker_down = false;
            g.start_error = None;
            g.refreshed.clear();
            g.setup_requested.clear();
        }
        for id in &running {
            self.connect(id);
        }
        if running.is_empty() {
            say(&s, Tone::Good, "The Tailweave service is running.");
        }
    }
    fn quit(&mut self) -> std::result::Result<String, String> {
        // A crashed service may have left rules: starting it runs its
        // recovery, which removes them, before the clean shutdown.
        if !Launcher::alive() {
            self.launcher.spawn().map_err(|e| {
                format!("the Tailweave service was not running and could not start to check for leftovers ({e})")
            })?;
        }
        self.launcher.stop_running()?;
        Ok(
            "Tailweave stopped: every account is disconnected and no Tailweave rule is left."
                .into(),
        )
    }
}

/// Open the login page in the desktop browser; false without a desktop.
pub(crate) fn open_in_browser(url: &str) -> bool {
    if std::env::var_os("WAYLAND_DISPLAY").is_none() && std::env::var_os("DISPLAY").is_none() {
        return false;
    }
    if !Path::new("/usr/bin/xdg-open").exists() {
        return false;
    }
    Command::new("/usr/bin/xdg-open")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|mut c| {
            std::thread::spawn(move || c.wait());
        })
        .is_ok()
}

/// Background status polling: profiles, account status, service health.
fn poller(state: State, store_dir: PathBuf) {
    let mut last_network = Instant::now() - Duration::from_secs(60);
    loop {
        // Cleared before fetching: a request made during the fetch is kept.
        lock(&state).poll_now = false;
        let hello = crate::broker::call(Operation::Hello {}).ok();
        if let Ok(list) = load_profiles(&store_dir) {
            let accounts: Vec<Account> = list
                .into_iter()
                .map(|(id, label)| {
                    let (status, error) = if hello.is_none() {
                        (None, None)
                    } else {
                        match crate::broker::call(Operation::Status { id: id.clone() }) {
                            Ok(s) if s["state"] == "NotConnected" => (None, None),
                            Ok(s) => (Some(s), None),
                            Err(e) => (None, Some(e)),
                        }
                    };
                    Account {
                        id,
                        label,
                        status,
                        error,
                    }
                })
                .collect();
            let mut g = lock(&state);
            for a in &accounts {
                if let Some(id) = a.status.as_ref().map(|s| &s["identity"]) {
                    if id.is_object() {
                        g.identities.insert(a.id.clone(), id.clone());
                    }
                }
            }
            if hello.is_some() {
                g.was_connected = accounts
                    .iter()
                    .filter(|a| {
                        a.status
                            .as_ref()
                            .is_some_and(|s| s["state"] != "Disconnected")
                    })
                    .map(|a| a.id.clone())
                    .collect();
            }
            g.accounts = accounts;
        }
        let check_network = last_network.elapsed() > Duration::from_secs(10);
        if check_network {
            last_network = Instant::now();
        }
        let mismatch = match (&hello, check_network) {
            (Some(h), true) => Some(Launcher::mismatch(h)),
            _ => None,
        };
        {
            let mut g = lock(&state);
            g.broker_down = hello.is_none();
            if let Some(h) = &hello {
                g.uplink = h["uplink"].as_str().map(str::to_string);
            }
            g.hello = hello;
            if let Some(m) = mismatch {
                g.mismatch = m;
            }
        }
        let start = Instant::now();
        while start.elapsed() < POLL {
            std::thread::sleep(Duration::from_millis(100));
            let g = lock(&state);
            if g.stop {
                return;
            }
            if g.poll_now {
                break;
            }
        }
    }
}

// ---------------------------------------------------------------- terminal

fn restore_terminal() {
    emit("\x1b[0m\x1b[?25h\x1b[?1049l");
    if let Some(original) = SAVED_TERMINAL.get() {
        unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, original) };
    }
}
struct Terminal;
impl Terminal {
    fn enter() -> Self {
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(0, &mut saved) } == 0 {
            let _ = SAVED_TERMINAL.set(saved);
            let mut raw = saved;
            raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG | libc::IEXTEN);
            raw.c_iflag &= !(libc::IXON | libc::ICRNL);
            raw.c_cc[libc::VMIN] = 0;
            raw.c_cc[libc::VTIME] = 0;
            unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &raw) };
        }
        // A panic shows its message on the normal screen, not the erased one.
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal();
            default(info);
        }));
        emit("\x1b[?1049h\x1b[?25l");
        Terminal
    }
}
impl Drop for Terminal {
    fn drop(&mut self) {
        restore_terminal();
    }
}
/// Terminal output; errors (closed window) are ignored.
fn emit(text: &str) {
    if HANGUP.load(Ordering::SeqCst) {
        return;
    }
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}
fn size() -> (usize, usize) {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut ws) } == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
        (ws.ws_col as usize, ws.ws_row as usize)
    } else {
        (100, 30)
    }
}

#[derive(Debug, PartialEq)]
enum Key {
    Up,
    Down,
    Enter,
    Esc,
    Backspace,
    Char(char),
    Interrupt,
    /// Ctrl-D.
    Eof,
    ClearLine,
    DeleteWord,
    Redraw,
    Closed,
}
fn parse_keys(bytes: &[u8]) -> Vec<Key> {
    let mut keys = Vec::new();
    let text = String::from_utf8_lossy(bytes);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        keys.push(match c {
            '\x1b' => match chars.peek() {
                Some('[') | Some('O') => {
                    chars.next();
                    let mut last = None;
                    for c in chars.by_ref() {
                        if c.is_ascii_alphabetic() || c == '~' {
                            last = Some(c);
                            break;
                        }
                    }
                    match last {
                        Some('A') => Key::Up,
                        Some('B') => Key::Down,
                        _ => continue,
                    }
                }
                _ => Key::Esc,
            },
            '\r' | '\n' => Key::Enter,
            '\x7f' | '\x08' => Key::Backspace,
            '\x03' => Key::Interrupt,
            '\x04' => Key::Eof,
            '\x15' => Key::ClearLine,
            '\x17' => Key::DeleteWord,
            '\x0c' => Key::Redraw,
            c if c.is_control() => continue,
            c => Key::Char(c),
        });
    }
    keys
}
fn read_keys(timeout: Duration) -> Vec<Key> {
    let mut fd = libc::pollfd {
        fd: 0,
        events: libc::POLLIN,
        revents: 0,
    };
    let ready = unsafe { libc::poll(&mut fd, 1, timeout.as_millis() as i32) };
    if ready <= 0 {
        return Vec::new();
    }
    if fd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
        && fd.revents & libc::POLLIN == 0
    {
        return vec![Key::Closed];
    }
    let mut buf = [0u8; 256];
    let n = unsafe { libc::read(0, buf.as_mut_ptr().cast(), buf.len()) };
    if n <= 0 {
        return vec![Key::Closed];
    }
    parse_keys(&buf[..n as usize])
}

// ---------------------------------------------------------------- drawing

const BOLD: &str = "1";
const DIM: &str = "2";
const GREEN: &str = "32";
const YELLOW: &str = "33";
const RED: &str = "31";
const CYAN: &str = "36";
const INVERSE: &str = "7";
const SELECTED_BG: &str = "48;5;236";

/// Terminal columns of a character (wide East Asian and emoji count two).
fn columns(c: char) -> usize {
    let wide = matches!(c as u32,
        0x1100..=0x115F | 0x2E80..=0xA4CF | 0xAC00..=0xD7A3 | 0xF900..=0xFAFF
        | 0xFE30..=0xFE4F | 0xFF00..=0xFF60 | 0xFFE0..=0xFFE6 | 0x1F300..=0x1FAFF
        | 0x20000..=0x3FFFD);
    if wide {
        2
    } else {
        1
    }
}
fn text_width(s: &str) -> usize {
    s.chars().map(columns).sum()
}

/// One screen line built from styled pieces, cut to the terminal width.
#[derive(Default)]
struct Line {
    text: String,
    width: usize,
    max: usize,
    full: bool,
    background: Option<&'static str>,
}
impl Line {
    fn new(max: usize) -> Self {
        Line {
            max,
            ..Default::default()
        }
    }
    fn add(&mut self, style: &str, piece: &str) -> &mut Self {
        if self.full || piece.is_empty() {
            return self;
        }
        // Text from the network or the broker never moves the cursor.
        let piece: String = piece
            .chars()
            .map(|c| if c.is_control() { '·' } else { c })
            .collect();
        let room = self.max.saturating_sub(self.width);
        let kept: String = if text_width(&piece) <= room {
            self.width += text_width(&piece);
            self.full = self.width >= self.max;
            piece
        } else {
            let mut kept = String::new();
            let mut used = 0;
            for c in piece.chars() {
                if used + columns(c) + 1 > room {
                    break;
                }
                used += columns(c);
                kept.push(c);
            }
            if room > 0 {
                kept.push('…');
                used += 1;
            }
            self.width += used;
            self.full = true;
            kept
        };
        let style = match (self.background, style.is_empty()) {
            (Some(bg), true) => bg.to_string(),
            (Some(bg), false) => format!("{style};{bg}"),
            (None, _) => style.to_string(),
        };
        if COLOR.load(Ordering::Relaxed) && !style.is_empty() {
            self.text += &format!("\x1b[{style}m{kept}\x1b[0m");
        } else {
            self.text += &kept;
        }
        self
    }
    /// Escape sequence without visible width (e.g. a hyperlink).
    fn raw(&mut self, code: &str) -> &mut Self {
        if COLOR.load(Ordering::Relaxed) {
            self.text += code;
        }
        self
    }
    fn plain(&mut self, piece: &str) -> &mut Self {
        self.add("", piece)
    }
    fn pad(&mut self, to: usize) -> &mut Self {
        if self.width < to {
            let spaces = " ".repeat(to.min(self.max) - self.width);
            self.plain(&spaces);
        }
        self
    }
    fn done(&mut self) -> String {
        std::mem::take(&mut self.text)
    }
}
fn tone_style(tone: Tone) -> &'static str {
    match tone {
        Tone::Info => CYAN,
        Tone::Good => GREEN,
        Tone::Warn => YELLOW,
        Tone::Bad => RED,
    }
}
fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}
/// Word-wrap to `width` columns.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(10);
    let mut lines = vec![String::new()];
    for word in text.split(' ') {
        let last = lines.last_mut().expect("one line");
        let len = text_width(last);
        if len > 0 && len + 1 + text_width(word) > width {
            lines.push(word.to_string());
        } else {
            if len > 0 {
                last.push(' ');
            }
            last.push_str(word);
        }
    }
    lines
}
fn ago(since: Duration) -> String {
    match since.as_secs() {
        0..=4 => "just now".into(),
        s @ 5..=59 => format!("{s} s ago"),
        s @ 60..=3599 => format!("{} min ago", s / 60),
        s => format!("{} h ago", s / 3600),
    }
}
fn state_name(a: &Account) -> &str {
    a.status
        .as_ref()
        .and_then(|s| s["state"].as_str())
        .unwrap_or("")
}

/// Status column: symbol, text and tone.
fn describe(g: &Shared, a: &Account) -> (char, String, Tone) {
    if g.broker_down {
        return ('○', "Off".into(), Tone::Info);
    }
    if a.error.is_some() {
        return ('✗', "Unavailable".into(), Tone::Bad);
    }
    if g.login.as_ref().is_some_and(|l| l.id == a.id) && state_name(a) != "Running" {
        return ('◐', "Logging in…".into(), Tone::Warn);
    }
    if a.status.is_none() {
        return ('○', "Off".into(), Tone::Info);
    }
    match state_name(a) {
        "Running" if g.refreshed.contains_key(&a.id) => ('●', "Connected".into(), Tone::Good),
        "Running" if g.failures.contains_key(&a.id) => ('✗', "Not routed".into(), Tone::Bad),
        "Running" => ('◐', "Setting up…".into(), Tone::Warn),
        "NeedsLogin" => ('◐', "Log in needed".into(), Tone::Warn),
        "NeedsMachineAuth" => ('◐', "Awaiting approval".into(), Tone::Warn),
        "Starting" | "NoState" => ('◐', "Starting…".into(), Tone::Warn),
        "Disconnected" => ('○', "Off".into(), Tone::Info),
        "Stopped" => ('✗', "Stopped".into(), Tone::Bad),
        other => ('◐', other.to_string(), Tone::Warn),
    }
}
/// What Enter does for this account.
fn enter_action(g: &Shared, a: &Account) -> &'static str {
    if a.error.is_some() {
        return "disconnect";
    }
    match state_name(a) {
        "" | "Disconnected" => "connect",
        "NeedsLogin" if g.login.as_ref().is_some_and(|l| l.id == a.id) => "open link",
        "NeedsLogin" => "log in",
        _ => "disconnect",
    }
}

#[derive(Clone, PartialEq, Debug)]
enum Mode {
    Normal,
    Help,
    /// Text entry: purpose, current text.
    Input(InputFor, String),
    /// Yes/no question and the job a yes starts.
    Confirm(String, Confirmed),
}
#[derive(Clone, PartialEq, Debug)]
enum InputFor {
    Add,
    Rename(String),
}
#[derive(Clone, PartialEq, Debug)]
enum Confirmed {
    Remove(String),
    Logging(String, bool),
    Restart,
    Quit,
}
struct Ui {
    selected: String,
    /// Position of the selection, kept when its account disappears.
    index: usize,
    mode: Mode,
    tick: usize,
}

fn selected_index(g: &Shared, ui: &Ui) -> usize {
    g.accounts
        .iter()
        .position(|a| a.id == ui.selected)
        .unwrap_or(0)
}
fn message_expired(tone: Tone, at: Instant, now: Instant) -> bool {
    let age = now.saturating_duration_since(at);
    match tone {
        Tone::Good | Tone::Info => age > Duration::from_secs(8),
        Tone::Warn => age > Duration::from_secs(30),
        Tone::Bad => false,
    }
}

fn render(g: &Shared, ui: &Ui, w: usize, h: usize, now: Instant) -> Vec<String> {
    let w = w.max(20);
    let spinner = SPINNER[ui.tick % SPINNER.len()];
    if ui.mode == Mode::Help {
        return help_screen(w, h);
    }
    let mut top: Vec<String> = Vec::new();
    let mut line = Line::new(w);
    line.add(BOLD, " Tailweave")
        .add(DIM, "  several tailnets at once");
    let updating = g.busy.as_ref().is_some_and(|b| b.2);
    let right = match (&g.uplink, g.broker_down) {
        (_, true) => "service not running ".to_string(),
        (Some(u), _) if updating => format!("↻ network {u} "),
        (Some(u), _) => format!("network {u} "),
        _ => String::new(),
    };
    if line.width + text_width(&right) + 2 < w {
        let pad = w - text_width(&right);
        line.pad(pad).add(DIM, &right);
    }
    top.push(line.done());
    top.push(String::new());
    let mut banners: Vec<(Tone, String)> = Vec::new();
    if !g.quitting {
        if let Some(e) = &g.start_error {
            banners.push((
                Tone::Bad,
                format!("Could not start the Tailweave service: {e}. Press n to try again."),
            ));
        } else if g.broker_down {
            banners.push((
                Tone::Bad,
                "The Tailweave service is not running (accounts are disconnected). Press n to start it.".into(),
            ));
        }
        if let Some(m) = &g.mismatch {
            banners.push((Tone::Warn, m.clone()));
        }
        if let Some(w) = g.hello.as_ref().and_then(|h| h["warning"].as_str()) {
            banners.push((Tone::Warn, w.to_string()));
        }
    }
    for (tone, text) in banners {
        for (n, part) in wrap(&text, w.saturating_sub(4)).iter().enumerate() {
            let lead = if n == 0 { " ! " } else { "   " };
            top.push(
                Line::new(w)
                    .add(tone_style(tone), &format!("{lead}{part}"))
                    .done(),
            );
        }
        top.push(String::new());
    }

    // Account table (scrolls around the selection on short screens).
    let name_w = g
        .accounts
        .iter()
        .map(|a| text_width(&a.label))
        .max()
        .unwrap_or(7)
        .clamp(7, 24);
    let cols = [3, 3 + name_w + 2, 3 + name_w + 23, 3 + name_w + 33];
    let sel = selected_index(g, ui);
    if g.accounts.is_empty() {
        top.push(
            Line::new(w)
                .plain("   No accounts yet. Press ")
                .add(BOLD, "a")
                .plain(" to add your first tailnet account.")
                .done(),
        );
    } else {
        top.push(
            Line::new(w)
                .pad(cols[0])
                .add(DIM, "Account")
                .pad(cols[1])
                .add(DIM, "Status")
                .pad(cols[2])
                .add(DIM, "Devices")
                .pad(cols[3])
                .add(DIM, "Subnet routes")
                .done(),
        );
    }
    let bottom = bottom_area(g, ui, w, h, now, spinner);
    let room = h.saturating_sub(bottom.len());
    let list_room = room.saturating_sub(top.len() + 3).max(1);
    // Scroll markers cost a line each: only scroll when that hides rows.
    let (first, last) = if g.accounts.len() <= list_room + 1 {
        (0, g.accounts.len())
    } else {
        let rows = list_room.saturating_sub(2).max(1);
        let first = sel.saturating_sub(rows / 2).min(g.accounts.len() - rows);
        (first, first + rows)
    };
    if first > 0 {
        top.push(
            Line::new(w)
                .add(DIM, &format!("   ↑ {} more", first))
                .done(),
        );
    }
    for (i, a) in g.accounts.iter().enumerate().take(last).skip(first) {
        top.push(account_row(g, a, i == sel, w, &cols, name_w, spinner));
    }
    if last < g.accounts.len() {
        top.push(
            Line::new(w)
                .add(DIM, &format!("   ↓ {} more", g.accounts.len() - last))
                .done(),
        );
    }

    let details = match (&g.login, g.accounts.get(sel)) {
        (Some(login), Some(a)) if login.id == a.id => login_panel(g, login, w, now),
        (login, Some(a)) => {
            let mut d = account_details(g, a, w, now);
            if let Some(login) = login {
                let other = g
                    .accounts
                    .iter()
                    .find(|x| x.id == login.id)
                    .map_or("another account", |x| x.label.as_str());
                d.push(
                    Line::new(w)
                        .add(
                            YELLOW,
                            &format!("   Waiting for the login to {other} · o open link · Esc stop waiting"),
                        )
                        .done(),
                );
            }
            d
        }
        _ => Vec::new(),
    };
    let mut lines = top;
    let keep = room.saturating_sub(lines.len());
    lines.extend(details.into_iter().take(keep));
    lines.truncate(room);
    let filler = h.saturating_sub(lines.len() + bottom.len());
    lines.extend(std::iter::repeat_n(String::new(), filler));
    lines.extend(bottom);
    lines.truncate(h);
    lines
}

fn account_row(
    g: &Shared,
    a: &Account,
    selected: bool,
    w: usize,
    cols: &[usize; 4],
    name_w: usize,
    spinner: char,
) -> String {
    let (symbol, text, tone) = describe(g, a);
    let busy = g
        .busy
        .as_ref()
        .filter(|b| b.0 == a.id && !b.2)
        .map(|b| b.1.split(' ').next().unwrap_or("Working").to_string());
    let mut l = Line::new(w);
    if selected && COLOR.load(Ordering::Relaxed) {
        l.background = Some(SELECTED_BG);
    }
    if selected {
        l.add(&format!("{BOLD};{CYAN}"), " › ");
    } else {
        l.plain("   ");
    }
    let name = if text_width(&a.label) > name_w {
        let mut cut: String = a.label.chars().take(name_w.saturating_sub(1)).collect();
        cut.push('…');
        cut
    } else {
        a.label.clone()
    };
    l.add(if selected { BOLD } else { "" }, &name).pad(cols[1]);
    match busy {
        Some(b) => l.add(CYAN, &format!("{spinner} {b}…")),
        None if g.pending.contains(&a.id) => l.add(CYAN, "◌ Queued"),
        None => l.add(tone_style(tone), &format!("{symbol} {text}")),
    };
    l.pad(cols[2]);
    let st = a.status.clone().unwrap_or_default();
    let applied = st["state"] == "Running" && g.refreshed.contains_key(&a.id) && !g.broker_down;
    match st["devices"].as_u64().filter(|_| applied) {
        Some(n) => l.plain(&n.to_string()),
        None => l.add(DIM, "–"),
    };
    l.pad(cols[3]);
    let count = st["subnet_routes"].as_array().map_or(0, Vec::len);
    match (st["accept_routes"] == true, applied) {
        _ if g.broker_down => l.add(DIM, "–"),
        (false, _) => l.add(DIM, "off"),
        (true, true) => l.plain(&format!("on · {count}")),
        (true, false) => l.plain("on"),
    };
    if l.background.is_some() {
        l.pad(w);
    }
    l.done()
}

fn rule(title: &str, w: usize) -> String {
    let mut l = Line::new(w);
    l.add(DIM, " ── ").add(BOLD, title).plain(" ");
    let rest = w.saturating_sub(l.width + 1);
    l.add(DIM, &"─".repeat(rest));
    l.done()
}

fn login_panel(g: &Shared, login: &Login, w: usize, now: Instant) -> Vec<String> {
    let label = g
        .accounts
        .iter()
        .find(|a| a.id == login.id)
        .map_or("account", |a| a.label.as_str());
    let mut out = vec![String::new(), rule(&format!("Log in to {label}"), w)];
    let intro = if login.opened {
        "Opened in your browser: finish the login there. The link, if you need it:"
    } else {
        "Open this link in a browser on this computer and finish the login:"
    };
    for part in wrap(intro, w.saturating_sub(4)) {
        out.push(Line::new(w).plain("   ").plain(&part).done());
    }
    let link_start = format!("\x1b]8;;{}\x1b\\", login.url);
    let chunk = w.saturating_sub(4).max(10);
    let chars: Vec<char> = login.url.chars().collect();
    for part in chars.chunks(chunk) {
        out.push(
            Line::new(w)
                .plain("   ")
                .raw(&link_start)
                .add(&format!("{BOLD};{CYAN}"), &part.iter().collect::<String>())
                .raw("\x1b]8;;\x1b\\")
                .done(),
        );
    }
    let left = LOGIN_WAIT.saturating_sub(now.saturating_duration_since(login.since));
    out.push(
        Line::new(w)
            .add(
                DIM,
                &format!(
                    "   Waiting for you… {}:{:02} left",
                    left.as_secs() / 60,
                    left.as_secs() % 60
                ),
            )
            .done(),
    );
    out
}

fn account_details(g: &Shared, a: &Account, w: usize, now: Instant) -> Vec<String> {
    let mut out = vec![String::new(), rule(&a.label, w)];
    let mut info = |style: &str, text: String| {
        let marked = text.starts_with("! ") || text.starts_with("✗ ");
        for (n, part) in wrap(&text, w.saturating_sub(6)).iter().enumerate() {
            let lead = if n > 0 && marked { "     " } else { "   " };
            out.push(Line::new(w).plain(lead).add(style, part).done());
        }
    };
    if g.broker_down {
        if let Some(i) = g.identities.get(&a.id) {
            if let (Some(e), Some(t)) = (i["email"].as_str(), i["tailnet"].as_str()) {
                info(DIM, format!("Last signed in as {e} · tailnet {t}"));
            }
        }
        info(
            DIM,
            "The Tailweave service is not running: press n to start it.".into(),
        );
        return out;
    }
    let st = a.status.clone().unwrap_or_default();
    if let Some(e) = &a.error {
        info(RED, format!("✗ {e}. Press Enter to disconnect it."));
    }
    let identity = if st["identity"].is_object() {
        Some(&st["identity"])
    } else {
        g.identities.get(&a.id)
    };
    let email = identity.and_then(|i| i["email"].as_str());
    // A tailnet ID is meaningless to people; prefer its DNS name.
    let tailnet = identity.and_then(|i| {
        let name = i["tailnet"].as_str()?;
        Some(if name.contains('.') {
            name
        } else {
            i["magic_dns"].as_str().unwrap_or(name)
        })
    });
    let running = st["state"] == "Running" && !g.broker_down;
    let off = matches!(state_name(a), "" | "Disconnected") || g.broker_down;
    match (email, tailnet) {
        (Some(e), Some(t)) if st["identity"].is_object() => {
            info("", format!("Signed in as {e} · tailnet {t}"))
        }
        (Some(e), Some(t)) => info(DIM, format!("Last signed in as {e} · tailnet {t}")),
        _ => {}
    }
    if off && a.error.is_none() && !g.broker_down {
        info(
            DIM,
            "Off. Press Enter to connect (the login page opens if needed).".into(),
        );
    }
    let applied = running && g.refreshed.contains_key(&a.id);
    let count = st["subnet_routes"].as_array().map_or(0, Vec::len);
    info(
        "",
        match (st["accept_routes"] == true, applied) {
            (true, true) => format!(
                "Subnet routes: on · {} {} this computer",
                plural(count, "route", "routes"),
                if count == 1 { "reaches" } else { "reach" }
            ),
            (true, false) => "Subnet routes: on".into(),
            (false, _) => "Subnet routes: off · press s to use the tailnet's subnet routes".into(),
        },
    );
    info(
        "",
        if st["client_logging"] == true {
            "Client logging: on".into()
        } else {
            "Client logging: off · press g to turn on (some tailnets require it to log in)".into()
        },
    );
    if applied {
        let domains = st["dns_guards"].as_array().map_or(0, Vec::len);
        let mut dns = format!(
            "DNS: names of this tailnet and {}",
            plural(domains, "domain", "domains")
        );
        let http = st["http_dns_resolvers"].as_u64().unwrap_or(0) as usize;
        if http > 0 {
            dns += &format!(" ({} over HTTP)", plural(http, "resolver", "resolvers"));
        }
        info("", dns);
    }
    match state_name(a) {
        "NeedsMachineAuth" => info(
            YELLOW,
            "! Waiting for a tailnet admin to approve this device.".into(),
        ),
        "NeedsLogin" if g.login.is_none() => info(YELLOW, "! Log in needed: press Enter.".into()),
        _ => {}
    }
    let shared = &st["used_by_another_account"];
    let domains = shared["dns_domains"].as_array().map_or(0, Vec::len);
    let routes = shared["subnet_routes"].as_u64().unwrap_or(0) as usize;
    if domains + routes > 0 {
        let mut parts = Vec::new();
        if domains > 0 {
            parts.push(plural(domains, "DNS domain", "DNS domains"));
        }
        if routes > 0 {
            parts.push(plural(routes, "subnet route", "subnet routes"));
        }
        let one = domains + routes == 1;
        info(
            YELLOW,
            format!(
                "! {} {} also claimed by another connected account, which keeps {}.",
                parts.join(" and "),
                if one { "is" } else { "are" },
                if one { "it" } else { "them" }
            ),
        );
    }
    if let Some(note) = st["subnet_routing"].as_str() {
        info(YELLOW, format!("! Subnet routes not used: {note}"));
    }
    if let Some(note) = st["http_dns"].as_str() {
        info(YELLOW, format!("! DNS over HTTP not available: {note}"));
    }
    if st["guarded_destinations"].as_array().map_or(0, Vec::len) > 3500 {
        info(
            YELLOW,
            "! Many former devices are still blocked; disconnect and reconnect to clear them."
                .into(),
        );
    }
    if let Some((text, at)) = g.failures.get(&a.id) {
        let text = text.strip_prefix(&format!("{}: ", a.label)).unwrap_or(text);
        info(
            RED,
            format!(
                "✗ {} ({})",
                capitalize(text),
                ago(now.saturating_duration_since(*at))
            ),
        );
    }
    if applied {
        if let Some(t) = g.refreshed.get(&a.id) {
            info(
                DIM,
                format!(
                    "Routes and DNS updated {} (every 30 s).",
                    ago(now.saturating_duration_since(*t))
                ),
            );
        }
    }
    out
}
fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

fn bottom_area(
    g: &Shared,
    ui: &Ui,
    w: usize,
    h: usize,
    now: Instant,
    spinner: char,
) -> Vec<String> {
    let mut bottom: Vec<String> = vec![String::new()];
    if g.quitting {
        let text = g
            .busy
            .as_ref()
            .filter(|b| !b.2)
            .map(|b| b.1.clone())
            .unwrap_or_else(|| "Finishing the current task, then disconnecting everything".into());
        for part in wrap(
            &format!("{spinner} {text}… keep this window open."),
            w.saturating_sub(2),
        ) {
            bottom.push(Line::new(w).add(CYAN, &format!(" {part}")).done());
        }
        return bottom;
    }
    match &ui.mode {
        Mode::Input(purpose, text) => {
            let prompt = match purpose {
                InputFor::Add => "Name for the new account (e.g. Work): ",
                InputFor::Rename(_) => "New name: ",
            };
            bottom.push(
                Line::new(w)
                    .add(BOLD, &format!(" {prompt}"))
                    .plain(text)
                    .add(INVERSE, " ")
                    .done(),
            );
            bottom.push(
                Line::new(w)
                    .add(DIM, " Enter save · Esc cancel · Ctrl-U clear")
                    .done(),
            );
            return bottom;
        }
        Mode::Confirm(question, _) => {
            for part in wrap(question, w.saturating_sub(2)) {
                bottom.push(
                    Line::new(w)
                        .add(&format!("{BOLD};{YELLOW}"), &format!(" {part}"))
                        .done(),
                );
            }
            bottom.push(
                Line::new(w)
                    .add(DIM, " y confirm · any other key cancels")
                    .done(),
            );
            return bottom;
        }
        Mode::Normal | Mode::Help => {}
    }
    let a = g.accounts.get(selected_index(g, ui));
    let mut hints: Vec<(&str, String)> = Vec::new();
    if g.login.is_some() {
        hints.push(("o", "open link".into()));
        hints.push(("Esc", "stop waiting".into()));
    }
    if g.broker_down || g.mismatch.is_some() || g.start_error.is_some() {
        hints.push((
            "n",
            if g.broker_down {
                "start service".into()
            } else {
                "restart".into()
            },
        ));
    }
    if let Some(a) = a.filter(|_| !g.broker_down) {
        let enter = enter_action(g, a);
        if h < 16 {
            hints.push(("Enter", enter.into()));
        } else {
            hints.push(("↑↓", "choose".into()));
            hints.push(("Enter", enter.into()));
            hints.push(("s", "subnet routes".into()));
            hints.push(("g", "client logging".into()));
            if state_name(a) == "Running" {
                hints.push(("r", "update now".into()));
            }
            hints.push(("e", "rename".into()));
            hints.push(("x", "remove".into()));
        }
    }
    if h < 16 {
        hints.push(("?", "all keys".into()));
    } else {
        hints.push(("a", "add".into()));
        hints.push(("?", "help".into()));
    }
    hints.push(("q", "quit".into()));
    let mut l = Line::new(w);
    l.plain(" ");
    for (key, what) in hints {
        let need = text_width(key) + text_width(&what) + 3;
        if l.width + need > w {
            bottom.push(l.done());
            l = Line::new(w);
            l.plain(" ");
        }
        l.add(BOLD, key).add(DIM, &format!(" {what}  "));
    }
    bottom.push(l.done());
    if let Some((_, busy, false)) = &g.busy {
        let more = if g.queued > 0 {
            format!(" (+{} queued)", g.queued)
        } else {
            String::new()
        };
        bottom.push(
            Line::new(w)
                .add(CYAN, &format!(" {spinner} {busy}…{more}"))
                .done(),
        );
    } else if let Some((tone, text, at)) = g
        .message
        .as_ref()
        .filter(|m| !message_expired(m.0, m.2, now))
    {
        let symbol = match tone {
            Tone::Good => "✓",
            Tone::Bad => "✗",
            Tone::Warn => "!",
            Tone::Info => "›",
        };
        let _ = at;
        for (n, part) in wrap(text, w.saturating_sub(4)).iter().take(3).enumerate() {
            let lead = if n == 0 {
                format!(" {symbol} ")
            } else {
                "   ".into()
            };
            bottom.push(
                Line::new(w)
                    .add(tone_style(*tone), &format!("{lead}{part}"))
                    .done(),
            );
        }
    } else {
        bottom.push(
            Line::new(w)
                .add(DIM, " Ready · ? help · q quits and removes everything")
                .done(),
        );
    }
    bottom
}

fn help_screen(w: usize, h: usize) -> Vec<String> {
    let mut help = vec![
        Line::new(w)
            .add(BOLD, " Tailweave help")
            .add(DIM, " · any key returns")
            .done(),
        String::new(),
    ];
    for text in [
        "Each account runs the official Tailscale client in its own private network space. Its devices, DNS names and (optionally) subnet routes reach the apps on this computer; the system Tailscale and everything else stay untouched.",
        "",
    ] {
        for part in wrap(text, w.saturating_sub(2)) {
            help.push(Line::new(w).plain(&format!(" {part}")).done());
        }
    }
    for (key, text) in [
        ("↑ ↓  j k  1–9", "choose an account"),
        ("Enter", "connect (logs in when needed) or disconnect"),
        ("d", "disconnect"),
        (
            "o  Esc",
            "open the login link again · stop waiting for a login",
        ),
        ("s", "use the tailnet's subnet routes on/off"),
        (
            "g",
            "client logging on/off (some tailnets require it to log in)",
        ),
        ("r", "update routes and DNS now (also automatic every 30 s)"),
        (
            "a  e  x",
            "add, rename, remove an account (remove deletes its login here)",
        ),
        (
            "n",
            "restart the service, e.g. after a Wi-Fi/Ethernet switch",
        ),
        ("Ctrl-L", "redraw the screen"),
        (
            "q",
            "quit: disconnect everything and remove every Tailweave rule",
        ),
    ] {
        help.push(
            Line::new(w)
                .plain("   ")
                .add(BOLD, key)
                .pad(20)
                .plain(text)
                .done(),
        );
    }
    for text in [
        "",
        "Devices: tailnet devices this computer can reach. Closing this window also disconnects everything. When two accounts claim the same DNS domain or subnet, the one connected first keeps it.",
    ] {
        for part in wrap(text, w.saturating_sub(2)) {
            help.push(Line::new(w).plain(&format!(" {part}")).done());
        }
    }
    help.truncate(h);
    help.resize(h, String::new());
    help
}

// ---------------------------------------------------------------- main loop

/// Queue a job for the worker. `user`: started by a key press (clears an
/// earlier error message); background jobs leave messages alone.
fn enqueue(state: &State, jobs: &mpsc::Sender<Job>, job: Job) -> bool {
    enqueue_as(state, jobs, job, true)
}
fn enqueue_as(state: &State, jobs: &mpsc::Sender<Job>, job: Job, user: bool) -> bool {
    let mut g = lock(state);
    if let Some(id) = job.account() {
        // A disconnect may follow a slow connect of the same account.
        let stop = matches!(job, Job::Disconnect(_));
        if g.pending.contains(id) || (!stop && g.busy.as_ref().is_some_and(|b| b.0 == id && !b.2)) {
            let label = g
                .accounts
                .iter()
                .find(|a| a.id == id)
                .map_or_else(String::new, |a| a.label.clone());
            g.message = Some((
                Tone::Info,
                format!("{label}: already working on it."),
                Instant::now(),
            ));
            return false;
        }
        g.pending.insert(id.to_string());
        if stop && g.busy.as_ref().is_some_and(|b| b.0 == id) {
            g.message = Some((Tone::Info, "Disconnect queued.".into(), Instant::now()));
        }
    }
    if user && g.message.as_ref().is_some_and(|m| m.0 == Tone::Bad) {
        g.message = None;
    }
    g.queued += 1;
    drop(g);
    jobs.send(job).is_ok()
}

pub fn run() -> Result<()> {
    // Without a terminal (scripts, agents) end-of-input would read as a
    // closed window and disconnect everything.
    if unsafe { libc::isatty(0) == 0 || libc::isatty(1) == 0 } {
        return Err("the interactive view needs a terminal; scripts and agents use `tailweave show`, `up`, `down` (see --help)".into());
    }
    COLOR.store(std::env::var_os("NO_COLOR").is_none(), Ordering::Relaxed);
    crate::setup::first_run()?;
    let store_dir = profile_dir()?;
    let profiles = load_profiles(&store_dir)?;
    let mut launcher = Launcher::new();
    // Start (or adopt) the root service before the full-screen view.
    let starting = format!(
        "Starting the Tailweave service as root via {} (up to 30 s)…",
        crate::setup::launcher().unwrap_or_default()
    );
    // With connected accounts an outdated service is kept; the banner
    // (first poll) offers the restart.
    match crate::broker::call(Operation::Hello {}) {
        Ok(hello) => {
            let idle = hello["connected"].as_u64().unwrap_or(0) == 0;
            if idle && Launcher::mismatch(&hello).is_some() {
                println!("Restarting the Tailweave service (updated or new network)…");
                launcher.stop_running()?;
                println!("{starting}");
                launcher.spawn()?;
            }
        }
        Err(_) => {
            println!("{starting}");
            launcher.spawn()?;
        }
    }
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGHUP, on_hangup as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_hangup as *const () as libc::sighandler_t);
    }
    let state: State = Arc::new(Mutex::new(Shared {
        ..Default::default()
    }));
    lock(&state).accounts = profiles
        .iter()
        .map(|(id, label)| Account {
            id: id.clone(),
            label: label.clone(),
            ..Default::default()
        })
        .collect();
    let poll = {
        let (s, d) = (state.clone(), store_dir.clone());
        std::thread::spawn(move || poller(s, d))
    };
    let (jobs, receiver) = mpsc::channel::<Job>();
    let worker = {
        let w = Worker {
            state: state.clone(),
            launcher,
            store_dir: store_dir.clone(),
        };
        std::thread::spawn(move || w.run(receiver))
    };
    let terminal = Terminal::enter();
    let mut ui = Ui {
        selected: profiles.first().map(|p| p.0.clone()).unwrap_or_default(),
        index: 0,
        mode: Mode::Normal,
        tick: 0,
    };
    let mut last_frame = Vec::new();
    let mut last_size = (0, 0);
    let mut last_auto = Instant::now();
    let mut internal_error: Option<String> = None;
    loop {
        let now = Instant::now();
        if worker.is_finished() && lock(&state).quit_result.is_none() {
            internal_error = Some("internal error: the background worker stopped".into());
            break;
        }
        if poll.is_finished() && !lock(&state).stop {
            internal_error = Some("internal error: the status poller stopped".into());
            break;
        }
        // Hangup (window closed): clean up without asking.
        if HANGUP.load(Ordering::SeqCst) && !lock(&state).quitting {
            start_quit(&state, &jobs);
        }
        let mut pending_jobs: Vec<Job> = Vec::new();
        {
            let mut g = lock(&state);
            if g.quitting && g.quit_result.is_some() {
                g.stop = true;
                break;
            }
            // A removed account hands the selection to its neighbour.
            match g.accounts.iter().position(|a| a.id == ui.selected) {
                Some(i) => ui.index = i,
                None => {
                    let i = ui.index.min(g.accounts.len().saturating_sub(1));
                    ui.selected = g.accounts.get(i).map(|a| a.id.clone()).unwrap_or_default();
                }
            }
            // Login panel: finished, approval pending, or given up.
            if let Some(login) = g.login.clone() {
                let state_now = g
                    .accounts
                    .iter()
                    .find(|a| a.id == login.id)
                    .map(|a| state_name(a).to_string());
                let label = g
                    .accounts
                    .iter()
                    .find(|a| a.id == login.id)
                    .map_or_else(String::new, |a| a.label.clone());
                match state_now.as_deref() {
                    Some("Running") => g.login = None,
                    Some("NeedsMachineAuth") => {
                        g.login = None;
                        g.message = Some((
                            Tone::Warn,
                            format!("{label}: logged in; waiting for a tailnet admin to approve this device."),
                            now,
                        ));
                    }
                    None | Some("" | "Disconnected")
                        if login.since.elapsed() > Duration::from_secs(10) =>
                    {
                        g.login = None;
                    }
                    _ if login.since.elapsed() > LOGIN_WAIT => {
                        g.login = None;
                        g.message = Some((
                            Tone::Warn,
                            format!("{label}: login not finished; press Enter for a new link."),
                            now,
                        ));
                    }
                    _ => {}
                }
            }
            // First route/DNS setup of every account that became Running.
            if !g.quitting && !g.broker_down {
                let ids: Vec<String> = g
                    .accounts
                    .iter()
                    .filter(|a| state_name(a) == "Running")
                    .map(|a| a.id.clone())
                    .collect();
                g.setup_requested.retain(|id| ids.contains(id));
                for id in ids {
                    if !g.refreshed.contains_key(&id)
                        && !g.setup_requested.contains(&id)
                        && !g.pending.contains(&id)
                        && g.busy.as_ref().is_none_or(|b| b.0 != id)
                    {
                        g.setup_requested.insert(id.clone());
                        pending_jobs.push(Job::Refresh(id, true));
                    }
                }
                let idle = g.busy.is_none() && g.queued == 0;
                if idle && !g.refreshed.is_empty() && last_auto.elapsed() >= AUTO_REFRESH {
                    last_auto = now;
                    pending_jobs.push(Job::AutoRefresh);
                }
            }
        }
        for job in pending_jobs {
            enqueue_as(&state, &jobs, job, false);
        }
        // After a hangup nothing can be shown: just wait for the cleanup.
        if HANGUP.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(120));
            continue;
        }
        let (w, h) = size();
        let frame = render(&lock(&state), &ui, w, h, now);
        if frame != last_frame || (w, h) != last_size {
            let mut out = String::from("\x1b[H");
            for (i, line) in frame.iter().enumerate() {
                out += line;
                out += "\x1b[K";
                if i + 1 < frame.len() {
                    out += "\r\n";
                }
            }
            out += "\x1b[J";
            emit(&out);
            last_frame = frame;
            last_size = (w, h);
        }
        ui.tick += 1;
        let keys = read_keys(Duration::from_millis(120));
        for key in keys {
            match key {
                Key::Closed => {
                    HANGUP.store(true, Ordering::SeqCst);
                    break;
                }
                Key::Redraw => last_frame.clear(),
                _ if lock(&state).quitting => {}
                key => handle_key(key, &mut ui, &state, &jobs, &store_dir),
            }
        }
    }
    drop(terminal);
    lock(&state).stop = true;
    if let Some(e) = internal_error {
        // Best effort: the service still removes everything on shutdown.
        let _ = crate::broker::call(Operation::Shutdown {});
        emit(&format!("Tailweave stopped after an {e}. Run tailweave and quit once to be sure nothing is left.\n"));
        return Err(e);
    }
    let _ = worker.join();
    let result = lock(&state)
        .quit_result
        .take()
        .unwrap_or_else(|| Err("no result".into()));
    match result {
        Ok(text) => {
            emit(&format!("{text}\n"));
            Ok(())
        }
        Err(e) => {
            emit(&format!(
                "Cleanup incomplete: {e}. Run tailweave again and quit to retry.\n"
            ));
            if HANGUP.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err("cleanup incomplete".into())
            }
        }
    }
}

fn start_quit(state: &State, jobs: &mpsc::Sender<Job>) {
    CANCEL.store(true, Ordering::SeqCst);
    lock(state).quitting = true;
    if !enqueue(state, jobs, Job::Quit) {
        lock(state).quit_result = Some(Err("internal error: the background worker stopped".into()));
    }
}

/// The profile store answers `add` with the new opaque ID as a string.
fn new_account_id(reply: &serde_json::Value) -> Option<&str> {
    reply.as_str().filter(|id| crate::valid_id(id))
}

fn handle_key(key: Key, ui: &mut Ui, state: &State, jobs: &mpsc::Sender<Job>, store_dir: &Path) {
    let (ids, current, login_open, down) = {
        let g = lock(state);
        (
            g.accounts.iter().map(|a| a.id.clone()).collect::<Vec<_>>(),
            g.accounts.iter().find(|a| a.id == ui.selected).cloned(),
            g.login.clone(),
            g.broker_down,
        )
    };
    match ui.mode.clone() {
        Mode::Help => {
            ui.mode = Mode::Normal;
            return;
        }
        Mode::Input(purpose, mut text) => {
            match key {
                Key::Esc | Key::Interrupt | Key::Eof => {
                    ui.mode = Mode::Normal;
                    if let InputFor::Rename(_) = purpose {
                        say(state, Tone::Info, "Name unchanged.");
                    }
                }
                Key::Backspace => {
                    text.pop();
                    ui.mode = Mode::Input(purpose, text);
                }
                Key::ClearLine => ui.mode = Mode::Input(purpose, String::new()),
                Key::DeleteWord => {
                    let kept = text.trim_end().rsplit_once(' ').map_or("", |(a, _)| a);
                    ui.mode = Mode::Input(
                        purpose,
                        format!("{kept}{}", if kept.is_empty() { "" } else { " " }),
                    );
                }
                Key::Char(c) if text.len() + c.len_utf8() <= 128 => {
                    text.push(c);
                    ui.mode = Mode::Input(purpose, text);
                }
                Key::Enter => {
                    ui.mode = Mode::Normal;
                    let label = text.trim().to_string();
                    if label.is_empty() {
                        return;
                    }
                    let result = match &purpose {
                        InputFor::Add => change_profiles(store_dir, || Request::Add {
                            label: label.clone(),
                        }),
                        InputFor::Rename(id) => change_profiles(store_dir, || Request::Rename {
                            id: id.clone(),
                            label: label.clone(),
                        }),
                    };
                    match (result, purpose) {
                        (Ok(v), InputFor::Add) => {
                            // The store answers with the new opaque ID. Show
                            // and select it now, before the next poll.
                            if let Some(id) = new_account_id(&v) {
                                ui.selected = id.to_string();
                                let mut g = lock(state);
                                if !g.accounts.iter().any(|a| a.id == id) {
                                    g.accounts.push(Account {
                                        id: id.to_string(),
                                        label: label.clone(),
                                        ..Default::default()
                                    });
                                }
                            }
                            lock(state).poll_now = true;
                            say(
                                state,
                                Tone::Good,
                                format!("Added {label}. Press Enter to connect and log in."),
                            );
                        }
                        (Ok(_), InputFor::Rename(id)) => {
                            let mut g = lock(state);
                            if let Some(a) = g.accounts.iter_mut().find(|a| a.id == id) {
                                a.label = label.clone();
                            }
                            g.poll_now = true;
                            drop(g);
                            say(state, Tone::Good, format!("Renamed to {label}."))
                        }
                        (Err(e), _) => {
                            say(state, Tone::Bad, format!("Could not save the name: {e}"))
                        }
                    }
                }
                _ => ui.mode = Mode::Input(purpose, text),
            }
            return;
        }
        Mode::Confirm(_, action) => {
            ui.mode = Mode::Normal;
            // Ctrl-C twice is the usual reflex for "really quit".
            let again = action == Confirmed::Quit && matches!(key, Key::Interrupt | Key::Char('q'));
            if key != Key::Char('y') && key != Key::Char('Y') && !again {
                let text = match &action {
                    Confirmed::Quit => "Quit cancelled.".into(),
                    Confirmed::Remove(_) => {
                        format!(
                            "{} kept.",
                            current.as_ref().map_or("Account", |a| a.label.as_str())
                        )
                    }
                    _ => "Nothing changed.".to_string(),
                };
                say(state, Tone::Info, text);
                return;
            }
            match action {
                Confirmed::Remove(id) => {
                    enqueue(state, jobs, Job::Remove(id));
                }
                Confirmed::Logging(id, on) => {
                    enqueue(state, jobs, Job::Logging(id, on));
                }
                Confirmed::Restart => {
                    enqueue(state, jobs, Job::Restart);
                }
                Confirmed::Quit => start_quit(state, jobs),
            }
            return;
        }
        Mode::Normal => {}
    }
    let pos = ids.iter().position(|i| *i == ui.selected).unwrap_or(0);
    let state_name = current
        .as_ref()
        .map(|a| state_name(a).to_string())
        .unwrap_or_default();
    let running = !matches!(state_name.as_str(), "" | "Disconnected");
    let id = current.as_ref().map(|a| a.id.clone());
    let label = current
        .as_ref()
        .map(|a| a.label.clone())
        .unwrap_or_default();
    match key {
        Key::Up | Key::Char('k') if pos > 0 => ui.selected = ids[pos - 1].clone(),
        Key::Down | Key::Char('j') if pos + 1 < ids.len() => ui.selected = ids[pos + 1].clone(),
        Key::Up | Key::Down | Key::Char('k') | Key::Char('j') => {}
        Key::Char(c @ '1'..='9') => {
            if let Some(i) = ids.get(c as usize - '1' as usize) {
                ui.selected = i.clone();
            }
        }
        Key::Char('?') | Key::Char('h') => ui.mode = Mode::Help,
        Key::Char('a') => ui.mode = Mode::Input(InputFor::Add, String::new()),
        Key::Esc => {
            if login_open.is_some() {
                let mut g = lock(state);
                g.login = None;
                g.message = Some((
                    Tone::Info,
                    "Stopped waiting for the login.".into(),
                    Instant::now(),
                ));
            }
        }
        Key::Char('o') => {
            if let Some(login) = login_open {
                let opened = open_in_browser(&login.url);
                say(
                    state,
                    Tone::Info,
                    if opened {
                        "Opened the login link in your browser."
                    } else {
                        "No desktop browser available: open the link shown above."
                    },
                );
            }
        }
        Key::Char('n') => {
            if down {
                enqueue(state, jobs, Job::Restart);
            } else {
                ui.mode = Mode::Confirm(
                    "Restart the Tailweave service on the current network? Connected accounts reconnect.".into(),
                    Confirmed::Restart,
                )
            }
        }
        Key::Char('q') | Key::Interrupt | Key::Eof => {
            let connected: Vec<String> = {
                let g = lock(state);
                g.accounts
                    .iter()
                    .filter(|a| {
                        a.status
                            .as_ref()
                            .is_some_and(|s| s["state"] != "Disconnected")
                    })
                    .map(|a| a.label.clone())
                    .collect()
            };
            if connected.is_empty() {
                start_quit(state, jobs);
            } else {
                ui.mode = Mode::Confirm(
                    format!(
                        "Quit? This disconnects {} and removes every Tailweave rule.",
                        connected.join(", ")
                    ),
                    Confirmed::Quit,
                );
            }
        }
        _ => {
            let Some(id) = id else {
                return;
            };
            let unavailable = current.as_ref().is_some_and(|a| a.error.is_some());
            let account_key = matches!(key, Key::Enter | Key::Char('d' | 'r' | 's' | 'g'));
            if down && account_key {
                return say(
                    state,
                    Tone::Info,
                    "The Tailweave service is not running: press n to start it.",
                );
            }
            match key {
                Key::Enter
                    if state_name == "NeedsLogin"
                        && login_open.as_ref().is_some_and(|l| l.id == id) =>
                {
                    let opened = login_open.as_ref().is_some_and(|l| open_in_browser(&l.url));
                    say(
                        state,
                        Tone::Info,
                        if opened {
                            "Opened the login link in your browser again."
                        } else {
                            "No desktop browser available: open the link shown above."
                        },
                    );
                }
                Key::Enter | Key::Char('d') => {
                    let job = match (key, state_name.as_str()) {
                        (Key::Char('d'), _) => Job::Disconnect(id),
                        _ if unavailable => Job::Disconnect(id),
                        (_, "" | "Disconnected") => Job::Connect(id),
                        (_, "NeedsLogin") => Job::Login(id),
                        _ => Job::Disconnect(id),
                    };
                    enqueue(state, jobs, job);
                }
                Key::Char('r') => {
                    if state_name == "Running" {
                        enqueue(state, jobs, Job::Refresh(id, true));
                    } else {
                        say(state, Tone::Info, format!("{label} is not connected; press Enter to connect."));
                    }
                }
                Key::Char('s') => {
                    let on = current
                        .as_ref()
                        .and_then(|a| a.status.as_ref())
                        .is_some_and(|s| s["accept_routes"] == true);
                    enqueue(state, jobs, Job::Routes(id, !on));
                }
                Key::Char('g') => {
                    let on = current
                        .as_ref()
                        .and_then(|a| a.status.as_ref())
                        .is_some_and(|s| s["client_logging"] == true);
                    if running {
                        ui.mode = Mode::Confirm(
                            format!(
                                "Turn client logging {} for {label}? It reconnects the account.",
                                if on { "off" } else { "on" }
                            ),
                            Confirmed::Logging(id, !on),
                        );
                    } else {
                        enqueue(state, jobs, Job::Logging(id, !on));
                    }
                }
                Key::Char('e') => ui.mode = Mode::Input(InputFor::Rename(id), label),
                Key::Char('x') => {
                    ui.mode = Mode::Confirm(
                        format!(
                            "Remove {label} and its login from this computer? Its device stays in the tailnet admin console."
                        ),
                        Confirmed::Remove(id),
                    )
                }
                _ => {}
            }
        }
    }
}

/// Service log: `$XDG_RUNTIME_DIR/tailweave-broker.log`, else in the private
/// `$XDG_STATE_HOME/tailweave/` (`~/.local/state/tailweave/`), never a
/// shared directory such as /tmp. Relative or empty values are ignored, as
/// the XDG specification asks.
pub(crate) fn log_location(
    runtime: Option<String>,
    state: Option<String>,
    home: Option<String>,
) -> Option<PathBuf> {
    let absolute = |v: Option<String>| v.filter(|v| v.starts_with('/'));
    if let Some(runtime) = absolute(runtime) {
        return Some(PathBuf::from(runtime).join("tailweave-broker.log"));
    }
    let state = absolute(state)
        .map(PathBuf::from)
        .or_else(|| absolute(home).map(|h| PathBuf::from(h).join(".local/state")))?;
    Some(state.join("tailweave/tailweave-broker.log"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_log_never_falls_back_to_a_shared_directory() {
        let s = |v: &str| Some(v.to_string());
        let at = |r, st, h| log_location(r, st, h).map(|p| p.display().to_string());
        assert_eq!(
            at(s("/run/user/1000"), s("/x"), s("/home/a")).as_deref(),
            Some("/run/user/1000/tailweave-broker.log")
        );
        assert_eq!(
            at(None, None, s("/home/a")).as_deref(),
            Some("/home/a/.local/state/tailweave/tailweave-broker.log")
        );
        assert_eq!(
            at(s(""), s("/srv/state"), s("/home/a")).as_deref(),
            Some("/srv/state/tailweave/tailweave-broker.log")
        );
        assert_eq!(
            at(s("relative"), s("relative"), s("/home/a")).as_deref(),
            Some("/home/a/.local/state/tailweave/tailweave-broker.log")
        );
        assert_eq!(at(None, None, None), None);
    }
    #[test]
    fn uplink_prefers_lowest_metric_and_skips_tailnet_links() {
        let routes = serde_json::json!([
            {"dev":"wlan0","metric":600,"gateway":"192.168.0.1"},
            {"dev":"tailscale0","metric":1},
            {"dev":"twh3","metric":0},
            {"dev":"eth0","metric":100,"gateway":"192.168.0.1"}
        ]);
        assert_eq!(pick_uplink(&routes).as_deref(), Some("eth0"));
        assert_eq!(pick_uplink(&serde_json::json!([])), None);
        assert!(valid_interface("enx001122334455"));
        for bad in ["", "a;b", "$(x)", "a b", "twh0", "abcdefghijklmnop"] {
            assert!(!valid_interface(bad), "{bad}");
        }
    }
    #[test]
    fn bootstrap_takes_the_first_ipv4_resolver() {
        assert_eq!(
            pick_bootstrap("Link 3 (wlan0): 2a00::a 192.168.0.1 10.0.0.1"),
            Some("192.168.0.1".parse().unwrap())
        );
        assert_eq!(pick_bootstrap("Link 3 (wlan0): 2a00::a"), None);
        assert_eq!(pick_bootstrap("Link 3 (wlan0):"), None);
        // Without systemd-resolved: the resolver file, never the local stub.
        assert_eq!(
            pick_nameserver("# x\nnameserver 127.0.0.53\nnameserver ::1\nnameserver 10.0.2.3\n"),
            Some("10.0.2.3".parse().unwrap())
        );
        assert_eq!(pick_nameserver("nameserver 127.0.0.53\n"), None);
    }
    #[test]
    fn keys_parse_arrows_controls_and_text() {
        assert_eq!(
            parse_keys("\x1b[A\x1b[Bq\r\x7f\x03\x04\x15\x17\x0cé\x1b".as_bytes()),
            vec![
                Key::Up,
                Key::Down,
                Key::Char('q'),
                Key::Enter,
                Key::Backspace,
                Key::Interrupt,
                Key::Eof,
                Key::ClearLine,
                Key::DeleteWord,
                Key::Redraw,
                Key::Char('é'),
                Key::Esc
            ]
        );
        assert_eq!(parse_keys(b"\x1b[5~x"), vec![Key::Char('x')]);
    }
    #[test]
    fn lines_never_exceed_the_width_and_strip_controls() {
        let mut l = Line::new(10);
        l.add(BOLD, "abcdefghijklmnop");
        assert_eq!(l.width, 10);
        assert!(l.done().contains('…'));
        let mut l = Line::new(10);
        l.add("", "日本語テキスト");
        assert!(l.width <= 10);
        let mut l = Line::new(20);
        COLOR.store(false, Ordering::Relaxed);
        assert_eq!(l.add("", "a\x1b[2Jb\nc").done(), "a·[2Jb·c");
    }
    #[test]
    fn added_account_is_selected_from_the_store_reply() {
        let dir = std::env::temp_dir().join(format!("tw-tui-add-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let reply = change_profiles(&dir, || Request::Add {
            label: "Lab".into(),
        })
        .unwrap();
        let id = new_account_id(&reply).expect("new ID");
        assert!(load_profiles(&dir).unwrap().iter().any(|p| p.0 == id));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn messages_expire_except_errors() {
        let t = Instant::now();
        let later = t + Duration::from_secs(9);
        assert!(message_expired(Tone::Good, t, later));
        assert!(!message_expired(Tone::Warn, t, later));
        assert!(!message_expired(
            Tone::Bad,
            t,
            t + Duration::from_secs(3600)
        ));
    }

    fn sample() -> Shared {
        let running = serde_json::json!({
            "state":"Running","identity":{"email":"jane@example.com","tailnet":"T1234CNTRL","magic_dns":"example.ts.net"},
            "devices":291,"accept_routes":true,"client_logging":true,
            "subnet_routes":(0..125).map(|n| format!("10.{n}.0.0/16")).collect::<Vec<_>>(),
            "dns_guards":["example.com","corp.example.com"],"http_dns_resolvers":1
        });
        let second = serde_json::json!({
            "state":"Running","identity":{"email":"jane@example.com","tailnet":"infra.example.com"},
            "devices":2,"accept_routes":true,"client_logging":true,
            "subnet_routes":["10.200.0.0/16"],"dns_guards":["infra.example.com"],
            "used_by_another_account":{"dns_domains":["corp.example.com","x.example.com"],"subnet_routes":4}
        });
        let mut g = Shared {
            accounts: vec![
                Account {
                    id: "a".into(),
                    label: "Work".into(),
                    status: Some(running),
                    error: None,
                },
                Account {
                    id: "b".into(),
                    label: "Work infra".into(),
                    status: Some(second),
                    error: None,
                },
                Account {
                    id: "c".into(),
                    label: "Lab".into(),
                    status: None,
                    error: None,
                },
            ],
            uplink: Some("enp0s31f6".into()),
            message: Some((
                Tone::Good,
                "Work infra is connected: 2 devices, 1 subnet route.".into(),
                Instant::now(),
            )),
            ..Default::default()
        };
        g.refreshed.insert("a".into(), Instant::now());
        g.refreshed.insert("b".into(), Instant::now());
        g
    }
    fn show(name: &str, g: &Shared, ui: &Ui, w: usize, h: usize) {
        COLOR.store(false, Ordering::Relaxed);
        let lines = render(g, ui, w, h, Instant::now());
        assert_eq!(lines.len(), h, "{name}: height");
        for l in &lines {
            assert!(text_width(l) <= w, "{name}: too wide: {l}");
        }
        println!("=== {name} ({w}x{h})");
        for l in lines {
            let pad = w - text_width(&l);
            println!("|{l}{}|", " ".repeat(pad));
        }
    }
    fn ui(selected: &str, mode: Mode) -> Ui {
        Ui {
            selected: selected.into(),
            index: 0,
            mode,
            tick: 3,
        }
    }
    /// Sample screens (`sh dev.sh screens` prints them); every screen must
    /// fill the terminal exactly and never exceed its width.
    #[test]
    fn screens() {
        let mut g = sample();
        show(
            "two accounts, second selected",
            &g,
            &ui("b", Mode::Normal),
            100,
            24,
        );
        show("first selected", &g, &ui("a", Mode::Normal), 100, 24);
        show("narrow", &g, &ui("b", Mode::Normal), 60, 22);
        show(
            "unused account selected",
            &g,
            &ui("c", Mode::Normal),
            100,
            24,
        );
        g.login = Some(Login {
            id: "c".into(),
            url: "https://login.example.test/a/0123456789abcdef".into(),
            since: Instant::now(),
            opened: true,
        });
        show("login", &g, &ui("c", Mode::Normal), 100, 24);
        g.login = None;
        g.busy = Some(("c".into(), "Connecting Lab".into(), false));
        g.pending.insert("a".into());
        g.queued = 1;
        show("busy and queued", &g, &ui("c", Mode::Normal), 100, 24);
        g.busy = None;
        g.pending.clear();
        g.queued = 0;
        show(
            "quit confirm",
            &g,
            &ui(
                "c",
                Mode::Confirm(
                    "Quit? This disconnects Work, Work infra and removes every Tailweave rule."
                        .into(),
                    Confirmed::Quit,
                ),
            ),
            100,
            24,
        );
        show(
            "add",
            &g,
            &ui("c", Mode::Input(InputFor::Add, "Personal".into())),
            100,
            24,
        );
        show("help", &g, &ui("c", Mode::Help), 100, 30);
        let empty = Shared {
            uplink: Some("wlan0".into()),
            ..Default::default()
        };
        show("empty", &empty, &ui("", Mode::Normal), 80, 12);
        show("tiny", &g, &ui("a", Mode::Normal), 40, 8);
        let mut two = sample();
        two.accounts.truncate(2);
        two.message = None;
        show("two accounts, short", &two, &ui("b", Mode::Normal), 44, 10);
        let lines = render(&two, &ui("b", Mode::Normal), 44, 10, Instant::now());
        assert!(
            !lines.iter().any(|l| l.contains("more")),
            "two rows never scroll"
        );
        two.login = Some(Login {
            id: "a".into(),
            url: "https://login.example.test/a/0123456789abcdef".into(),
            since: Instant::now(),
            opened: false,
        });
        two.accounts[0].status.as_mut().unwrap()["state"] = "NeedsLogin".into();
        show(
            "login pending, other account selected",
            &two,
            &ui("b", Mode::Normal),
            90,
            24,
        );
        let lines = render(&two, &ui("b", Mode::Normal), 90, 24, Instant::now());
        assert!(
            lines.iter().any(|l| l.contains("── Work infra")),
            "selected details stay visible"
        );
        assert!(lines
            .iter()
            .any(|l| l.contains("Waiting for the login to Work")));
        let lines = render(&two, &ui("a", Mode::Normal), 90, 24, Instant::now());
        assert!(
            lines.iter().any(|l| l.contains("Enter open link")),
            "hint matches Enter"
        );
        let mut g = sample();
        g.accounts[1].status.as_mut().unwrap()["used_by_another_account"] =
            serde_json::json!({"dns_domains":["x.example.com"],"subnet_routes":0});
        g.failures.insert(
            "b".into(),
            (
                "Work infra: routes and DNS not applied: ambiguous managed DNS suffix".into(),
                Instant::now(),
            ),
        );
        g.message = Some((
            Tone::Bad,
            "Work infra: routes and DNS not applied: ambiguous managed DNS suffix".into(),
            Instant::now(),
        ));
        show("failure", &g, &ui("b", Mode::Normal), 72, 22);
        let mut g = sample();
        g.broker_down = true;
        g.message = None;
        show("service down", &g, &ui("a", Mode::Normal), 90, 20);
        let mut g = sample();
        g.quitting = true;
        g.busy = Some((
            String::new(),
            "Disconnecting everything and removing every Tailweave rule".into(),
            false,
        ));
        show("quitting", &g, &ui("a", Mode::Normal), 90, 20);
        let mut many = sample();
        for n in 0..20 {
            many.accounts.push(Account {
                id: format!("x{n}"),
                label: format!("Lab {n}"),
                status: None,
                error: None,
            });
        }
        show(
            "many accounts scroll",
            &many,
            &ui("x12", Mode::Normal),
            90,
            20,
        );
    }
}
