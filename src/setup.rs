//! First-run setup: checks this computer, shows the few root changes
//! Tailweave needs and makes them after one confirmation, through `sudo`.
//! Package installation is automatic on Debian/Ubuntu and Arch (and their
//! derivatives); elsewhere the wizard says what to install.
use crate::Result;
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The root service, root-owned so that a `sudo` rule can name it.
pub(crate) const BROKER: &str = "/usr/local/lib/tailweave/tailweave-broker";
const SUDOERS: &str = "/etc/sudoers.d/tailweave";
const SYSCTL: &str = "/etc/sysctl.d/60-tailweave.conf";
const STUB: &str = "/run/systemd/resolve/stub-resolv.conf";
const RESOLV_BACKUP: &str = "/etc/resolv.conf.tailweave-backup";
const SUDO_LAUNCHER: &str = "sudo -n";
const TAILSCALE_SCRIPT: &str = "curl -fsSL https://tailscale.com/install.sh | sh";

#[derive(Clone, Copy, PartialEq, Debug, Default)]
pub enum Family {
    Debian,
    Arch,
    #[default]
    Other,
}

/// Distribution family from `/etc/os-release` (`ID` and `ID_LIKE`).
pub fn family(os_release: &str) -> Family {
    let mut ids = Vec::new();
    for line in os_release.lines() {
        if let Some((key, value)) = line.split_once('=') {
            if key == "ID" || key == "ID_LIKE" {
                ids.extend(
                    value
                        .trim_matches(|c| c == '"' || c == '\'')
                        .split_whitespace()
                        .map(str::to_ascii_lowercase),
                );
            }
        }
    }
    if ids.iter().any(|i| i == "debian" || i == "ubuntu") {
        Family::Debian
    } else if ids.iter().any(|i| i == "arch" || i == "archlinux") {
        Family::Arch
    } else {
        Family::Other
    }
}
fn pretty_name(os_release: &str) -> String {
    os_release
        .lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .map(|v| v.trim_matches('"').to_string())
        .unwrap_or_else(|| "Linux".into())
}

/// Programs the root service runs, at the paths it uses, and the package
/// that provides each (Debian/Ubuntu, Arch).
const TOOLS: &[(&str, &str, &str)] = &[
    ("/usr/bin/ip", "iproute2", "iproute2"),
    ("/usr/sbin/nft", "nftables", "nftables"),
    // Plain `dnsmasq` on Debian also starts a system DNS server on port 53.
    ("/usr/sbin/dnsmasq", "dnsmasq-base", "dnsmasq"),
    ("/usr/sbin/iptables", "iptables", "iptables"),
    ("/usr/sbin/sysctl", "procps", "procps-ng"),
];

#[derive(Clone, Debug, PartialEq, Default)]
pub enum Resolver {
    /// `/etc/resolv.conf` is the systemd-resolved stub: tailnet names work
    /// in every app.
    #[default]
    Stub,
    /// A regular file: Tailweave works, names only through 127.0.0.153.
    Plain,
    /// A symlink elsewhere (resolvconf, another manager): refused by the
    /// service until switched.
    Other(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub enum Service {
    #[default]
    Current,
    Missing,
    Outdated,
    /// No `tailweave-broker` next to this program to install from.
    NoSource,
}

/// What the wizard needs to know about this computer.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub family: Family,
    pub distro: String,
    pub uid: u32,
    pub user: String,
    /// Package names of missing programs.
    pub missing: Vec<&'static str>,
    /// Installed Tailscale version; None when not installed.
    pub tailscale: Option<String>,
    pub curl: bool,
    pub sudo: bool,
    /// `/etc/sysctl.d/60-tailweave.conf` from an older Tailweave: it kept
    /// IPv4 forwarding on at every boot.
    pub old_sysctl: bool,
    pub resolver: Resolver,
    /// Network manager that can feed DNS servers to systemd-resolved.
    pub manager: Option<&'static str>,
    pub service: Service,
    /// Configured way to start the root service.
    pub launcher: Option<String>,
    /// The broker source next to this program.
    pub source: Option<PathBuf>,
}

fn exists(path: &str) -> bool {
    Path::new(path).exists()
}

/// Gather facts about this computer.
pub fn gather() -> Facts {
    let os = std::fs::read_to_string("/etc/os-release")
        .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
        .unwrap_or_default();
    let fam = family(&os);
    let uid = unsafe { libc::getuid() };
    let missing = TOOLS
        .iter()
        .filter(|(path, ..)| !exists(path))
        .map(|(_, debian, arch)| if fam == Family::Arch { *arch } else { *debian })
        .collect();
    let tailscale = (exists("/usr/bin/tailscale") && exists("/usr/sbin/tailscaled")).then(|| {
        Command::new("/usr/bin/tailscale")
            .arg("version")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()
                    .map(|l| l.trim().to_string())
            })
            .unwrap_or_default()
    });
    let resolver = match std::fs::symlink_metadata("/etc/resolv.conf") {
        Ok(m) if m.file_type().is_symlink() => match std::fs::canonicalize("/etc/resolv.conf") {
            Ok(p) if p == Path::new(STUB) => Resolver::Stub,
            Ok(p) => Resolver::Other(p.display().to_string()),
            Err(_) => Resolver::Other(
                std::fs::read_link("/etc/resolv.conf")
                    .map(|p| format!("{} (missing)", p.display()))
                    .unwrap_or_default(),
            ),
        },
        _ => Resolver::Plain,
    };
    let manager = if exists("/run/NetworkManager") {
        Some("NetworkManager")
    } else if exists("/run/systemd/netif/links") {
        Some("systemd-networkd")
    } else {
        None
    };
    let source = std::env::current_exe()
        .ok()
        .and_then(|e| std::fs::canonicalize(e).ok())
        .and_then(|e| Some(e.parent()?.join("tailweave-broker")))
        .filter(|p| p.is_file());
    let service = match (&source, Path::new(BROKER).is_file()) {
        (None, false) => Service::NoSource,
        (Some(_), false) => Service::Missing,
        (None, true) => Service::Current,
        (Some(s), true) => {
            let same = std::fs::canonicalize(s).ok() == std::fs::canonicalize(BROKER).ok()
                || std::fs::read(s).ok() == std::fs::read(BROKER).ok();
            if same {
                Service::Current
            } else {
                Service::Outdated
            }
        }
    };
    let user = unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() {
            String::new()
        } else {
            std::ffi::CStr::from_ptr((*pw).pw_name)
                .to_string_lossy()
                .into_owned()
        }
    };
    Facts {
        family: fam,
        distro: pretty_name(&os),
        uid,
        user,
        missing,
        tailscale,
        curl: exists("/usr/bin/curl"),
        sudo: exists("/usr/bin/sudo"),
        old_sysctl: Path::new(SYSCTL).exists(),
        resolver,
        manager,
        service,
        launcher: launcher(),
        source,
    }
}

fn config_file() -> Option<PathBuf> {
    let home = std::env::var("HOME").ok()?;
    let base = std::env::var("XDG_CONFIG_HOME").unwrap_or_else(|_| format!("{home}/.config"));
    Some(PathBuf::from(format!("{base}/tailweave/config.json")))
}
/// How the root service is started: `sudo -n`, once setup has installed
/// the sudo rule (recorded in the config file; the rule itself is not
/// readable without root).
pub fn launcher() -> Option<String> {
    let text = std::fs::read_to_string(config_file()?).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    (v["sudo_rule"] == true).then(|| SUDO_LAUNCHER.to_string())
}
fn record_sudo_rule() -> Result<()> {
    let file = config_file().ok_or("HOME unset")?;
    let dir = file.parent().ok_or("bad config path")?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let text = serde_json::to_string_pretty(&json!({"sudo_rule": true})).unwrap_or_default();
    std::fs::write(&file, text + "\n").map_err(|e| format!("{}: {e}", file.display()))
}

#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    Packages(Vec<&'static str>),
    /// Official install script (Debian/Ubuntu); Arch uses its package.
    Tailscale,
    /// Remove an older Tailweave's boot-time forwarding file; the service
    /// turns forwarding on itself, only while it runs.
    OldSysctl,
    /// Switch name resolution to the systemd-resolved stub.
    Dns,
    Service,
    /// `sudo` rule for exactly the root service and this user.
    Sudoers,
}

/// Choices the wizard asks about; defaults are the recommended answers.
#[derive(Clone, Copy, Debug)]
pub struct Choices {
    pub dns: bool,
}
impl Default for Choices {
    fn default() -> Self {
        Choices { dns: true }
    }
}

fn tailscale_ok(f: &Facts) -> bool {
    f.tailscale
        .as_deref()
        .is_some_and(crate::broker::supported_external_version)
}
/// The resolver can be switched safely: a network manager will hand its
/// DNS servers to systemd-resolved.
fn dns_switchable(f: &Facts) -> bool {
    f.resolver != Resolver::Stub && f.manager.is_some() && f.family != Family::Other
}

/// Steps that bring this computer to a working setup, and problems the
/// wizard cannot fix.
pub fn plan(f: &Facts, choices: Choices) -> (Vec<Step>, Vec<String>) {
    let mut steps = Vec::new();
    let mut blockers = Vec::new();
    let mut packages: Vec<&'static str> = f.missing.clone();
    let need_tailscale = !tailscale_ok(f);
    match f.family {
        Family::Arch if need_tailscale => packages.push("tailscale"),
        Family::Debian if need_tailscale && !f.curl => packages.push("curl"),
        _ => {}
    }
    if !packages.is_empty() {
        if f.family == Family::Other {
            blockers.push(format!(
                "install these programs with your package manager: {}",
                packages.join(", ")
            ));
        } else {
            steps.push(Step::Packages(packages));
        }
    }
    if need_tailscale {
        match f.family {
            Family::Debian => steps.push(Step::Tailscale),
            Family::Arch => {}
            Family::Other => blockers.push(
                "install Tailscale 1.104.6 or newer from https://tailscale.com/download/linux"
                    .into(),
            ),
        }
    }
    if f.old_sysctl {
        steps.push(Step::OldSysctl);
    }
    let dns = dns_switchable(f) && choices.dns;
    if dns {
        steps.push(Step::Dns);
    } else if let Resolver::Other(target) = &f.resolver {
        blockers.push(format!(
            "/etc/resolv.conf points to {target}; Tailweave needs systemd-resolved's stub \
             ({STUB}) or a regular file"
        ));
    }
    match f.service {
        Service::Missing | Service::Outdated => steps.push(Step::Service),
        Service::NoSource => blockers
            .push("tailweave-broker was not found next to tailweave; reinstall Tailweave".into()),
        Service::Current => {}
    }
    if f.launcher.is_none() {
        steps.push(Step::Sudoers);
    }
    let needs_root = steps.iter().any(|s| !matches!(s, Step::Tailscale));
    if needs_root && !f.sudo {
        let install = match f.family {
            Family::Debian => {
                " (as root: apt-get install sudo, then add yourself to the sudo group)"
            }
            Family::Arch => " (as root: pacman -S sudo, then allow your user in /etc/sudoers)",
            Family::Other => "",
        };
        blockers.push(format!("setup needs sudo, which is not installed{install}"));
    }

    if f.uid == 0 {
        blockers.push("run tailweave as your normal user, not as root".into());
    }
    (steps, blockers)
}

fn package_command(family: Family, packages: &[&str]) -> Vec<Vec<String>> {
    let owned = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    match family {
        Family::Debian => vec![
            owned(&["sudo", "apt-get", "update"]),
            [
                owned(&["sudo", "apt-get", "install", "-y"]),
                owned(packages),
            ]
            .concat(),
        ],
        _ => vec![[
            owned(&["sudo", "pacman", "-S", "--needed", "--noconfirm"]),
            owned(packages),
        ]
        .concat()],
    }
}

/// The sudo rule: only the root service, only for this user. Arguments
/// are not matched (sudo-rs has no argument wildcards); the service itself
/// refuses an `--owner-uid` other than `SUDO_UID`.
pub fn sudoers_rule(user: &str, uid: u32) -> String {
    let plain = !user.is_empty()
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.');
    let who = if plain {
        user.to_string()
    } else {
        format!("#{uid}")
    };
    format!(
        "# Written by `tailweave setup` (removed by `tailweave uninstall`): lets\n\
         # {who} start the Tailweave service, and nothing else, as root.\n\
         {who} ALL=(root) NOPASSWD: {BROKER}\n"
    )
}

impl Step {
    pub fn describe(&self, f: &Facts) -> String {
        match self {
            Step::Packages(p) => format!("Install {}", p.join(" ")),
            Step::Tailscale if f.tailscale.is_some() => {
                "Update Tailscale (official install script; 1.104.6 or newer needed)".into()
            }
            Step::Tailscale => {
                "Install Tailscale with its official script (the system Tailscale may stay logged out)".into()
            }
            Step::OldSysctl => format!(
                "Remove {SYSCTL} from an older Tailweave (it kept IPv4 forwarding on at every \
                 boot; the service now turns it on only while it runs)"
            ),
            Step::Dns => format!(
                "Use systemd-resolved for name lookups, so every app resolves tailnet names \
                 (your DNS servers still come from {}; undone if it does not work)",
                f.manager.unwrap_or("your network manager")
            ),
            Step::Service if f.service == Service::Outdated => {
                format!("Update the Tailweave service in {BROKER}")
            }
            Step::Service => format!("Install the Tailweave service to {BROKER} (owned by root)"),
            Step::Sudoers => format!(
                "Let {} start that service without a password ({SUDOERS}; nothing else)",
                if f.user.is_empty() { "you" } else { &f.user }
            ),
        }
    }
    /// Commands shown to the user (and run, apart from file contents).
    pub fn commands(&self, f: &Facts) -> Vec<String> {
        match self {
            Step::Packages(p) => package_command(f.family, p)
                .iter()
                .map(|c| c.join(" "))
                .collect(),
            Step::Tailscale => vec![TAILSCALE_SCRIPT.into()],
            Step::OldSysctl => vec![format!("sudo rm -f {SYSCTL}")],
            Step::Dns => {
                let mut c = Vec::new();
                if f.family == Family::Debian {
                    c.push("sudo apt-get install -y systemd-resolved".into());
                }
                c.push("sudo systemctl enable --now systemd-resolved".into());
                c.push(format!("sudo ln -sfn {STUB} /etc/resolv.conf"));
                if let Some(m) = f.manager {
                    c.push(format!("sudo systemctl restart {m}"));
                }
                c
            }
            Step::Service => vec![format!(
                "sudo install -D -o root -g root -m 0755 {} {BROKER}",
                f.source
                    .as_ref()
                    .map_or("tailweave-broker".into(), |s| s.display().to_string())
            )],
            Step::Sudoers => vec![format!(
                "sudo install -m 0440 RULE {SUDOERS}  # checked with visudo"
            )],
        }
    }
}

/// Machine-readable check for agents (`tailweave setup --check`).
pub fn check() -> Value {
    let f = gather();
    let (steps, blockers) = plan(&f, Choices::default());
    json!({
        "ready": ready(&f),
        "distro": f.distro,
        "family": format!("{:?}", f.family).to_lowercase(),
        "tailscale": f.tailscale,
        "missing": f.missing,
        "system_dns": f.resolver == Resolver::Stub,
        "service": format!("{:?}", f.service).to_lowercase(),
        "root_launcher": f.launcher,
        "sudo_rule": sudoers_rule(&f.user, f.uid),
        "steps": steps.iter().map(|s| json!({"step": s.describe(&f), "commands": s.commands(&f)})).collect::<Vec<_>>(),
        "blockers": blockers,
    })
}

/// Everything the service needs to start is in place.
pub fn ready(f: &Facts) -> bool {
    f.missing.is_empty()
        && tailscale_ok(f)
        && !matches!(f.resolver, Resolver::Other(_))
        && f.service == Service::Current
        && f.launcher.is_some()
}

/// Called before the root service is started: a short reason when the
/// computer is not set up.
pub fn require_ready() -> Result<String> {
    let f = gather();
    if ready(&f) {
        return Ok(f.launcher.unwrap_or_default());
    }
    let mut why = Vec::new();
    if !f.missing.is_empty() {
        why.push(format!("missing {}", f.missing.join(", ")));
    }
    if !tailscale_ok(&f) {
        why.push(match &f.tailscale {
            Some(v) => format!("Tailscale {v} is too old"),
            None => "Tailscale is not installed".into(),
        });
    }
    if let Resolver::Other(t) = &f.resolver {
        why.push(format!("/etc/resolv.conf points to {t}"));
    }
    match f.service {
        Service::Missing | Service::NoSource => {
            why.push("the Tailweave service is not installed".into())
        }
        Service::Outdated => why.push("the Tailweave service needs updating".into()),
        Service::Current => {}
    }
    if f.launcher.is_none() {
        why.push("no way to start the service as root yet".into());
    }
    Err(format!(
        "Tailweave is not set up on this computer ({}): run `tailweave setup` in a terminal",
        why.join("; ")
    ))
}

// ── Interactive wizard ─────────────────────────────────────────────────

fn color(code: &str, text: &str) -> String {
    if std::env::var_os("NO_COLOR").is_some() {
        text.to_string()
    } else {
        format!("\x1b[{code}m{text}\x1b[0m")
    }
}
fn ask(question: &str, default_yes: bool) -> bool {
    print!(
        "{question} {} ",
        if default_yes { "[Y/n]" } else { "[y/N]" }
    );
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).unwrap_or(0) == 0 {
        println!();
        return false;
    }
    match line.trim().to_ascii_lowercase().as_str() {
        "" => default_yes,
        a => a.starts_with('y'),
    }
}
fn mark(ok: bool, text: &str) {
    if ok {
        println!("  {} {text}", color("32", "✓"));
    } else {
        println!("  {} {text}", color("31", "✗"));
    }
}
fn note(text: &str) {
    println!("  {} {text}", color("33", "!"));
}

fn report(f: &Facts) {
    match &f.tailscale {
        Some(v) if tailscale_ok(f) => mark(true, &format!("Tailscale {v}")),
        Some(v) => mark(
            false,
            &format!("Tailscale {v} is too old (1.104.6 or newer)"),
        ),
        None => mark(false, "Tailscale is not installed"),
    }
    if f.missing.is_empty() {
        mark(true, "Network tools (ip, nft, iptables, dnsmasq)");
    } else {
        mark(false, &format!("Missing: {}", f.missing.join(", ")));
    }
    if f.old_sysctl {
        note(&format!(
            "An older Tailweave keeps IPv4 forwarding on at every boot ({SYSCTL})"
        ));
    }
    match &f.resolver {
        Resolver::Stub => mark(
            true,
            "Name lookups use systemd-resolved: tailnet names work in every app",
        ),
        Resolver::Plain => {
            note("Name lookups do not use systemd-resolved: apps will not resolve tailnet names")
        }
        Resolver::Other(t) => mark(false, &format!("/etc/resolv.conf points to {t}")),
    }
    match f.service {
        Service::Current => mark(true, "Tailweave service installed"),
        Service::Outdated => mark(false, "Tailweave service is older than this program"),
        _ => mark(false, "Tailweave service not installed"),
    }
    match &f.launcher {
        Some(l) => mark(true, &format!("Starts the service with: {l}")),
        None => mark(false, "No way to start the service as root yet"),
    }
}

fn run(program: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(program)
        .args(args)
        .status()
        .map_err(|e| format!("{program}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("`{program} {}` failed", args.join(" ")))
    }
}
fn sudo(args: &[&str]) -> Result<()> {
    run("sudo", args)
}
fn quiet_sudo(args: &[&str]) -> bool {
    Command::new("sudo")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Private temporary directory, removed on drop.
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Result<Self> {
        let base = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".into());
        let mut template = format!("{base}/tailweave-setup-XXXXXX\0").into_bytes();
        let p = unsafe { libc::mkdtemp(template.as_mut_ptr() as *mut libc::c_char) };
        if p.is_null() {
            return Err("cannot create a temporary directory".into());
        }
        template.pop();
        Ok(Scratch(PathBuf::from(
            String::from_utf8(template).map_err(|e| e.to_string())?,
        )))
    }
    fn file(&self, name: &str, content: &str) -> Result<String> {
        let path = self.0.join(name);
        std::fs::write(&path, content).map_err(|e| e.to_string())?;
        Ok(path.display().to_string())
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn perform(step: &Step, f: &Facts) -> Result<()> {
    match step {
        Step::Packages(p) => {
            for command in package_command(f.family, p) {
                let args: Vec<&str> = command.iter().skip(1).map(String::as_str).collect();
                sudo(&args).map_err(|e| {
                    if f.family == Family::Arch {
                        format!("{e}; if pacman could not find a package, update first: sudo pacman -Syu")
                    } else {
                        e
                    }
                })?;
            }
            Ok(())
        }
        Step::Tailscale => run("sh", &["-c", TAILSCALE_SCRIPT]),
        Step::OldSysctl => sudo(&["rm", "-f", SYSCTL]),
        Step::Dns => switch_dns(f),
        Step::Service => {
            let source = f.source.as_ref().ok_or("tailweave-broker not found")?;
            let source = source.display().to_string();
            sudo(&[
                "install", "-D", "-o", "root", "-g", "root", "-m", "0755", &source, BROKER,
            ])
        }
        Step::Sudoers => {
            let tmp = Scratch::new()?;
            let file = tmp.file("rule", &sudoers_rule(&f.user, f.uid))?;
            sudo(&["visudo", "-c", "-q", "-f", &file])?;
            sudo(&[
                "install", "-o", "root", "-g", "root", "-m", "0440", &file, SUDOERS,
            ])?;
            let uid = f.uid.to_string();
            // The rule must actually apply (sudoers.d included, no
            // conflicting rule later in the file).
            let probe = [
                "-n",
                "-l",
                BROKER,
                "--owner-uid",
                &uid,
                "--uplink",
                "x",
                "--bootstrap",
                "192.0.2.1",
            ];
            if !quiet_sudo(&probe) {
                let _ = sudo(&["rm", "-f", SUDOERS]);
                return Err(format!(
                    "sudo did not accept the new rule (is `@includedir /etc/sudoers.d` in /etc/sudoers?); removed {SUDOERS}"
                ));
            }
            record_sudo_rule()
        }
    }
}

/// Switch to the systemd-resolved stub; undone when no DNS server shows up.
fn switch_dns(f: &Facts) -> Result<()> {
    let was_active = Command::new("systemctl")
        .args(["is-active", "--quiet", "systemd-resolved"])
        .status()
        .is_ok_and(|s| s.success());
    if f.family == Family::Debian && !exists("/usr/lib/systemd/systemd-resolved") {
        sudo(&["apt-get", "install", "-y", "systemd-resolved"])?;
    }
    if !exists(RESOLV_BACKUP) {
        sudo(&["cp", "-P", "/etc/resolv.conf", RESOLV_BACKUP])?;
    }
    sudo(&["systemctl", "enable", "--now", "systemd-resolved"])?;
    sudo(&["ln", "-sfn", STUB, "/etc/resolv.conf"])?;
    if let Some(m) = f.manager {
        sudo(&["systemctl", "restart", m])?;
    }
    for _ in 0..20 {
        let out = Command::new("resolvectl")
            .args(["--no-pager", "dns"])
            .output();
        let has_server = out.is_ok_and(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .any(|l| l.split_once(':').is_some_and(|(_, v)| !v.trim().is_empty()))
        });
        if has_server {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    println!("  No DNS server reached systemd-resolved: undoing the switch.");
    let _ = sudo(&["mv", "-f", RESOLV_BACKUP, "/etc/resolv.conf"]);
    if !was_active {
        let _ = sudo(&["systemctl", "disable", "--now", "systemd-resolved"]);
    }
    if let Some(m) = f.manager {
        let _ = sudo(&["systemctl", "restart", m]);
    }
    Err("systemd-resolved got no DNS servers; name lookups were left as they were".into())
}

/// The interactive wizard. `yes`: accept the recommended answers without
/// asking (scripted installs). Returns whether the computer is ready.
pub fn wizard(yes: bool) -> Result<bool> {
    let interactive = !yes;
    if interactive && unsafe { libc::isatty(0) == 0 } {
        return Err("setup needs a terminal (or --yes)".into());
    }
    let f = gather();
    println!(
        "\n{}  {}\n",
        color("1", "Tailweave setup"),
        color("2", &f.distro)
    );
    report(&f);
    if ready(&f) && f.resolver == Resolver::Stub && !f.old_sysctl {
        println!("\nEverything is set up.");
        return Ok(true);
    }
    let mut choices = Choices::default();
    if dns_switchable(&f) {
        println!(
            "\nApps resolve tailnet names (like server.example.ts.net) only through systemd-resolved, which this\n\
             computer does not use yet. Switching keeps your DNS servers (from {}) and is undone if it fails.",
            f.manager.unwrap_or("your network manager")
        );
        choices.dns = !interactive || ask("Switch name lookups to systemd-resolved?", true);
    }
    let (steps, blockers) = plan(&f, choices);
    if !blockers.is_empty() {
        println!("\n{}", color("31", "Setup cannot continue:"));
        for b in &blockers {
            println!("  • {b}");
        }
        return Ok(false);
    }
    if f.resolver == Resolver::Plain && !steps.contains(&Step::Dns) {
        println!(
            "\nTailnet names will only resolve through 127.0.0.153 (e.g. `dig @127.0.0.153 NAME`)."
        );
    }
    if steps.is_empty() {
        return Ok(ready(&gather()));
    }
    println!("\nTailweave will:");
    for (n, s) in steps.iter().enumerate() {
        println!("  {}. {}", n + 1, s.describe(&f));
        for c in s.commands(&f) {
            println!("     {}", color("2", &c));
        }
    }
    if interactive && !ask("Continue?", true) {
        println!("Nothing was changed.");
        return Ok(false);
    }
    // One password prompt up front; the steps reuse it.
    println!("\nsudo asks for your password to make these changes.");
    if sudo(&["-v"]).is_err() {
        println!("Nothing was changed.");
        return Ok(false);
    }
    for s in &steps {
        println!("\n{} {}", color("36", "→"), s.describe(&f));
        if let Err(e) = perform(s, &f) {
            println!("  {} {e}", color("31", "✗"));
            if *s == Step::Dns {
                continue;
            }
            println!("\nSetup stopped. Fix the problem and run `tailweave setup` again.");
            return Ok(false);
        }
        println!("  {} done", color("32", "✓"));
    }
    let after = gather();
    println!();
    report(&after);
    let ok = ready(&after);
    if ok {
        println!("\n{}", color("32", "Tailweave is ready."));
    }
    Ok(ok)
}

/// First start: run the wizard when something is missing.
pub fn first_run() -> Result<()> {
    if ready(&gather()) {
        return Ok(());
    }
    if wizard(false)? {
        println!();
        if !ask("Open Tailweave now?", true) {
            std::process::exit(0);
        }
        return Ok(());
    }
    Err("setup is not finished; run `tailweave setup` again".into())
}

/// Remove everything setup and use added; logins only when asked.
pub fn uninstall(yes: bool) -> Result<()> {
    if !yes && unsafe { libc::isatty(0) == 0 } {
        return Err("uninstall needs a terminal (or --yes)".into());
    }
    let profiles = crate::tui::profile_dir().ok();
    let accounts = profiles
        .as_deref()
        .and_then(|d| crate::tui::load_profiles(d).ok())
        .map_or(0, |p| p.len());
    println!("This removes the Tailweave service, its sudo rule and its settings.");
    if !yes && !ask("Uninstall Tailweave?", false) {
        println!("Nothing was changed.");
        return Ok(());
    }
    let logins = accounts > 0
        && !yes
        && ask(
            &format!(
                "Also delete the logins and list of your {accounts} account(s)? Their devices stay in the tailnets' admin consoles."
            ),
            false,
        );
    if crate::tui::Launcher::alive() {
        println!("Disconnecting every account…");
        crate::cli::quit()?;
    }
    sudo(&["rm", "-f", SUDOERS, SYSCTL])?;
    sudo(&["rm", "-rf", "/usr/local/lib/tailweave", "/run/tailweave"])?;
    if logins {
        sudo(&["rm", "-rf", "/var/lib/tailweave"])?;
        if let Some(p) = profiles.as_ref().and_then(|p| p.parent()) {
            let _ = std::fs::remove_dir_all(p);
        }
    }
    if let Some(c) = config_file() {
        let _ = std::fs::remove_file(c);
    }
    println!(
        "{}",
        color("32", "Tailweave's service and settings are removed.")
    );
    if std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").is_ok_and(|v| v.trim() == "1") {
        println!("IPv4 forwarding stays on until the next restart.");
    }
    if !logins && accounts > 0 {
        println!("Your account logins are kept in /var/lib/tailweave (delete it to remove them).");
    }
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    if exe.contains("/.cargo/bin/") {
        println!("Remove the program itself with: cargo uninstall tailweave");
    } else if !exe.starts_with("/usr/local/lib/tailweave/") {
        println!("Remove the program itself: {exe} and tailweave-broker next to it.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(family: Family) -> Facts {
        Facts {
            family,
            distro: "Test".into(),
            uid: 1000,
            user: "jane".into(),
            tailscale: Some("1.104.7".into()),
            curl: true,
            sudo: true,
            resolver: Resolver::Stub,
            launcher: Some(SUDO_LAUNCHER.into()),
            source: Some(PathBuf::from("/home/jane/.cargo/bin/tailweave-broker")),
            ..Default::default()
        }
    }

    #[test]
    fn distro_families() {
        assert_eq!(family("ID=ubuntu\nID_LIKE=debian\n"), Family::Debian);
        assert_eq!(family("ID=debian\n"), Family::Debian);
        assert_eq!(
            family("ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n"),
            Family::Debian
        );
        assert_eq!(family("NAME=\"Arch Linux\"\nID=arch\n"), Family::Arch);
        // Omarchy and other Arch derivatives
        assert_eq!(family("ID=cachyos\nID_LIKE=arch\n"), Family::Arch);
        assert_eq!(family("ID=fedora\n"), Family::Other);
        assert_eq!(family(""), Family::Other);
    }

    #[test]
    fn ready_computer_needs_nothing() {
        let f = facts(Family::Debian);
        assert!(ready(&f));
        assert_eq!(plan(&f, Choices::default()), (vec![], vec![]));
    }
    #[test]
    fn forwarding_is_not_a_setup_step_and_old_boot_file_is_removed() {
        // The service turns forwarding on while it runs; an older install's
        // boot-time file is removed without blocking the start.
        let mut f = facts(Family::Debian);
        f.old_sysctl = true;
        assert!(ready(&f));
        let (steps, blockers) = plan(&f, Choices::default());
        assert!(blockers.is_empty());
        assert_eq!(steps, vec![Step::OldSysctl]);
        assert_eq!(
            steps[0].commands(&f),
            vec!["sudo rm -f /etc/sysctl.d/60-tailweave.conf"]
        );
    }

    #[test]
    fn fresh_ubuntu_plan() {
        let mut f = facts(Family::Debian);
        f.missing = vec!["nftables", "dnsmasq-base"];
        f.tailscale = None;
        f.curl = false;
        f.old_sysctl = true;
        f.resolver = Resolver::Plain;
        f.manager = Some("NetworkManager");
        f.service = Service::Missing;
        f.launcher = None;
        let (steps, blockers) = plan(&f, Choices::default());
        assert!(blockers.is_empty(), "{blockers:?}");
        assert_eq!(
            steps,
            vec![
                Step::Packages(vec!["nftables", "dnsmasq-base", "curl"]),
                Step::Tailscale,
                Step::OldSysctl,
                Step::Dns,
                Step::Service,
                Step::Sudoers
            ]
        );
        let cmds = steps[0].commands(&f);
        assert_eq!(
            cmds[1],
            "sudo apt-get install -y nftables dnsmasq-base curl"
        );
        // Declining DNS keeps a working setup with a plain resolver.
        let (steps, _) = plan(&f, Choices { dns: false });
        assert!(!steps.contains(&Step::Dns));
    }

    #[test]
    fn arch_installs_tailscale_as_a_package() {
        let mut f = facts(Family::Arch);
        f.missing = vec!["dnsmasq"];
        f.tailscale = Some("1.100.0".into());
        let (steps, blockers) = plan(&f, Choices::default());
        assert!(blockers.is_empty());
        assert_eq!(steps, vec![Step::Packages(vec!["dnsmasq", "tailscale"])]);
        assert_eq!(
            steps[0].commands(&f),
            vec!["sudo pacman -S --needed --noconfirm dnsmasq tailscale"]
        );
    }

    #[test]
    fn unsupported_or_unsafe_situations_block() {
        let mut f = facts(Family::Other);
        f.missing = vec!["nftables"];
        f.tailscale = None;
        let (steps, blockers) = plan(&f, Choices::default());
        assert!(steps.is_empty());
        assert_eq!(blockers.len(), 2, "{blockers:?}");
        let mut f = facts(Family::Debian);
        f.resolver = Resolver::Other("/run/resolvconf/resolv.conf".into());
        assert!(!ready(&f));
        let (_, blockers) = plan(&f, Choices::default());
        assert!(
            blockers[0].contains("resolvconf"),
            "no manager: not switched"
        );
        let mut f = facts(Family::Debian);
        f.launcher = None;
        f.sudo = false;
        let (_, blockers) = plan(&f, Choices::default());
        assert_eq!(blockers.len(), 1, "one sudo message: {blockers:?}");
        assert!(blockers[0].contains("apt-get install sudo"));
        let mut f = facts(Family::Debian);
        f.uid = 0;
        assert!(plan(&f, Choices::default()).1[0].contains("not as root"));
    }

    #[test]
    fn sudo_rule_names_only_the_service_and_this_user() {
        let rule = sudoers_rule("jane", 1000);
        assert!(rule
            .ends_with("\njane ALL=(root) NOPASSWD: /usr/local/lib/tailweave/tailweave-broker\n"));
        assert!(sudoers_rule("we ird", 1001).contains("#1001 ALL=(root) NOPASSWD: "));
        assert!(sudoers_rule("", 1001).contains("\n#1001 ALL="));
    }
}
