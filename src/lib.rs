//! Tailweave: several tailnets at once on one Linux host. This crate holds
//! the same-user profile list, the root broker, the HTTP DNS bridge and the TUI.
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
pub type Result<T> = std::result::Result<T, String>;
const LIMIT: u64 = 1024 * 1024;
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
/// One account entry: an opaque ID and the owner's label. Identity (email,
/// tailnet) is observed from the official daemon at runtime, never stored.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Instance {
    pub id: String,
    pub label: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    pub instances: Vec<Instance>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            version: 2,
            instances: vec![],
        }
    }
}
/// Profile files written before version 2 carried fields for removed demo
/// and preview modes; only unused (false/null) values are accepted.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyConfig {
    version: u32,
    demo: bool,
    #[serde(default)]
    live_activation_supported: bool,
    instances: Vec<LegacyInstance>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyInstance {
    id: String,
    label: String,
    identity: Option<serde_json::Value>,
    demo_connected: bool,
}
fn parse_config(data: &[u8]) -> Result<Config> {
    #[derive(Deserialize)]
    struct Version {
        version: u32,
    }
    let version = serde_json::from_slice::<serde_json::Value>(data)
        .ok()
        .and_then(|v| serde_json::from_value::<Version>(v).ok())
        .map(|v| v.version);
    match version {
        Some(2) => return serde_json::from_slice::<Config>(data).map_err(err),
        Some(1) => {}
        _ => return Err("unsupported configuration version".into()),
    }
    let legacy: LegacyConfig = serde_json::from_slice(data).map_err(err)?;
    if legacy.version != 1
        || legacy.demo
        || legacy.live_activation_supported
        || legacy
            .instances
            .iter()
            .any(|i| i.demo_connected || i.identity.is_some())
    {
        return Err("unsupported configuration (demo or preview entries)".into());
    }
    Ok(Config {
        version: 2,
        instances: legacy
            .instances
            .into_iter()
            .map(|i| Instance {
                id: i.id,
                label: i.label,
            })
            .collect(),
    })
}
pub fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn text(value: &str) -> Result<()> {
    if value.trim().is_empty() || value.len() > 128 || value.chars().any(char::is_control) {
        Err("expected 1–128 printable bytes".into())
    } else {
        Ok(())
    }
}
fn random_id() -> Result<String> {
    let mut b = [0; 16];
    File::open("/dev/urandom")
        .map_err(err)?
        .read_exact(&mut b)
        .map_err(err)?;
    Ok(b.iter().map(|b| format!("{b:02x}")).collect())
}
pub struct Store {
    dir: PathBuf,
    _lock: File,
    pub config: Config,
}
fn checked(file: &File) -> Result<()> {
    let m = file.metadata().map_err(err)?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o077 != 0
        || m.nlink() != 1
    {
        return Err("file must be owned, regular, unlinked elsewhere and private (0600)".into());
    }
    Ok(())
}
pub(crate) fn private_directory(dir: &Path) -> Result<()> {
    if !dir.is_absolute() {
        return Err("configuration directory must be absolute".into());
    }
    let mut ancestor = PathBuf::new();
    for component in dir.components() {
        if matches!(component, std::path::Component::ParentDir) {
            return Err("parent traversal refused".into());
        }
        ancestor.push(component);
        if let Ok(m) = fs::symlink_metadata(&ancestor) {
            if m.file_type().is_symlink() {
                return Err("symlink directory refused".into());
            }
        }
    }
    if !dir.exists() {
        let mut builder = fs::DirBuilder::new();
        use std::os::unix::fs::DirBuilderExt;
        builder
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(err)?;
    }
    let m = fs::symlink_metadata(dir).map_err(err)?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
        return Err("configuration directory must be owned and private (0700)".into());
    }
    Ok(())
}
impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        private_directory(dir)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir.join("lock"))
            .map_err(err)?;
        checked(&lock)?;
        // Nonblocking lock: never hang a CLI or UI behind another process.
        use std::os::fd::AsRawFd;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("configuration is busy; retry".into());
        }
        let path = dir.join("config.json");
        let config = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(f) => {
                checked(&f)?;
                let mut data = vec![];
                f.take(LIMIT + 1).read_to_end(&mut data).map_err(err)?;
                if data.len() as u64 > LIMIT {
                    return Err("configuration exceeds 1 MiB".into());
                }
                parse_config(&data)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
            Err(e) => return Err(err(e)),
        };
        if config.instances.len() > 4096 {
            return Err("unsupported configuration count".into());
        }
        let mut ids = std::collections::HashSet::new();
        for i in &config.instances {
            if !valid_id(&i.id) || !ids.insert(&i.id) {
                return Err("invalid/duplicate ID".into());
            }
            text(&i.label)?;
        }
        Ok(Self {
            dir: dir.into(),
            _lock: lock,
            config,
        })
    }
    pub fn save(&self) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(&self.config).map_err(err)?;
        if bytes.len() as u64 > LIMIT {
            return Err("configuration exceeds 1 MiB".into());
        }
        let temp = self.dir.join(format!(".write-{}", random_id()?));
        let result = (|| {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)
                .map_err(err)?;
            f.write_all(&bytes).map_err(err)?;
            f.sync_all().map_err(err)?;
            fs::rename(&temp, self.dir.join("config.json")).map_err(err)?;
            File::open(&self.dir).map_err(err)?.sync_all().map_err(err)
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }
    pub fn add(&mut self, label: &str) -> Result<String> {
        text(label)?;
        if self.config.instances.len() >= 4096 {
            return Err("4096-instance safety bound reached".into());
        }
        let id = random_id()?;
        self.config.instances.push(Instance {
            id: id.clone(),
            label: label.into(),
        });
        if let Err(error) = self.save() {
            self.config.instances.pop();
            return Err(error);
        }
        Ok(id)
    }
}

/// Profile list operations (same-user, local files only).
#[derive(Clone, Debug)]
pub enum Request {
    List,
    Add { label: String },
    Rename { id: String, label: String },
    Remove { id: String },
}
impl Store {
    fn index(&self, id: &str) -> Result<usize> {
        if !valid_id(id) {
            return Err("invalid opaque ID".into());
        }
        self.config
            .instances
            .iter()
            .position(|i| i.id == id)
            .ok_or_else(|| "unknown instance".into())
    }
    pub fn apply(&mut self, request: Request) -> Result<serde_json::Value> {
        let original = self.config.clone();
        let result = self.apply_inner(request);
        if result.is_err() {
            self.config = original;
        }
        result
    }
    fn apply_inner(&mut self, request: Request) -> Result<serde_json::Value> {
        match request {
            Request::List => serde_json::to_value(&self.config).map_err(err),
            Request::Add { label } => Ok(serde_json::json!(self.add(&label)?)),
            Request::Rename { id, label } => {
                text(&label)?;
                let n = self.index(&id)?;
                self.config.instances[n].label = label;
                self.save()?;
                Ok(serde_json::json!({"renamed":id}))
            }
            Request::Remove { id } => {
                let n = self.index(&id)?;
                self.config.instances.remove(n);
                self.save()?;
                Ok(serde_json::json!({"removed":id}))
            }
        }
    }
}

mod ipc;

/// Parse `tailscale status --json` from the fixed official CLI: backend state,
/// observed identity (display/grouping only) and peer overlay addresses.
pub fn parse_official_status(bytes: &[u8]) -> Result<serde_json::Value> {
    if bytes.len() as u64 > LIMIT {
        return Err("official Tailscale status exceeded 1 MiB".into());
    }
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(err)?;
    let state = value
        .get("BackendState")
        .and_then(|v| v.as_str())
        .ok_or("invalid official Tailscale status schema")?;
    let uid = value["Self"]["UserID"]
        .as_u64()
        .map(|v| v.to_string())
        .unwrap_or_default();
    let email = value["User"][&uid]["LoginName"].as_str();
    let tailnet = value["CurrentTailnet"]["Name"].as_str();
    let identity = match (state, email, tailnet) {
        ("Running", Some(e), Some(t)) => {
            text(e)?;
            text(t)?;
            let mut id = serde_json::json!({"email":e,"tailnet":t});
            if let Some(m) = value["CurrentTailnet"]["MagicDNSSuffix"].as_str() {
                if text(m).is_ok() {
                    id["magic_dns"] = m.into();
                }
            }
            Some(id)
        }
        _ => None,
    };
    let mut destinations = vec![];
    if let Some(peers) = value["Peer"].as_object() {
        for peer in peers.values() {
            if let Some(ips) = peer["TailscaleIPs"].as_array() {
                for ip in ips {
                    if let Some(ip) = ip.as_str() {
                        if let Ok(ip) = ip.parse::<std::net::IpAddr>() {
                            destinations.push(ip.to_string());
                        }
                    }
                }
            }
        }
    }
    Ok(serde_json::json!({"backend_state":state,"identity":identity,"peer_addresses":destinations}))
}

pub mod broker;
pub mod cli;
pub mod doh;
pub mod setup;
pub mod tui;
