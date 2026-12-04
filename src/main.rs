//! `tailweave`: interactive TUI by default; scriptable commands for
//! scripts and agents (`tailweave --help`). Results are JSON.
use std::path::PathBuf;
use tailweave::broker::{call, Operation};
use tailweave::{Request, Result, Store};

const USAGE: &str = "Usage:
  tailweave                         interactive TUI (starts the root service on demand)

  Everyday commands (ACCOUNT = name or ID; JSON output):
  tailweave show                    service and every account
  tailweave start                   start the root service
  tailweave up ACCOUNT [--login-wait SECS]
                                    connect, log in in the browser if needed (default
                                    300 s), apply routes and DNS
  tailweave down ACCOUNT            disconnect and remove its routes and DNS names
  tailweave restart                 restart on the current network; accounts reconnect
  tailweave quit                    disconnect everything, remove all rules, stop
  Exit codes: 0 done, 1 error, 2 login needed or not finished, 3 waiting for
  a tailnet admin to approve this device, 4 restart left accounts unconnected.
  Failed `up`/`restart` still print JSON with an \"error\" field.

  Setup:
  tailweave setup                   check this computer and fix what is missing
                                    (runs by itself the first time; uses sudo)
  tailweave setup --check           report readiness and planned steps as JSON
  tailweave uninstall               remove the service, its sudo rule and settings

  Accounts and settings:
  tailweave [--dir DIR] list | add NAME | rename ACCOUNT NAME | remove ACCOUNT
  tailweave accept-routes|deny-routes|allow-logging|deny-logging ACCOUNT

  Low-level service operations:
  tailweave connect|status|login|refresh|disconnect|release|forget ACCOUNT
  tailweave diagnose ACCOUNT --sensitive  private details (login state, addresses)";

fn run(mut args: Vec<String>) -> Result<serde_json::Value> {
    if args.is_empty() {
        tailweave::tui::run()?;
        return Ok(serde_json::Value::Null);
    }
    let dir = if args[0] == "--dir" {
        if args.len() < 2 {
            return Err(USAGE.into());
        }
        let dir = PathBuf::from(args.remove(1));
        args.remove(0);
        if args.is_empty() {
            return Err(USAGE.into());
        }
        Some(dir)
    } else {
        None
    };
    let profiles = |request| -> Result<serde_json::Value> {
        let dir = match &dir {
            Some(d) => d.clone(),
            None => tailweave::tui::profile_dir()?,
        };
        Store::open(&dir)?.apply(request)
    };
    let id = || args.get(1).cloned().ok_or_else(|| USAGE.to_string());
    // Outside --dir, accounts may be named instead of using the opaque ID.
    let account = || -> Result<String> {
        let arg = id()?;
        // An opaque ID is used as is (no profile list needed).
        if dir.is_some() || tailweave::valid_id(&arg) {
            return Ok(arg);
        }
        Ok(tailweave::cli::resolve(&arg)?.0)
    };
    match (args[0].as_str(), args.len()) {
        ("setup", 2) if dir.is_none() && args[1] == "--check" => {
            return Ok(tailweave::setup::check())
        }
        ("setup", 1 | 2) if dir.is_none() && args.get(1).is_none_or(|a| a == "--yes") => {
            return if tailweave::setup::wizard(args.len() == 2)? {
                Ok(serde_json::Value::Null)
            } else {
                Err("setup is not finished".into())
            };
        }
        ("uninstall", 1 | 2) if dir.is_none() && args.get(1).is_none_or(|a| a == "--yes") => {
            tailweave::setup::uninstall(args.len() == 2)?;
            return Ok(serde_json::Value::Null);
        }
        ("show", 1) if dir.is_none() => return tailweave::cli::show(),
        ("start", 1) if dir.is_none() => return tailweave::cli::start(),
        ("restart", 1) if dir.is_none() => return tailweave::cli::restart(),
        ("quit", 1) if dir.is_none() => return tailweave::cli::quit(),
        ("down", 2) if dir.is_none() => return tailweave::cli::down(&args[1]),
        ("up", 2) if dir.is_none() => {
            return tailweave::cli::up(&args[1], std::time::Duration::from_secs(300))
        }
        ("up", 4) if dir.is_none() && args[2] == "--login-wait" => {
            let secs: u64 = args[3]
                .parse()
                .map_err(|_| "--login-wait takes seconds".to_string())?;
            return tailweave::cli::up(&args[1], std::time::Duration::from_secs(secs.min(3600)));
        }
        _ => {}
    }
    let op = match (args[0].as_str(), args.len()) {
        ("list", 1) => return profiles(Request::List),
        ("add", 2) => {
            return profiles(Request::Add {
                label: args[1].clone(),
            })
        }
        ("rename", 3) => {
            return profiles(Request::Rename {
                id: account()?,
                label: args[2].clone(),
            })
        }
        ("remove", 2) => return profiles(Request::Remove { id: account()? }),
        _ if dir.is_some() => return Err(USAGE.into()),
        ("diagnose", 3) if args[2] == "--sensitive" => Operation::Diagnose { id: account()? },
        ("diagnose", _) => {
            return Err(
                "diagnose prints private details (login state, addresses); add --sensitive".into(),
            )
        }
        (_, 2) => {
            // Unknown commands fail as such, before the account is looked up.
            let make: fn(String) -> Operation = match args[0].as_str() {
                "connect" => |id| Operation::Connect { id },
                "status" => |id| Operation::Status { id },
                "login" => |id| Operation::Login { id },
                "refresh" => |id| Operation::Refresh { id },
                "disconnect" => |id| Operation::Disconnect { id },
                "release" => |id| Operation::Release { id },
                "forget" => |id| Operation::Forget { id },
                "allow-logging" => |id| Operation::SetClientLogging { id, enabled: true },
                "deny-logging" => |id| Operation::SetClientLogging { id, enabled: false },
                "accept-routes" => |id| Operation::SetAcceptRoutes { id, enabled: true },
                "deny-routes" => |id| Operation::SetAcceptRoutes { id, enabled: false },
                other => return Err(format!("unknown command {other:?}\n{USAGE}")),
            };
            make(account()?)
        }
        _ => return Err(USAGE.into()),
    };
    call(op)
}
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--help" | "-h") => {
            println!(
                "Tailweave {} — several tailnets at once\n{USAGE}",
                env!("CARGO_PKG_VERSION")
            );
            return;
        }
        Some("--version") => {
            println!("tailweave {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        _ => {}
    }
    match run(args) {
        Ok(serde_json::Value::Null) => {}
        Ok(v) => {
            use std::io::Write;
            // A closed pipe (`tailweave list | head`) is not an error.
            let text = serde_json::to_string_pretty(&v).unwrap_or_default();
            let _ = writeln!(std::io::stdout().lock(), "{text}");
            // Agent commands report an unfinished outcome with JSON and a
            // documented exit code (see USAGE).
            if let Some(code) = v["exit_code"].as_i64().filter(|c| *c != 0) {
                if let Some(e) = v["error"].as_str() {
                    eprintln!("tailweave: {e}");
                }
                std::process::exit(code as i32)
            }
        }
        Err(e) => {
            eprintln!("tailweave: {e}");
            std::process::exit(1)
        }
    }
}
