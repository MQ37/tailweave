//! Non-interactive commands for scripts and agents: start the service,
//! bring accounts up or down, show everything. JSON on stdout; progress
//! and errors on stderr. Login links are never printed: they open in the
//! desktop browser for the owner.
use crate::broker::Operation;
use crate::tui::{self, Launcher};
use crate::Result;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

/// Account by opaque ID or name (case-insensitive); names must be unique.
pub fn pick(profiles: &[(String, String)], arg: &str) -> Result<(String, String)> {
    if let Some(p) = profiles.iter().find(|p| p.0 == arg) {
        return Ok(p.clone());
    }
    let wanted = arg.trim().to_lowercase();
    let named: Vec<&(String, String)> = profiles
        .iter()
        .filter(|p| p.1.trim().to_lowercase() == wanted)
        .collect();
    match named.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(format!(
            "no account named {arg:?}; `tailweave show` lists them"
        )),
        _ => Err(format!(
            "several accounts are named {arg:?}; use its ID from `tailweave show`"
        )),
    }
}
pub fn resolve(arg: &str) -> Result<(String, String)> {
    let profiles = tui::load_profiles(&tui::profile_dir()?);
    match profiles {
        Ok(p) => pick(&p, arg),
        // No readable profile list: an opaque ID still works.
        Err(_) if crate::valid_id(arg) => Ok((arg.to_string(), arg.to_string())),
        Err(e) => Err(e),
    }
}

fn service_info(started: bool) -> Result<Value> {
    let hello = crate::broker::call(Operation::Hello {})?;
    Ok(json!({
        "running": true,
        "started_now": started,
        "network": hello["uplink"],
        "connected_accounts": hello["connected"],
        "restart_needed": Launcher::mismatch(&hello).map(|_| {
            "the network changed or Tailweave was updated: run `tailweave restart`"
        }),
        "warning": hello["warning"],
    }))
}

/// Start the root service (as set up by `tailweave setup`) unless it runs. An
/// outdated idle service is replaced; one with connected accounts is kept
/// and reported as `restart_needed`.
pub fn start() -> Result<Value> {
    let mut launcher = Launcher::new();
    match crate::broker::call(Operation::Hello {}) {
        Ok(hello) => {
            if Launcher::mismatch(&hello).is_some() && hello["connected"].as_u64() == Some(0) {
                launcher.stop_running()?;
                launcher.spawn()?;
                return service_info(true);
            }
            service_info(false)
        }
        Err(_) => {
            eprintln!("Starting the Tailweave service as root (up to 30 s)…");
            launcher.spawn()?;
            service_info(true)
        }
    }
}

/// People-readable summary of one account.
fn summary(id: &str, name: &str, st: Option<&Value>) -> Value {
    let empty = Value::Null;
    let st = st.unwrap_or(&empty);
    let state = match st["state"].as_str() {
        None | Some("Disconnected" | "NotConnected") => "off",
        Some("Running") => "connected",
        Some("NeedsLogin") => "needs_login",
        Some("NeedsMachineAuth") => "awaiting_admin_approval",
        Some("Starting" | "NoState") => "starting",
        Some("Stopped") => "stopped",
        Some(_) => "other",
    };
    let identity = &st["identity"];
    let tailnet = identity["tailnet"]
        .as_str()
        .filter(|t| t.contains('.'))
        .or_else(|| identity["magic_dns"].as_str())
        .or_else(|| identity["tailnet"].as_str());
    let shared = &st["used_by_another_account"];
    json!({
        "id": id,
        "name": name,
        "state": state,
        "signed_in_as": identity["email"],
        "tailnet": tailnet,
        "devices": st["devices"],
        "subnet_routes": {
            "accept": st["accept_routes"].as_bool(),
            "count": st["subnet_routes"].as_array().map(Vec::len),
        },
        "client_logging": st.get("client_logging"),
        "dns_domains": st["dns_guards"].as_array().map(Vec::len),
        "kept_by_another_account": if shared.is_object() { shared.clone() } else { Value::Null },
        "last_error": st["last_error"],
    })
}

/// Every account and the service.
pub fn show() -> Result<Value> {
    let profiles = tui::load_profiles(&tui::profile_dir()?)?;
    let running = Launcher::alive();
    let accounts: Vec<Value> = profiles
        .iter()
        .map(|(id, name)| {
            let st = if running { tui::status(id) } else { None };
            summary(id, name, st.as_ref())
        })
        .collect();
    let service = if running {
        service_info(false)?
    } else {
        json!({"running": false})
    };
    Ok(json!({"service": service, "accounts": accounts}))
}

/// Exit codes for unfinished agent commands (documented in USAGE).
const NEEDS_LOGIN: i64 = 2;
const AWAITING_APPROVAL: i64 = 3;
const RECONNECT_FAILED: i64 = 4;
type Failure = (i64, String);
fn err(e: String) -> Failure {
    (1, e)
}

/// Connect and route an account. Always returns its summary; a failure
/// adds `error` and `exit_code`.
fn bring_up(id: &str, name: &str, login_wait: Option<Duration>) -> Value {
    let outcome = connect_and_route(id, name, login_wait);
    let mut s = summary(id, name, tui::status(id).as_ref());
    if let Err((code, e)) = outcome {
        s["error"] = json!(e);
        s["exit_code"] = json!(code);
    }
    s
}
fn connect_and_route(
    id: &str,
    name: &str,
    login_wait: Option<Duration>,
) -> std::result::Result<(), Failure> {
    // Leftovers of an interrupted disconnect are cleaned up first.
    if tui::status(id).is_some_and(|s| s["allocated"] == true && s["state"] == "Disconnected") {
        let _ = tui::call(Operation::Disconnect { id: id.into() });
    }
    if matches!(tui::state_of(id).as_str(), "" | "Disconnected") {
        tui::call(Operation::Connect { id: id.into() })
            .map_err(|e| err(format!("{name}: could not connect: {e}")))?;
    }
    let mut state = tui::wait_state(id, Duration::from_secs(25));
    if state == "NeedsLogin" {
        let Some(wait) = login_wait else {
            return Err((
                NEEDS_LOGIN,
                format!("{name} needs a login: run `tailweave up \"{name}\"`"),
            ));
        };
        let reply = tui::call(Operation::Login { id: id.into() })
            .map_err(|e| err(format!("{name}: login failed: {e}")))?;
        if let Some(url) = reply["login_url"].as_str() {
            if !tui::open_in_browser(url) {
                return Err((
                    NEEDS_LOGIN,
                    format!(
                        "{name} needs a login and no desktop browser is reachable from here; \
                         run `tailweave` in a terminal and press Enter on {name}"
                    ),
                ));
            }
            eprintln!(
                "{name}: the login page is open in the browser; waiting up to {} s for the login to finish…",
                wait.as_secs()
            );
        }
        let start = Instant::now();
        while start.elapsed() < wait {
            std::thread::sleep(Duration::from_secs(1));
            state = tui::state_of(id);
            if !matches!(state.as_str(), "NeedsLogin" | "Starting" | "NoState") {
                break;
            }
        }
    }
    match state.as_str() {
        "Running" => {}
        "NeedsLogin" => {
            return Err((
                NEEDS_LOGIN,
                format!("{name}: the login was not finished in time; run the command again"),
            ))
        }
        "NeedsMachineAuth" => {
            return Err((
                AWAITING_APPROVAL,
                format!("{name} is logged in but waits for a tailnet admin to approve this device"),
            ))
        }
        "" => return Err(err(format!("{name}: no answer from the Tailweave service"))),
        "Stopped" => {
            return Err(err(format!(
                "{name}: the Tailscale client stopped; run `tailweave down \"{name}\"`, then `tailweave up \"{name}\"`"
            )))
        }
        other => return Err(err(format!("{name}: the Tailscale client is {other}"))),
    }
    // Right after login the network map may still be loading: retry briefly.
    let mut attempt = 0;
    while let Err(e) = tui::call(Operation::Refresh { id: id.into() }) {
        attempt += 1;
        if attempt == 6 {
            return Err(err(format!(
                "{name}: connected, but routes and DNS were not applied: {e} \
                 (the service retries every 30 s)"
            )));
        }
        std::thread::sleep(Duration::from_secs(3));
    }
    Ok(())
}

/// Connect an account (starting the service and opening the login page
/// when needed) and apply its routes and DNS.
pub fn up(arg: &str, login_wait: Duration) -> Result<Value> {
    let (id, name) = resolve(arg)?;
    let service = start()?;
    if let Some(why) = service["restart_needed"].as_str() {
        eprintln!("tailweave: {why}");
    }
    let mut s = bring_up(&id, &name, Some(login_wait));
    s["service"] = service;
    Ok(s)
}

/// Disconnect an account and remove its routes and DNS names.
pub fn down(arg: &str) -> Result<Value> {
    let (id, name) = resolve(arg)?;
    if Launcher::alive() {
        tui::disconnect(&id).map_err(|e| format!("{name}: disconnect failed: {e}"))?;
    }
    Ok(summary(&id, &name, None))
}

/// Restart the service on the current network; connected accounts
/// reconnect (no new logins).
pub fn restart() -> Result<Value> {
    let profiles = tui::load_profiles(&tui::profile_dir()?)?;
    let mut launcher = Launcher::new();
    let mut connected = Vec::new();
    if Launcher::alive() {
        for (id, name) in &profiles {
            if tui::status(id).is_some_and(|s| s["state"] != "Disconnected") {
                connected.push((id.clone(), name.clone()));
            }
        }
        launcher.stop_running()?;
    }
    launcher.spawn()?;
    let accounts: Vec<Value> = connected
        .iter()
        .map(|(id, name)| bring_up(id, name, None))
        .collect();
    let failed: Vec<&str> = accounts
        .iter()
        .filter(|a| a["error"].is_string())
        .filter_map(|a| a["name"].as_str())
        .collect();
    let mut v = json!({"service": service_info(true)?, "reconnected": accounts});
    if !failed.is_empty() {
        v["error"] = json!(format!("not reconnected: {}", failed.join(", ")));
        v["exit_code"] = json!(RECONNECT_FAILED);
    }
    Ok(v)
}

/// Disconnect everything, remove every Tailweave rule and stop the
/// service. Without a running service it is started once, because its
/// startup recovery removes anything a crash left behind.
pub fn quit() -> Result<Value> {
    let mut launcher = Launcher::new();
    if !Launcher::alive() {
        launcher.spawn()?;
    }
    launcher.stop_running()?;
    Ok(
        json!({"stopped": true, "message": "every account is disconnected and no Tailweave rule is left"}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accounts_by_id_or_unique_name() {
        let p = vec![
            ("a1".to_string(), "Work".to_string()),
            ("b2".to_string(), "Work infra".to_string()),
            ("c3".to_string(), "Lab".to_string()),
            ("d4".to_string(), "lab".to_string()),
        ];
        assert_eq!(pick(&p, "b2").unwrap().1, "Work infra");
        assert_eq!(pick(&p, "work INFRA").unwrap().0, "b2");
        assert_eq!(pick(&p, "work").unwrap().0, "a1");
        assert!(pick(&p, "lab").unwrap_err().contains("several"));
        assert!(pick(&p, "nope").unwrap_err().contains("no account"));
    }
    #[test]
    fn summaries_use_plain_states() {
        let st = json!({"state":"Running","identity":{"email":"a@example.com","tailnet":"T1","magic_dns":"x.ts.net"},
            "devices":3,"accept_routes":true,"subnet_routes":["10.0.0.0/8"],"dns_guards":["corp"],"last_error":null});
        let s = summary("a1", "Work", Some(&st));
        assert_eq!(s["state"], "connected");
        assert_eq!(s["tailnet"], "x.ts.net");
        assert_eq!(s["subnet_routes"], json!({"accept": true, "count": 1}));
        let off = summary("a1", "Work", None);
        assert_eq!(off["state"], "off");
        assert!(
            off["subnet_routes"]["accept"].is_null(),
            "unknown while the service is off"
        );
        let st = json!({"state":"NeedsMachineAuth","accept_routes":false});
        let s = summary("a1", "Work", Some(&st));
        assert_eq!(s["state"], "awaiting_admin_approval");
        assert_eq!(s["subnet_routes"]["accept"], false);
    }
}
