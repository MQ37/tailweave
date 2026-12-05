//! Explicit FICTIONAL packet fixtures. This is not a tailnet or authenticated delivery.
use std::{
    net::IpAddr,
    process::{Command, Stdio},
    thread,
    time::Duration,
};
use tailweave::{broker::Runtime, Result};
const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
fn cmd(bin: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "{bin} {args:?}: {}",
            format_args!(
                "stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into())
}
fn ip(args: &[&str]) -> Result<String> {
    cmd("/usr/bin/ip", args)
}
fn ns(ns: &str, args: &[&str]) -> Result<String> {
    let mut a = vec!["netns", "exec", ns, "/usr/bin/ip"];
    a.extend_from_slice(args);
    ip(&a)
}
fn fixture(
    rt: &mut Runtime,
    id: &str,
    slot: u8,
    peer: &str,
    peer6: &str,
    dns: &str,
    publish: bool,
) -> Result<()> {
    rt.connect(id)?;
    rt.fixture_stop_daemon(id)?;
    let managed = format!("tw-{id}");
    let remote = format!("fictional{slot}");
    // The official tun is replaced ONLY by a root test fixture, never by the broker API.
    let _ = ns(&managed, &["link", "del", "tw0"]);
    ip(&["netns", "add", &remote])?;
    ns(
        &managed,
        &[
            "link",
            "add",
            "tw0",
            "type",
            "veth",
            "peer",
            "name",
            "fixture-peer",
        ],
    )?;
    ns(&managed, &["link", "set", "fixture-peer", "netns", &remote])?;
    ns(&managed, &["addr", "add", "100.64.0.1/32", "dev", "tw0"])?;
    ns(
        &managed,
        &[
            "-6",
            "addr",
            "add",
            "fd7a:115c:a1e0::1/128",
            "dev",
            "tw0",
            "nodad",
        ],
    )?;
    ns(&managed, &["link", "set", "tw0", "up"])?;
    ns(
        &managed,
        &["route", "add", &format!("{peer}/32"), "dev", "tw0"],
    )?;
    ns(
        &managed,
        &["route", "add", "100.100.100.100/32", "dev", "tw0"],
    )?;
    ns(
        &managed,
        &["-6", "route", "add", &format!("{peer6}/128"), "dev", "tw0"],
    )?;
    ns(&remote, &["link", "set", "lo", "up"])?;
    ns(
        &remote,
        &["addr", "add", &format!("{peer}/32"), "dev", "fixture-peer"],
    )?;
    ns(
        &remote,
        &["addr", "add", "100.100.100.100/32", "dev", "fixture-peer"],
    )?;
    ns(
        &remote,
        &[
            "-6",
            "addr",
            "add",
            &format!("{peer6}/128"),
            "dev",
            "fixture-peer",
            "nodad",
        ],
    )?;
    ns(&remote, &["link", "set", "fixture-peer", "up"])?;
    ns(&remote, &["route", "add", "default", "dev", "fixture-peer"])?;
    ns(
        &remote,
        &["-6", "route", "add", "default", "dev", "fixture-peer"],
    )?;
    Command::new("/usr/bin/ip")
        .args([
            "netns",
            "exec",
            &remote,
            "/usr/sbin/dnsmasq",
            "--keep-in-foreground",
            "--conf-file=/dev/null",
            &format!("--pid-file=/run/{remote}.pid"),
            "--user=root",
            "--group=root",
            "--no-resolv",
            "--no-hosts",
            "--bind-interfaces",
            "--listen-address=100.100.100.100",
            "--log-queries",
            &format!("--log-facility=/run/{remote}-dns.log"),
            &format!("--host-record=node.{dns},{peer},{peer6}"),
            &format!("--host-record=node.corp.example.test,{peer},{peer6}"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    if publish {
        rt.publish_observed(
            id,
            vec![
                peer.parse::<IpAddr>().unwrap(),
                peer6.parse::<IpAddr>().unwrap(),
            ],
            dns,
        )?;
    }
    Ok(())
}
fn prepare_split_upstreams() -> Result<()> {
    for (address, label, answer) in [
        ("9.9.9.9", "corp.example.test", "100.64.0.42"),
        ("2620:fe::fe", "nested.corp.example.test", "100.64.0.43"),
        ("100.64.0.2", "peer.example.test", "100.64.0.44"),
    ] {
        let af = if address.contains(':') { "-6" } else { "-4" };
        let bits = if af == "-6" { 128 } else { 32 };
        if address != "100.64.0.2" {
            ns(
                &format!("tw-{A}"),
                &[
                    af,
                    "route",
                    "add",
                    &format!("{address}/{bits}"),
                    "dev",
                    "tw0",
                ],
            )?;
            ns(
                "fictional0",
                &[
                    af,
                    "addr",
                    "add",
                    &format!("{address}/{bits}"),
                    "dev",
                    "fixture-peer",
                ],
            )?;
        }
        Command::new("/usr/bin/ip")
            .args([
                "netns",
                "exec",
                "fictional0",
                "/usr/sbin/dnsmasq",
                "--keep-in-foreground",
                "--conf-file=/dev/null",
                "--user=root",
                "--group=root",
                "--no-resolv",
                "--no-hosts",
                "--bind-interfaces",
                &format!("--listen-address={address}"),
                &format!("--pid-file=/run/{label}.pid"),
                "--log-queries",
                &format!("--log-facility=/run/{label}.log"),
                &format!("--address=/{label}/{answer}"),
                &format!("--local=/{label}/"),
                "--address=/dual.example.test/100.64.0.45",
                "--local=/dual.example.test/",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}
fn fixture_refresh(rt: &mut Runtime, id: &str) -> Result<serde_json::Value> {
    let mut api = Command::new("/usr/bin/tailweave-vm-tests")
        .arg(if id == A {
            "--managed-fixture"
        } else {
            "--managed-fixture-b"
        })
        .spawn()
        .map_err(|e| e.to_string())?;
    thread::sleep(Duration::from_millis(200));
    let result = rt.refresh(id);
    let _ = api.kill();
    let _ = api.wait();
    result
}
fn dns_runtime_snapshot() -> Result<serde_json::Value> {
    let mut value = serde_json::Map::new();
    for path in [
        "/var/lib/tailweave/journal.json",
        "/run/tailweave/dns.conf",
        "/run/tailweave/host-dns.pid",
        "/run/tailweave/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/dns.pid",
        "/run/tailweave/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/managed-dns.conf",
    ] {
        value.insert(
            path.into(),
            serde_json::json!(std::fs::read_to_string(path).map_err(|e| e.to_string())?),
        );
    }
    for af in ["-4", "-6"] {
        for table in ["52100", "52202", "52203"] {
            value.insert(
                format!("{af}-{table}"),
                serde_json::json!(ip(&[af, "-j", "route", "show", "table", table])?),
            );
        }
        value.insert(
            format!("{af}-rules"),
            serde_json::json!(ip(&[af, "-j", "rule"])?),
        );
    }
    if std::path::Path::new("/compat-test").exists() {
        value.insert(
            "resolved-domains".into(),
            serde_json::json!(cmd(
                "/usr/bin/resolvectl",
                &["--no-pager", "domain", "twdns"]
            )?),
        );
    }
    Ok(value.into())
}
/// Fix: every owned dnsmasq drops root after binding (user nobody, no
/// capabilities); its PID record is the broker's own root-owned file.
fn unprivileged_dns() -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    for record in [
        "/run/tailweave/host-dns.pid".to_string(),
        format!("/run/tailweave/{A}/dns.pid"),
    ] {
        let m = std::fs::symlink_metadata(&record).map_err(|e| e.to_string())?;
        if m.uid() != 0 || m.mode() & 0o777 != 0o600 {
            return Err(format!(
                "PID record {record} not root-owned 0600: uid {} mode {:o}",
                m.uid(),
                m.mode()
            ));
        }
        let pid = std::fs::read_to_string(&record).map_err(|e| e.to_string())?;
        let pid = pid.trim();
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).map_err(|e| e.to_string())?;
        if !exe.ends_with("dnsmasq") {
            return Err(format!("{record} names {exe:?}, not the resolver"));
        }
        let status =
            std::fs::read_to_string(format!("/proc/{pid}/status")).map_err(|e| e.to_string())?;
        let field = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "))
                .unwrap_or_default()
        };
        if field("Uid:") != "65534 65534 65534 65534"
            || field("Gid:") != "65534 65534 65534 65534"
            || !field("Groups:").is_empty()
            || field("CapEff:") != "0000000000000000"
            || field("CapPrm:") != "0000000000000000"
        {
            return Err(format!("resolver {record} kept privileges: {status}"));
        }
    }
    for default in ["/run/dnsmasq.pid", "/run/dnsmasq/dnsmasq.pid"] {
        if std::path::Path::new(default).exists() {
            return Err(format!("dnsmasq wrote its default PID file {default}"));
        }
    }
    println!("DNS_RESOLVERS_RUN_UNPRIVILEGED_OK");
    Ok(())
}
/// Fix: the host resolver's DNS link address (169.254.253.53) answers this
/// host (systemd-resolved) but never a LAN neighbour routing to it.
fn lan_dns_probe() -> Result<()> {
    ip(&["netns", "add", "lanprobe"])?;
    ip(&[
        "link", "add", "lan0", "type", "veth", "peer", "name", "lan1",
    ])?;
    ip(&["link", "set", "lan1", "netns", "lanprobe"])?;
    ip(&["addr", "add", "198.18.0.1/30", "dev", "lan0"])?;
    ip(&["link", "set", "lan0", "up"])?;
    ns("lanprobe", &["link", "set", "lo", "up"])?;
    ns("lanprobe", &["addr", "add", "198.18.0.2/30", "dev", "lan1"])?;
    ns("lanprobe", &["link", "set", "lan1", "up"])?;
    ns(
        "lanprobe",
        &["route", "add", "169.254.253.53/32", "via", "198.18.0.1"],
    )?;
    let local = cmd("/bin/nslookup", &["node.a.example.test", "169.254.253.53"]);
    let lan = cmd(
        "/usr/bin/ip",
        &[
            "netns",
            "exec",
            "lanprobe",
            "/bin/nslookup",
            "node.a.example.test",
            "169.254.253.53",
        ],
    );
    let counter = cmd("/usr/sbin/nft", &["list", "table", "inet", "tailweave_dns"]);
    ip(&["netns", "del", "lanprobe"])?;
    let _ = ip(&["link", "del", "lan0"]);
    if !local.as_deref().unwrap_or_default().contains("100.64.0.2") {
        return Err(format!("host lost its DNS link resolver: {local:?}"));
    }
    if lan.is_ok() {
        return Err(format!("LAN neighbour resolved a tailnet name: {lan:?}"));
    }
    let counter = counter?;
    if !counter.contains("comment \"tailweave:dns\"") || counter.contains("packets 0 ") {
        return Err(format!(
            "DNS link firewall did not drop the query: {counter}"
        ));
    }
    println!("DNS_LINK_LISTENER_UNREACHABLE_FROM_LAN_OK");
    Ok(())
}
/// Fix: peer addresses outside Tailscale's ranges are never routed; the
/// account still connects and Status counts what was skipped.
fn foreign_peer_addresses(rt: &mut Runtime) -> Result<()> {
    std::fs::write("/run/managed-foreign-peer", "labelled fixture").map_err(|e| e.to_string())?;
    let status = fixture_refresh(rt, A);
    std::fs::remove_file("/run/managed-foreign-peer").map_err(|e| e.to_string())?;
    let status = status?;
    if status["ignored_peer_addresses"] != 2 {
        return Err(format!("foreign peer addresses not reported: {status}"));
    }
    let kernel = format!(
        "{}{}{}{}",
        ip(&["-4", "route", "show", "table", "all"])?,
        ip(&["-6", "route", "show", "table", "all"])?,
        ip(&["-4", "rule", "show"])?,
        ip(&["-6", "rule", "show"])?
    );
    let journal =
        std::fs::read_to_string("/var/lib/tailweave/journal.json").map_err(|e| e.to_string())?;
    for foreign in ["198.51.100.77", "2001:db8::77"] {
        if kernel.contains(foreign) || journal.contains(foreign) {
            return Err(format!("foreign peer address {foreign} routed or retained"));
        }
    }
    if !status["guarded_destinations"]
        .as_array()
        .is_some_and(|p| p.iter().any(|a| a == "100.64.0.2"))
    {
        return Err(format!("tailnet peers lost with a foreign one: {status}"));
    }
    if !fixture_refresh(rt, A)?["ignored_peer_addresses"].is_null() {
        return Err("skipped peer count kept after the peer left".into());
    }
    println!("PEER_ADDRESSES_OUTSIDE_TAILSCALE_RANGES_NOT_ROUTED_OK");
    Ok(())
}
fn ping(addr: &str) -> Result<String> {
    cmd("/bin/ping", &["-c", "1", "-W", "2", addr])
}
fn auth_probe() -> Result<()> {
    use std::{
        io::{Read, Write},
        os::unix::net::UnixStream,
    };
    let mut stream =
        UnixStream::connect("/run/tailweave/broker.sock").map_err(|e| e.to_string())?;
    let bytes = br#"{"op":"Status","id":"11111111111111111111111111111111"}"#;
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .map_err(|e| e.to_string())?;
    stream.write_all(bytes).map_err(|e| e.to_string())?;
    let mut header = [0; 4];
    stream.read_exact(&mut header).map_err(|e| e.to_string())?;
    let mut response = vec![0; u32::from_be_bytes(header) as usize];
    stream
        .read_exact(&mut response)
        .map_err(|e| e.to_string())?;
    let value: serde_json::Value = serde_json::from_slice(&response).map_err(|e| e.to_string())?;
    if value
        != serde_json::json!({"error_code":"OPERATION_REJECTED", "error":"Operation rejected."})
    {
        return Err("root-peer rejection did not use static whitelisted wire error".into());
    }
    println!("ACTUAL_ROOT_PEER_REJECTED_OK");
    Ok(())
}
fn foreign_snapshot() -> Result<serde_json::Value> {
    let mut rules = vec![];
    let mut routes = vec![];
    for af in ["-4", "-6"] {
        let values: serde_json::Value =
            serde_json::from_str(&ip(&[af, "-j", "rule", "show"])?).map_err(|e| e.to_string())?;
        rules.push(serde_json::json!(values
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| [5210, 5230, 5250, 5270].contains(&r["priority"].as_u64().unwrap_or(0)))
            .collect::<Vec<_>>()));
        routes.push(
            serde_json::from_str::<serde_json::Value>(&ip(&[
                af, "-j", "route", "show", "table", "52",
            ])?)
            .map_err(|e| e.to_string())?,
        );
    }
    let mut dns = vec![];
    for op in ["dns", "domain", "default-route"] {
        dns.push(cmd(
            "/usr/bin/resolvectl",
            &["--no-pager", op, "tailscale0"],
        )?);
    }
    Ok(
        serde_json::json!({"rules":rules,"routes":routes,"dns":dns,"stub_symlink":std::fs::read_link("/etc/resolv.conf").map_err(|e|e.to_string())?,"stub_contents":std::fs::read_to_string("/etc/resolv.conf").map_err(|e|e.to_string())?}),
    )
}
fn verify_foreign() -> Result<()> {
    let original: serde_json::Value = serde_json::from_slice(
        &std::fs::read("/run/foreign-before.json").map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    assert_eq!(
        original,
        foreign_snapshot()?,
        "foreign policy/routes/resolver state changed"
    );
    assert!(cmd("/bin/nslookup", &["node.personal.example.test"])?.contains("100.99.0.2"));
    let queries = std::fs::read_to_string("/run/personal-dns.log").map_err(|e| e.to_string())?;
    assert!(
        !queries.lines().any(|l| l.contains("query[")
            && [
                "node.a.example.test",
                "node.b.example.test",
                "node.corp.example.test"
            ]
            .iter()
            .any(|name| l.contains(name))),
        "managed DNS leaked to personal/global resolver: {queries}"
    );
    println!("EXTERNAL_DUAL_STACK_RULES_ROUTES_DNS_STUB_EXACTLY_PRESERVED_OK");
    Ok(())
}
fn assert_system_denial() -> Result<()> {
    cmd("/usr/bin/resolvectl", &["flush-caches"])?;
    for name in ["node.a.example.test", "node.corp.example.test"] {
        assert!(
            cmd("/bin/nslookup", &[name]).is_err(),
            "disconnected managed suffix escaped to foreign DNS"
        );
    }
    verify_foreign()?;
    Ok(())
}
fn recover() -> Result<()> {
    // Failed complete inventory on cold startup must preserve every live sibling.
    use std::os::unix::fs::PermissionsExt;
    let before = cmd("/usr/sbin/nft", &["-j", "list", "tables"])?;
    let pids = ip(&["netns", "pids", &format!("tw-{B}")])?;
    std::fs::rename("/usr/sbin/nft", "/usr/sbin/nft-real").map_err(|e| e.to_string())?;
    std::fs::write(
        "/usr/sbin/nft",
        r#"#!/bin/sh
if [ "$1" = "-j" ] && [ "$2" = "list" ] && [ "$3" = "tables" ]; then exit 1; fi
exec /usr/sbin/nft-real "$@"
"#,
    )
    .map_err(|e| e.to_string())?;
    std::fs::set_permissions("/usr/sbin/nft", std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    let incomplete = Runtime::new(1000, "eth0", "10.0.2.3".parse().unwrap());
    std::fs::remove_file("/usr/sbin/nft").map_err(|e| e.to_string())?;
    std::fs::rename("/usr/sbin/nft-real", "/usr/sbin/nft").map_err(|e| e.to_string())?;
    assert!(
        incomplete.is_err(),
        "cold recovery ignored incomplete ownership inventory"
    );
    assert_eq!(before, cmd("/usr/sbin/nft", &["-j", "list", "tables"])?);
    assert_eq!(pids, ip(&["netns", "pids", &format!("tw-{B}")])?);
    println!("COLD_RECOVERY_INSPECTION_FAILURE_PRESERVES_RESOURCES_OK");
    // Restart must refuse the same stale-name foreign objects, not only disconnect.
    let refusal = Runtime::new(1000, "eth0", "10.0.2.3".parse().unwrap());
    assert!(refusal.is_err(), "cold restart adopted stale foreign names");
    let journal: serde_json::Value = serde_json::from_slice(
        &std::fs::read("/var/lib/tailweave/journal.json").map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let table = format!("tw_{}", journal["entries"][A]["slot"].as_u64().unwrap());
    let managed = format!("tw-{A}");
    assert!(std::path::Path::new(&format!("/run/netns/{managed}")).exists());
    assert!(cmd("/usr/sbin/nft", &["list", "table", "inet", &table])?.contains("foreign_sentinel"));
    ip(&["netns", "del", &managed])?;
    cmd("/usr/sbin/nft", &["delete", "table", "inet", &table])?;
    println!("COLD_RESTART_FOREIGN_NAME_REUSE_PRESERVED_OK");
    let _runtime = Runtime::new(1000, "eth0", "10.0.2.3".parse().unwrap())?;
    for address in [
        "100.64.0.2",
        "100.64.0.3",
        "fd7a:115c:a1e0::2",
        "fd7a:115c:a1e0::3",
    ] {
        assert!(ping(address).is_err());
    }
    for name in ["node.a.example.test", "node.b.example.test"] {
        assert!(cmd("/bin/nslookup", &[name, "127.0.0.153"]).is_err());
    }
    for id in [A, B] {
        assert!(!std::path::Path::new(&format!("/run/netns/tw-{id}")).exists());
    }
    assert!(ip(&["route", "show", "203.0.113.42/32"])?.contains("203.0.113.42"));
    if std::path::Path::new("/compat-test").exists() {
        assert_system_denial()?;
        assert!(cmd("/bin/nslookup", &["node.b.example.test"]).is_err());
        println!("COLD_PROCESS_RESTART_SYSTEM_DNS_GUARDS_OK");
    }
    println!("PROCESS_EXIT_RECOVERY_ROUTE_DNS_GUARDS_OK");
    // Owner Quit: release every retained guard/DNS negative and remove the
    // shared DNS link; nothing of Tailweave remains in policy or resolver.
    let mut runtime = _runtime;
    // Remove refuses an account that still holds guards or routes.
    if runtime.forget(A).is_ok() {
        return Err("forget accepted an unreleased account".into());
    }
    // A subnet rule into A's own table left by an older build (no `iif lo`)
    // is removed at Quit too.
    let journal: serde_json::Value = serde_json::from_slice(
        &std::fs::read("/var/lib/tailweave/journal.json").map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let slot = journal["entries"][A]["slot"]
        .as_u64()
        .ok_or("journal slot")?;
    let table = (52200 + slot).to_string();
    ip(&[
        "rule",
        "add",
        "pref",
        "5263",
        "to",
        "198.51.100.0/24",
        "table",
        &table,
    ])?;
    // A foreign policy rule appearing (e.g. a VPN) must not block teardown.
    ip(&[
        "rule",
        "add",
        "pref",
        "100",
        "to",
        "198.51.100.7/32",
        "table",
        "60000",
    ])?;
    let quit = runtime.shutdown();
    ip(&[
        "rule",
        "del",
        "pref",
        "100",
        "to",
        "198.51.100.7/32",
        "table",
        "60000",
    ])?;
    quit?;
    for id in [A, B] {
        if std::path::Path::new(&format!("/etc/netns/tw-{id}")).exists() {
            return Err("shutdown left the namespace resolver directory".into());
        }
    }
    let rules = format!(
        "{}{}",
        ip(&["-4", "rule", "show"])?,
        ip(&["-6", "rule", "show"])?
    );
    for pref in ["5257:", "5258:", "5260:", "5263:", "5265:"] {
        if rules.contains(pref) {
            return Err(format!("shutdown left policy rule {pref}: {rules}"));
        }
    }
    if std::path::Path::new("/sys/class/net/twdns").exists() {
        return Err("shutdown left the DNS link".into());
    }
    if cmd("/usr/sbin/nft", &["list", "table", "inet", "tailweave_dns"]).is_ok() {
        return Err("shutdown left the DNS link firewall".into());
    }
    if std::path::Path::new("/run/tailweave/host-dns.pid").exists() {
        return Err("shutdown left the resolver PID record".into());
    }
    if !ip(&["route", "show", "table", "52100"])
        .map(|o| o.trim().is_empty())
        .unwrap_or(true)
    {
        return Err("shutdown left guard routes".into());
    }
    if cmd("/bin/nslookup", &["node.a.example.test", "127.0.0.153"]).is_ok() {
        return Err("shutdown left the owned resolver answering".into());
    }
    assert!(ip(&["route", "show", "203.0.113.42/32"])?.contains("203.0.113.42"));
    println!("QUIT_REMOVES_OLDER_BUILD_SUBNET_RULES_OK");
    // Remove (x): released accounts leave the journal and their login state.
    runtime.forget(B)?;
    let journal =
        std::fs::read_to_string("/var/lib/tailweave/journal.json").map_err(|e| e.to_string())?;
    if journal.contains(B) || std::path::Path::new(&format!("/var/lib/tailweave/{B}")).exists() {
        return Err("forget left the account's journal entry or state".into());
    }
    println!("REMOVE_FREES_SLOT_AND_LOGIN_STATE_OK");
    drop(runtime);
    // A released journal adopts a new uplink/bootstrap (laptop roaming).
    let roamed = Runtime::new(1000, "eth0", "10.0.2.2".parse().unwrap())?;
    drop(roamed);
    println!("QUIT_RELEASES_ALL_HOST_STATE_AND_ADOPTS_NEW_UPLINK_OK");
    println!("FOREIGN_RESOURCE_PRESERVED_OK");
    println!("FIXTURE_PACKET_SUITE_OK");
    Ok(())
}
// A read-only LocalAPI TEST DOUBLE. The real official CLI still parses its responses.
fn external_fixture() -> Result<()> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    std::fs::create_dir_all("/run/tailscale").map_err(|e| e.to_string())?;
    let managed_b = std::env::args().nth(1).as_deref() == Some("--managed-fixture-b");
    let managed = managed_b || std::env::args().nth(1).as_deref() == Some("--managed-fixture");
    let socket = if managed {
        format!(
            "/run/tailweave/{}/tailscaled.sock",
            if managed_b { B } else { A }
        )
    } else {
        "/run/tailscale/tailscaled.sock".into()
    };
    if managed {
        std::fs::remove_file(&socket).map_err(|e| e.to_string())?;
    }
    let listener = UnixListener::bind(&socket).map_err(|e| e.to_string())?;
    for incoming in listener.incoming() {
        let mut stream = incoming.map_err(|e| e.to_string())?;
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|e| e.to_string())?;
        let mut bytes = [0; 8192];
        let mut n = stream.read(&mut bytes).map_err(|e| e.to_string())?;
        // Complete a small request body (only the private-resolver fixture's
        // explicit preference edits carry one).
        loop {
            let head = String::from_utf8_lossy(&bytes[..n]).to_string();
            let Some(end) = head.find("\r\n\r\n") else {
                break;
            };
            let length = head[..end]
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            let chunked = head[..end]
                .to_ascii_lowercase()
                .contains("transfer-encoding: chunked");
            let complete = if chunked {
                head[end..].contains("\r\n0\r\n\r\n")
            } else {
                n >= end + 4 + length
            };
            if complete || n == bytes.len() {
                break;
            }
            let more = stream.read(&mut bytes[n..]).map_err(|e| e.to_string())?;
            if more == 0 {
                break;
            }
            n += more;
        }
        let request = String::from_utf8_lossy(&bytes[..n]);
        let first = request.lines().next().unwrap_or_default();
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("/run/external-api.log")
            .map_err(|e| e.to_string())?;
        writeln!(log, "{first}").map_err(|e| e.to_string())?;
        let path = first
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .split('?')
            .next()
            .unwrap_or_default();
        let mut response = match path {
            "/localapi/v0/status" => {
                serde_json::json!({"Version":"1.104.6", "BackendState":"Running", "Self":{"ID":"self", "UserID":1, "DNSName":"self.personal.example.test.", "TailscaleIPs":["100.99.0.1","fd7a:115c:a1e0::99"]}, "User":{"1":{"ID":1,"LoginName":"personal@example.test"}}, "CurrentTailnet":{"Name":"personal.example.test", "MagicDNSEnabled":true,"MagicDNSSuffix":"personal.example.test"}, "Peer": {"nodekey:1111111111111111111111111111111111111111111111111111111111111111":{"ID":"peer","UserID":1,"TailscaleIPs":["100.99.0.2","fd7a:115c:a1e0::100"]}}})
            }
            "/localapi/v0/prefs" => serde_json::json!({"CorpDNS":true}),
            "/localapi/v0/check-prefs"
                if managed && std::path::Path::new("/run/managed-prefs").exists() =>
            {
                serde_json::json!({})
            }
            "/localapi/v0/dns-config" => {
                serde_json::json!({"Routes":{"personal.example.test":[],"corp.personal.example.test":[{"Addr":"100.99.0.1"}]},"Domains":["personal.example.test"]})
            }
            "/localapi/v0/dns-osconfig" => {
                serde_json::json!({"Nameservers":["100.99.0.1"],"MatchDomains":["personal.example.test"]})
            }
            _ => {
                return Err(format!(
                    "unexpected official read-only API request: {first}"
                ))
            }
        };
        if managed {
            match path {
                "/localapi/v0/status" => {
                    response["CurrentTailnet"]["Name"] = serde_json::json!("a.example.test");
                    response["CurrentTailnet"]["MagicDNSSuffix"] =
                        serde_json::json!("a.example.test");
                    response["Self"]["DNSName"] = serde_json::json!("self.a.example.test.");
                    response["Self"]["TailscaleIPs"] =
                        serde_json::json!(["100.64.0.1", "fd7a:115c:a1e0::1"]);
                    response["Peer"]["nodekey:1111111111111111111111111111111111111111111111111111111111111111"]["TailscaleIPs"] = serde_json::json!(["100.64.0.77", "fd7a:115c:a1e0::77"]);
                }
                "/localapi/v0/dns-config" => {
                    response = serde_json::json!({"Routes":{"corp.example.test":[{"Addr":"100.100.100.100"}]},"Domains":["a.example.test"]})
                }
                "/localapi/v0/prefs" => response = serde_json::json!({"CorpDNS":false}),
                _ => {}
            }
            if std::path::Path::new("/run/managed-supported").exists() {
                match path {
                    "/localapi/v0/status" => response["Peer"]["nodekey:1111111111111111111111111111111111111111111111111111111111111111"]["TailscaleIPs"] = serde_json::json!(["100.64.0.2", "fd7a:115c:a1e0::2"]),
                    "/localapi/v0/dns-config" => response = serde_json::json!({"Routes":{"corp.example.test":[{"Addr":"9.9.9.9"}],"nested.corp.example.test":[{"Addr":"2620:fe::fe"}],"peer.example.test":[{"Addr":"100.64.0.2"}],"dual.example.test":[{"Addr":"9.9.9.9"},{"Addr":"2620:fe::fe"}]},"Domains":["a.example.test"]}),
                _ => {}
                }
            }
        }
        if managed
            && std::path::Path::new("/run/managed-retired").exists()
            && path == "/localapi/v0/dns-config"
        {
            response["Routes"]
                .as_object_mut()
                .unwrap()
                .remove("peer.example.test");
            response["Routes"]
                .as_object_mut()
                .unwrap()
                .remove("nested.corp.example.test");
        }
        if managed
            && !managed_b
            && std::path::Path::new("/run/managed-capacity").exists()
            && path == "/localapi/v0/dns-config"
        {
            let mut domains = vec![serde_json::json!("a.example.test")];
            domains.extend(
                (0..if std::path::Path::new("/compat-test").exists() {
                    250
                } else {
                    252
                })
                    .map(|i| serde_json::json!(format!("retained-{i}.example.test"))),
            );
            if std::path::Path::new("/run/managed-overflow").exists() {
                domains.push(serde_json::json!("new-overflow.example.test"));
                response["Routes"]["corp.example.test"] =
                    serde_json::json!([{"Addr":"100.64.0.2"}]);
            }
            response["Domains"] = domains.into();
        }
        if managed
            && !managed_b
            && std::path::Path::new("/run/managed-change-upstream").exists()
            && path == "/localapi/v0/dns-config"
        {
            response["Routes"]["corp.example.test"] = serde_json::json!([{"Addr":"100.64.0.2"}]);
        }
        if managed_b {
            match path {
                "/localapi/v0/status" => {
                    response["CurrentTailnet"]["Name"] = serde_json::json!("b.example.test");
                    response["CurrentTailnet"]["MagicDNSSuffix"] =
                        serde_json::json!("b.example.test");
                    response["Self"]["DNSName"] = serde_json::json!("self.b.example.test.");
                    response["Peer"]["nodekey:1111111111111111111111111111111111111111111111111111111111111111"]["TailscaleIPs"] = serde_json::json!(["100.64.0.3","fd7a:115c:a1e0::3"]);
                }
                "/localapi/v0/dns-config" => {
                    response = serde_json::json!({"Routes":{},"Domains":["b.example.test"]})
                }
                _ => {}
            }
        }
        // Labelled private-resolver fixture: the managed daemon may receive
        // exactly the subnet-acceptance preference edit, recorded for asserts.
        let private = managed && std::path::Path::new("/run/managed-private").exists();
        if private {
            match path {
                "/localapi/v0/status" => {
                    response["Peer"]["nodekey:1111111111111111111111111111111111111111111111111111111111111111"]["PrimaryRoutes"] = serde_json::json!(["10.77.0.0/24", "10.77.0.0/16", "fd77:1::/64"]);
                }
                "/localapi/v0/dns-config" => {
                    // Same suffix, so the retained-domain budget is unchanged.
                    response["Routes"]["corp.example.test"] =
                        serde_json::json!([{"Addr":"10.77.0.53"}]);
                }
                _ => {}
            }
        }
        // Labelled overlap fixture: B claims a domain A already holds.
        if managed_b
            && std::path::Path::new("/run/managed-b-overlap").exists()
            && path == "/localapi/v0/dns-config"
        {
            response["Routes"]["corp.example.test"] = serde_json::json!([{"Addr":"100.64.0.3"}]);
        }
        // Labelled HTTP (peer DNS-over-HTTP) split resolver fixture.
        if managed
            && !managed_b
            && std::path::Path::new("/run/managed-doh").exists()
            && path == "/localapi/v0/dns-config"
        {
            response["Routes"]["corp.example.test"] =
                serde_json::json!([{"Addr":"http://100.64.0.2:8053/dns-query"}]);
        }
        // Labelled fixture: a peer whose addresses lie outside Tailscale's
        // ranges (a compromised or misbehaving control plane).
        if managed
            && !managed_b
            && std::path::Path::new("/run/managed-foreign-peer").exists()
            && path == "/localapi/v0/status"
        {
            response["Peer"]
                ["nodekey:2222222222222222222222222222222222222222222222222222222222222222"] = serde_json::json!({"ID":"foreign","UserID":1,"TailscaleIPs":["198.51.100.77","2001:db8::77"]});
        }
        let prefs = managed && std::path::Path::new("/run/managed-prefs").exists();
        if prefs && first.starts_with("POST /localapi/v0/check-prefs ") {
            response = serde_json::json!({});
        } else if prefs && first.starts_with("PATCH /localapi/v0/prefs ") {
            let route_all = request.contains("\"RouteAll\":true");
            writeln!(log, "accept-routes={route_all}").map_err(|e| e.to_string())?;
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open("/run/accept-routes.log")
                .and_then(|mut f| writeln!(f, "{route_all}"))
                .map_err(|e| e.to_string())?;
            response = serde_json::json!({"RouteAll":route_all,"CorpDNS":false});
        } else {
            assert!(
                first.starts_with("GET "),
                "external daemon mutation attempted"
            );
        }
        let body = response.to_string();
        write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).map_err(|e|e.to_string())?;
    }
    Ok(())
}
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--capture-foreign") {
        let snapshot = foreign_snapshot().expect("initial foreign snapshot");
        std::fs::write("/run/foreign-before.json", snapshot.to_string()).unwrap();
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--external-fixture")
        || std::env::args().nth(1).as_deref() == Some("--managed-fixture")
        || std::env::args().nth(1).as_deref() == Some("--managed-fixture-b")
    {
        if let Err(e) = external_fixture() {
            eprintln!("EXTERNAL_FIXTURE_FAILED: {e}");
            std::process::exit(1);
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--recover") {
        if let Err(e) = recover() {
            eprintln!("RECOVERY_FAILED: {e}");
            std::process::exit(1);
        }
        return;
    }
    let probe = std::env::args().nth(1).as_deref() == Some("--auth-probe");
    if let Err(e) = if probe { auth_probe() } else { test() } {
        eprintln!("FIXTURE_FAILED: {e}");
        std::process::exit(1);
    }
}
/// Fixture RFC 8484 server at the peer's overlay address: answers A
/// 100.64.0.45 (or 100 records for names starting with "big", larger than
/// one UDP answer) and logs each request line.
fn doh_fixture(stop: std::sync::Arc<std::sync::atomic::AtomicBool>) -> Result<()> {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    let netns = std::fs::File::open("/run/netns/fictional0").map_err(|e| e.to_string())?;
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        if unsafe { libc::setns(netns.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            let _ = tx.send(Err("setns".to_string()));
            return;
        }
        let listener = match std::net::TcpListener::bind("100.64.0.2:8053") {
            Ok(l) => l,
            Err(e) => {
                let _ = tx.send(Err(e.to_string()));
                return;
            }
        };
        let _ = listener.set_nonblocking(true);
        let _ = tx.send(Ok(()));
        while !stop.load(std::sync::atomic::Ordering::SeqCst) {
            let Ok((mut s, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(20));
                continue;
            };
            let _ = s.set_nonblocking(false);
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let (head, body) = loop {
                let Ok(n) = s.read(&mut buf) else {
                    break (String::new(), Vec::new());
                };
                if n == 0 {
                    break (String::new(), Vec::new());
                }
                raw.extend_from_slice(&buf[..n]);
                if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..i]).to_string();
                    let len = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if raw.len() >= i + 4 + len {
                        break (head, raw[i + 4..i + 4 + len].to_vec());
                    }
                }
            };
            let first = head.lines().next().unwrap_or_default().to_string();
            let _ = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open("/run/doh.log")
                .and_then(|mut f| writeln!(f, "{first}"));
            if body.len() < 17 {
                continue;
            }
            let mut end = 12;
            while end < body.len() && body[end] != 0 {
                end += 1 + body[end] as usize;
            }
            end += 5;
            let big = body.get(13..16) == Some(b"big");
            let count: u16 = if big { 100 } else { 1 };
            let mut answer = body[..end.min(body.len())].to_vec();
            answer[2] = 0x81;
            answer[3] = 0x80;
            answer[6..8].copy_from_slice(&count.to_be_bytes());
            answer[8..12].fill(0);
            for i in 0..count {
                answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 100, 64]);
                answer.extend_from_slice(&if big { [1, i as u8] } else { [0, 45] });
            }
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", answer.len());
            let _ = s.write_all(&answer);
        }
    });
    rx.recv_timeout(Duration::from_secs(5))
        .map_err(|e| e.to_string())?
}
/// Bytes of a large HTTP reply fetched by a host application from the
/// fixture peer (through the profile namespace).
fn host_tcp_large_reply() -> Result<usize> {
    use std::io::{Read, Write};
    let mut query = vec![0x42, 0x43, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["big", "corp", "example", "test"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    let mut s = std::net::TcpStream::connect_timeout(
        &"100.64.0.2:8053".parse().unwrap(),
        Duration::from_secs(5),
    )
    .map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let mut request = format!("POST /dns-query HTTP/1.1\r\nHost: 100.64.0.2:8053\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", query.len()).into_bytes();
    request.extend_from_slice(&query);
    s.write_all(&request).map_err(|e| e.to_string())?;
    let mut reply = Vec::new();
    s.read_to_end(&mut reply)
        .map_err(|e| format!("large reply stalled: {e}"))?;
    Ok(reply.len())
}
/// Answer-record count of an A query sent over DNS-over-TCP.
fn tcp_dns_answers(server: &str, name: &str) -> Result<u16> {
    use std::io::{Read, Write};
    let mut query = vec![0x42, 0x42, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    let mut s = std::net::TcpStream::connect(server).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&query);
    s.write_all(&framed).map_err(|e| e.to_string())?;
    let mut len = [0u8; 2];
    s.read_exact(&mut len).map_err(|e| e.to_string())?;
    let mut reply = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut reply).map_err(|e| e.to_string())?;
    if reply.len() < 12 || reply[..2] != [0x42, 0x42] {
        return Err("invalid TCP DNS reply".into());
    }
    Ok(u16::from_be_bytes([reply[6], reply[7]]))
}
/// Native peer DNS-over-HTTP split resolver: bridged from the namespace,
/// reached only through the tailnet, TCP retry for large answers, and
/// removed when the route disappears.
fn http_split_resolver(rt: &mut Runtime) -> Result<()> {
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    doh_fixture(stop.clone())?;
    std::fs::write("/run/managed-doh", "labelled fixture").map_err(|e| e.to_string())?;
    // The fixture LocalAPI runs only during a refresh: use its reply.
    let status = fixture_refresh(rt, A)?;
    if status["http_dns_resolvers"] != 1 || !status["http_dns"].is_null() {
        return Err(format!("HTTP resolver not bridged: {status}"));
    }
    let answer = cmd("/bin/nslookup", &["doh.corp.example.test", "127.0.0.153"])?;
    if !answer.contains("100.64.0.45") {
        return Err(format!("HTTP split resolver answer missing: {answer}"));
    }
    // Large answers over DNS-over-TCP through both resolvers to the bridge.
    let big = tcp_dns_answers("127.0.0.153:53", "big.corp.example.test")?;
    if big != 100 {
        return Err(format!("large HTTP DNS answer over TCP had {big} records"));
    }
    let log = std::fs::read_to_string("/run/doh.log").unwrap_or_default();
    if !log.lines().any(|l| l == "POST /dns-query HTTP/1.1") {
        return Err(format!("bridge did not use RFC 8484 POST: {log}"));
    }
    println!("HTTP_SPLIT_RESOLVER_BRIDGED_THROUGH_TAILNET_OK");
    // Another account claiming the same domain: the holder keeps it, the
    // later account activates without it and reports the skip.
    std::fs::write("/run/managed-b-overlap", "labelled fixture").map_err(|e| e.to_string())?;
    let overlap = fixture_refresh(rt, B);
    std::fs::remove_file("/run/managed-b-overlap").map_err(|e| e.to_string())?;
    let overlap = overlap?;
    let host_dns = std::fs::read_to_string("/run/tailweave/dns.conf").map_err(|e| e.to_string())?;
    let target = |suffix: &str| -> Vec<String> {
        host_dns
            .lines()
            .filter_map(|l| l.strip_prefix(&format!("server=/{suffix}/")))
            .map(str::to_string)
            .collect()
    };
    // The shared domain keeps exactly one route, to A's namespace, not B's.
    let (corp, b) = (target("corp.example.test"), target("b.example.test"));
    if overlap["used_by_another_account"]["dns_domains"] != serde_json::json!(["corp.example.test"])
        || corp.len() != 1
        || b.len() != 1
        || corp == b
    {
        return Err(format!(
            "shared domain not kept by its holder: {overlap} {corp:?} {b:?}"
        ));
    }
    if !fixture_refresh(rt, B)?["used_by_another_account"].is_null() {
        return Err("conflict note kept after the overlap ended".into());
    }
    println!("SHARED_DOMAIN_KEPT_BY_FIRST_ACCOUNT_OK");
    // Host TCP through the namespace into a 1280-byte tailnet tun: large
    // segments only fit with MSS clamping.
    // Model the tun limit on the peer side: no segment above 1280 bytes
    // leaves the peer (GSO capped so the check sees real segments).
    let peer_nft = |rule: &str| ip(&["netns", "exec", "fictional0", "/usr/sbin/nft", rule]);
    ns(
        "fictional0",
        &["link", "set", "fixture-peer", "gso_max_size", "1280"],
    )?;
    peer_nft("add table ip fixture_mtu")?;
    peer_nft("add chain ip fixture_mtu out { type filter hook output priority 0; }")?;
    peer_nft("add rule ip fixture_mtu out ip length > 1280 counter drop")?;
    let tw = format!("tw-{A}");
    ns(&tw, &["link", "set", "tw0", "mtu", "1280"])?;
    let large = host_tcp_large_reply();
    ns(&tw, &["link", "set", "tw0", "mtu", "1500"])?;
    peer_nft("delete table ip fixture_mtu")?;
    ns(
        "fictional0",
        &["link", "set", "fixture-peer", "gso_max_size", "65536"],
    )?;
    let large = large?;
    if large < 1600 {
        return Err(format!(
            "large TCP reply truncated through the tailnet tun: {large} bytes"
        ));
    }
    println!("HOST_TCP_THROUGH_SMALLER_TAILNET_MTU_CLAMPED_OK");
    // Upstream gone: the question is answered with a failure, never by
    // another resolver.
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    thread::sleep(Duration::from_millis(300));
    let failed =
        cmd("/bin/nslookup", &["gone.corp.example.test", "127.0.0.153"]).unwrap_or_default();
    if failed.contains("100.64.") {
        return Err(format!("stopped HTTP resolver still answered: {failed}"));
    }
    std::fs::remove_file("/run/managed-doh").map_err(|e| e.to_string())?;
    if fixture_refresh(rt, A)?["http_dns_resolvers"] != 0 {
        return Err("HTTP DNS bridge kept after the route was removed".into());
    }
    println!("HTTP_SPLIT_RESOLVER_FAILS_CLOSED_AND_STOPS_OK");
    Ok(())
}
fn ownership_inspection_failures(rt: &mut Runtime) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let journal: serde_json::Value = serde_json::from_slice(
        &std::fs::read("/var/lib/tailweave/journal.json").map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let table = format!("tw_{}", journal["entries"][B]["slot"].as_u64().unwrap());
    let namespace = format!("/run/netns/tw-{B}");
    let before = cmd("/usr/sbin/nft", &["-j", "list", "table", "inet", &table])?;
    let pids = ip(&["netns", "pids", &format!("tw-{B}")])?;
    for (tool, wrapper) in [
        (
            "/usr/sbin/nft",
            r#"#!/bin/sh
if [ "$1" = "-j" ] && [ "$2" = "list" ] && [ "$3" = "table" ]; then exit 1; fi
exec /usr/sbin/nft-real "$@"
"#,
        ),
        (
            "/usr/sbin/nft",
            r#"#!/bin/sh
if [ "$1" = "-j" ] && [ "$2" = "list" ] && [ "$3" = "tables" ]; then exit 1; fi
exec /usr/sbin/nft-real "$@"
"#,
        ),
        (
            "/usr/bin/ip",
            r#"#!/bin/sh
if [ "$1" = "-j" ] && [ "$2" = "link" ]; then exit 1; fi
exec /usr/bin/ip-real "$@"
"#,
        ),
    ] {
        let real = format!("{tool}-real");
        std::fs::rename(tool, &real).map_err(|e| e.to_string())?;
        std::fs::write(tool, wrapper).map_err(|e| e.to_string())?;
        std::fs::set_permissions(tool, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
        let refused = rt.disconnect(B);
        std::fs::remove_file(tool).map_err(|e| e.to_string())?;
        std::fs::rename(&real, tool).map_err(|e| e.to_string())?;
        assert!(
            refused.is_err(),
            "ownership inspection failure accepted: {tool}"
        );
        assert!(std::path::Path::new(&namespace).exists());
        assert_eq!(
            before,
            cmd("/usr/sbin/nft", &["-j", "list", "table", "inet", &table])?
        );
        assert_eq!(
            pids,
            ip(&["netns", "pids", &format!("tw-{B}")])?,
            "inspection failure killed an owned child"
        );
        ping("100.64.0.3")?;
    }
    println!("ALL_OWNERSHIP_INSPECTION_FAILURES_ABORT_BEFORE_KILL_DELETE_OK");
    Ok(())
}
fn test() -> Result<()> {
    println!("FICTIONAL FIXTURES — real VM kernel packets, NOT authenticated Tailscale");
    let mut rt = Runtime::new(1000, "eth0", "10.0.2.3".parse().unwrap())?;
    if std::path::Path::new("/run/netns/tw-11111111111111111111111111111111").exists() {
        return Err("broker SIGKILL recovery left the official daemon namespace".into());
    }
    println!("BROKER_SIGKILL_OFFICIAL_DAEMON_RECOVERY_OK");
    // Inject an executor failure after namespace/veth creation, before nftables install.
    use std::os::unix::fs::PermissionsExt;
    std::fs::rename("/usr/sbin/nft", "/usr/sbin/nft-real").map_err(|e| e.to_string())?;
    std::fs::write(
        "/usr/sbin/nft",
        r#"#!/bin/sh
if [ "$1" = "-f" ]; then touch /run/nft-mutation-failed; exit 1; fi
exec /usr/sbin/nft-real "$@"
"#,
    )
    .map_err(|e| e.to_string())?;
    std::fs::set_permissions("/usr/sbin/nft", std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    let failure = rt.connect("cccccccccccccccccccccccccccccccc");
    std::fs::remove_file("/usr/sbin/nft").map_err(|e| e.to_string())?;
    std::fs::rename("/usr/sbin/nft-real", "/usr/sbin/nft").map_err(|e| e.to_string())?;
    assert!(std::path::Path::new("/run/nft-mutation-failed").exists());
    assert!(
        failure
            .as_ref()
            .unwrap_err()
            .contains("activation rolled back"),
        "{failure:?}"
    );
    assert!(!std::path::Path::new("/run/netns/tw-cccccccccccccccccccccccccccccccc").exists());
    println!("INJECTED_NFT_FAILURE_ROLLBACK_OK");
    fixture(
        &mut rt,
        A,
        0,
        "100.64.0.2",
        "fd7a:115c:a1e0::2",
        "a.example.test",
        true,
    )?;
    fixture(
        &mut rt,
        B,
        1,
        "100.64.0.3",
        "fd7a:115c:a1e0::3",
        "b.example.test",
        true,
    )?;
    ownership_inspection_failures(&mut rt)?;
    thread::sleep(Duration::from_millis(200));
    for addr in [
        "100.64.0.2",
        "100.64.0.3",
        "fd7a:115c:a1e0::2",
        "fd7a:115c:a1e0::3",
    ] {
        println!("{}", ping(addr)?);
    }
    let mut flows = vec![];
    for address in [
        "100.64.0.2",
        "100.64.0.3",
        "fd7a:115c:a1e0::2",
        "fd7a:115c:a1e0::3",
    ] {
        flows.push(
            Command::new("/bin/ping")
                .args(["-c", "3", "-W", "2", address])
                .stdout(Stdio::null())
                .spawn()
                .map_err(|e| e.to_string())?,
        );
    }
    for mut flow in flows {
        assert!(flow.wait().map_err(|e| e.to_string())?.success());
    }
    if std::path::Path::new("/compat-test").exists() {
        assert!(
            std::net::UdpSocket::bind("127.0.0.54:53").is_err(),
            "resolved proxy UDP listener not running"
        );
        assert!(
            std::net::TcpListener::bind("127.0.0.54:53").is_err(),
            "resolved proxy TCP listener not running"
        );
        let bypass = ip(&["route", "get", "100.64.0.2", "mark", "0x80000"])?;
        assert!(
            bypass.contains("dev eth0"),
            "personal transport mark bypass was intercepted: {bypass}"
        );
        let selected = ip(&["-6", "route", "get", "fd7a:115c:a1e0::2"])?;
        assert!(
            selected.contains("table 522"),
            "personal IPv6 summary outranked managed destination: {selected}"
        );
        for (peer, dns) in [
            ("100.99.0.1", "a.example.test"),
            ("fd7a:115c:a1e0::100", "a.example.test"),
            ("100.64.0.42", "personal.example.test"),
            ("100.64.0.42", "corp.personal.example.test"),
        ] {
            assert!(
                rt.publish_observed(A, vec![peer.parse().unwrap()], dns)
                    .is_err(),
                "external destination/domain conflict accepted"
            );
        }
        ip(&[
            "-6",
            "route",
            "add",
            "fd7a:115c:a1e0::/64",
            "dev",
            "tailscale0",
            "table",
            "52",
        ])?;
        let overlapping = rt.publish_observed(
            A,
            vec!["fd7a:115c:a1e0::2".parse().unwrap()],
            "a.example.test",
        );
        ip(&[
            "-6",
            "route",
            "del",
            "fd7a:115c:a1e0::/64",
            "dev",
            "tailscale0",
            "table",
            "52",
        ])?;
        assert!(
            overlapping.is_err(),
            "real foreign IPv6 subnet route was mistaken for a summary"
        );
        println!("EXTERNAL_SELF_PEER_SUFFIX_CONFLICT_AND_MARK_BYPASS_OK");
    }
    println!("DUAL_STACK_SIMULTANEOUS_PACKET_OK");
    for (name, expected) in [
        ("node.a.example.test", "100.64.0.2"),
        ("node.b.example.test", "100.64.0.3"),
    ] {
        let response = cmd("/bin/nslookup", &[name, "127.0.0.153"])?;
        if !response.contains(expected) {
            return Err(format!("wrong DNS fixture response: {response}"));
        }
        println!("{response}");
    }
    println!("ISOLATED_DNS_PACKET_OK");
    unprivileged_dns()?;
    // Actual production Refresh through the official CLI, backed by a labelled
    // read-only LocalAPI double. New peers must not be published on refusal.
    let before_pids = ip(&["netns", "pids", &format!("tw-{A}")])?;
    assert!(
        !before_pids.trim().is_empty(),
        "fixture has no live managed child"
    );
    let mut before = Vec::new();
    for args in [
        vec!["-j", "route", "show", "table", "52100"],
        vec!["-6", "-j", "route", "show", "table", "52100"],
        vec!["-j", "route", "show", "table", "52202"],
        vec!["-6", "-j", "route", "show", "table", "52202"],
        vec!["-j", "route", "show", "table", "52203"],
        vec!["-6", "-j", "route", "show", "table", "52203"],
        vec!["-j", "rule"],
        vec!["-6", "-j", "rule"],
    ] {
        before.push(ip(&args)?);
    }
    let journal = std::fs::read("/var/lib/tailweave/journal.json").map_err(|e| e.to_string())?;
    let dns_config = std::fs::read("/run/tailweave/dns.conf").map_err(|e| e.to_string())?;
    let resolved_before = if std::path::Path::new("/compat-test").exists() {
        Some(cmd(
            "/usr/bin/resolvectl",
            &["--no-pager", "domain", "twdns"],
        )?)
    } else {
        None
    };
    let mut api = Command::new("/usr/bin/tailweave-vm-tests")
        .arg("--managed-fixture")
        .spawn()
        .map_err(|e| e.to_string())?;
    thread::sleep(Duration::from_millis(200));
    let refreshed = rt.refresh(A);
    let _ = api.kill();
    let _ = api.wait();
    let error = refreshed.expect_err("managed corporate split DNS must refuse before publication");
    assert!(error.contains("DNS_CONFIGURATION_UNSUPPORTED"), "{error}");
    assert_eq!(before_pids, ip(&["netns", "pids", &format!("tw-{A}")])?);
    for (index, args) in [
        vec!["-j", "route", "show", "table", "52100"],
        vec!["-6", "-j", "route", "show", "table", "52100"],
        vec!["-j", "route", "show", "table", "52202"],
        vec!["-6", "-j", "route", "show", "table", "52202"],
        vec!["-j", "route", "show", "table", "52203"],
        vec!["-6", "-j", "route", "show", "table", "52203"],
        vec!["-j", "rule"],
        vec!["-6", "-j", "rule"],
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(before[index], ip(args)?, "refusal changed routes/rules");
    }
    assert_eq!(
        journal,
        std::fs::read("/var/lib/tailweave/journal.json").map_err(|e| e.to_string())?
    );
    assert_eq!(
        dns_config,
        std::fs::read("/run/tailweave/dns.conf").map_err(|e| e.to_string())?
    );
    if let Some(before) = resolved_before {
        assert_eq!(
            before,
            cmd("/usr/bin/resolvectl", &["--no-pager", "domain", "twdns"])?
        );
    }
    ping("100.64.0.2")?;
    ping("fd7a:115c:a1e0::2")?;
    println!(
        "MANAGED_REFRESH_UNSUPPORTED_DNS_REFUSED_BEFORE_PUBLICATION_CHILD_AND_GUARDS_PRESERVED_OK"
    );
    // Real packet-serving, explicitly fictional upstreams. Public IPv6 is routed
    // through this fixture veth, NOT evidence of native IPv6 uplink support.
    prepare_split_upstreams()?;
    std::fs::write("/run/managed-supported", "labelled fixture").map_err(|e| e.to_string())?;
    let mut api = Command::new("/usr/bin/tailweave-vm-tests")
        .arg("--managed-fixture")
        .spawn()
        .map_err(|e| e.to_string())?;
    thread::sleep(Duration::from_millis(200));
    let refreshed = rt.refresh(A);
    let _ = api.kill();
    let _ = api.wait();
    refreshed?;
    for (name, expected) in [
        ("node.corp.example.test", "100.64.0.42"),
        ("node.nested.corp.example.test", "100.64.0.43"),
        ("node.peer.example.test", "100.64.0.44"),
        ("node.dual.example.test", "100.64.0.45"),
        ("node.a.example.test", "100.64.0.2"),
    ] {
        let answer = cmd("/bin/nslookup", &[name, "127.0.0.153"])?;
        assert!(
            answer.contains(expected),
            "managed forwarding wrong: {answer}"
        );
    }
    println!("MANAGED_REFRESH_SCOPED_PUBLIC_V4_V6_AND_PEER_DNS_PACKET_OK");
    // Review H1/N1. Observe what actually LEAVES on the uplink: postrouting
    // runs after the managed output policy, so dropped packets never reach it.
    let tw = format!("tw-{A}");
    let nft = |args: &[&str]| -> Result<String> {
        let mut all = vec!["netns", "exec", tw.as_str(), "/usr/sbin/nft"];
        all.extend_from_slice(args);
        cmd("/usr/bin/ip", &all)
    };
    let counted = |listing: &str, needle: &str| {
        listing.lines().any(|line| {
            line.contains(needle)
                && line.contains("counter packets ")
                && !line.contains("counter packets 0 ")
        })
    };
    nft(&[
        "add",
        "chain",
        "inet",
        "tw",
        "fixture_uplink_leak",
        "{ type filter hook postrouting priority 0; policy accept; }",
    ])?;
    for target in ["9.9.9.9", "10.77.0.53"] {
        nft(&[
            "add",
            "rule",
            "inet",
            "tw",
            "fixture_uplink_leak",
            "oifname",
            "tw-u",
            "ip",
            "daddr",
            target,
            "counter",
        ])?;
    }
    // N1: a PUBLIC split resolver is admitted for the uplink by exact
    // address and port (its route withdrawn here, so the uplink is used).
    ns(&tw, &["-4", "route", "del", "9.9.9.9/32", "dev", "tw0"])?;
    let _ = cmd(
        "/bin/nslookup",
        &["public.corp.example.test", "127.0.0.153"],
    );
    let output = nft(&["list", "chain", "inet", "tw", "output"])?;
    let leaked = nft(&["list", "chain", "inet", "tw", "fixture_uplink_leak"])?;
    if !counted(&output, "@uplink_dns4") || !counted(&leaked, "9.9.9.9") {
        return Err(format!(
            "public split resolver not admitted on the uplink: {output}{leaked}"
        ));
    }
    ns(&tw, &["-4", "route", "add", "9.9.9.9/32", "dev", "tw0"])?;
    println!("PUBLIC_SPLIT_RESOLVER_EXACT_UPLINK_ADMISSION_OK");
    // H1: a PRIVATE split resolver behind an advertised subnet route. Refresh
    // accepts routes only after admission; when the route disappears its
    // queries are dropped on the uplink, never forwarded out of it.
    std::fs::write("/run/managed-private", "labelled fixture").map_err(|e| e.to_string())?;
    std::fs::write("/run/managed-prefs", "labelled fixture").map_err(|e| e.to_string())?;
    ns(
        "fictional0",
        &["-4", "addr", "add", "10.77.0.53/32", "dev", "fixture-peer"],
    )?;
    ns(&tw, &["-4", "route", "add", "10.77.0.0/24", "dev", "tw0"])?;
    Command::new("/usr/bin/ip")
        .args([
            "netns",
            "exec",
            "fictional0",
            "/usr/sbin/dnsmasq",
            "--keep-in-foreground",
            "--conf-file=/dev/null",
            "--user=root",
            "--group=root",
            "--no-resolv",
            "--no-hosts",
            "--bind-interfaces",
            "--listen-address=10.77.0.53",
            "--pid-file=/run/private-resolver.pid",
            "--address=/corp.example.test/100.64.0.42",
            "--local=/corp.example.test/",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    thread::sleep(Duration::from_millis(300));
    // Owner opt-in subnet routing (native --accept-routes): host applications
    // reach the advertised subnet through this profile's namespace.
    rt.set_accept_routes(A, true)?;
    fixture_refresh(&mut rt, A)?;
    let rules = ip(&["-4", "rule", "show"])?;
    for needle in [
        "5257:\tfrom all iif twh",
        "5258:\tfrom all to 172.31.240.0/24 lookup main",
        "5263:\tfrom all to 10.77.0.0/24 iif lo lookup 522",
        "5263:\tfrom all to 10.77.0.0/16 iif lo lookup 522",
    ] {
        if !rules.contains(needle) {
            return Err(format!("subnet routing rule missing ({needle}): {rules}"));
        }
    }
    // Nested advertised prefixes are routed (nft sets collapsed) and IPv6
    // subnets get host rules too.
    if !ip(&["-6", "rule", "show"])?.contains("5263:\tfrom all to fd77:1::/64 iif lo lookup 522") {
        return Err("IPv6 subnet routing rule missing".into());
    }
    println!("SUBNET_ROUTING_NESTED_AND_IPV6_PREFIXES_OK");
    // Readback-driven reconciliation: a rule removed behind the broker's back
    // is reinstalled by the next Refresh instead of being assumed present.
    let table = rules
        .lines()
        .find(|l| l.contains("to 10.77.0.0/16 iif lo lookup "))
        .and_then(|l| l.rsplit(' ').next())
        .ok_or("subnet table missing")?
        .to_string();
    ip(&[
        "-4",
        "rule",
        "del",
        "pref",
        "5263",
        "to",
        "10.77.0.0/16",
        "iif",
        "lo",
        "table",
        &table,
    ])?;
    fixture_refresh(&mut rt, A)?;
    if !ip(&["-4", "rule", "show"])?.contains("5263:\tfrom all to 10.77.0.0/16 iif lo lookup 522") {
        return Err("subnet rule not reinstalled from kernel readback".into());
    }
    println!("SUBNET_ROUTING_READBACK_RECONCILES_OK");
    let host_reach = cmd("/bin/nslookup", &["host.corp.example.test", "10.77.0.53"])?;
    assert!(
        host_reach.contains("100.64.0.42"),
        "host application could not reach the advertised subnet: {host_reach}"
    );
    println!("SUBNET_ROUTING_HOST_APPLICATION_REACHES_ADVERTISED_SUBNET_OK");
    let accepted = std::fs::read_to_string("/run/accept-routes.log").unwrap_or_default();
    assert_eq!(
        accepted.lines().last(),
        Some("true"),
        "routes not accepted: {accepted}"
    );
    let answer = cmd(
        "/bin/nslookup",
        &["private.corp.example.test", "127.0.0.153"],
    )?;
    assert!(
        answer.contains("100.64.0.42"),
        "private resolver not used: {answer}"
    );
    ns(&tw, &["-4", "route", "del", "10.77.0.0/24", "dev", "tw0"])?;
    let withdrawn = cmd(
        "/bin/nslookup",
        &["withdrawn.corp.example.test", "127.0.0.153"],
    );
    assert!(
        !withdrawn.unwrap_or_default().contains("100.64.0.42"),
        "withdrawn private resolver still answered"
    );
    let output = nft(&["list", "chain", "inet", "tw", "output"])?;
    let leaked = nft(&["list", "chain", "inet", "tw", "fixture_uplink_leak"])?;
    if !counted(&output, "@resolvers4") {
        return Err(format!(
            "split resolver uplink drop not exercised after route withdrawal: {output}"
        ));
    }
    if counted(&leaked, "10.77.0.53") {
        return Err(format!(
            "private split resolver query left on the uplink: {leaked}"
        ));
    }
    ns(&tw, &["-4", "route", "add", "10.77.0.0/24", "dev", "tw0"])?;
    std::fs::remove_file("/run/managed-private").map_err(|e| e.to_string())?;
    rt.set_accept_routes(A, false)?;
    fixture_refresh(&mut rt, A)?;
    let rules = ip(&["-4", "rule", "show"])?;
    let rules6 = ip(&["-6", "rule", "show"])?;
    if rules.contains("5263:")
        || rules.contains("5258:")
        || rules6.contains("5263:")
        || rules6.contains("5258:")
    {
        return Err(format!(
            "subnet routing not removed after opt-out: {rules} {rules6}"
        ));
    }
    println!("SUBNET_ROUTING_OPT_OUT_REMOVES_HOST_RULES_OK");
    let accepted = std::fs::read_to_string("/run/accept-routes.log").unwrap_or_default();
    assert_eq!(
        accepted.lines().last(),
        Some("false"),
        "routes not released: {accepted}"
    );
    std::fs::remove_file("/run/managed-prefs").map_err(|e| e.to_string())?;
    ns(&tw, &["-4", "route", "del", "10.77.0.0/24", "dev", "tw0"])?;
    nft(&["flush", "chain", "inet", "tw", "fixture_uplink_leak"])?;
    nft(&["delete", "chain", "inet", "tw", "fixture_uplink_leak"])?;
    let pid = std::fs::read_to_string("/run/private-resolver.pid").map_err(|e| e.to_string())?;
    cmd("/bin/kill", &[pid.trim()])?;
    let answer = cmd("/bin/nslookup", &["back.corp.example.test", "127.0.0.153"])?;
    assert!(
        answer.contains("100.64.0.42"),
        "public plan not restored: {answer}"
    );
    println!("SPLIT_RESOLVER_ROUTE_WITHDRAWAL_DROPPED_ON_UPLINK_OK");
    http_split_resolver(&mut rt)?;
    foreign_peer_addresses(&mut rt)?;
    if std::path::Path::new("/compat-test").exists() {
        let answer = cmd("/bin/nslookup", &["node.corp.example.test"])?;
        assert!(
            answer.contains("100.64.0.42"),
            "production corporate DNS not system-routed: {answer}"
        );
        verify_foreign()?;
        println!("SYSTEM_CORPORATE_DNS_PRODUCTION_REFRESH_PACKET_OK");
    }
    // A matched, more-specific suffix MUST NOT fall through to its parent,
    // MagicDNS, another tailnet, bootstrap or the external system resolver.
    cmd(
        "/usr/bin/ip",
        &[
            "netns",
            "exec",
            &format!("tw-{A}"),
            "/usr/sbin/nft",
            "add",
            "chain",
            "inet",
            "tw",
            "fixture_dns_observation",
            "{ type filter hook output priority -30; policy accept; }",
        ],
    )?;
    cmd(
        "/usr/bin/ip",
        &[
            "netns",
            "exec",
            &format!("tw-{A}"),
            "/usr/sbin/nft",
            "add",
            "rule",
            "inet",
            "tw",
            "fixture_dns_observation",
            "oifname",
            "tw-u",
            "meta",
            "l4proto",
            "{ udp, tcp }",
            "th",
            "dport",
            "53",
            "counter",
        ],
    )?;
    let before_fallback = cmd(
        "/usr/bin/ip",
        &[
            "netns",
            "exec",
            &format!("tw-{A}"),
            "/usr/sbin/nft",
            "list",
            "chain",
            "inet",
            "tw",
            "fixture_dns_observation",
        ],
    )?;
    let pid =
        std::fs::read_to_string("/run/nested.corp.example.test.pid").map_err(|e| e.to_string())?;
    cmd("/bin/kill", &["-9", pid.trim()])?;
    assert!(cmd(
        "/bin/nslookup",
        &["failed.nested.corp.example.test", "127.0.0.153"]
    )
    .is_err());
    for path in [
        "/run/corp.example.test.log",
        "/run/peer.example.test.log",
        "/run/fictional0-dns.log",
        "/run/fictional1-dns.log",
    ] {
        let log = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        assert!(
            !log.contains("failed.nested.corp.example.test"),
            "protected query leaked to {path}"
        );
    }
    if std::path::Path::new("/compat-test").exists() {
        assert!(cmd("/bin/nslookup", &["failed.nested.corp.example.test"]).is_err());
        let log = std::fs::read_to_string("/run/personal-dns.log").map_err(|e| e.to_string())?;
        assert!(
            !log.contains("failed.nested.corp.example.test"),
            "protected failure leaked to external/default DNS"
        );
        verify_foreign()?;
    }
    assert_eq!(
        before_fallback,
        cmd(
            "/usr/bin/ip",
            &[
                "netns",
                "exec",
                &format!("tw-{A}"),
                "/usr/sbin/nft",
                "list",
                "chain",
                "inet",
                "tw",
                "fixture_dns_observation"
            ]
        )?
    );
    println!("MATCHED_SPLIT_DNS_FAILURE_NO_PARENT_MAGIC_OTHER_FALLBACK_OK");
    std::fs::write("/run/managed-retired", "labelled fixture").map_err(|e| e.to_string())?;
    let mut api = Command::new("/usr/bin/tailweave-vm-tests")
        .arg("--managed-fixture")
        .spawn()
        .map_err(|e| e.to_string())?;
    thread::sleep(Duration::from_millis(200));
    let refreshed = rt.refresh(A);
    let _ = api.kill();
    let _ = api.wait();
    refreshed?;
    for (name, log) in [
        ("retired.peer.example.test", "/run/peer.example.test.log"),
        (
            "retired.nested.corp.example.test",
            "/run/corp.example.test.log",
        ),
    ] {
        let denial = cmd("/bin/nslookup", &[name, "127.0.0.153"])
            .expect_err("retired domain remained active");
        assert!(
            denial.contains("NXDOMAIN"),
            "retired suffix must retain authoritative negative DNS: {denial}"
        );
        assert!(
            !std::fs::read_to_string(log)
                .map_err(|e| e.to_string())?
                .contains(name),
            "retired suffix leaked to old/parent upstream"
        );
    }
    println!("MANAGED_REFRESH_RETIRED_SPLIT_SUFFIX_AUTHORITATIVE_NEGATIVE_OK");
    // R1: reconnect allocation is NOT DNS publication, even after another
    // instance's successful production Refresh rebuilds all host DNS rules.
    rt.disconnect(A)?;
    for path in [
        "/run/fictional0.pid",
        "/run/corp.example.test.pid",
        "/run/nested.corp.example.test.pid",
        "/run/peer.example.test.pid",
    ] {
        if let Ok(pid) = std::fs::read_to_string(path) {
            let _ = cmd("/bin/kill", &["-9", pid.trim()]);
        }
    }
    ip(&["netns", "del", "fictional0"])?;
    fixture(
        &mut rt,
        A,
        0,
        "100.64.0.2",
        "fd7a:115c:a1e0::2",
        "a.example.test",
        false,
    )?;
    prepare_split_upstreams()?;
    fixture_refresh(&mut rt, B)?;
    cmd(
        "/usr/bin/ip",
        &[
            "netns",
            "exec",
            &format!("tw-{A}"),
            "/usr/sbin/nft",
            "add",
            "chain",
            "inet",
            "tw",
            "fixture_dns_observation",
            "{ type filter hook output priority -30; policy accept; }",
        ],
    )?;
    cmd(
        "/usr/bin/ip",
        &[
            "netns",
            "exec",
            &format!("tw-{A}"),
            "/usr/sbin/nft",
            "add",
            "rule",
            "inet",
            "tw",
            "fixture_dns_observation",
            "oifname",
            "tw-u",
            "meta",
            "l4proto",
            "{ udp, tcp }",
            "th",
            "dport",
            "53",
            "counter",
        ],
    )?;
    let before_reconnect_fallback = cmd(
        "/usr/bin/ip",
        &[
            "netns",
            "exec",
            &format!("tw-{A}"),
            "/usr/sbin/nft",
            "list",
            "chain",
            "inet",
            "tw",
            "fixture_dns_observation",
        ],
    )?;
    for name in [
        "before-republish.corp.example.test",
        "before-republish.nested.corp.example.test",
        "before-republish.peer.example.test",
    ] {
        let denial = cmd("/bin/nslookup", &[name, "127.0.0.153"])
            .expect_err("reconnect falsely published retained DNS");
        assert!(cmd("/bin/nslookup", &[name, "172.31.240.10"]).is_err());
        if std::path::Path::new("/compat-test").exists() {
            assert!(cmd("/bin/nslookup", &[name]).is_err());
        }
        for path in [
            "/run/fictional0-dns.log",
            "/run/fictional1-dns.log",
            "/run/corp.example.test.log",
            "/run/peer.example.test.log",
            "/run/nested.corp.example.test.log",
            "/run/personal-dns.log",
        ] {
            if let Ok(log) = std::fs::read_to_string(path) {
                assert!(!log.contains(name), "unpublished DNS query reached {path}");
            }
        }
        assert!(
            denial.contains("NXDOMAIN"),
            "retained negative lost: {denial}"
        );
    }
    assert_eq!(
        before_reconnect_fallback,
        cmd(
            "/usr/bin/ip",
            &[
                "netns",
                "exec",
                &format!("tw-{A}"),
                "/usr/sbin/nft",
                "list",
                "chain",
                "inet",
                "tw",
                "fixture_dns_observation"
            ]
        )?
    );
    fixture_refresh(&mut rt, A)?;
    assert!(cmd(
        "/bin/nslookup",
        &["republished.corp.example.test", "127.0.0.153"]
    )?
    .contains("100.64.0.42"));
    let denial = cmd(
        "/bin/nslookup",
        &["republished.nested.corp.example.test", "127.0.0.153"],
    )
    .expect_err("retired child reactivated beneath active parent");
    assert!(denial.contains("NXDOMAIN"), "{denial}");
    for path in ["/run/fictional0-dns.log", "/run/corp.example.test.log"] {
        assert!(!std::fs::read_to_string(path)
            .map_err(|e| e.to_string())?
            .contains("republished.nested.corp.example.test"));
    }
    println!("RECONNECT_OTHER_REFRESH_RETAINS_NEGATIVE_UNTIL_VALIDATED_REPUBLICATION_OK");
    // Save failure before commit must leave the old published plan untouched.
    let before_save_failure = dns_runtime_snapshot()?;
    std::fs::create_dir("/var/lib/tailweave/journal.new").map_err(|e| e.to_string())?;
    std::fs::write("/run/managed-change-upstream", "labelled fixture")
        .map_err(|e| e.to_string())?;
    let failed_save = fixture_refresh(&mut rt, A);
    std::fs::remove_dir("/var/lib/tailweave/journal.new").map_err(|e| e.to_string())?;
    std::fs::remove_file("/run/managed-change-upstream").map_err(|e| e.to_string())?;
    assert!(
        failed_save.is_err(),
        "journal persistence fault not reached"
    );
    assert_eq!(
        before_save_failure,
        dns_runtime_snapshot()?,
        "journal save refusal changed namespace DNS/publication/routes"
    );
    assert!(cmd(
        "/bin/nslookup",
        &["save-failure-control.corp.example.test", "127.0.0.153"]
    )?
    .contains("100.64.0.42"));
    println!("PRODUCTION_REFRESH_JOURNAL_SAVE_FAILURE_PRESERVES_LIVE_PLAN_OK");

    // Replacement startup fault: a failed operation must withdraw DNS
    // publication immediately, including on a later sibling Refresh.
    std::fs::rename("/usr/sbin/dnsmasq", "/usr/sbin/dnsmasq-real").map_err(|e| e.to_string())?;
    std::fs::write("/usr/sbin/dnsmasq", r#"#!/bin/sh
for arg in "$@"; do
 if [ "$arg" = "--conf-file=/run/tailweave/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/managed-dns.conf" ]; then
  printf reached > /run/dns-start-fault-reached
  exit 1
 fi
done
exec /usr/sbin/dnsmasq-real "$@"
"#).map_err(|e|e.to_string())?;
    std::fs::set_permissions("/usr/sbin/dnsmasq", std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    let failed_start = fixture_refresh(&mut rt, A);
    std::fs::remove_file("/usr/sbin/dnsmasq").map_err(|e| e.to_string())?;
    std::fs::rename("/usr/sbin/dnsmasq-real", "/usr/sbin/dnsmasq").map_err(|e| e.to_string())?;
    assert!(
        std::path::Path::new("/run/dns-start-fault-reached").exists(),
        "replacement start injection not reached"
    );
    assert!(
        failed_start.is_err(),
        "replacement startup failure not propagated"
    );
    for repeat in [false, true] {
        if repeat {
            fixture_refresh(&mut rt, B)?;
        }
        let host_dns =
            std::fs::read_to_string("/run/tailweave/dns.conf").map_err(|e| e.to_string())?;
        assert!(
            host_dns.contains("local=/corp.example.test/"),
            "failed replacement falsely left DNS published"
        );
        let denial = cmd(
            "/bin/nslookup",
            &["failed-start.corp.example.test", "127.0.0.153"],
        )
        .expect_err("failed replacement DNS remained active");
        assert!(
            denial.contains("NXDOMAIN"),
            "failed replacement lost local negative authority: {denial}"
        );
        if std::path::Path::new("/compat-test").exists() {
            assert!(cmd("/bin/nslookup", &["failed-start.corp.example.test"]).is_err());
            verify_foreign()?;
        }
    }
    fixture_refresh(&mut rt, A)?;
    assert!(cmd(
        "/bin/nslookup",
        &["start-recovery.corp.example.test", "127.0.0.153"]
    )?
    .contains("100.64.0.42"));
    println!("PRODUCTION_REFRESH_REPLACEMENT_START_FAILURE_WITHDRAWS_PUBLICATION_AND_RECOVERS_OK");

    // R2: full retained set accumulated through production Refresh. The next
    // valid current snapshot overflows only the retained union and changes a
    // live upstream; refusal must not replace the resolver or any live state.
    std::fs::write("/run/managed-capacity", "labelled fixture").map_err(|e| e.to_string())?;
    fixture_refresh(&mut rt, A)?;
    let before_overflow = dns_runtime_snapshot()?;
    std::fs::write("/run/managed-overflow", "labelled fixture").map_err(|e| e.to_string())?;
    let overflow = fixture_refresh(&mut rt, A).expect_err("retained domain ceiling not enforced");
    assert!(
        overflow.contains(if std::path::Path::new("/compat-test").exists() {
            "resolved DNS domain safety ceiling"
        } else {
            "retained DNS domain safety ceiling"
        }),
        "wrong refusal: {overflow}"
    );
    let after_overflow = dns_runtime_snapshot()?;
    let resolver_pid = "/run/tailweave/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/dns.pid";
    assert_eq!(
        before_overflow[resolver_pid], after_overflow[resolver_pid],
        "deterministic admission refusal replaced live namespace resolver"
    );
    assert_eq!(
        before_overflow, after_overflow,
        "deterministic admission refusal changed live DNS/journal/routes"
    );
    assert!(cmd(
        "/bin/nslookup",
        &["overflow-control.corp.example.test", "127.0.0.153"]
    )?
    .contains("100.64.0.42"));
    std::fs::remove_file("/run/managed-overflow").map_err(|e| e.to_string())?;
    std::fs::remove_file("/run/managed-capacity").map_err(|e| e.to_string())?;
    println!("PRODUCTION_REFRESH_RETAINED_OVERFLOW_PRESERVES_RESOLVER_JOURNAL_ROUTES_OK");

    if std::path::Path::new("/compat-test").exists() {
        let answer = cmd("/bin/nslookup", &["node.a.example.test"])?;
        assert!(
            answer.contains("100.64.0.2"),
            "system resolver did not route managed suffix: {answer}"
        );
        println!("SYSTEM_RESOLVED_SPLIT_DNS_OK");
        lan_dns_probe()?;
    }
    for destination in ["172.31.240.1", "100.64.0.3", "10.0.2.2"] {
        if cmd(
            "/usr/bin/ip",
            &[
                "netns",
                "exec",
                "fictional0",
                "/bin/ping",
                "-c",
                "1",
                "-W",
                "1",
                destination,
            ],
        )
        .is_ok()
        {
            return Err(format!(
                "unsolicited inbound/transit allowed to {destination}"
            ));
        }
    }
    if cmd(
        "/usr/bin/ip",
        &[
            "netns",
            "exec",
            "fictional0",
            "/bin/ping",
            "-c",
            "1",
            "-W",
            "1",
            "fdfe:7461:696c::1",
        ],
    )
    .is_ok()
    {
        return Err("IPv6 inbound exposure".into());
    }
    println!("INBOUND_TRANSIT_UPLINK_DENIED_OK");
    assert!(rt
        .publish_observed(B, vec!["100.64.0.2".parse().unwrap()], "b.example.test")
        .is_err());
    ip(&["route", "add", "203.0.113.42/32", "dev", "lo"])?;
    assert!(rt
        .publish_observed(A, vec!["203.0.113.42".parse().unwrap()], "a.example.test")
        .is_err());
    println!("DUPLICATE_AND_FOREIGN_ROUTE_CONFLICT_OK");
    ip(&["route", "add", "default", "dev", "lo", "table", "60000"])?;
    ip(&[
        "rule",
        "add",
        "pref",
        "100",
        "to",
        "100.64.0.2/32",
        "table",
        "60000",
    ])?;
    // Guest-local fixed-path spy: record operation names only, never auth URLs/arguments.
    std::fs::rename("/usr/bin/tailscale", "/usr/bin/tailscale-real").map_err(|e| e.to_string())?;
    std::fs::write(
        "/usr/bin/tailscale",
        r#"#!/bin/sh
printf '%s\n' "$2" >> /run/login-operations.log
exec /usr/bin/tailscale-real "$@"
"#,
    )
    .map_err(|e| e.to_string())?;
    std::fs::set_permissions("/usr/bin/tailscale", std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    let login = rt.login(A);
    std::fs::remove_file("/usr/bin/tailscale").map_err(|e| e.to_string())?;
    std::fs::rename("/usr/bin/tailscale-real", "/usr/bin/tailscale").map_err(|e| e.to_string())?;
    let operations = std::fs::read_to_string("/run/login-operations.log").unwrap_or_default();
    assert!(
        login.is_err(),
        "login accepted newly earlier foreign policy"
    );
    assert!(
        !operations.lines().any(|op| op == "up"),
        "login invoked mutating official up before policy validation: {operations}"
    );
    println!("LOGIN_POLICY_CONFLICT_NO_OFFICIAL_UP_OK");
    let publication = rt.publish_observed(A, vec!["100.64.0.2".parse().unwrap()], "a.example.test");
    ip(&[
        "rule",
        "del",
        "pref",
        "100",
        "to",
        "100.64.0.2/32",
        "table",
        "60000",
    ])?;
    ip(&["route", "del", "default", "dev", "lo", "table", "60000"])?;
    assert!(
        publication.is_err(),
        "refresh accepted newly earlier foreign policy"
    );
    println!("MUTATION_REVALIDATES_POLICY_OK");

    ns(
        "tw-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        &["route", "del", "100.100.100.100/32", "dev", "tw0"],
    )?;
    assert!(cmd("/bin/nslookup", &["node.a.example.test", "127.0.0.153"]).is_err());
    let dropped = cmd(
        "/usr/bin/ip",
        &[
            "netns",
            "exec",
            "tw-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "/usr/sbin/nft",
            "list",
            "chain",
            "inet",
            "tw",
            "output",
        ],
    )?;
    if !dropped.lines().any(|line| {
        line.contains("100.64.0.0/10")
            && line.contains("counter packets ")
            && !line.contains("counter packets 0 ")
    }) {
        return Err(format!(
            "DNS overlay-to-uplink deny counter not exercised: {dropped}"
        ));
    }
    println!("DNS_NO_UPLINK_FALLBACK_COUNTER_OK");
    ns(
        "tw-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        &["route", "add", "100.100.100.100/32", "dev", "tw0"],
    )?;

    rt.publish_observed(A, vec!["100.64.0.2".parse().unwrap()], "a.example.test")?;
    assert!(ping("fd7a:115c:a1e0::2").is_err());
    println!("RETIRED_PEER_GUARD_OK");
    rt.disconnect(A)?;
    assert!(ping("100.64.0.2").is_err());
    assert!(cmd("/bin/nslookup", &["node.a.example.test", "127.0.0.153"]).is_err());
    assert!(ping("100.64.0.3").is_ok());
    if std::path::Path::new("/compat-test").exists() {
        assert_system_denial()?;
        println!("SYSTEM_DISCONNECT_DNS_NO_FOREIGN_FALLBACK_OK");
    }
    if std::path::Path::new("/compat-test").exists() {
        let pid =
            std::fs::read_to_string("/run/tailweave/host-dns.pid").map_err(|e| e.to_string())?;
        cmd("/bin/kill", &["-9", pid.trim()])?;
        cmd("/usr/bin/resolvectl", &["flush-caches"])?;
        assert!(
            cmd("/bin/nslookup", &["node.b.example.test"]).is_err(),
            "dead owned DNS fell through to personal DNS"
        );
        verify_foreign()?;
        rt.disconnect(A)?; // Rebuild the owned child without changing retained suffix authority.
        assert!(cmd("/bin/nslookup", &["node.b.example.test"])?.contains("100.64.0.3"));
        println!("DNS_CHILD_DEATH_SYSTEM_NO_FOREIGN_FALLBACK_OK");
    }
    println!("DISCONNECT_ROUTE_DNS_GUARDS_OK");
    // Security regression: a failed guard add must never remove an existing guard.
    std::fs::rename("/usr/bin/ip", "/usr/bin/ip-real").map_err(|e| e.to_string())?;
    std::fs::write("/usr/bin/ip", r#"#!/bin/sh
if [ "$1" = "-4" ] && [ "$2" = "rule" ] && [ "$3" = "add" ] && [ "$4" = "pref" ] && [ "$5" = "5265" ]; then exit 1; fi
exec /usr/bin/ip-real "$@"
"#).map_err(|e| e.to_string())?;
    std::fs::set_permissions("/usr/bin/ip", std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    let repeated = rt.disconnect(A);
    std::fs::remove_file("/usr/bin/ip").map_err(|e| e.to_string())?;
    std::fs::rename("/usr/bin/ip-real", "/usr/bin/ip").map_err(|e| e.to_string())?;
    assert!(
        ip(&["route", "get", "100.64.0.2"]).is_err(),
        "guard add failure opened physical fallback: {repeated:?}"
    );
    println!("GUARD_ADD_FAILURE_RETAINS_UNREACHABLE_OK");
    std::fs::rename("/usr/sbin/nft", "/usr/sbin/nft-real").map_err(|e| e.to_string())?;
    std::fs::write(
        "/usr/sbin/nft",
        r#"#!/bin/sh
if [ "$1" = "-j" ] && [ "$2" = "list" ] && [ "$3" = "tables" ]; then exit 1; fi
exec /usr/sbin/nft-real "$@"
"#,
    )
    .map_err(|e| e.to_string())?;
    std::fs::set_permissions("/usr/sbin/nft", std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    let reconnect = rt.connect(A);
    let fresh = rt.connect("dddddddddddddddddddddddddddddddd");
    std::fs::remove_file("/usr/sbin/nft").map_err(|e| e.to_string())?;
    std::fs::rename("/usr/sbin/nft-real", "/usr/sbin/nft").map_err(|e| e.to_string())?;
    assert!(
        reconnect.is_err(),
        "reconnect ignored incomplete resource discovery"
    );
    assert!(
        fresh.is_err(),
        "fresh connect ignored incomplete resource discovery"
    );
    for id in [A, "dddddddddddddddddddddddddddddddd"] {
        assert!(!std::path::Path::new(&format!("/run/netns/tw-{id}")).exists());
    }
    println!("CONNECT_RECONNECT_INSPECTION_FAILURE_NO_TAKEOVER_OK");
    // Disconnected journal entries cannot own resources recreated by someone else.
    let journal: serde_json::Value = serde_json::from_slice(
        &std::fs::read("/var/lib/tailweave/journal.json").map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let slot = journal["entries"][A]["slot"].as_u64().unwrap();
    let table = format!("tw_{slot}");
    let managed = format!("tw-{A}");
    // Only a foreign firewall remains: a failed detail read must not mean absence.
    cmd("/usr/sbin/nft", &["add", "table", "inet", &table])?;
    cmd(
        "/usr/sbin/nft",
        &["add", "chain", "inet", &table, "foreign_sentinel"],
    )?;
    let sentinel = cmd("/usr/sbin/nft", &["-j", "list", "table", "inet", &table])?;
    std::fs::rename("/usr/sbin/nft", "/usr/sbin/nft-real").map_err(|e| e.to_string())?;
    std::fs::write(
        "/usr/sbin/nft",
        r#"#!/bin/sh
if [ "$1" = "-j" ] && [ "$2" = "list" ] && [ "$3" = "table" ] && [ ! -e /run/nft-read-failed ]; then
  touch /run/nft-read-failed
  exit 1
fi
exec /usr/sbin/nft-real "$@"
"#,
    )
    .map_err(|e| e.to_string())?;
    std::fs::set_permissions("/usr/sbin/nft", std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    let cleanup = rt.disconnect(A);
    std::fs::remove_file("/usr/sbin/nft").map_err(|e| e.to_string())?;
    std::fs::rename("/usr/sbin/nft-real", "/usr/sbin/nft").map_err(|e| e.to_string())?;
    let surviving = cmd("/usr/sbin/nft", &["-j", "list", "table", "inet", &table]);
    assert_eq!(
        surviving.as_ref().ok(),
        Some(&sentinel),
        "inspection failure deleted foreign firewall: {cleanup:?}"
    );
    assert!(cleanup.is_err(), "inspection failure silently accepted");
    assert!(rt.connect(A).is_err(), "reconnect adopted foreign firewall");
    cmd("/usr/sbin/nft", &["delete", "table", "inet", &table])?;
    println!("NFT_INSPECTION_FAILURE_FOREIGN_SENTINEL_EXACTLY_PRESERVED_OK");
    ip(&["netns", "add", &managed])?;
    cmd("/usr/sbin/nft", &["add", "table", "inet", &table])?;
    cmd(
        "/usr/sbin/nft",
        &["add", "chain", "inet", &table, "foreign_sentinel"],
    )?;
    let repeated = rt.disconnect(A);
    assert!(repeated.is_err(), "stale journal claimed foreign resources");
    assert!(std::path::Path::new(&format!("/run/netns/{managed}")).exists());
    assert!(cmd("/usr/sbin/nft", &["list", "table", "inet", &table])?.contains("foreign_sentinel"));
    assert!(rt.connect(A).is_err(), "reconnect adopted foreign names");
    // Leave the foreign sentinels for the next process's cold-restart refusal test.
    println!("DISCONNECTED_RESOURCE_NAME_REUSE_PRESERVED_OK");
    println!("EXIT_WITH_LIVE_FICTIONAL_B_ROUTING_FOR_RECOVERY");
    // Abrupt exit deliberately skips cleanup; the next VM process must recover.
    std::process::exit(77);
}
