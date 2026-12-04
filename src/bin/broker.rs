fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = (|| {
        if args.len() != 6
            || args[0] != "--owner-uid"
            || args[2] != "--uplink"
            || args[4] != "--bootstrap"
        {
            return Err("usage: tailweave-broker --owner-uid UID --uplink IFACE --bootstrap IPV4 (root only; normally started by the tailweave TUI)".into());
        }
        let owner = args[1].parse().map_err(|_| "invalid owner UID")?;
        // Through sudo, the service only ever serves the user who ran it.
        if let Ok(caller) = std::env::var("SUDO_UID") {
            if caller != args[1] {
                return Err("--owner-uid must be the user who started it".into());
            }
        }
        let bootstrap = args[5].parse().map_err(|_| "invalid bootstrap IP")?;
        tailweave::broker::serve(owner, &args[3], bootstrap)
    })();
    if let Err(e) = result {
        eprintln!("tailweave-broker: {e}");
        std::process::exit(1);
    }
}
