use std::{fs, process::Command};
#[test]
fn add_survives_restart_with_opaque_id() {
    let dir = std::env::temp_dir().join(format!("tw-add-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let out = Command::new(env!("CARGO_BIN_EXE_tailweave"))
        .args(["--dir", dir.to_str().unwrap(), "add", "Work"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let id: String = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(id.len(), 32);
    let list = Command::new(env!("CARGO_BIN_EXE_tailweave"))
        .args(["--dir", dir.to_str().unwrap(), "list"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&list.stdout).contains(&id));
    fs::remove_dir_all(dir).unwrap();
}

fn cli(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_tailweave"))
        .arg("--dir")
        .arg(dir)
        .args(args)
        .output()
        .unwrap()
}
#[test]
fn rename_and_remove_are_durable() {
    let dir = std::env::temp_dir().join(format!("tw-crud-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let id: String = serde_json::from_slice(&cli(&dir, &["add", "Work"]).stdout).unwrap();
    assert!(cli(&dir, &["rename", &id, "Renamed"]).status.success());
    assert!(String::from_utf8_lossy(&cli(&dir, &["list"]).stdout).contains("Renamed"));
    assert!(cli(&dir, &["remove", &id]).status.success());
    assert!(!String::from_utf8_lossy(&cli(&dir, &["list"]).stdout).contains(&id));
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn version_one_profiles_are_migrated_and_preview_entries_refused() {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = std::env::temp_dir().join(format!("tw-legacy-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let write = |text: &str| {
        let _ = fs::remove_file(dir.join("config.json"));
        use std::io::Write;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join("config.json"))
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
    };
    let id = "0123456789abcdef0123456789abcdef";
    write(&format!(
        r#"{{"version":1,"demo":false,"instances":[{{"id":"{id}","label":"Work","identity":null,"demo_connected":false}}]}}"#
    ));
    let list: serde_json::Value = serde_json::from_slice(&cli(&dir, &["list"]).stdout).unwrap();
    assert_eq!(
        list,
        serde_json::json!({"version":2,"instances":[{"id":id,"label":"Work"}]})
    );
    write(&format!(
        r#"{{"version":1,"demo":true,"instances":[{{"id":"{id}","label":"Work","identity":null,"demo_connected":false}}]}}"#
    ));
    assert!(!cli(&dir, &["list"]).status.success());
    write(r#"{"version":2,"instances":[],"extra":1}"#);
    assert!(!cli(&dir, &["list"]).status.success());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn accounts_are_named_and_unknown_names_fail_before_any_root_step() {
    let data = std::env::temp_dir().join(format!("tw-cli-names-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let profiles = data.join("tailweave/profiles");
    let add = cli(&profiles, &["add", "Work infra"]);
    assert!(add.status.success());
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_tailweave"))
            .args(args)
            .env("XDG_DATA_HOME", &data)
            // No setup config: the service could never be started.
            .env("XDG_CONFIG_HOME", &data)
            .output()
            .unwrap()
    };
    for args in [&["up", "Nope"][..], &["down", "Nope"], &["status", "Nope"]] {
        let out = run(args);
        assert!(!out.status.success(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("no account named"),
            "{args:?}"
        );
    }
    let help = run(&["--help"]);
    assert!(String::from_utf8_lossy(&help.stdout).contains("tailweave up ACCOUNT"));
    let _ = std::fs::remove_dir_all(&data);
}
