use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::PathBuf,
    process::Command,
};
fn dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("tw-guard-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    p
}
fn cli(p: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_tailweave"))
        .arg("--dir")
        .arg(p)
        .args(args)
        .output()
        .unwrap()
}
#[test]
fn rejects_world_readable_directory() {
    let p = dir("mode");
    fs::create_dir(&p).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!cli(&p, &["list"]).status.success());
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn rejects_symlink_directory() {
    let p = dir("link");
    let target = dir("target");
    fs::create_dir(&target).unwrap();
    symlink(&target, &p).unwrap();
    assert!(!cli(&p, &["list"]).status.success());
    fs::remove_file(p).unwrap();
    fs::remove_dir_all(target).unwrap();
}
#[test]
fn rejects_malformed_and_oversized_config() {
    let p = dir("json");
    assert!(cli(&p, &["add", "Test"]).status.success());
    fs::write(p.join("config.json"), "{bad").unwrap();
    assert!(!cli(&p, &["list"]).status.success());
    fs::write(p.join("config.json"), vec![b' '; 1048577]).unwrap();
    assert!(!cli(&p, &["list"]).status.success());
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn refuses_path_injection_and_broker_commands_with_a_profile_dir() {
    let p = dir("live");
    let out = cli(&p, &["add", "Work ; $(touch /tmp/pwn)"]);
    assert!(out.status.success());
    let id: String = serde_json::from_slice(&out.stdout).unwrap();
    // Broker operations never take a profile directory.
    let out = cli(&p, &["connect", &id]);
    assert!(!out.status.success());
    assert!(!cli(&p, &["remove", "../../foreign"]).status.success());
    assert!(!cli(&p, &["rename", &id, "\n"]).status.success());
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn private_files_and_busy_lock() {
    let p = dir("lock");
    let mut store = tailweave::Store::open(&p).unwrap();
    store.add("A").unwrap();
    assert_eq!(
        fs::metadata(p.join("config.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(!cli(&p, &["add", "B"]).status.success());
    drop(store);
    assert!(cli(&p, &["add", "B"]).status.success());
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn failed_save_does_not_report_or_retain_an_unsaved_mutation() {
    let p = dir("save-fail");
    let mut store = tailweave::Store::open(&p).unwrap();
    fs::create_dir(p.join("config.json")).unwrap();
    assert!(store.add("Not durable").is_err());
    assert!(store.config.instances.is_empty());
    assert_eq!(
        fs::read_dir(&p)
            .unwrap()
            .filter(|e| e
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".write-"))
            .count(),
        0
    );
    drop(store);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn cli_help_and_version_are_successful() {
    let out = Command::new(env!("CARGO_BIN_EXE_tailweave"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("quit"));
    let out = Command::new(env!("CARGO_BIN_EXE_tailweave"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("0.1.0"));
}
