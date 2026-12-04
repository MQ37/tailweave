use tailweave::parse_official_status;
#[test]
fn official_fixture_observes_identity_without_exposing_login_url() {
    let v = parse_official_status(include_bytes!("../fixtures/official-status-fictional.json"))
        .unwrap();
    assert_eq!(v["identity"]["email"], "fictional@example.invalid");
    assert!(!v.to_string().contains("DO-NOT-RETURN"));
    assert_eq!(v["peer_addresses"].as_array().unwrap().len(), 2);
}
#[test]
fn logged_out_identity_is_unverified() {
    let mut v: serde_json::Value =
        serde_json::from_slice(include_bytes!("../fixtures/official-status-fictional.json"))
            .unwrap();
    v["BackendState"] = "NeedsLogin".into();
    let v = parse_official_status(&serde_json::to_vec(&v).unwrap()).unwrap();
    assert!(v["identity"].is_null());
}
#[test]
fn malformed_status_is_not_an_empty_daemon() {
    for data in [b"[]".as_slice(), b"{}", b"null", b"bad"] {
        assert!(parse_official_status(data).is_err());
    }
}
