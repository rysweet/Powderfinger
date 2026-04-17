use super::*;
use crate::commands::plan_needs_identity;

#[test]
fn test_deploy_dry_run() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().to_str().unwrap();
    assert!(deploy(&["CWE-532".into()], out, false, None, false).is_ok());
    assert!(dir.path().join("providers.tf").exists());
    assert!(dir.path().join("main.tf").exists());
}

#[test]
fn test_plan_needs_identity_infra_only() {
    let planner = TerrainPlanner::new();
    assert!(!plan_needs_identity(&planner.plan_for_cwe("CWE-532")));
}

#[test]
fn test_deploy_pipeline_generates_terraform() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().to_str().unwrap();
    // Without terraform CLI, validate will fail, but generation should work
    let result = deploy_pipeline("S1-EX-01", out, "validate", Some("test1"));
    // If terraform is not installed, it should fail gracefully
    if let Err(err) = &result {
        let err = err.to_string();
        assert!(
            err.contains("terraform") || err.contains("not found"),
            "unexpected error: {err}"
        );
    }
    // But the TF files should have been generated
    assert!(dir.path().join("S1-EX-01").join("main.tf").exists());
}

#[test]
fn test_deploy_pipeline_run_id_creates_unique_dir() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().to_str().unwrap();
    let _ = deploy_pipeline("S1-EX-01", out, "validate", Some("abc123"));
    assert!(dir.path().join("S1-EX-01-abc123").exists());
    assert!(dir.path().join("S1-EX-01-abc123").join("main.tf").exists());
}

#[test]
fn test_generate_run_id_uniqueness() {
    let id1 = generate_run_id();
    std::thread::sleep(std::time::Duration::from_millis(2));
    let id2 = generate_run_id();
    assert_ne!(id1, id2, "consecutive run IDs should differ");
}

#[test]
fn test_copy_dir_recursive() {
    let src = tempfile::tempdir().unwrap();
    std::fs::write(src.path().join("a.txt"), "hello").unwrap();
    std::fs::create_dir(src.path().join("sub")).unwrap();
    std::fs::write(src.path().join("sub").join("b.txt"), "world").unwrap();
    let dst = tempfile::tempdir().unwrap();
    let dst_path = dst.path().join("copy");
    copy_dir_recursive(src.path().to_str().unwrap(), dst_path.to_str().unwrap()).unwrap();
    assert_eq!(
        std::fs::read_to_string(dst_path.join("a.txt")).unwrap(),
        "hello"
    );
    assert_eq!(
        std::fs::read_to_string(dst_path.join("sub/b.txt")).unwrap(),
        "world"
    );
}

#[test]
fn test_validate_run_id() {
    assert!(validate_run_id("../../foo").is_err());
    assert!(validate_run_id("abc/def").is_err());
    assert!(validate_run_id("").is_err());
    assert!(validate_run_id("abc 123").is_err());
    assert!(validate_run_id("abc123").is_ok());
    assert!(validate_run_id("test-run-01").is_ok());
}

#[test]
fn test_validate_chain_id() {
    assert!(validate_chain_id("../../etc").is_err());
    assert!(validate_chain_id("abc/def").is_err());
    assert!(validate_chain_id("").is_err());
    assert!(validate_chain_id("chain;rm").is_err());
    assert!(validate_chain_id("S1-EX-01").is_ok());
    assert!(validate_chain_id("nationfirst_cred").is_ok());
    assert!(validate_chain_id("CWE-532").is_ok());
}
