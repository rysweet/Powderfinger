//! Tests for the deploy_cwe functionality.

#[cfg(test)]
mod tests {
    use crate::deploy_cmd::{deploy_cwe, normalize_cwe_id};

    #[test]
    fn test_normalize_cwe_id() {
        assert_eq!(normalize_cwe_id("CWE-89"), "CWE-89");
        assert_eq!(normalize_cwe_id("89"), "CWE-89");
        assert_eq!(normalize_cwe_id("  CWE-532  "), "CWE-532");
        assert_eq!(normalize_cwe_id("532"), "CWE-532");
    }

    #[test]
    fn test_deploy_cwe_known_cwe() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().to_str().unwrap();
        let result = deploy_cwe("CWE-89", Some(out), false);
        assert!(result.is_ok(), "deploy_cwe failed: {result:?}");
        assert!(dir.path().join("main.tf").exists());
        assert!(dir.path().join("providers.tf").exists());
        assert!(dir.path().join("variables.tf").exists());

        let main_tf = std::fs::read_to_string(dir.path().join("main.tf")).unwrap();
        assert!(
            main_tf.contains("resource"),
            "main.tf should contain resource blocks"
        );
        assert!(!main_tf.is_empty());
    }

    #[test]
    fn test_deploy_cwe_numeric_id() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().to_str().unwrap();
        assert!(deploy_cwe("532", Some(out), false).is_ok());
        assert!(dir.path().join("main.tf").exists());
    }

    #[test]
    fn test_deploy_cwe_unknown_cwe() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().to_str().unwrap();
        let result = deploy_cwe("CWE-99999", Some(out), false);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("Unknown CWE"),
            "expected Unknown CWE error, got: {err}"
        );
    }

    #[test]
    fn test_deploy_cwe_default_output_dir() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("output").join("cwe-89");
        std::fs::create_dir_all(&base).unwrap();
        let result = deploy_cwe("CWE-89", Some(base.to_str().unwrap()), false);
        assert!(result.is_ok());
        assert!(base.join("main.tf").exists());
    }

    #[test]
    fn test_deploy_cwe_tf_content_valid() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().to_str().unwrap();
        deploy_cwe("CWE-532", Some(out), false).unwrap();

        let main_tf = std::fs::read_to_string(dir.path().join("main.tf")).unwrap();
        assert!(main_tf.contains("resource \""));
        assert!(
            main_tf.contains("log_analytics") || main_tf.contains("key_vault"),
            "CWE-532 should produce log analytics or key vault resources"
        );
    }
}
