//! Provider configuration blocks for Terraform templates.

use crate::hcl::{HclBlock, HclValue};

/// Generate the `terraform { required_providers { ... } }` block.
pub fn required_providers(azurerm_version: &str) -> HclBlock {
    HclBlock::terraform().block(
        HclBlock::nested("required_providers")
            .attr(
                "azurerm",
                HclValue::Map(vec![
                    (
                        "source".into(),
                        HclValue::String("hashicorp/azurerm".into()),
                    ),
                    ("version".into(), HclValue::String(azurerm_version.into())),
                ]),
            )
            .attr(
                "random",
                HclValue::Map(vec![
                    ("source".into(), HclValue::String("hashicorp/random".into())),
                    ("version".into(), HclValue::String("~> 3.6".into())),
                ]),
            ),
    )
}

/// Generate the `provider "azurerm" { features {} }` block.
pub fn azurerm_provider() -> HclBlock {
    HclBlock::provider("azurerm").block(HclBlock::nested("features"))
}

/// Generate the `provider "random" {}` block.
pub fn random_provider() -> HclBlock {
    HclBlock::provider("random")
}

/// Generate a `terraform { backend "azurerm" { ... } }` block.
pub fn azurerm_backend(
    resource_group: &str,
    storage_account: &str,
    container: &str,
    key: &str,
) -> HclBlock {
    HclBlock::terraform().block(
        HclBlock::nested("backend")
            // backend label is really `backend "azurerm"`, but HCL nested doesn't take labels.
            // We'll model this as a nested block with a special render. For simplicity we use
            // `backend` block with attributes and let the generator wrap it.
            .attr_str("resource_group_name", resource_group)
            .attr_str("storage_account_name", storage_account)
            .attr_str("container_name", container)
            .attr_str("key", key),
    )
}

/// Data source for current Azure client configuration.
pub fn client_config_data() -> HclBlock {
    HclBlock::data("azurerm_client_config", "current")
}

/// Random string resource for unique naming.
pub fn random_string(name: &str, length: i64) -> HclBlock {
    HclBlock::resource("random_string", name)
        .attr_int("length", length)
        .attr_bool("special", false)
        .attr_bool("upper", false)
}

/// Generate the full providers.tf content (terraform + provider blocks).
pub fn providers_tf(azurerm_version: &str) -> String {
    let blocks = vec![
        required_providers(azurerm_version),
        azurerm_provider(),
        random_provider(),
        client_config_data(),
    ];
    crate::hcl::render_blocks(&blocks)
}

/// Generate providers.tf with azuread provider for identity resources.
pub fn providers_tf_with_identity(azurerm_version: &str) -> String {
    let rp = HclBlock::terraform().block(
        HclBlock::nested("required_providers")
            .attr(
                "azurerm",
                HclValue::Map(vec![
                    (
                        "source".into(),
                        HclValue::String("hashicorp/azurerm".into()),
                    ),
                    ("version".into(), HclValue::String(azurerm_version.into())),
                ]),
            )
            .attr(
                "azuread",
                HclValue::Map(vec![
                    (
                        "source".into(),
                        HclValue::String("hashicorp/azuread".into()),
                    ),
                    ("version".into(), HclValue::String("~> 3.0".into())),
                ]),
            )
            .attr(
                "random",
                HclValue::Map(vec![
                    ("source".into(), HclValue::String("hashicorp/random".into())),
                    ("version".into(), HclValue::String("~> 3.6".into())),
                ]),
            ),
    );
    let blocks = vec![
        rp,
        azurerm_provider(),
        HclBlock::provider("azuread"),
        random_provider(),
        client_config_data(),
    ];
    crate::hcl::render_blocks(&blocks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_required_providers() {
        let hcl = required_providers("~> 4.0").render();
        assert!(hcl.contains("terraform {"));
        assert!(hcl.contains("source = \"hashicorp/azurerm\""));
        assert!(hcl.contains("version = \"~> 4.0\""));
        assert!(hcl.contains("source = \"hashicorp/random\""));
    }

    #[test]
    fn test_azurerm_provider() {
        let hcl = azurerm_provider().render();
        assert!(hcl.contains("provider \"azurerm\" {"));
        assert!(hcl.contains("features {"));
    }

    #[test]
    fn test_providers_tf_full() {
        let hcl = providers_tf("~> 4.0");
        assert!(hcl.contains("terraform {"));
        assert!(hcl.contains("provider \"azurerm\""));
        assert!(hcl.contains("provider \"random\""));
        assert!(hcl.contains("data \"azurerm_client_config\" \"current\""));
    }

    #[test]
    fn test_random_string() {
        let hcl = random_string("suffix", 8).render();
        assert!(hcl.contains("resource \"random_string\" \"suffix\" {"));
        assert!(hcl.contains("length = 8"));
        assert!(hcl.contains("special = false"));
    }

    #[test]
    fn test_backend_config() {
        let hcl = azurerm_backend("rg-state", "ststate", "tfstate", "killchain.tfstate").render();
        assert!(hcl.contains("resource_group_name = \"rg-state\""));
        assert!(hcl.contains("key = \"killchain.tfstate\""));
    }
}
