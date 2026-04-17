//! Adapter: ARM JSON resource → pf_agent::context::AzureResource.

use pf_agent::context::AzureResource;
use std::collections::HashMap;

pub fn to_azure_resource(arm_json: &serde_json::Value) -> Option<AzureResource> {
    let id = arm_json.get("id")?.as_str()?.to_string();
    let resource_type = arm_json.get("type")?.as_str()?.to_string();
    let name = arm_json
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let location = arm_json
        .get("location")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let resource_group = parse_resource_group(&id).unwrap_or_default();

    let mut properties: HashMap<String, serde_json::Value> = HashMap::new();
    if let Some(obj) = arm_json.get("properties").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            properties.insert(k.clone(), v.clone());
        }
    }

    Some(AzureResource {
        resource_id: id,
        resource_type,
        name,
        resource_group,
        location,
        properties,
    })
}

pub fn parse_resource_group(resource_id: &str) -> Option<String> {
    let lc = resource_id.to_lowercase();
    let key = "/resourcegroups/";
    let start = lc.find(key)? + key.len();
    let rest = &resource_id[start..];
    let end = rest.find('/').unwrap_or(rest.len());
    Some(rest[..end].to_string())
}
