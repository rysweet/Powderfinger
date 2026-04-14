//! Azure resource type mappings for CWE entries.

use std::collections::HashMap;

#[allow(clippy::vec_init_then_push)]
pub(crate) fn azure_resource_map_impl() -> HashMap<&'static str, Vec<&'static str>> {
    let mut m = HashMap::with_capacity(234);
    let web = vec!["Microsoft.Web/sites", "Microsoft.Web/serverfarms"];
    let storage = vec!["Microsoft.Storage/storageAccounts"];
    let sql = vec!["Microsoft.Sql/servers", "Microsoft.Sql/servers/databases"];
    let kv = vec!["Microsoft.KeyVault/vaults"];
    let nsg = vec!["Microsoft.Network/networkSecurityGroups"];
    let iam = vec![
        "Microsoft.Authorization/roleAssignments",
        "Microsoft.ManagedIdentity/userAssignedIdentities",
    ];
    let api = vec!["Microsoft.ApiManagement/service"];
    let container = vec![
        "Microsoft.ContainerRegistry/registries",
        "Microsoft.ContainerService/managedClusters",
    ];
    let cosmos = vec!["Microsoft.DocumentDB/databaseAccounts"];
    let monitor = vec!["Microsoft.OperationalInsights/workspaces"];
    let vm = vec!["Microsoft.Compute/virtualMachines"];
    for id in [
        "CWE-250", "CWE-264", "CWE-266", "CWE-269", "CWE-271", "CWE-272", "CWE-275", "CWE-276",
        "CWE-280", "CWE-284", "CWE-285", "CWE-425", "CWE-566", "CWE-639", "CWE-732", "CWE-840",
        "CWE-862", "CWE-863", "CWE-1004", "CWE-1220", "CWE-1270", "CWE-1299", "CWE-1395",
    ] {
        m.insert(id, [iam.as_slice(), kv.as_slice(), nsg.as_slice()].concat());
    }
    for id in [
        "CWE-261", "CWE-310", "CWE-311", "CWE-322", "CWE-323", "CWE-324", "CWE-325", "CWE-326",
        "CWE-327", "CWE-328", "CWE-329", "CWE-330", "CWE-331", "CWE-335", "CWE-336", "CWE-337",
        "CWE-338", "CWE-339", "CWE-340", "CWE-347", "CWE-353", "CWE-354", "CWE-419", "CWE-757",
        "CWE-759", "CWE-760", "CWE-780", "CWE-916",
    ] {
        m.insert(
            id,
            [kv.as_slice(), storage.as_slice(), web.as_slice()].concat(),
        );
    }
    for id in ["CWE-90", "CWE-91", "CWE-564"] {
        m.insert(id, [sql.as_slice(), cosmos.as_slice()].concat());
    }
    for id in [
        "CWE-200", "CWE-201", "CWE-209", "CWE-210", "CWE-213", "CWE-215", "CWE-219", "CWE-312",
        "CWE-313", "CWE-315", "CWE-316", "CWE-319", "CWE-359", "CWE-402", "CWE-497", "CWE-520",
        "CWE-525", "CWE-526", "CWE-532", "CWE-537", "CWE-538", "CWE-539", "CWE-540", "CWE-541",
        "CWE-548", "CWE-552", "CWE-598", "CWE-651", "CWE-922", "CWE-927",
    ] {
        m.insert(
            id,
            [storage.as_slice(), kv.as_slice(), monitor.as_slice()].concat(),
        );
    }
    for id in [
        "CWE-78", "CWE-88", "CWE-362", "CWE-367", "CWE-377", "CWE-421", "CWE-430", "CWE-671",
        "CWE-841",
    ] {
        m.insert(
            id,
            [vm.as_slice(), container.as_slice(), web.as_slice()].concat(),
        );
    }
    for id in [
        "CWE-75", "CWE-80", "CWE-83", "CWE-87", "CWE-93", "CWE-97", "CWE-99", "CWE-113", "CWE-116",
        "CWE-117", "CWE-138", "CWE-190", "CWE-644", "CWE-652", "CWE-1236",
    ] {
        m.insert(id, web.clone());
    }
    for id in [
        "CWE-15", "CWE-20", "CWE-100", "CWE-112", "CWE-183", "CWE-184", "CWE-185", "CWE-235",
        "CWE-436", "CWE-444", "CWE-472", "CWE-611", "CWE-642", "CWE-643", "CWE-776", "CWE-915",
        "CWE-1333",
    ] {
        m.insert(id, [web.as_slice(), api.as_slice()].concat());
    }
    for id in ["CWE-426", "CWE-441", "CWE-610", "CWE-653", "CWE-913"] {
        m.insert(
            id,
            [web.as_slice(), api.as_slice(), container.as_slice()].concat(),
        );
    }
    for id in ["CWE-95", "CWE-96", "CWE-98", "CWE-470", "CWE-502"] {
        m.insert(id, [web.as_slice(), container.as_slice()].concat());
    }
    for id in [
        "CWE-255", "CWE-256", "CWE-257", "CWE-259", "CWE-260", "CWE-287", "CWE-288", "CWE-290",
        "CWE-294", "CWE-302", "CWE-304", "CWE-306", "CWE-307", "CWE-308", "CWE-321", "CWE-384",
        "CWE-521", "CWE-522", "CWE-523", "CWE-613", "CWE-620", "CWE-640", "CWE-798", "CWE-799",
        "CWE-940",
    ] {
        m.insert(id, [web.as_slice(), iam.as_slice(), kv.as_slice()].concat());
    }
    for id in [
        "CWE-223", "CWE-248", "CWE-252", "CWE-391", "CWE-395", "CWE-396", "CWE-397", "CWE-476",
        "CWE-754", "CWE-755", "CWE-756", "CWE-778",
    ] {
        m.insert(id, [web.as_slice(), monitor.as_slice()].concat());
    }
    for id in [
        "CWE-2", "CWE-11", "CWE-13", "CWE-16", "CWE-451", "CWE-547", "CWE-656", "CWE-657",
        "CWE-720", "CWE-784", "CWE-807", "CWE-999", "CWE-1103", "CWE-1173", "CWE-1174", "CWE-1188",
        "CWE-1216",
    ] {
        m.insert(id, [web.as_slice(), nsg.as_slice()].concat());
    }
    for id in [
        "CWE-295", "CWE-296", "CWE-297", "CWE-300", "CWE-345", "CWE-346", "CWE-352", "CWE-489",
        "CWE-494", "CWE-565", "CWE-601", "CWE-602", "CWE-614", "CWE-646", "CWE-650", "CWE-693",
        "CWE-818", "CWE-829", "CWE-830", "CWE-918", "CWE-942", "CWE-1007", "CWE-1021", "CWE-1275",
    ] {
        m.insert(
            id,
            [web.as_slice(), nsg.as_slice(), api.as_slice()].concat(),
        );
    }
    for id in [
        "CWE-74", "CWE-77", "CWE-79", "CWE-89", "CWE-94", "CWE-917", "CWE-943",
    ] {
        m.insert(
            id,
            [web.as_slice(), sql.as_slice(), api.as_slice()].concat(),
        );
    }
    for id in [
        "CWE-22", "CWE-23", "CWE-35", "CWE-36", "CWE-59", "CWE-73", "CWE-434", "CWE-641",
    ] {
        m.insert(id, [web.as_slice(), storage.as_slice()].concat());
    }
    for id in [
        "CWE-400", "CWE-668", "CWE-669", "CWE-770", "CWE-779", "CWE-789",
    ] {
        m.insert(id, [web.as_slice(), vm.as_slice(), api.as_slice()].concat());
    }
    m
}
