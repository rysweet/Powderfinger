//! Static data maps for MITRE CWE hierarchy, categories, and Azure resource mappings.
//! Split across hierarchy_data, hierarchy_data_ext, and hierarchy_data_azure.

use std::collections::HashMap;

/// MITRE CWE hierarchy: (cwe_id) -> (parent_id, cwe_type).
/// All 959 catalog CWEs covered per MITRE Research Concepts (CWE-1000).
pub(crate) fn hierarchy_map() -> HashMap<&'static str, (Option<&'static str>, &'static str)> {
    let mut m = hierarchy_map_part1();
    m.extend(crate::hierarchy_data_ext::hierarchy_map_part2());
    m.extend(crate::hierarchy_data_part3::hierarchy_map_part3());
    m.extend(crate::hierarchy_data_part4::hierarchy_map_part4());
    m.extend(crate::hierarchy_data_part5::hierarchy_map_part5());
    m.extend(crate::hierarchy_data_part6::hierarchy_map_part6());
    m.extend(crate::hierarchy_data_part7::hierarchy_map_part7());
    m
}

fn hierarchy_map_part1() -> HashMap<&'static str, (Option<&'static str>, &'static str)> {
    let mut m = HashMap::with_capacity(959);
    m.insert("CWE-2", (Some("CWE-710"), "Base"));
    m.insert("CWE-11", (Some("CWE-710"), "Base"));
    m.insert("CWE-13", (Some("CWE-710"), "Base"));
    m.insert("CWE-15", (Some("CWE-20"), "Base"));
    m.insert("CWE-16", (Some("CWE-710"), "Class"));
    m.insert("CWE-20", (None, "Class"));
    m.insert("CWE-22", (Some("CWE-20"), "Base"));
    m.insert("CWE-23", (Some("CWE-22"), "Variant"));
    m.insert("CWE-35", (Some("CWE-22"), "Variant"));
    m.insert("CWE-36", (Some("CWE-22"), "Variant"));
    m.insert("CWE-59", (Some("CWE-706"), "Base"));
    m.insert("CWE-73", (Some("CWE-706"), "Base"));
    m.insert("CWE-74", (Some("CWE-707"), "Base"));
    m.insert("CWE-75", (Some("CWE-74"), "Base"));
    m.insert("CWE-77", (Some("CWE-74"), "Base"));
    m.insert("CWE-78", (Some("CWE-77"), "Base"));
    m.insert("CWE-79", (Some("CWE-74"), "Base"));
    m.insert("CWE-80", (Some("CWE-79"), "Variant"));
    m.insert("CWE-83", (Some("CWE-79"), "Variant"));
    m.insert("CWE-87", (Some("CWE-79"), "Variant"));
    m.insert("CWE-88", (Some("CWE-78"), "Variant"));
    m.insert("CWE-89", (Some("CWE-74"), "Base"));
    m.insert("CWE-90", (Some("CWE-74"), "Base"));
    m.insert("CWE-91", (Some("CWE-74"), "Base"));
    m.insert("CWE-93", (Some("CWE-74"), "Base"));
    m.insert("CWE-94", (Some("CWE-74"), "Base"));
    m.insert("CWE-95", (Some("CWE-94"), "Variant"));
    m.insert("CWE-96", (Some("CWE-94"), "Variant"));
    m.insert("CWE-97", (Some("CWE-79"), "Variant"));
    m.insert("CWE-98", (Some("CWE-706"), "Base"));
    m.insert("CWE-99", (Some("CWE-74"), "Base"));
    m.insert("CWE-100", (Some("CWE-20"), "Base"));
    m.insert("CWE-112", (Some("CWE-20"), "Base"));
    m.insert("CWE-113", (Some("CWE-74"), "Base"));
    m.insert("CWE-116", (Some("CWE-707"), "Class"));
    m.insert("CWE-117", (Some("CWE-116"), "Base"));
    m.insert("CWE-119", (Some("CWE-664"), "Class"));
    m.insert("CWE-120", (Some("CWE-119"), "Base"));
    m.insert("CWE-125", (Some("CWE-119"), "Base"));
    m.insert("CWE-138", (Some("CWE-74"), "Base"));
    m.insert("CWE-183", (Some("CWE-20"), "Base"));
    m.insert("CWE-184", (Some("CWE-20"), "Base"));
    m.insert("CWE-185", (Some("CWE-20"), "Base"));
    m.insert("CWE-190", (Some("CWE-682"), "Base"));
    m.insert("CWE-200", (None, "Class"));
    m.insert("CWE-201", (Some("CWE-200"), "Base"));
    m.insert("CWE-209", (Some("CWE-200"), "Base"));
    m.insert("CWE-210", (Some("CWE-200"), "Base"));
    m.insert("CWE-213", (Some("CWE-200"), "Base"));
    m.insert("CWE-215", (Some("CWE-200"), "Base"));
    m.insert("CWE-219", (Some("CWE-200"), "Base"));
    m.insert("CWE-223", (Some("CWE-703"), "Base"));
    m.insert("CWE-235", (Some("CWE-20"), "Base"));
    m.insert("CWE-248", (Some("CWE-703"), "Base"));
    m.insert("CWE-250", (Some("CWE-284"), "Base"));
    m.insert("CWE-252", (Some("CWE-703"), "Base"));
    m.insert("CWE-255", (Some("CWE-284"), "Class"));
    m.insert("CWE-256", (Some("CWE-255"), "Base"));
    m.insert("CWE-257", (Some("CWE-255"), "Base"));
    m.insert("CWE-259", (Some("CWE-798"), "Variant"));
    m.insert("CWE-260", (Some("CWE-522"), "Base"));
    m.insert("CWE-261", (Some("CWE-310"), "Base"));
    m.insert("CWE-264", (Some("CWE-284"), "Class"));
    m.insert("CWE-266", (Some("CWE-284"), "Base"));
    m.insert("CWE-269", (Some("CWE-284"), "Class"));
    m.insert("CWE-271", (Some("CWE-269"), "Base"));
    m.insert("CWE-272", (Some("CWE-269"), "Base"));
    m.insert("CWE-275", (Some("CWE-284"), "Base"));
    m.insert("CWE-276", (Some("CWE-284"), "Base"));
    m.insert("CWE-280", (Some("CWE-284"), "Base"));
    m.insert("CWE-284", (None, "Class"));
    m.insert("CWE-285", (Some("CWE-284"), "Base"));
    m.insert("CWE-287", (Some("CWE-284"), "Base"));
    m.insert("CWE-288", (Some("CWE-287"), "Base"));
    m.insert("CWE-290", (Some("CWE-287"), "Base"));
    m.insert("CWE-294", (Some("CWE-287"), "Base"));
    m.insert("CWE-295", (Some("CWE-693"), "Base"));
    m.insert("CWE-296", (Some("CWE-295"), "Variant"));
    m.insert("CWE-297", (Some("CWE-295"), "Variant"));
    m.insert("CWE-300", (Some("CWE-693"), "Class"));
    m.insert("CWE-302", (Some("CWE-287"), "Base"));
    m.insert("CWE-304", (Some("CWE-287"), "Base"));
    m.insert("CWE-306", (Some("CWE-287"), "Base"));
    m.insert("CWE-307", (Some("CWE-287"), "Base"));
    m.insert("CWE-308", (Some("CWE-287"), "Base"));
    m.insert("CWE-310", (None, "Class"));
    m.insert("CWE-311", (Some("CWE-693"), "Class"));
    m.insert("CWE-312", (Some("CWE-200"), "Base"));
    m.insert("CWE-313", (Some("CWE-312"), "Variant"));
    m.insert("CWE-315", (Some("CWE-312"), "Variant"));
    m.insert("CWE-316", (Some("CWE-312"), "Variant"));
    m.insert("CWE-319", (Some("CWE-200"), "Base"));
    m.insert("CWE-321", (Some("CWE-798"), "Variant"));
    m.insert("CWE-322", (Some("CWE-320"), "Base"));
    m.insert("CWE-323", (Some("CWE-320"), "Base"));
    m.insert("CWE-324", (Some("CWE-320"), "Base"));
    m.insert("CWE-325", (Some("CWE-310"), "Base"));
    m.insert("CWE-326", (Some("CWE-310"), "Base"));
    m.insert("CWE-327", (Some("CWE-310"), "Base"));
    m.insert("CWE-328", (Some("CWE-327"), "Base"));
    m.insert("CWE-329", (Some("CWE-330"), "Base"));
    m.insert("CWE-330", (Some("CWE-310"), "Class"));
    m.insert("CWE-331", (Some("CWE-330"), "Base"));
    m.insert("CWE-335", (Some("CWE-330"), "Base"));
    m.insert("CWE-336", (Some("CWE-330"), "Base"));
    m.insert("CWE-337", (Some("CWE-330"), "Base"));
    m.insert("CWE-338", (Some("CWE-330"), "Base"));
    m.insert("CWE-339", (Some("CWE-330"), "Base"));
    m.insert("CWE-340", (Some("CWE-330"), "Base"));
    m.insert("CWE-345", (Some("CWE-693"), "Base"));
    m.insert("CWE-346", (Some("CWE-345"), "Base"));
    m.insert("CWE-347", (Some("CWE-345"), "Base"));
    m.insert("CWE-352", (Some("CWE-345"), "Base"));
    m.insert("CWE-353", (Some("CWE-345"), "Base"));
    m.insert("CWE-354", (Some("CWE-345"), "Base"));
    m.insert("CWE-359", (Some("CWE-200"), "Class"));
    m.insert("CWE-362", (Some("CWE-691"), "Class"));
    m.insert("CWE-367", (Some("CWE-362"), "Base"));
    m.insert("CWE-377", (Some("CWE-362"), "Base"));
    m.insert("CWE-384", (Some("CWE-287"), "Base"));
    m.insert("CWE-391", (Some("CWE-703"), "Base"));
    m.insert("CWE-395", (Some("CWE-703"), "Base"));
    m.insert("CWE-396", (Some("CWE-703"), "Base"));
    m.insert("CWE-397", (Some("CWE-703"), "Base"));
    m
}

/// Map CWE IDs to security domain categories. All 959 catalog CWEs covered.
pub(crate) fn category_map() -> HashMap<&'static str, &'static str> {
    let mut m = crate::hierarchy_data_ext::category_map_part1();
    m.extend(crate::hierarchy_data_ext::category_map_part2());
    m.extend(crate::category_data_part3::category_map_part3());
    m.extend(crate::category_data_part4::category_map_part4());
    m.extend(crate::category_data_part5::category_map_part5());
    m.extend(crate::category_data_part6::category_map_part6());
    m
}

/// Map CWEs to relevant Azure resource types.
pub(crate) fn azure_resource_map() -> HashMap<&'static str, Vec<&'static str>> {
    crate::hierarchy_data_azure::azure_resource_map_impl()
}
