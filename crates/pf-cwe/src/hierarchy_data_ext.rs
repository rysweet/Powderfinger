//! Extension: hierarchy part 2 and category maps.

use std::collections::HashMap;

pub(crate) fn hierarchy_map_part2() -> HashMap<&'static str, (Option<&'static str>, &'static str)> {
    let mut m = HashMap::with_capacity(125);
    m.insert("CWE-400", (Some("CWE-399"), "Base"));
    m.insert("CWE-402", (Some("CWE-200"), "Base"));
    m.insert("CWE-416", (Some("CWE-664"), "Base"));
    m.insert("CWE-419", (Some("CWE-311"), "Base"));
    m.insert("CWE-421", (Some("CWE-362"), "Base"));
    m.insert("CWE-425", (Some("CWE-284"), "Base"));
    m.insert("CWE-426", (Some("CWE-669"), "Variant"));
    m.insert("CWE-430", (Some("CWE-691"), "Base"));
    m.insert("CWE-434", (Some("CWE-669"), "Base"));
    m.insert("CWE-436", (Some("CWE-707"), "Base"));
    m.insert("CWE-441", (Some("CWE-610"), "Base"));
    m.insert("CWE-444", (Some("CWE-436"), "Base"));
    m.insert("CWE-451", (Some("CWE-684"), "Base"));
    m.insert("CWE-470", (Some("CWE-913"), "Base"));
    m.insert("CWE-471", (Some("CWE-664"), "Base"));
    m.insert("CWE-472", (Some("CWE-20"), "Base"));
    m.insert("CWE-476", (Some("CWE-703"), "Base"));
    m.insert("CWE-489", (Some("CWE-710"), "Base"));
    m.insert("CWE-494", (Some("CWE-669"), "Base"));
    m.insert("CWE-497", (Some("CWE-200"), "Base"));
    m.insert("CWE-501", (Some("CWE-664"), "Base"));
    m.insert("CWE-502", (Some("CWE-913"), "Base"));
    m.insert("CWE-520", (Some("CWE-200"), "Base"));
    m.insert("CWE-521", (Some("CWE-287"), "Base"));
    m.insert("CWE-522", (Some("CWE-287"), "Base"));
    m.insert("CWE-523", (Some("CWE-311"), "Base"));
    m.insert("CWE-525", (Some("CWE-200"), "Base"));
    m.insert("CWE-526", (Some("CWE-200"), "Base"));
    m.insert("CWE-532", (Some("CWE-200"), "Base"));
    m.insert("CWE-537", (Some("CWE-200"), "Base"));
    m.insert("CWE-538", (Some("CWE-200"), "Base"));
    m.insert("CWE-539", (Some("CWE-200"), "Base"));
    m.insert("CWE-540", (Some("CWE-200"), "Base"));
    m.insert("CWE-541", (Some("CWE-200"), "Base"));
    m.insert("CWE-547", (Some("CWE-710"), "Base"));
    m.insert("CWE-548", (Some("CWE-200"), "Base"));
    m.insert("CWE-552", (Some("CWE-668"), "Base"));
    m.insert("CWE-564", (Some("CWE-89"), "Variant"));
    m.insert("CWE-565", (Some("CWE-784"), "Variant"));
    m.insert("CWE-566", (Some("CWE-863"), "Variant"));
    m.insert("CWE-579", (Some("CWE-664"), "Base"));
    m.insert("CWE-598", (Some("CWE-200"), "Base"));
    m.insert("CWE-601", (Some("CWE-20"), "Base"));
    m.insert("CWE-602", (Some("CWE-693"), "Base"));
    m.insert("CWE-610", (Some("CWE-664"), "Class"));
    m.insert("CWE-611", (Some("CWE-91"), "Base"));
    m.insert("CWE-613", (Some("CWE-284"), "Base"));
    m.insert("CWE-614", (Some("CWE-311"), "Base"));
    m.insert("CWE-620", (Some("CWE-287"), "Base"));
    m.insert("CWE-639", (Some("CWE-284"), "Base"));
    m.insert("CWE-640", (Some("CWE-287"), "Base"));
    m.insert("CWE-641", (Some("CWE-20"), "Base"));
    m.insert("CWE-642", (Some("CWE-20"), "Base"));
    m.insert("CWE-643", (Some("CWE-91"), "Base"));
    m.insert("CWE-644", (Some("CWE-116"), "Base"));
    m.insert("CWE-646", (Some("CWE-693"), "Base"));
    m.insert("CWE-650", (Some("CWE-693"), "Base"));
    m.insert("CWE-651", (Some("CWE-200"), "Base"));
    m.insert("CWE-652", (Some("CWE-74"), "Base"));
    m.insert("CWE-653", (Some("CWE-693"), "Base"));
    m.insert("CWE-656", (Some("CWE-693"), "Base"));
    m.insert("CWE-657", (Some("CWE-693"), "Base"));
    m.insert("CWE-668", (Some("CWE-664"), "Class"));
    m.insert("CWE-669", (Some("CWE-664"), "Class"));
    m.insert("CWE-671", (Some("CWE-691"), "Class"));
    m.insert("CWE-693", (None, "Class"));
    m.insert("CWE-706", (Some("CWE-707"), "Class"));
    m.insert("CWE-720", (Some("CWE-710"), "Class"));
    m.insert("CWE-732", (Some("CWE-284"), "Base"));
    m.insert("CWE-754", (Some("CWE-703"), "Class"));
    m.insert("CWE-755", (Some("CWE-703"), "Class"));
    m.insert("CWE-756", (Some("CWE-755"), "Base"));
    m.insert("CWE-757", (Some("CWE-693"), "Base"));
    m.insert("CWE-759", (Some("CWE-916"), "Base"));
    m.insert("CWE-760", (Some("CWE-916"), "Base"));
    m.insert("CWE-770", (Some("CWE-400"), "Base"));
    m.insert("CWE-776", (Some("CWE-405"), "Base"));
    m.insert("CWE-778", (Some("CWE-693"), "Base"));
    m.insert("CWE-779", (Some("CWE-400"), "Base"));
    m.insert("CWE-780", (Some("CWE-327"), "Variant"));
    m.insert("CWE-784", (Some("CWE-807"), "Base"));
    m.insert("CWE-787", (Some("CWE-119"), "Base"));
    m.insert("CWE-789", (Some("CWE-770"), "Variant"));
    m.insert("CWE-798", (Some("CWE-287"), "Base"));
    m.insert("CWE-799", (Some("CWE-287"), "Base"));
    m.insert("CWE-807", (Some("CWE-693"), "Base"));
    m.insert("CWE-818", (Some("CWE-693"), "Base"));
    m.insert("CWE-825", (Some("CWE-119"), "Base"));
    m.insert("CWE-829", (Some("CWE-669"), "Class"));
    m.insert("CWE-830", (Some("CWE-829"), "Base"));
    m.insert("CWE-840", (Some("CWE-284"), "Base"));
    m.insert("CWE-841", (Some("CWE-691"), "Base"));
    m.insert("CWE-843", (Some("CWE-664"), "Base"));
    m.insert("CWE-862", (Some("CWE-284"), "Base"));
    m.insert("CWE-863", (Some("CWE-284"), "Base"));
    m.insert("CWE-913", (Some("CWE-664"), "Class"));
    m.insert("CWE-915", (Some("CWE-913"), "Base"));
    m.insert("CWE-916", (Some("CWE-328"), "Base"));
    m.insert("CWE-917", (Some("CWE-94"), "Base"));
    m.insert("CWE-918", (Some("CWE-441"), "Base"));
    m.insert("CWE-922", (Some("CWE-200"), "Base"));
    m.insert("CWE-927", (Some("CWE-200"), "Base"));
    m.insert("CWE-937", (None, "Category"));
    m.insert("CWE-940", (Some("CWE-287"), "Base"));
    m.insert("CWE-942", (Some("CWE-346"), "Base"));
    m.insert("CWE-943", (Some("CWE-74"), "Base"));
    m.insert("CWE-999", (Some("CWE-710"), "Base"));
    m.insert("CWE-1004", (Some("CWE-732"), "Base"));
    m.insert("CWE-1007", (Some("CWE-693"), "Base"));
    m.insert("CWE-1021", (Some("CWE-451"), "Base"));
    m.insert("CWE-1032", (None, "Category"));
    m.insert("CWE-1035", (None, "Category"));
    m.insert("CWE-1103", (Some("CWE-710"), "Base"));
    m.insert("CWE-1104", (None, "Category"));
    m.insert("CWE-1173", (Some("CWE-710"), "Base"));
    m.insert("CWE-1174", (Some("CWE-710"), "Base"));
    m.insert("CWE-1188", (Some("CWE-693"), "Base"));
    m.insert("CWE-1216", (Some("CWE-664"), "Base"));
    m.insert("CWE-1220", (Some("CWE-284"), "Base"));
    m.insert("CWE-1236", (Some("CWE-74"), "Base"));
    m.insert("CWE-1270", (Some("CWE-284"), "Base"));
    m.insert("CWE-1275", (Some("CWE-346"), "Base"));
    m.insert("CWE-1299", (Some("CWE-284"), "Base"));
    m.insert("CWE-1333", (Some("CWE-185"), "Base"));
    m.insert("CWE-1395", (Some("CWE-284"), "Base"));
    m
}

pub(crate) fn category_map_part1() -> HashMap<&'static str, &'static str> {
    let mut m = HashMap::with_capacity(109);
    for id in [
        "CWE-250", "CWE-264", "CWE-266", "CWE-269", "CWE-271", "CWE-272", "CWE-275", "CWE-276",
        "CWE-280", "CWE-284", "CWE-285", "CWE-425", "CWE-566", "CWE-639", "CWE-732", "CWE-840",
        "CWE-862", "CWE-863", "CWE-1004", "CWE-1220", "CWE-1270", "CWE-1299", "CWE-1395",
    ] {
        m.insert(id, "access-control");
    }
    for id in ["CWE-426", "CWE-441", "CWE-610", "CWE-653", "CWE-913"] {
        m.insert(id, "api-abuse");
    }
    for id in [
        "CWE-255", "CWE-256", "CWE-257", "CWE-259", "CWE-260", "CWE-287", "CWE-288", "CWE-290",
        "CWE-294", "CWE-302", "CWE-304", "CWE-306", "CWE-307", "CWE-308", "CWE-321", "CWE-384",
        "CWE-521", "CWE-522", "CWE-523", "CWE-613", "CWE-620", "CWE-640", "CWE-798", "CWE-799",
        "CWE-940",
    ] {
        m.insert(id, "authentication");
    }
    for id in ["CWE-937", "CWE-1032", "CWE-1035", "CWE-1104"] {
        m.insert(id, "code-quality");
    }
    for id in [
        "CWE-362", "CWE-367", "CWE-377", "CWE-421", "CWE-430", "CWE-671", "CWE-841",
    ] {
        m.insert(id, "concurrency");
    }
    for id in [
        "CWE-2", "CWE-11", "CWE-13", "CWE-16", "CWE-451", "CWE-547", "CWE-656", "CWE-657",
        "CWE-720", "CWE-784", "CWE-807", "CWE-999", "CWE-1103", "CWE-1173", "CWE-1174", "CWE-1188",
        "CWE-1216",
    ] {
        m.insert(id, "configuration");
    }
    for id in [
        "CWE-261", "CWE-310", "CWE-311", "CWE-322", "CWE-323", "CWE-324", "CWE-325", "CWE-326",
        "CWE-327", "CWE-328", "CWE-329", "CWE-330", "CWE-331", "CWE-335", "CWE-336", "CWE-337",
        "CWE-338", "CWE-339", "CWE-340", "CWE-347", "CWE-353", "CWE-354", "CWE-419", "CWE-757",
        "CWE-759", "CWE-760", "CWE-780", "CWE-916",
    ] {
        m.insert(id, "crypto");
    }
    m
}

pub(crate) fn category_map_part2() -> HashMap<&'static str, &'static str> {
    let mut m = HashMap::with_capacity(140);
    for id in [
        "CWE-223", "CWE-248", "CWE-252", "CWE-391", "CWE-395", "CWE-396", "CWE-397", "CWE-476",
        "CWE-754", "CWE-755", "CWE-756", "CWE-778",
    ] {
        m.insert(id, "error-handling");
    }
    for id in [
        "CWE-200", "CWE-201", "CWE-209", "CWE-210", "CWE-213", "CWE-215", "CWE-219", "CWE-312",
        "CWE-313", "CWE-315", "CWE-316", "CWE-319", "CWE-359", "CWE-402", "CWE-497", "CWE-520",
        "CWE-525", "CWE-526", "CWE-532", "CWE-537", "CWE-538", "CWE-539", "CWE-540", "CWE-541",
        "CWE-548", "CWE-552", "CWE-598", "CWE-651", "CWE-922", "CWE-927",
    ] {
        m.insert(id, "info-exposure");
    }
    for id in [
        "CWE-74", "CWE-75", "CWE-77", "CWE-78", "CWE-79", "CWE-80", "CWE-83", "CWE-87", "CWE-88",
        "CWE-89", "CWE-90", "CWE-91", "CWE-93", "CWE-94", "CWE-95", "CWE-96", "CWE-97", "CWE-98",
        "CWE-99", "CWE-113", "CWE-116", "CWE-117", "CWE-138", "CWE-436", "CWE-444", "CWE-470",
        "CWE-502", "CWE-564", "CWE-611", "CWE-643", "CWE-644", "CWE-652", "CWE-706", "CWE-776",
        "CWE-917", "CWE-943", "CWE-1236",
    ] {
        m.insert(id, "injection");
    }
    for id in [
        "CWE-15", "CWE-20", "CWE-22", "CWE-23", "CWE-35", "CWE-36", "CWE-59", "CWE-73", "CWE-100",
        "CWE-112", "CWE-183", "CWE-184", "CWE-185", "CWE-235", "CWE-434", "CWE-472", "CWE-641",
        "CWE-642", "CWE-915", "CWE-1333",
    ] {
        m.insert(id, "input-validation");
    }
    for id in [
        "CWE-119", "CWE-120", "CWE-125", "CWE-190", "CWE-416", "CWE-471", "CWE-501", "CWE-579",
        "CWE-787", "CWE-825", "CWE-843",
    ] {
        m.insert(id, "memory-safety");
    }
    for id in [
        "CWE-400", "CWE-668", "CWE-669", "CWE-770", "CWE-779", "CWE-789",
    ] {
        m.insert(id, "resource-management");
    }
    for id in [
        "CWE-295", "CWE-296", "CWE-297", "CWE-300", "CWE-345", "CWE-346", "CWE-352", "CWE-489",
        "CWE-494", "CWE-565", "CWE-601", "CWE-602", "CWE-614", "CWE-646", "CWE-650", "CWE-693",
        "CWE-818", "CWE-829", "CWE-830", "CWE-918", "CWE-942", "CWE-1007", "CWE-1021", "CWE-1275",
    ] {
        m.insert(id, "web-security");
    }
    m
}
