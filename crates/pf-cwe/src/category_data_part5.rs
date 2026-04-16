//! Category data part 5 — expansion from cwe-catalog.json.

use std::collections::HashMap;

pub(crate) fn category_map_part5() -> HashMap<&'static str, &'static str> {
    let mut m = HashMap::with_capacity(200);
    for id in [
        "CWE-689", "CWE-782", "CWE-921", "CWE-923", "CWE-925", "CWE-939", "CWE-1190", "CWE-1191",
        "CWE-1193", "CWE-1234", "CWE-1242", "CWE-1245",
    ] {
        m.insert(id, "access-control");
    }
    for id in [
        "CWE-749", "CWE-758", "CWE-912", "CWE-1111",
    ] {
        m.insert(id, "api-abuse");
    }
    m.insert("CWE-836", "authentication");
    for id in [
        "CWE-833", "CWE-1096", "CWE-1223",
    ] {
        m.insert(id, "concurrency");
    }
    for id in [
        "CWE-1052", "CWE-1059", "CWE-1221", "CWE-1222", "CWE-1232", "CWE-1233",
    ] {
        m.insert(id, "configuration");
    }
    for id in [
        "CWE-822", "CWE-1022", "CWE-1204", "CWE-1240", "CWE-1241",
    ] {
        m.insert(id, "cryptography");
    }
    for id in [
        "CWE-1066", "CWE-1070",
    ] {
        m.insert(id, "deserialization");
    }
    for id in [
        "CWE-690", "CWE-1069", "CWE-1118",
    ] {
        m.insert(id, "error-handling");
    }
    for id in [
        "CWE-773", "CWE-775", "CWE-910", "CWE-1080",
    ] {
        m.insert(id, "file-handling");
    }
    for id in [
        "CWE-1209", "CWE-1230", "CWE-1239", "CWE-1243", "CWE-1244", "CWE-1247",
    ] {
        m.insert(id, "information-disclosure");
    }
    for id in [
        "CWE-777", "CWE-790", "CWE-791", "CWE-792", "CWE-793", "CWE-794", "CWE-795", "CWE-796",
        "CWE-797",
    ] {
        m.insert(id, "input-validation");
    }
    for id in [
        "CWE-768", "CWE-783", "CWE-1115", "CWE-1248",
    ] {
        m.insert(id, "logging");
    }
    for id in [
        "CWE-824", "CWE-1110",
    ] {
        m.insert(id, "memory");
    }
    for id in [
        "CWE-695", "CWE-696", "CWE-697", "CWE-698", "CWE-705", "CWE-733", "CWE-766", "CWE-767",
        "CWE-781", "CWE-786", "CWE-788", "CWE-804", "CWE-805", "CWE-806", "CWE-823", "CWE-828",
        "CWE-831", "CWE-834", "CWE-835", "CWE-837", "CWE-838", "CWE-839", "CWE-842", "CWE-914",
        "CWE-924", "CWE-926", "CWE-941", "CWE-1023", "CWE-1024", "CWE-1025", "CWE-1037", "CWE-1038",
        "CWE-1039", "CWE-1041", "CWE-1042", "CWE-1043", "CWE-1044", "CWE-1045", "CWE-1046", "CWE-1047",
        "CWE-1048", "CWE-1049", "CWE-1053", "CWE-1054", "CWE-1055", "CWE-1056", "CWE-1057", "CWE-1058",
        "CWE-1060", "CWE-1061", "CWE-1062", "CWE-1063", "CWE-1064", "CWE-1068", "CWE-1071", "CWE-1074",
        "CWE-1075", "CWE-1076", "CWE-1077", "CWE-1078", "CWE-1079", "CWE-1082", "CWE-1083", "CWE-1085",
        "CWE-1086", "CWE-1087", "CWE-1089", "CWE-1090", "CWE-1091", "CWE-1092", "CWE-1093", "CWE-1095",
        "CWE-1097", "CWE-1098", "CWE-1100", "CWE-1101", "CWE-1102", "CWE-1105", "CWE-1106", "CWE-1107",
        "CWE-1108", "CWE-1109", "CWE-1112", "CWE-1113", "CWE-1114", "CWE-1116", "CWE-1117", "CWE-1119",
        "CWE-1120", "CWE-1121", "CWE-1122", "CWE-1123", "CWE-1124", "CWE-1125", "CWE-1126", "CWE-1127",
        "CWE-1164", "CWE-1176", "CWE-1177", "CWE-1192", "CWE-1224", "CWE-1235", "CWE-1246",
    ] {
        m.insert(id, "other");
    }
    for id in [
        "CWE-785", "CWE-1099",
    ] {
        m.insert(id, "path-traversal");
    }
    for id in [
        "CWE-694", "CWE-704", "CWE-708", "CWE-761", "CWE-762", "CWE-763", "CWE-764", "CWE-765",
        "CWE-771", "CWE-772", "CWE-774", "CWE-820", "CWE-821", "CWE-826", "CWE-827", "CWE-832",
        "CWE-908", "CWE-909", "CWE-911", "CWE-920", "CWE-1050", "CWE-1051", "CWE-1065", "CWE-1067",
        "CWE-1072", "CWE-1073", "CWE-1084", "CWE-1088", "CWE-1094", "CWE-1189", "CWE-1229", "CWE-1231",
        "CWE-1249",
    ] {
        m.insert(id, "resource-management");
    }
    m.insert("CWE-692", "xss");
    m
}
