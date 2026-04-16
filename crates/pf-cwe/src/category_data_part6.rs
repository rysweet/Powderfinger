//! Category data part 6 — expansion from cwe-catalog.json.

use std::collections::HashMap;

pub(crate) fn category_map_part6() -> HashMap<&'static str, &'static str> {
    let mut m = HashMap::with_capacity(103);
    for id in [
        "CWE-1257", "CWE-1260", "CWE-1262", "CWE-1263", "CWE-1267", "CWE-1268", "CWE-1274", "CWE-1280",
        "CWE-1290", "CWE-1292", "CWE-1316", "CWE-1317", "CWE-1318", "CWE-1326",
    ] {
        m.insert(id, "access-control");
    }
    for id in [
        "CWE-1256", "CWE-1429",
    ] {
        m.insert(id, "api-abuse");
    }
    for id in [
        "CWE-1273", "CWE-1390", "CWE-1391", "CWE-1392", "CWE-1393",
    ] {
        m.insert(id, "authentication");
    }
    for id in [
        "CWE-1264", "CWE-1298",
    ] {
        m.insert(id, "concurrency");
    }
    for id in [
        "CWE-1252", "CWE-1269", "CWE-1282", "CWE-1304", "CWE-1434",
    ] {
        m.insert(id, "configuration");
    }
    for id in [
        "CWE-1258", "CWE-1279", "CWE-1311", "CWE-1314", "CWE-1323", "CWE-1357", "CWE-1394", "CWE-1431",
    ] {
        m.insert(id, "cryptography");
    }
    m.insert("CWE-1351", "error-handling");
    m.insert("CWE-1386", "file-handling");
    for id in [
        "CWE-1266", "CWE-1272", "CWE-1291", "CWE-1295", "CWE-1296", "CWE-1300", "CWE-1301", "CWE-1313",
        "CWE-1320", "CWE-1342", "CWE-1420", "CWE-1421", "CWE-1422", "CWE-1423",
    ] {
        m.insert(id, "information-disclosure");
    }
    for id in [
        "CWE-1319", "CWE-1334",
    ] {
        m.insert(id, "injection");
    }
    for id in [
        "CWE-1284", "CWE-1285", "CWE-1286", "CWE-1287", "CWE-1288", "CWE-1289", "CWE-1336", "CWE-1426",
        "CWE-1427",
    ] {
        m.insert(id, "input-validation");
    }
    for id in [
        "CWE-1253", "CWE-1254", "CWE-1255", "CWE-1261", "CWE-1271",
    ] {
        m.insert(id, "logging");
    }
    for id in [
        "CWE-1250", "CWE-1251", "CWE-1259", "CWE-1265", "CWE-1276", "CWE-1277", "CWE-1278", "CWE-1281",
        "CWE-1283", "CWE-1293", "CWE-1294", "CWE-1297", "CWE-1302", "CWE-1310", "CWE-1312", "CWE-1315",
        "CWE-1321", "CWE-1322", "CWE-1328", "CWE-1329", "CWE-1330", "CWE-1332", "CWE-1335", "CWE-1338",
        "CWE-1339", "CWE-1384", "CWE-1385", "CWE-1389", "CWE-1428",
    ] {
        m.insert(id, "other");
    }
    for id in [
        "CWE-1303", "CWE-1325", "CWE-1327", "CWE-1331", "CWE-1341", "CWE-1419",
    ] {
        m.insert(id, "resource-management");
    }
    m
}
