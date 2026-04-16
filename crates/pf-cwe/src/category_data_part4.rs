//! Category data part 4 — expansion from cwe-catalog.json.

use std::collections::HashMap;

pub(crate) fn category_map_part4() -> HashMap<&'static str, &'static str> {
    let mut m = HashMap::with_capacity(200);
    for id in [
        "CWE-368", "CWE-370", "CWE-378", "CWE-379", "CWE-403", "CWE-422", "CWE-527", "CWE-528",
        "CWE-529", "CWE-530", "CWE-535", "CWE-551", "CWE-612", "CWE-616", "CWE-636", "CWE-638",
        "CWE-647", "CWE-648", "CWE-655",
    ] {
        m.insert(id, "access-control");
    }
    for id in [
        "CWE-356", "CWE-357", "CWE-440", "CWE-475", "CWE-628", "CWE-683", "CWE-685", "CWE-686",
        "CWE-687", "CWE-688",
    ] {
        m.insert(id, "api-abuse");
    }
    for id in [
        "CWE-408", "CWE-549", "CWE-555", "CWE-556", "CWE-593", "CWE-603",
    ] {
        m.insert(id, "authentication");
    }
    for id in [
        "CWE-363", "CWE-364", "CWE-567", "CWE-574", "CWE-585", "CWE-663",
    ] {
        m.insert(id, "concurrency");
    }
    for id in [
        "CWE-446", "CWE-453", "CWE-455", "CWE-478", "CWE-637",
    ] {
        m.insert(id, "configuration");
    }
    for id in [
        "CWE-350", "CWE-360", "CWE-374", "CWE-581", "CWE-599", "CWE-649",
    ] {
        m.insert(id, "cryptography");
    }
    for id in [
        "CWE-349", "CWE-594",
    ] {
        m.insert(id, "deserialization");
    }
    for id in [
        "CWE-375", "CWE-390", "CWE-392", "CWE-393", "CWE-394", "CWE-460", "CWE-544", "CWE-584",
    ] {
        m.insert(id, "error-handling");
    }
    m.insert("CWE-553", "file-handling");
    for id in [
        "CWE-492", "CWE-498", "CWE-499", "CWE-524", "CWE-531", "CWE-536", "CWE-550", "CWE-591",
        "CWE-600", "CWE-615",
    ] {
        m.insert(id, "information-disclosure");
    }
    m.insert("CWE-619", "injection");
    for id in [
        "CWE-554", "CWE-622",
    ] {
        m.insert(id, "input-validation");
    }
    for id in [
        "CWE-463", "CWE-464", "CWE-480", "CWE-483", "CWE-511", "CWE-558",
    ] {
        m.insert(id, "logging");
    }
    for id in [
        "CWE-415", "CWE-454", "CWE-456", "CWE-457", "CWE-680",
    ] {
        m.insert(id, "memory");
    }
    for id in [
        "CWE-351", "CWE-358", "CWE-369", "CWE-372", "CWE-382", "CWE-383", "CWE-385", "CWE-386",
        "CWE-406", "CWE-407", "CWE-409", "CWE-412", "CWE-420", "CWE-431", "CWE-432", "CWE-433",
        "CWE-435", "CWE-437", "CWE-439", "CWE-447", "CWE-448", "CWE-449", "CWE-450", "CWE-462",
        "CWE-466", "CWE-467", "CWE-468", "CWE-469", "CWE-473", "CWE-474", "CWE-477", "CWE-479",
        "CWE-481", "CWE-482", "CWE-484", "CWE-486", "CWE-487", "CWE-488", "CWE-491", "CWE-493",
        "CWE-495", "CWE-496", "CWE-500", "CWE-506", "CWE-507", "CWE-508", "CWE-509", "CWE-514",
        "CWE-515", "CWE-546", "CWE-560", "CWE-561", "CWE-562", "CWE-563", "CWE-568", "CWE-570",
        "CWE-571", "CWE-572", "CWE-573", "CWE-575", "CWE-576", "CWE-577", "CWE-578", "CWE-580",
        "CWE-582", "CWE-583", "CWE-586", "CWE-587", "CWE-588", "CWE-595", "CWE-597", "CWE-605",
        "CWE-607", "CWE-608", "CWE-617", "CWE-618", "CWE-621", "CWE-623", "CWE-624", "CWE-625",
        "CWE-626", "CWE-627", "CWE-645", "CWE-670", "CWE-673", "CWE-676", "CWE-681",
    ] {
        m.insert(id, "other");
    }
    for id in [
        "CWE-366", "CWE-401", "CWE-404", "CWE-410", "CWE-413", "CWE-414", "CWE-424", "CWE-427",
        "CWE-428", "CWE-459", "CWE-510", "CWE-512", "CWE-543", "CWE-589", "CWE-590", "CWE-606",
        "CWE-609", "CWE-654", "CWE-662", "CWE-665", "CWE-666", "CWE-667", "CWE-672", "CWE-674",
        "CWE-675", "CWE-682",
    ] {
        m.insert(id, "resource-management");
    }
    m
}
