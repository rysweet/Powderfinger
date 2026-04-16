//! Category data part 3 — expansion from cwe-catalog.json.

use std::collections::HashMap;

pub(crate) fn category_map_part3() -> HashMap<&'static str, &'static str> {
    let mut m = HashMap::with_capacity(200);
    for id in [
        "CWE-9", "CWE-57", "CWE-61", "CWE-62", "CWE-64", "CWE-65", "CWE-179", "CWE-203",
        "CWE-204", "CWE-205", "CWE-212", "CWE-220", "CWE-267", "CWE-268", "CWE-270", "CWE-273",
        "CWE-274", "CWE-277", "CWE-278", "CWE-279", "CWE-281",
    ] {
        m.insert(id, "access-control");
    }
    m.insert("CWE-111", "api-abuse");
    for id in [
        "CWE-6", "CWE-258", "CWE-262", "CWE-263", "CWE-289", "CWE-291", "CWE-293", "CWE-301",
        "CWE-303", "CWE-305", "CWE-309", "CWE-334",
    ] {
        m.insert(id, "authentication");
    }
    m.insert("CWE-12", "configuration");
    for id in [
        "CWE-5", "CWE-114", "CWE-299", "CWE-332", "CWE-333", "CWE-342", "CWE-343", "CWE-348",
    ] {
        m.insert(id, "cryptography");
    }
    m.insert("CWE-253", "error-handling");
    for id in [
        "CWE-41", "CWE-42", "CWE-43", "CWE-44", "CWE-45", "CWE-46", "CWE-47", "CWE-49",
        "CWE-50", "CWE-51", "CWE-52", "CWE-53", "CWE-54", "CWE-55", "CWE-56", "CWE-58",
        "CWE-243",
    ] {
        m.insert(id, "file-handling");
    }
    for id in [
        "CWE-7", "CWE-8", "CWE-67", "CWE-81", "CWE-202", "CWE-211", "CWE-214", "CWE-226",
        "CWE-244", "CWE-314", "CWE-317", "CWE-318",
    ] {
        m.insert(id, "information-disclosure");
    }
    for id in [
        "CWE-76", "CWE-82", "CWE-84", "CWE-86", "CWE-104", "CWE-105", "CWE-106", "CWE-109",
        "CWE-129", "CWE-140", "CWE-141", "CWE-142", "CWE-143", "CWE-144", "CWE-145", "CWE-146",
        "CWE-147", "CWE-148", "CWE-149", "CWE-150", "CWE-151", "CWE-152", "CWE-153", "CWE-154",
        "CWE-155", "CWE-156", "CWE-157", "CWE-158", "CWE-159", "CWE-160", "CWE-161", "CWE-162",
        "CWE-163", "CWE-164", "CWE-165", "CWE-166", "CWE-167", "CWE-168", "CWE-298",
    ] {
        m.insert(id, "input-validation");
    }
    for id in [
        "CWE-107", "CWE-110", "CWE-206", "CWE-207", "CWE-208", "CWE-341",
    ] {
        m.insert(id, "logging");
    }
    for id in [
        "CWE-121", "CWE-122", "CWE-123", "CWE-126", "CWE-131", "CWE-191", "CWE-197",
    ] {
        m.insert(id, "memory");
    }
    for id in [
        "CWE-14", "CWE-69", "CWE-102", "CWE-103", "CWE-108", "CWE-115", "CWE-124", "CWE-127",
        "CWE-128", "CWE-130", "CWE-134", "CWE-135", "CWE-170", "CWE-172", "CWE-173", "CWE-174",
        "CWE-175", "CWE-176", "CWE-177", "CWE-180", "CWE-181", "CWE-182", "CWE-186", "CWE-187",
        "CWE-188", "CWE-192", "CWE-193", "CWE-194", "CWE-195", "CWE-196", "CWE-198", "CWE-221",
        "CWE-222", "CWE-224", "CWE-228", "CWE-229", "CWE-230", "CWE-231", "CWE-232", "CWE-233",
        "CWE-234", "CWE-236", "CWE-237", "CWE-238", "CWE-239", "CWE-240", "CWE-241", "CWE-242",
        "CWE-245", "CWE-246", "CWE-286", "CWE-344",
    ] {
        m.insert(id, "other");
    }
    for id in [
        "CWE-24", "CWE-25", "CWE-26", "CWE-27", "CWE-28", "CWE-29", "CWE-30", "CWE-31",
        "CWE-32", "CWE-33", "CWE-34", "CWE-37", "CWE-38", "CWE-39", "CWE-40", "CWE-48",
        "CWE-66",
    ] {
        m.insert(id, "path-traversal");
    }
    for id in [
        "CWE-72", "CWE-118", "CWE-178", "CWE-282", "CWE-283",
    ] {
        m.insert(id, "resource-management");
    }
    m.insert("CWE-85", "xss");
    m
}
