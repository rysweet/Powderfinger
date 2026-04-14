use pf_cwe::embedded_catalog;

fn main() {
    let catalog = embedded_catalog();
    let mut entries: Vec<_> = catalog.all_entries().collect();
    entries.sort_by(|a, b| {
        let a_num: u32 = a.id.trim_start_matches("CWE-").parse().unwrap_or(0);
        let b_num: u32 = b.id.trim_start_matches("CWE-").parse().unwrap_or(0);
        a_num.cmp(&b_num)
    });
    println!("{}", serde_json::to_string_pretty(&entries).unwrap());
}
