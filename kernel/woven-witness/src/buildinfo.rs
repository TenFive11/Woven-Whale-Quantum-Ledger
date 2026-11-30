//! What `woven-witness --build-info` reports: the bundled SQLite and how it was compiled, the
//! locked `rustls` and `ring` versions, and the compiler.

use rusqlite::Connection;

/// The workspace lockfile this binary was built against (every build is `--locked`).
const CARGO_LOCK: &str = include_str!("../../Cargo.lock");

/// The `key=value` pairs of `--build-info`, in output order.
///
/// Panics if an in-memory SQLite database cannot be opened or queried, or if `rustls` or `ring`
/// is not locked exactly once: either means the build is not the one this crate describes.
pub fn lines() -> Vec<(String, String)> {
    let db = Connection::open_in_memory().expect("open an in-memory SQLite database");
    let source_id: String = db
        .query_row("SELECT sqlite_source_id()", [], |row| row.get(0))
        .expect("query sqlite_source_id()");
    let mut stmt = db
        .prepare("PRAGMA compile_options")
        .expect("prepare PRAGMA compile_options");
    let options: Vec<String> = stmt
        .query_map([], |row| row.get(0))
        .expect("run PRAGMA compile_options")
        .collect::<Result<_, _>>()
        .expect("read PRAGMA compile_options");
    vec![
        ("sqlite_version".into(), rusqlite::version().into()),
        ("sqlite_source_id".into(), source_id),
        ("sqlite_compile_options".into(), options.join(",")),
        ("rustls".into(), locked_version("rustls")),
        ("ring".into(), locked_version("ring")),
        ("rustc".into(), env!("WOVEN_WITNESS_RUSTC").into()),
    ]
}

/// The version of the one package called `name` in `Cargo.lock`.
fn locked_version(name: &str) -> String {
    let wanted = format!("name = \"{name}\"");
    let versions: Vec<&str> = CARGO_LOCK
        .split("[[package]]")
        .filter(|block| block.lines().any(|line| line == wanted))
        .filter_map(|block| {
            block
                .lines()
                .find_map(|line| line.strip_prefix("version = \""))
                .and_then(|rest| rest.strip_suffix('"'))
        })
        .collect();
    match versions.as_slice() {
        [one] => (*one).to_string(),
        other => panic!("{name} is locked {} times in Cargo.lock", other.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(key: &str) -> String {
        lines()
            .into_iter()
            .find(|(k, _)| k == key)
            .unwrap_or_else(|| panic!("no {key}"))
            .1
    }

    #[test]
    fn keys_in_order() {
        let keys: Vec<String> = lines().into_iter().map(|(k, _)| k).collect();
        assert_eq!(
            keys,
            [
                "sqlite_version",
                "sqlite_source_id",
                "sqlite_compile_options",
                "rustls",
                "ring",
                "rustc"
            ]
        );
    }

    #[test]
    fn locked_versions() {
        assert_eq!(value("rustls"), "0.23.46");
        assert_eq!(value("ring"), "0.17.14");
        assert!(
            value("rustc").starts_with("rustc 1.97.0 "),
            "{}",
            value("rustc")
        );
    }

    #[test]
    fn sqlite_is_described() {
        let version = value("sqlite_version");
        assert_eq!(version.split('.').count(), 3, "{version}");
        let source_id = value("sqlite_source_id");
        let date = source_id.split(' ').next().unwrap_or("");
        assert!(
            date.len() == 10 && date.as_bytes()[4] == b'-' && date.as_bytes()[7] == b'-',
            "{source_id}"
        );
        let options = value("sqlite_compile_options");
        assert!(
            options.split(',').any(|o| o == "ENABLE_LOAD_EXTENSION"),
            "{options}"
        );
        assert!(!options.contains(' '), "{options}");
    }

    #[test]
    fn locked_version_needs_exactly_one_entry() {
        assert_eq!(locked_version("woven-kernel"), "0.1.0");
        let missing = std::panic::catch_unwind(|| locked_version("no-such-crate"));
        assert!(missing.is_err());
    }
}
