//! The variables a pull asks for, given as `NAME,NAME` or as the path of a
//! `.csv` file of names.

use anyhow::{Context, Result, bail, ensure};
use keyhoster_sdk::types::{MAX_READ_VARIABLES, valid_variable_name};
use std::{collections::BTreeSet, path::Path};

/// The largest names file read.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// The names `list` gives: a `.csv` file's cells, separated by commas or lines,
/// or else the comma-separated names themselves.
pub fn parse(list: &str) -> Result<BTreeSet<String>> {
    let list = list.trim();
    let is_file = Path::new(list)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("csv"));
    let text = if is_file {
        let size = std::fs::metadata(list)
            .with_context(|| format!("read {list}"))?
            .len();
        ensure!(
            size <= MAX_FILE_BYTES,
            "{list} is larger than a names file can be"
        );
        std::fs::read_to_string(list).with_context(|| format!("read {list}"))?
    } else {
        list.to_owned()
    };
    let names: BTreeSet<String> = text
        .split([',', '\n', '\r'])
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect();
    ensure!(!names.is_empty(), "name the variables to pull");
    ensure!(
        names.len() <= MAX_READ_VARIABLES,
        "a pull names at most {MAX_READ_VARIABLES} variables"
    );
    if let Some(invalid) = names.iter().find(|name| !valid_variable_name(name)) {
        bail!("{invalid:?} is not a variable's name");
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::parse;
    use std::collections::BTreeSet;

    fn names(list: &[&str]) -> BTreeSet<String> {
        list.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn a_comma_separated_list_names_each_variable_once() {
        assert_eq!(
            parse(" API_KEY, DATABASE_URL,,API_KEY ").ok(),
            Some(names(&["API_KEY", "DATABASE_URL"]))
        );
    }

    #[test]
    fn a_csv_file_names_its_cells_across_commas_and_lines() {
        let directory = tempfile::tempdir().ok();
        let path = directory
            .as_ref()
            .map(|directory| directory.path().join("variables.csv"));
        let written = path
            .as_ref()
            .map(|path| std::fs::write(path, "API_KEY,DATABASE_URL\r\nSENTRY_DSN\n"));
        assert!(matches!(written, Some(Ok(()))));
        let parsed = path.and_then(|path| parse(&path.to_string_lossy()).ok());
        assert_eq!(
            parsed,
            Some(names(&["API_KEY", "DATABASE_URL", "SENTRY_DSN"]))
        );
    }

    #[test]
    fn an_empty_list_or_an_invalid_name_is_refused() {
        assert!(parse(" , ").is_err());
        assert!(parse("API_KEY,NOT-A-NAME").is_err());
        assert!(parse("missing.csv").is_err());
    }
}
