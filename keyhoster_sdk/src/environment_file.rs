use anyhow::{Context, Result, ensure};
use std::{collections::BTreeMap, io::Write, path::Path};
use zeroize::{Zeroize, Zeroizing};

use crate::types::{Environment, valid_variable_name};

/// Merge template, machine-local, and retrieved values, then atomically write a private file.
pub fn write(output: &Path, template: Option<&Path>, environment: Environment) -> Result<()> {
    let mut variables = BTreeMap::new();
    if let Some(template) = template {
        variables.extend(read(template).context("read environment template")?);
    }
    if output.try_exists().context("check existing environment")? {
        ensure!(
            !std::fs::symlink_metadata(output)
                .context("inspect output path")?
                .file_type()
                .is_symlink(),
            "refusing to replace a symlink"
        );
        variables.extend(read(output).context("read existing environment")?);
    }
    variables.extend(environment.variables);
    let parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut file =
        tempfile::NamedTempFile::new_in(parent).context("create private environment file")?;
    for (name, value) in variables {
        ensure!(
            valid_variable_name(&name) && !value.contains('\0'),
            "invalid environment variable"
        );
        let encoded = Zeroizing::new(
            value
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('$', "\\$")
                .replace('\n', "\\n"),
        );
        writeln!(file, "{name}=\"{}\"", encoded.as_str()).context("write environment variable")?;
    }
    file.as_file()
        .sync_all()
        .context("flush environment file")?;
    file.persist(output)
        .map_err(|error| anyhow::anyhow!("persist environment file: {}", error.error))?;
    Ok(())
}

pub fn read(path: &Path) -> Result<BTreeMap<String, Zeroizing<String>>> {
    let mut variables = BTreeMap::new();
    for entry in dotenvy::from_path_iter(path).context("open environment file")? {
        let (name, value) = entry.map_err(|cause| match cause {
            dotenvy::Error::LineParse(mut line, position) => {
                line.zeroize();
                anyhow::anyhow!("malformed environment entry at byte {position}")
            }
            dotenvy::Error::Io(cause) => {
                anyhow::Error::new(cause).context("read environment entry")
            }
            // Variants other than I/O can carry environment values, so their contents stay out.
            dotenvy::Error::EnvVar(_) => anyhow::anyhow!("environment variable lookup failed"),
            _ => anyhow::anyhow!("unreadable environment entry"),
        })?;
        ensure!(
            valid_variable_name(&name),
            "invalid environment variable name"
        );
        let value = Zeroizing::new(value);
        ensure!(!value.contains('\0'), "environment value contains NUL");
        ensure!(
            variables.insert(name, value).is_none(),
            "duplicate environment variable"
        );
    }
    Ok(variables)
}
