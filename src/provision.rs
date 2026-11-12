use anyhow::{Context, Result, ensure};
use std::{collections::BTreeMap, path::Path};
use zeroize::Zeroizing;

use crate::{
    cosmian::Cosmian,
    policy::{EnvironmentSet, Policy},
};
use keyhoster_sdk::environment_file;

/// Reject reader identities that would grant access to everyone.
pub fn validate_reader(reader: &str) -> Result<()> {
    ensure!(
        !reader.trim().is_empty() && reader != "*",
        "reader must be a named Cosmian identity"
    );
    Ok(())
}

/// Read a provisioning source and confirm it holds every variable of `set`.
pub fn read_source(
    set: &EnvironmentSet,
    source: &Path,
) -> Result<BTreeMap<String, Zeroizing<String>>> {
    let values = environment_file::read(source).context("read provisioning environment")?;
    for variable in &set.variables {
        ensure!(
            values.contains_key(&variable.name),
            "missing {} in provisioning environment",
            variable.name
        );
    }
    Ok(values)
}

/// Import every variable of one set from a `.env` file, reporting each as it lands.
pub async fn provision(
    policy: &Policy,
    cosmian: &Cosmian,
    project_id: u64,
    set_name: &str,
    source: &Path,
    reader: &str,
    mut on_imported: impl FnMut(&str),
) -> Result<()> {
    validate_reader(reader)?;
    let (_, set) = policy
        .set(project_id, set_name)
        .context("project or environment set is not hosted")?;
    ensure!(
        !set.variables.is_empty(),
        "environment set has no variables"
    );
    let values = read_source(set, source)?;
    for variable in &set.variables {
        cosmian
            .import(
                &variable.object_id,
                values
                    .get(&variable.name)
                    .context("provisioning value disappeared")?,
                reader,
            )
            .await
            .with_context(|| {
                format!(
                    "provision {} (earlier imports can be safely replayed)",
                    variable.name
                )
            })?;
        tracing::info!(project_id, set = set_name, variable = %variable.name, "variable provisioned");
        on_imported(&variable.name);
    }
    Ok(())
}
