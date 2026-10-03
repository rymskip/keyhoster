use anyhow::{Context, Result, ensure};
use std::path::Path;

use crate::{cosmian::Cosmian, policy::Policy};
use keyhoster_sdk::environment_file;

pub async fn provision(
    policy: &Policy,
    cosmian: &Cosmian,
    project_id: u64,
    set_name: &str,
    source: &Path,
    reader: &str,
) -> Result<()> {
    ensure!(
        !reader.trim().is_empty() && reader != "*",
        "reader must be a named Cosmian identity"
    );
    let set = policy
        .projects
        .iter()
        .find(|project| project.id == project_id)
        .and_then(|project| project.sets.iter().find(|set| set.name == set_name))
        .context("project or environment set is not hosted")?;
    let values = environment_file::read(source).context("read provisioning environment")?;
    for variable in &set.variables {
        let value = values
            .get(&variable.name)
            .with_context(|| format!("missing {} in provisioning environment", variable.name))?;
        ensure!(!value.contains('\0'), "environment variable contains NUL");
    }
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
    }
    Ok(())
}
