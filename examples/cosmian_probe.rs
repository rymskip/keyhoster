use anyhow::{Context, Result, ensure};
use keyhoster::{
    cosmian::{Cosmian, Endpoint, Grant},
    local_environment::{LocalEnvironment, LocalTarget},
    policy::{AccessLevel, EnvironmentSet, Policy, PolicyDefinition, Project, Variable},
    policy_store::{PolicyError, PolicyStore},
    provision::{self, Scope, StagedValues},
};
use keyhoster_sdk::{config::ProviderKind, types::Environment};
use std::{
    io::Write,
    path::{Path, PathBuf},
};
use url::Url;
use uuid::Uuid;

/// Store staged values as the server's store route does: each one becomes the
/// server identity's own object, granted to the operator.
async fn store_as_server(
    server: &Cosmian,
    staged: StagedValues,
    mut on_imported: impl FnMut(&str),
) -> Result<Policy> {
    let (_, set) = staged
        .policy
        .set(staged.project_id, &staged.set)
        .context("staged set")?;
    for name in staged.names() {
        let variable = set
            .variables
            .iter()
            .find(|variable| variable.name == name)
            .with_context(|| format!("{name} is not listed"))?;
        let value = staged
            .value(name)
            .with_context(|| format!("{name} has no value"))?;
        server
            .import(&variable.object_id, value, "operator", Grant::Manage)
            .await
            .with_context(|| format!("store {name} as the server"))?;
        on_imported(name);
    }
    Ok(staged.policy)
}

/// Import a `.env` file's values for the set's listed variables, as `provision` does.
async fn provision(
    store: &PolicyStore,
    server: &Cosmian,
    policy: &Policy,
    source: &Path,
    on_imported: impl FnMut(&str),
) -> Result<Policy> {
    let values = LocalEnvironment::File(source.to_owned()).read().await?;
    let plan = provision::plan(
        policy,
        store.cosmian(),
        1,
        "development",
        source.display().to_string(),
        values,
        Scope::Listed,
    )
    .await?;
    let staged = provision::stage(store, "keyhoster", plan).await?;
    store_as_server(server, staged, on_imported).await
}

#[tokio::main]
async fn main() -> Result<()> {
    let certs = PathBuf::from(
        std::env::var_os("KEYHOSTER_TEST_CERT_DIR").context("set KEYHOSTER_TEST_CERT_DIR")?,
    );
    let port: u16 = match std::env::var("KEYHOSTER_TEST_KMS_PORT") {
        Ok(port) => port.parse().context("parse KEYHOSTER_TEST_KMS_PORT")?,
        Err(std::env::VarError::NotPresent) => 19998,
        Err(cause) => return Err(cause).context("read KEYHOSTER_TEST_KMS_PORT"),
    };
    let url = Url::parse(&format!("https://127.0.0.1:{port}/")).context("test Cosmian URL")?;
    let connect = |identity: &str| {
        Cosmian::mtls(
            &url,
            &certs.join(format!("{identity}.crt")),
            &certs.join(format!("{identity}.key")),
            &certs.join("ca.crt"),
        )
    };
    let operator = connect("operator").context("operator mTLS")?;
    let reader = connect("keyhoster").context("reader mTLS")?;
    let outsider = connect("outsider").context("outsider mTLS")?;

    // Fresh IDs per run, so reruns against one container never see earlier state.
    let run = Uuid::new_v4();
    let policy_object = format!("keyhoster/probe-policy-{run}");
    let store = PolicyStore::new(
        operator.clone(),
        policy_object.clone(),
        ProviderKind::Gitlab,
    );
    let reader_store =
        PolicyStore::new(reader.clone(), policy_object.clone(), ProviderKind::Gitlab);
    ensure!(
        matches!(reader_store.load().await, Err(PolicyError::NotProvisioned)),
        "an unsaved policy must read as not provisioned"
    );
    let variable = |name: &str| Variable {
        name: name.to_owned(),
        object_id: format!("probe/{run}/{name}"),
    };
    let definition = PolicyDefinition {
        revision: 0,
        projects: vec![Project {
            id: 1,
            path: None,
            sets: vec![EnvironmentSet {
                name: "development".to_owned(),
                minimum_access_level: AccessLevel::Developer,
                minimum_write_access_level: AccessLevel::Maintainer,
                variables: vec![variable("DATABASE_PASSWORD"), variable("API_TOKEN")],
            }],
        }],
        retired_objects: Vec::new(),
    };
    let saved = store
        .save(definition.clone(), None, "keyhoster")
        .await
        .context("create policy")?;
    ensure!(saved.revision() == 1, "first save is revision 1");
    for stale in [None, Some(0)] {
        ensure!(
            matches!(
                store.save(definition.clone(), stale, "keyhoster").await,
                Err(PolicyError::Conflict { .. })
            ),
            "a save based on revision {stale:?} must conflict with revision 1"
        );
    }
    let loaded = reader_store.load().await.context("reader loads policy")?;
    ensure!(
        loaded.revision() == 1 && loaded.set(1, "development").is_some(),
        "reader received a different policy"
    );
    ensure!(
        !matches!(outsider.find(&policy_object).await, Ok(Some(_))),
        "ungranted identity read the policy"
    );

    let set = loaded.set(1, "development").context("probe set")?.1.clone();
    let mut source = tempfile::NamedTempFile::new().context("probe environment file")?;
    for variable in &set.variables {
        writeln!(source, "{}=probe-secret", variable.name).context("write probe value")?;
    }
    let mut imported = Vec::new();
    provision(&store, &reader, &loaded, source.path(), |name| {
        imported.push(name.to_owned());
    })
    .await
    .context("provision through operator pipeline")?;
    ensure!(
        imported.len() == set.variables.len(),
        "progress missed a variable"
    );
    for variable in &set.variables {
        ensure!(
            operator
                .exists(&variable.object_id)
                .await
                .context("check object")?,
            "provisioned object does not exist"
        );
        ensure!(
            reader
                .get(&variable.object_id)
                .await
                .context("read provisioned object")?
                .as_str()
                == "probe-secret",
            "reader received wrong value"
        );
        let denial = outsider
            .get(&variable.object_id)
            .await
            .err()
            .context("ungranted mTLS identity read an object")?;
        ensure!(
            !format!("{denial:#}").contains("probe-secret"),
            "denial leaked the value"
        );
    }
    ensure!(
        !operator
            .exists(&format!("probe/{run}/never-created"))
            .await
            .context("check missing object")?,
        "a missing object reported as existing"
    );

    for variable in &set.variables {
        writeln!(source, "{}=duplicate", variable.name).context("add duplicate probe variable")?;
    }
    ensure!(
        provision(&store, &reader, &loaded, source.path(), |_| {})
            .await
            .is_err(),
        "duplicate variables were accepted"
    );
    let mut rotated = tempfile::NamedTempFile::new().context("rotation source")?;
    for variable in &set.variables {
        writeln!(rotated, "{}=rotated-secret", variable.name).context("write rotation value")?;
    }
    let rotation = provision(&store, &reader, &loaded, rotated.path(), |_| {})
        .await
        .context("the server replaces the values it owns")?;
    ensure!(
        rotation.revision() == 1,
        "replacing listed values left the policy alone"
    );
    for variable in &set.variables {
        ensure!(
            reader
                .get(&variable.object_id)
                .await
                .context("read rotated object")?
                .as_str()
                == "rotated-secret",
            "reader received stale value"
        );
        ensure!(
            operator
                .store(&variable.object_id, "operator-overwrite")
                .await
                .is_err(),
            "the operator replaced a value the server owns"
        );
    }

    // The operator's own objects stand in for a developer's Cosmian: one
    // SecretData object per variable, its ID the variable's name.
    let local = Endpoint {
        url: url.clone(),
        client_cert: certs.join("operator.crt"),
        client_key: certs.join("operator.key"),
        ca: certs.join("ca.crt"),
    };
    let prefix = format!("PROBE_{}", run.simple());
    let local_names = [format!("{prefix}_SHARED"), format!("{prefix}_ADDED")];
    let local_environment = LocalTarget::Cosmian(Box::new(local))
        .open()
        .context("open the local Cosmian")?;
    local_environment
        .write(
            None,
            Environment {
                project_id: 1,
                set: "development".to_owned(),
                variables: local_names
                    .iter()
                    .map(|name| {
                        (
                            name.clone(),
                            zeroize::Zeroizing::new(format!("local {name}")),
                        )
                    })
                    .collect(),
            },
        )
        .await
        .context("write a local Cosmian environment")?;
    let held = local_environment
        .read()
        .await
        .context("read the local Cosmian back through Locate")?;
    for name in &local_names {
        ensure!(
            held.get(name).map(|value| value.as_str()) == Some(format!("local {name}").as_str()),
            "the local Cosmian did not return {name}"
        );
    }
    ensure!(
        held.keys()
            .all(|name| !name.starts_with("probe/") && !name.starts_with("keyhoster/")),
        "objects not named like variables were read as variables"
    );
    let adopted_values = held
        .into_iter()
        .filter(|(name, _)| name.starts_with(&prefix))
        .collect();
    let plan = provision::plan(
        &rotation,
        &operator,
        1,
        "development",
        "the local Cosmian".to_owned(),
        adopted_values,
        Scope::Adopt,
    )
    .await
    .context("plan adopting the local Cosmian")?;
    let staged = provision::stage(&store, "keyhoster", plan)
        .await
        .context("list the local Cosmian's variables")?;
    let adopted = store_as_server(&reader, staged, |_| {})
        .await
        .context("adopt the local Cosmian's variables")?;
    ensure!(
        adopted.revision() == 2,
        "adopting lists the new variables once"
    );
    let (_, adopted_set) = adopted.set(1, "development").context("adopted set")?;
    let mut added_objects = Vec::new();
    for name in &local_names {
        let entry = adopted_set
            .variables
            .iter()
            .find(|variable| variable.name == *name)
            .with_context(|| format!("{name} was not added to the set"))?;
        ensure!(
            reader
                .get(&entry.object_id)
                .await
                .context("reader reads an adopted value")?
                .as_str()
                == format!("local {name}"),
            "reader received the wrong adopted value"
        );
        added_objects.push(entry.object_id.clone());
    }

    let removed = variable("API_TOKEN");
    let never_created = format!("probe/{run}/never-created");
    let mut retiring = adopted.definition().clone();
    retiring
        .projects
        .first_mut()
        .and_then(|project| project.sets.first_mut())
        .context("probe set to retire from")?
        .variables
        .retain(|entry| entry.name != removed.name);
    retiring.retired_objects = vec![removed.object_id.clone(), never_created.clone()];
    let retired = store
        .save(retiring, Some(adopted.revision()), "keyhoster")
        .await
        .context("retire objects")?;
    for object_id in retired.retired_objects() {
        operator
            .destroy(object_id)
            .await
            .with_context(|| format!("destroy retired {object_id}"))?;
    }
    ensure!(
        !operator
            .exists(&removed.object_id)
            .await
            .context("check destroyed")?,
        "destroyed object still exists"
    );
    ensure!(
        reader
            .find(&removed.object_id)
            .await
            .context("read destroyed")?
            .is_none(),
        "reader still reads a destroyed object"
    );
    operator
        .destroy(&removed.object_id)
        .await
        .context("destroying twice is a no-op")?;
    let mut cleaned = retired.definition().clone();
    cleaned.retired_objects.clear();
    let cleaned = store
        .save(cleaned, Some(retired.revision()), "keyhoster")
        .await
        .context("clear retired objects")?;
    ensure!(cleaned.revision() == 4, "cleanup save is revision 4");
    operator
        .destroy(&policy_object)
        .await
        .context("remove probe policy")?;
    for object_id in set
        .variables
        .iter()
        .map(|variable| &variable.object_id)
        .chain(&added_objects)
        .chain(&local_names)
    {
        operator
            .destroy(object_id)
            .await
            .context("remove probe value")?;
    }
    println!(
        "Live Cosmian probe passed: policy create, conflict, reader load and outsider denial; values stored \
         by the server identity and granted to the operator, duplicate rejection, rotation, operator replace \
         refused; local Cosmian write, Locate read-back and adoption; exists, destroy through the operator's \
         grant, idempotent destroy and retired cleanup."
    );
    Ok(())
}
