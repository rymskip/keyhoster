use anyhow::{Context, Result, ensure};
use keyhoster::{
    cosmian::Cosmian,
    policy::{AccessLevel, EnvironmentSet, PolicyDefinition, Project, Variable},
    policy_store::{PolicyError, PolicyStore},
    provision::provision,
};
use keyhoster_sdk::config::ProviderKind;
use std::{io::Write, path::PathBuf};
use url::Url;
use uuid::Uuid;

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
    provision(
        &loaded,
        &operator,
        1,
        "development",
        source.path(),
        "keyhoster",
        |name| imported.push(name.to_owned()),
    )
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
        provision(
            &loaded,
            &operator,
            1,
            "development",
            source.path(),
            "keyhoster",
            |_| {}
        )
        .await
        .is_err(),
        "duplicate variables were accepted"
    );
    let mut rotated = tempfile::NamedTempFile::new().context("rotation source")?;
    for variable in &set.variables {
        writeln!(rotated, "{}=rotated-secret", variable.name).context("write rotation value")?;
    }
    provision(
        &loaded,
        &operator,
        1,
        "development",
        rotated.path(),
        "keyhoster",
        |_| {},
    )
    .await
    .context("replace and regrant objects")?;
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
    }

    let removed = variable("API_TOKEN");
    let never_created = format!("probe/{run}/never-created");
    let mut retiring = loaded.definition().clone();
    retiring
        .projects
        .first_mut()
        .and_then(|project| project.sets.first_mut())
        .context("probe set to retire from")?
        .variables
        .retain(|entry| entry.name != removed.name);
    retiring.retired_objects = vec![removed.object_id.clone(), never_created.clone()];
    let retired = store
        .save(retiring, Some(1), "keyhoster")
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
    ensure!(cleaned.revision() == 3, "cleanup save is revision 3");
    operator
        .destroy(&policy_object)
        .await
        .context("remove probe policy")?;
    for variable in &set.variables {
        operator
            .destroy(&variable.object_id)
            .await
            .context("remove probe value")?;
    }
    println!(
        "Live Cosmian probe passed: policy create, conflict, reader load and outsider denial; provisioning, \
         mTLS reader grant, duplicate rejection, rotation; exists, destroy, idempotent destroy and retired cleanup."
    );
    Ok(())
}
