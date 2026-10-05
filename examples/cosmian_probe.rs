use anyhow::{Context, Result, ensure};
use keyhoster::{cosmian::Cosmian, embedded_policy, provision::provision};
use std::{io::Write, path::PathBuf};
use url::Url;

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
    let policy = embedded_policy().context("load probe policy")?;
    let project = policy.projects().first().context("probe project")?;
    let set = project.sets.first().context("probe set")?;
    let mut source = tempfile::NamedTempFile::new().context("probe environment file")?;
    for variable in &set.variables {
        writeln!(source, "{}=probe-secret", variable.name).context("write probe value")?;
    }
    provision(
        &policy,
        &operator,
        project.id,
        &set.name,
        source.path(),
        "keyhoster",
    )
    .await
    .context("provision through operator pipeline")?;
    for variable in &set.variables {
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
        let status = denial
            .downcast_ref::<reqwest::Error>()
            .and_then(reqwest::Error::status)
            .context("outsider request failed without an HTTP authorization response")?;
        ensure!(
            matches!(
                status,
                reqwest::StatusCode::FORBIDDEN
                    | reqwest::StatusCode::NOT_FOUND
                    | reqwest::StatusCode::UNPROCESSABLE_ENTITY
            ),
            "unexpected outsider response: HTTP {status}"
        );
    }
    for variable in &set.variables {
        writeln!(source, "{}=duplicate", variable.name).context("add duplicate probe variable")?;
    }
    ensure!(
        provision(
            &policy,
            &operator,
            project.id,
            &set.name,
            source.path(),
            "keyhoster"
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
        &policy,
        &operator,
        project.id,
        &set.name,
        rotated.path(),
        "keyhoster",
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
    println!(
        "Live Cosmian probe passed: provisioning, mTLS reader grant, outsider denial, duplicate rejection, and rotation."
    );
    Ok(())
}
