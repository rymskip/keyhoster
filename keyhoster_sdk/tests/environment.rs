use keyhoster_sdk::{environment_file::write, types::Environment};
use std::{collections::BTreeMap, fs};
use zeroize::Zeroizing;

fn environment(value: &str) -> Environment {
    Environment {
        project_id: 1,
        set: "development".to_owned(),
        variables: BTreeMap::from([(
            "DATABASE_PASSWORD".to_owned(),
            Zeroizing::new(value.to_owned()),
        )]),
    }
}

#[test]
fn environment_merge_round_trips_special_characters_and_preserves_local_values() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let output = directory.path().join(".env");
    let template = directory.path().join(".env.example");
    fs::write(
        &template,
        "DEFAULT=template\nLOCAL_PATH=template\nDATABASE_PASSWORD=template\n",
    )
    .expect("template");
    fs::write(&output, "LOCAL_PATH=/my/machine\nDATABASE_PASSWORD=old\n")
        .expect("local environment");
    let value = "quotes: '\"\\ $literal ${HOME} # comment\nnext line\rUnicode: 🗝";
    write(&output, Some(&template), environment(value)).expect("write merged environment");
    let values = dotenvy::from_path_iter(&output)
        .expect("read environment")
        .collect::<Result<BTreeMap<_, _>, _>>()
        .expect("parse environment");
    assert_eq!(
        values.get("DATABASE_PASSWORD").map(String::as_str),
        Some(value)
    );
    assert_eq!(
        values.get("LOCAL_PATH").map(String::as_str),
        Some("/my/machine")
    );
    assert_eq!(values.get("DEFAULT").map(String::as_str), Some("template"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(output)
                .expect("file metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn invalid_values_do_not_replace_existing_environment() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let output = directory.path().join(".env");
    fs::write(&output, "DATABASE_PASSWORD=existing\n").expect("original file");
    assert!(write(&output, None, environment("invalid\0value")).is_err());
    assert_eq!(
        fs::read_to_string(output).expect("original survives"),
        "DATABASE_PASSWORD=existing\n"
    );
}

#[cfg(unix)]
#[test]
fn symlink_output_cannot_overwrite_another_file() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let target = directory.path().join("target");
    let output = directory.path().join(".env");
    fs::write(&target, "untouched").expect("target");
    std::os::unix::fs::symlink(&target, &output).expect("symlink");
    assert!(write(&output, None, environment("secret")).is_err());
    assert_eq!(
        fs::read_to_string(target).expect("target survives"),
        "untouched"
    );
}
