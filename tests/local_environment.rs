#![cfg(test)]

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use cosmian_kmip::{
    kmip_0::kmip_types::SecretDataType,
    kmip_2_1::{
        kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
        kmip_objects::{Object, ObjectType, SecretData},
        kmip_operations::{Get, GetResponse, Import, ImportResponse, Locate, LocateResponse},
        kmip_types::{KeyFormatType, UniqueIdentifier},
    },
    ttlv::{TTLV, from_ttlv, to_ttlv},
};
use cosmian_kms_access::access::{Access, SuccessResponse};
use keyhoster::{
    cosmian::Cosmian,
    local_environment::{Change, LocalEnvironment},
    policy::{AccessLevel, EnvironmentSet, PolicyDefinition, Project, Variable},
    policy_store::{DEFAULT_POLICY_OBJECT, PolicyStore},
    provision::{self, Scope},
};
use keyhoster_sdk::{config::ProviderKind, http, types::Environment};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use tokio::{net::TcpListener, task::JoinHandle};
use url::Url;
use zeroize::Zeroizing;

/// An in-memory Cosmian answering the KMIP operations Keyhoster sends, with Cosmian's own codec.
#[derive(Clone, Default)]
struct Kms {
    objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    grants: Arc<Mutex<Vec<(String, String)>>>,
}

impl Kms {
    fn put(&self, id: &str, value: &str) {
        self.objects
            .lock()
            .unwrap()
            .insert(id.to_owned(), value.as_bytes().to_vec());
    }

    fn value(&self, id: &str) -> Option<String> {
        self.objects
            .lock()
            .unwrap()
            .get(id)
            .map(|bytes| String::from_utf8(bytes.clone()).unwrap())
    }

    fn granted(&self, id: &str) -> Vec<String> {
        self.grants
            .lock()
            .unwrap()
            .iter()
            .filter(|(object, _)| object == id)
            .map(|(_, user)| user.clone())
            .collect()
    }
}

fn secret_data(unique_identifier: UniqueIdentifier, bytes: Vec<u8>) -> Response {
    let response = GetResponse {
        object_type: ObjectType::SecretData,
        unique_identifier,
        object: Object::SecretData(SecretData {
            secret_data_type: SecretDataType::Password,
            key_block: KeyBlock {
                key_format_type: KeyFormatType::Raw,
                key_value: Some(KeyValue::Structure {
                    key_material: KeyMaterial::ByteString(Zeroizing::new(bytes)),
                    attributes: None,
                }),
                key_compression_type: None,
                cryptographic_algorithm: None,
                cryptographic_length: None,
                key_wrapping_data: None,
            },
        }),
    };
    Json(to_ttlv(&response).unwrap()).into_response()
}

async fn kmip(State(kms): State<Kms>, Json(request): Json<TTLV>) -> Response {
    match request.tag.as_str() {
        "Get" => {
            let get: Get = from_ttlv(request).unwrap();
            let id = get.unique_identifier.unwrap();
            match kms.objects.lock().unwrap().get(&id.to_string()) {
                Some(bytes) => secret_data(id, bytes.clone()),
                None => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("Object_Not_Found: {id}"),
                )
                    .into_response(),
            }
        }
        "Import" => {
            let import: Import = from_ttlv(request).unwrap();
            let Object::SecretData(secret) = import.object else {
                panic!("Keyhoster imports SecretData only");
            };
            assert_eq!(import.replace_existing, Some(true));
            let bytes = secret.key_block.secret_data_bytes().unwrap().to_vec();
            kms.objects
                .lock()
                .unwrap()
                .insert(import.unique_identifier.to_string(), bytes);
            Json(
                to_ttlv(&ImportResponse {
                    unique_identifier: import.unique_identifier,
                })
                .unwrap(),
            )
            .into_response()
        }
        "Locate" => {
            let locate: Locate = from_ttlv(request).unwrap();
            assert_eq!(locate.attributes.object_type, Some(ObjectType::SecretData));
            let offset = usize::try_from(locate.offset_items.unwrap_or(0)).unwrap();
            let limit = usize::try_from(locate.maximum_items.unwrap()).unwrap();
            let page: Vec<UniqueIdentifier> = kms
                .objects
                .lock()
                .unwrap()
                .keys()
                .skip(offset)
                .take(limit)
                .map(|id| UniqueIdentifier::TextString(id.clone()))
                .collect();
            Json(
                to_ttlv(&LocateResponse {
                    located_items: Some(i32::try_from(page.len()).unwrap()),
                    unique_identifier: Some(page),
                })
                .unwrap(),
            )
            .into_response()
        }
        other => panic!("unexpected KMIP operation {other}"),
    }
}

async fn grant(State(kms): State<Kms>, Json(access): Json<Access>) -> Response {
    kms.grants.lock().unwrap().push((
        access.unique_identifier.unwrap().to_string(),
        access.user_id,
    ));
    Json(SuccessResponse {
        success: "granted".to_owned(),
    })
    .into_response()
}

struct Fixture {
    kms: Kms,
    cosmian: Cosmian,
    task: JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn fixture() -> Fixture {
    let kms = Kms::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new()
        .route("/kmip/2_1", post(kmip))
        .route("/access/grant", post(grant))
        .with_state(kms.clone());
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let cosmian = Cosmian::new(
        http::client().unwrap(),
        &Url::parse(&format!("http://{address}/")).unwrap(),
    )
    .unwrap();
    Fixture { kms, cosmian, task }
}

fn environment(entries: &[(&str, &str)]) -> Environment {
    Environment {
        project_id: 1,
        set: "development".to_owned(),
        variables: entries
            .iter()
            .map(|(name, value)| ((*name).to_owned(), Zeroizing::new((*value).to_owned())))
            .collect(),
    }
}

fn values(entries: &[(&str, &str)]) -> BTreeMap<String, Zeroizing<String>> {
    environment(entries).variables
}

fn plain(values: &BTreeMap<String, Zeroizing<String>>) -> BTreeMap<String, String> {
    values
        .iter()
        .map(|(name, value)| (name.clone(), value.to_string()))
        .collect()
}

#[tokio::test]
async fn a_cosmian_environment_reads_every_variable_across_locate_pages() {
    let fixture = fixture().await;
    for index in 0..1203 {
        fixture
            .kms
            .put(&format!("VARIABLE_{index:04}"), &format!("value {index}"));
    }
    // Objects whose IDs are not variable names belong to something else.
    fixture.kms.put("keyhoster/policy", "{}");
    fixture.kms.put("keyhoster/0b0a", "stored for a set");
    let read = LocalEnvironment::Cosmian(fixture.cosmian.clone())
        .read()
        .await
        .unwrap();
    assert_eq!(read.len(), 1203);
    assert_eq!(read["VARIABLE_0000"].as_str(), "value 0");
    assert_eq!(read["VARIABLE_1202"].as_str(), "value 1202");
    assert!(read.keys().all(|name| name.starts_with("VARIABLE_")));
}

#[tokio::test]
async fn writing_to_cosmian_replaces_named_values_and_keeps_the_rest() {
    let fixture = fixture().await;
    fixture.kms.put("API_TOKEN", "old");
    fixture.kms.put("LOCAL_ONLY", "mine");
    let local = LocalEnvironment::Cosmian(fixture.cosmian.clone());
    local
        .write(
            None,
            environment(&[("API_TOKEN", "new"), ("DATABASE_URL", "postgres://")]),
        )
        .await
        .unwrap();
    assert_eq!(
        plain(&local.current().await.unwrap()),
        BTreeMap::from([
            ("API_TOKEN".to_owned(), "new".to_owned()),
            ("DATABASE_URL".to_owned(), "postgres://".to_owned()),
            ("LOCAL_ONLY".to_owned(), "mine".to_owned()),
        ])
    );
    // The developer's own objects are written, never shared.
    assert!(fixture.kms.grants.lock().unwrap().is_empty());
    assert!(
        local
            .write(
                Some(std::path::Path::new(".env.example")),
                environment(&[("API_TOKEN", "x")])
            )
            .await
            .is_err(),
        "a template only fills a .env file"
    );
    assert_eq!(fixture.kms.value("API_TOKEN").as_deref(), Some("new"));
}

#[tokio::test]
async fn a_missing_file_is_an_empty_destination_but_not_a_source() {
    let directory = tempfile::tempdir().unwrap();
    let local = LocalEnvironment::File(directory.path().join("absent.env"));
    assert!(local.current().await.unwrap().is_empty());
    assert!(local.read().await.is_err());
}

fn definition() -> PolicyDefinition {
    PolicyDefinition {
        revision: 0,
        projects: vec![Project {
            id: 1,
            path: None,
            sets: vec![EnvironmentSet {
                name: "development".to_owned(),
                minimum_access_level: AccessLevel::Developer,
                minimum_write_access_level: AccessLevel::Owner,
                variables: vec![
                    Variable {
                        name: "DATABASE_PASSWORD".to_owned(),
                        object_id: "object/database".to_owned(),
                    },
                    Variable {
                        name: "API_TOKEN".to_owned(),
                        object_id: "object/api".to_owned(),
                    },
                    Variable {
                        name: "SMTP_PASSWORD".to_owned(),
                        object_id: "object/smtp".to_owned(),
                    },
                ],
            }],
        }],
        retired_objects: Vec::new(),
    }
}

async fn store(fixture: &Fixture) -> PolicyStore {
    let store = PolicyStore::new(
        fixture.cosmian.clone(),
        DEFAULT_POLICY_OBJECT.to_owned(),
        ProviderKind::Gitlab,
    );
    store.save(definition(), None, "keyhoster").await.unwrap();
    fixture.kms.put("object/database", "old");
    fixture.kms.put("object/api", "same");
    store
}

#[tokio::test]
async fn adopting_a_source_adds_its_unlisted_variables_and_skips_unticked_ones() {
    let fixture = fixture().await;
    let store = store(&fixture).await;
    let policy = store.load().await.unwrap();
    let mut plan = provision::plan(
        &policy,
        store.cosmian(),
        1,
        "development",
        "Cosmian at https://localhost:9998/".to_owned(),
        values(&[
            ("DATABASE_PASSWORD", "new"),
            ("API_TOKEN", "same"),
            ("STRIPE_SECRET_KEY", "sk_test"),
            ("MACHINE_ONLY_KEY", "do not share"),
        ]),
        Scope::Adopt,
    )
    .await
    .unwrap();
    let changes: BTreeMap<&str, Change> = plan
        .entries
        .iter()
        .map(|entry| (entry.name.as_str(), entry.change))
        .collect();
    assert_eq!(
        changes,
        BTreeMap::from([
            ("API_TOKEN", Change::Unchanged),
            ("DATABASE_PASSWORD", Change::Changed),
            ("MACHINE_ONLY_KEY", Change::New),
            ("STRIPE_SECRET_KEY", Change::New),
        ])
    );
    assert_eq!(plan.absent, ["SMTP_PASSWORD"]);
    for entry in &mut plan.entries {
        if entry.name == "MACHINE_ONLY_KEY" {
            entry.include = false;
        }
    }
    assert_eq!(plan.writes(), 2);
    let staged = provision::stage(&store, "keyhoster", plan).await.unwrap();
    assert_eq!(staged.names(), ["DATABASE_PASSWORD", "STRIPE_SECRET_KEY"]);
    assert_eq!(staged.value("STRIPE_SECRET_KEY"), Some("sk_test"));
    let saved = &staged.policy;
    let (_, set) = saved.set(1, "development").unwrap();
    let stripe = set
        .variables
        .iter()
        .find(|variable| variable.name == "STRIPE_SECRET_KEY")
        .unwrap();
    assert!(stripe.object_id.starts_with("keyhoster/"));
    assert!(
        set.variables
            .iter()
            .all(|variable| variable.name != "MACHINE_ONLY_KEY")
    );
    assert!(saved.retired_objects().is_empty());
    assert_eq!(
        saved.revision(),
        2,
        "the new variables are listed in one save"
    );
    assert_eq!(
        fixture.kms.value(&stripe.object_id),
        None,
        "the server stores the values, not the operator"
    );
    assert_eq!(fixture.kms.value("object/database").as_deref(), Some("old"));
    assert_eq!(
        fixture.kms.granted(DEFAULT_POLICY_OBJECT),
        ["keyhoster", "keyhoster"]
    );
}

#[tokio::test]
async fn a_listed_import_needs_every_listed_variable_and_ignores_the_rest() {
    let fixture = fixture().await;
    let store = store(&fixture).await;
    let policy = store.load().await.unwrap();
    let incomplete = provision::plan(
        &policy,
        store.cosmian(),
        1,
        "development",
        ".env".to_owned(),
        values(&[("DATABASE_PASSWORD", "new"), ("API_TOKEN", "same")]),
        Scope::Listed,
    )
    .await;
    assert!(
        incomplete
            .err()
            .is_some_and(|cause| format!("{cause:#}").contains("SMTP_PASSWORD"))
    );
    let plan = provision::plan(
        &policy,
        store.cosmian(),
        1,
        "development",
        ".env".to_owned(),
        values(&[
            ("DATABASE_PASSWORD", "new"),
            ("API_TOKEN", "same"),
            ("SMTP_PASSWORD", "smtp"),
            ("UNRELATED", "value"),
        ]),
        Scope::Listed,
    )
    .await
    .unwrap();
    assert!(plan.entries.iter().all(|entry| entry.name != "UNRELATED"));
    let staged = provision::stage(&store, "keyhoster", plan).await.unwrap();
    assert_eq!(staged.policy.revision(), 1, "no variable was added");
    assert_eq!(
        staged.names(),
        ["DATABASE_PASSWORD", "SMTP_PASSWORD"],
        "an unchanged value is not sent again"
    );
}

#[tokio::test]
async fn an_import_reviewed_against_an_older_policy_is_refused() {
    let fixture = fixture().await;
    let store = store(&fixture).await;
    let policy = store.load().await.unwrap();
    let plan = provision::plan(
        &policy,
        store.cosmian(),
        1,
        "development",
        ".env".to_owned(),
        values(&[("NEW_KEY", "value")]),
        Scope::Adopt,
    )
    .await
    .unwrap();
    store
        .save(policy.definition().clone(), Some(1), "keyhoster")
        .await
        .unwrap();
    let refused = provision::stage(&store, "keyhoster", plan).await;
    assert!(
        refused
            .err()
            .is_some_and(|cause| format!("{cause:#}").contains("review it again"))
    );
    assert!(fixture.kms.value("NEW_KEY").is_none());
}
