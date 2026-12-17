use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use cosmian_kmip::{
    kmip_0::kmip_types::SecretDataType,
    kmip_2_1::{
        kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
        kmip_objects::{Object, ObjectType, SecretData},
        kmip_operations::{
            Destroy, DestroyResponse, Get, GetResponse, Import, ImportResponse, Revoke,
            RevokeResponse,
        },
        kmip_types::{KeyFormatType, UniqueIdentifier},
    },
    ttlv::{TTLV, from_ttlv, to_ttlv},
};
use cosmian_kms_access::access::{Access, SuccessResponse};
use keyhoster::{
    authorization::Authorization,
    cosmian::Cosmian,
    github::GitHub,
    gitlab::GitLab,
    policy::{AccessLevel, EnvironmentSet, PolicyDefinition, Project, Variable},
    policy_store::{DEFAULT_POLICY_OBJECT, PolicyStore},
    server::{AppState, router},
};
use keyhoster_sdk::{
    config::{LoginConfig, Provider, ProviderKind},
    http,
};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{net::TcpListener, task::JoinHandle};
use url::Url;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct FixtureState {
    pub roles: Arc<Mutex<BTreeMap<u64, u8>>>,
    /// The stored policy object's JSON, or `None` when it has not been provisioned.
    pub policy: Arc<Mutex<Option<String>>>,
    pub policy_gets: Arc<AtomicUsize>,
    pub value_gets: Arc<AtomicUsize>,
    /// Values imported through the server, by object ID.
    pub stored: Arc<Mutex<BTreeMap<String, String>>>,
    /// Each grant as (object ID, grantee).
    pub grants: Arc<Mutex<Vec<(String, String)>>>,
    /// A policy the next Import swaps in, as an operator's edit racing a store.
    pub policy_after_import: Arc<Mutex<Option<String>>>,
    /// Each object destroyed.
    pub destroyed: Arc<Mutex<Vec<String>>>,
}

impl FixtureState {
    pub fn store_policy(&self, definition: &PolicyDefinition) {
        *self.policy.lock().expect("policy lock") =
            Some(serde_json::to_string(definition).expect("encode fixture policy"));
    }
}

pub struct Fixture {
    pub router: Router,
    pub state: FixtureState,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

fn token(headers: &HeaderMap) -> &str {
    headers
        .get("authorization")
        .and_then(|header| header.to_str().ok())
        .unwrap_or_default()
}

async fn token_info(headers: HeaderMap) -> Response {
    if token(&headers) == "Bearer invalid" {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if token(&headers) == "Bearer outage" {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    let client = if token(&headers) == "Bearer wrong-client" {
        "other-client"
    } else {
        "fixture-client"
    };
    let scope = if token(&headers) == "Bearer wrong-scope" {
        "openid"
    } else {
        "read_api"
    };
    let expiry = if token(&headers) == "Bearer expired" {
        0
    } else {
        7200
    };
    ([("content-type", "application/json")], format!(r#"{{"resource_owner_id":42,"scope":["{scope}"],"expires_in":{expiry},"application":{{"uid":"{client}"}}}}"#)).into_response()
}

async fn user(headers: HeaderMap) -> Response {
    let id = if token(&headers) == "Bearer wrong-user" {
        43
    } else {
        42
    };
    let state = if token(&headers) == "Bearer blocked" {
        "blocked"
    } else {
        "active"
    };
    (
        [("content-type", "application/json")],
        format!(r#"{{"id":{id},"username":"developer","state":"{state}"}}"#),
    )
        .into_response()
}

async fn github_token(
    headers: HeaderMap,
    Json(values): Json<BTreeMap<String, String>>,
) -> Response {
    if headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        != Some("Basic Zml4dHVyZS1jbGllbnQ6Zml4dHVyZS1zZWNyZXQ=")
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let token = values
        .get("access_token")
        .map(String::as_str)
        .unwrap_or_default();
    if token == "invalid" {
        return StatusCode::NOT_FOUND.into_response();
    }
    if token == "outage" {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    let client = if token == "wrong-client" {
        "other-client"
    } else {
        "fixture-client"
    };
    let scope = if token == "wrong-scope" {
        "read:user"
    } else {
        "repo"
    };
    let expiry = if token == "expired" {
        "2000-01-01T00:00:00Z"
    } else {
        "2099-01-01T00:00:00Z"
    };
    let user_id = if token == "wrong-user" { 43 } else { 42 };
    ([("content-type", "application/json")], format!(r#"{{"app":{{"client_id":"{client}"}},"scopes":["{scope}"],"expires_at":"{expiry}","user":{{"id":{user_id},"login":"developer"}}}}"#)).into_response()
}

async fn github_user() -> Response {
    (
        [("content-type", "application/json")],
        r#"{"id":42,"login":"developer"}"#,
    )
        .into_response()
}

async fn github_repository(
    State(state): State<FixtureState>,
    Path((owner, repo)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if owner != "fixture" {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(project_id) = repo
        .strip_prefix("project-")
        .and_then(|id| id.parse::<u64>().ok())
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(role) = state
        .roles
        .lock()
        .expect("role lock")
        .get(&project_id)
        .copied()
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let id = if token(&headers) == "Bearer reassigned" {
        99
    } else {
        project_id
    };
    let archived = token(&headers) == "Bearer archived";
    let disabled = token(&headers) == "Bearer disabled";
    let permissions = if token(&headers) == "Bearer missing-permissions" {
        "null".to_owned()
    } else if token(&headers) == "Bearer without-maintain" {
        format!(r#"{{"push":{},"admin":{}}}"#, role >= 30, role >= 50)
    } else {
        format!(
            r#"{{"push":{},"maintain":{},"admin":{}}}"#,
            role >= 30,
            role >= 40,
            role >= 50
        )
    };
    ([("content-type", "application/json")], format!(r#"{{"id":{id},"archived":{archived},"disabled":{disabled},"permissions":{permissions}}}"#)).into_response()
}

async fn membership(
    State(state): State<FixtureState>,
    Path((project_id, user_id)): Path<(u64, u64)>,
    headers: HeaderMap,
) -> Response {
    let Some(role) = state
        .roles
        .lock()
        .expect("fixture role lock")
        .get(&project_id)
        .copied()
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let expiry = if token(&headers) == "Bearer expired-membership" {
        "\"2000-01-01\""
    } else {
        "null"
    };
    let state = if token(&headers) == "Bearer pending-membership" {
        "awaiting"
    } else {
        "active"
    };
    (
        [("content-type", "application/json")],
        format!(
            r#"{{"id":{user_id},"state":"{state}","access_level":{role},"expires_at":{expiry}}}"#
        ),
    )
        .into_response()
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
    Json(to_ttlv(&response).expect("encode real KMIP GetResponse")).into_response()
}

/// Cosmian answers a missing object with HTTP 422 and an `Object_Not_Found` reason.
fn not_found(unique_identifier: &UniqueIdentifier) -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        format!("Object_Not_Found: object not found for identifier {unique_identifier}"),
    )
        .into_response()
}

async fn kms(State(state): State<FixtureState>, Json(request): Json<TTLV>) -> Response {
    if request.tag == "Import" {
        let import: Import = from_ttlv(request).expect("decode real KMIP Import");
        assert_eq!(import.replace_existing, Some(true));
        let Object::SecretData(secret) = import.object else {
            panic!("Keyhoster imports SecretData only");
        };
        let bytes = secret
            .key_block
            .secret_data_bytes()
            .expect("SecretData bytes");
        let object_id = import.unique_identifier.to_string();
        if object_id.ends_with("UNWRITABLE") {
            return (StatusCode::UNAUTHORIZED, "does not own the object").into_response();
        }
        state.stored.lock().expect("stored lock").insert(
            object_id,
            String::from_utf8(bytes.to_vec()).expect("UTF-8 value"),
        );
        if let Some(edited) = state.policy_after_import.lock().expect("edit lock").take() {
            *state.policy.lock().expect("policy lock") = Some(edited);
        }
        return Json(
            to_ttlv(&ImportResponse {
                unique_identifier: import.unique_identifier,
            })
            .expect("encode real KMIP ImportResponse"),
        )
        .into_response();
    }
    if request.tag == "Revoke" {
        let revoke: Revoke = from_ttlv(request).expect("decode real KMIP Revoke");
        let unique_identifier = revoke.unique_identifier.expect("revoked object ID");
        return Json(
            to_ttlv(&RevokeResponse { unique_identifier })
                .expect("encode real KMIP RevokeResponse"),
        )
        .into_response();
    }
    if request.tag == "Destroy" {
        let destroy: Destroy = from_ttlv(request).expect("decode real KMIP Destroy");
        let unique_identifier = destroy.unique_identifier.expect("destroyed object ID");
        let object_id = unique_identifier.to_string();
        state.stored.lock().expect("stored lock").remove(&object_id);
        state
            .destroyed
            .lock()
            .expect("destroyed lock")
            .push(object_id);
        return Json(
            to_ttlv(&DestroyResponse { unique_identifier })
                .expect("encode real KMIP DestroyResponse"),
        )
        .into_response();
    }
    let request: Get = from_ttlv(request).expect("decode real KMIP Get");
    let Some(unique_identifier) = request.unique_identifier else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if unique_identifier.to_string() == DEFAULT_POLICY_OBJECT {
        state.policy_gets.fetch_add(1, Ordering::SeqCst);
        let stored = state.policy.lock().expect("policy lock").clone();
        return match stored {
            Some(policy) => secret_data(unique_identifier, policy.into_bytes()),
            None => not_found(&unique_identifier),
        };
    }
    state.value_gets.fetch_add(1, Ordering::SeqCst);
    if unique_identifier.to_string().ends_with("MISSING") {
        return not_found(&unique_identifier);
    }
    let stored = state
        .stored
        .lock()
        .expect("stored lock")
        .get(&unique_identifier.to_string())
        .cloned();
    secret_data(
        unique_identifier,
        stored
            .unwrap_or_else(|| "fixture-secret".to_owned())
            .into_bytes(),
    )
}

async fn grant(State(state): State<FixtureState>, Json(access): Json<Access>) -> Response {
    state.grants.lock().expect("grant lock").push((
        access
            .unique_identifier
            .expect("grant names an object")
            .to_string(),
        access.user_id,
    ));
    Json(SuccessResponse {
        success: "granted".to_owned(),
    })
    .into_response()
}

async fn spawn(router: Router) -> (Url, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve fixture");
    });
    (
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
        task,
    )
}

pub fn definition() -> PolicyDefinition {
    PolicyDefinition {
        revision: 1,
        projects: [1, 2]
            .into_iter()
            .map(|id| Project {
                id,
                path: None,
                sets: vec![EnvironmentSet {
                    name: "development".to_owned(),
                    minimum_access_level: AccessLevel::Developer,
                    minimum_write_access_level: AccessLevel::Owner,
                    variables: vec![Variable {
                        name: "DATABASE_PASSWORD".to_owned(),
                        object_id: format!("project-{id}/DATABASE_PASSWORD"),
                    }],
                }],
            })
            .collect(),
        retired_objects: Vec::new(),
    }
}

pub fn login(provider: ProviderKind) -> LoginConfig {
    LoginConfig::new(match provider {
        ProviderKind::Gitlab => Provider::Gitlab {
            base_url: Url::parse("https://gitlab.com/").expect("GitLab URL"),
            client_id: "fixture-client".to_owned(),
            redirect_uri: Url::parse("http://127.0.0.1:8765/callback").expect("redirect URI"),
        },
        ProviderKind::Github => Provider::Github {
            web_url: Url::parse("https://github.com/").expect("GitHub web URL"),
            api_url: Url::parse("https://api.github.com/").expect("GitHub API URL"),
            client_id: "fixture-client".to_owned(),
        },
    })
    .expect("fixture login configuration")
}

pub async fn fixture(definition: Option<PolicyDefinition>, provider: ProviderKind) -> Fixture {
    let state = FixtureState {
        roles: Arc::new(Mutex::new(BTreeMap::from([(1, 30), (2, 20)]))),
        policy: Arc::new(Mutex::new(None)),
        policy_gets: Arc::new(AtomicUsize::new(0)),
        value_gets: Arc::new(AtomicUsize::new(0)),
        stored: Arc::new(Mutex::new(BTreeMap::new())),
        grants: Arc::new(Mutex::new(Vec::new())),
        policy_after_import: Arc::new(Mutex::new(None)),
        destroyed: Arc::new(Mutex::new(Vec::new())),
    };
    if let Some(definition) = &definition {
        state.store_policy(definition);
    }
    let (gitlab_url, gitlab_task) = spawn(
        Router::new()
            .route("/oauth/token/info", get(token_info))
            .route("/api/v4/user", get(user))
            .route("/applications/fixture-client/token", post(github_token))
            .route("/user", get(github_user))
            .route("/repos/{owner}/{repo}", get(github_repository))
            .route(
                "/api/v4/projects/{project_id}/members/all/{user_id}",
                get(membership),
            )
            .with_state(state.clone()),
    )
    .await;
    let (kms_url, kms_task) = spawn(
        Router::new()
            .route("/kmip/2_1", post(kms))
            .route("/access/grant", post(grant))
            .with_state(state.clone()),
    )
    .await;
    let authorization = match provider {
        ProviderKind::Gitlab => Authorization::Gitlab(GitLab::new(
            http::client().expect("GitLab HTTP client"),
            gitlab_url,
            "fixture-client".to_owned(),
        )),
        ProviderKind::Github => Authorization::Github(GitHub::new(
            http::client().expect("GitHub HTTP client"),
            gitlab_url,
            "fixture-client".to_owned(),
            Zeroizing::new("fixture-secret".to_owned()),
        )),
    };
    let cosmian = Cosmian::new(http::client().expect("Cosmian HTTP client"), &kms_url)
        .expect("Cosmian fixture");
    let router = router(AppState {
        login: login(provider),
        policy: PolicyStore::new(cosmian, DEFAULT_POLICY_OBJECT.to_owned(), provider),
        authorization,
        operator: "operator".to_owned(),
    });
    Fixture {
        router,
        state,
        tasks: vec![gitlab_task, kms_task],
    }
}
