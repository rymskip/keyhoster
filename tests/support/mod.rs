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
        kmip_operations::{Get, GetResponse},
        kmip_types::KeyFormatType,
    },
    ttlv::{TTLV, from_ttlv, to_ttlv},
};
use keyhoster::{
    authorization::Authorization,
    cosmian::Cosmian,
    github::GitHub,
    gitlab::GitLab,
    server::{AppState, router},
};
use keyhoster_policy::{AccessLevel, EnvironmentSet, Policy, PolicyDefinition, Project, Variable};
use keyhoster_sdk::{
    config::{LoginConfig, Provider},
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
    pub kms_calls: Arc<AtomicUsize>,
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

async fn kms(State(state): State<FixtureState>, Json(request): Json<TTLV>) -> Response {
    state.kms_calls.fetch_add(1, Ordering::SeqCst);
    let request: Get = from_ttlv(request).expect("decode real KMIP Get");
    let Some(unique_identifier) = request.unique_identifier else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if unique_identifier.to_string().ends_with("MISSING") {
        return StatusCode::NOT_FOUND.into_response();
    }
    let response = GetResponse {
        object_type: ObjectType::SecretData,
        unique_identifier,
        object: Object::SecretData(SecretData {
            secret_data_type: SecretDataType::Password,
            key_block: KeyBlock {
                key_format_type: KeyFormatType::Raw,
                key_value: Some(KeyValue::Structure {
                    key_material: KeyMaterial::ByteString(Zeroizing::new(
                        b"fixture-secret".to_vec(),
                    )),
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
        auth: LoginConfig::new(Provider::Gitlab {
            base_url: Url::parse("https://gitlab.com/").expect("GitLab URL"),
            client_id: "fixture-client".to_owned(),
            redirect_uri: Url::parse("http://127.0.0.1:8765/callback").expect("redirect URI"),
        })
        .expect("GitLab login configuration"),
        projects: [1, 2]
            .into_iter()
            .map(|id| Project {
                id,
                path: None,
                sets: vec![EnvironmentSet {
                    name: "development".to_owned(),
                    minimum_access_level: AccessLevel::Developer,
                    variables: vec![Variable {
                        name: "DATABASE_PASSWORD".to_owned(),
                        object_id: format!("project-{id}/DATABASE_PASSWORD"),
                    }],
                }],
            })
            .collect(),
    }
}

pub async fn fixture(definition: PolicyDefinition) -> Fixture {
    let policy = Policy::new(definition).expect("fixture policy");
    let state = FixtureState {
        roles: Arc::new(Mutex::new(BTreeMap::from([(1, 30), (2, 20)]))),
        kms_calls: Arc::new(AtomicUsize::new(0)),
    };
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
            .with_state(state.clone()),
    )
    .await;
    let authorization = match policy.auth().provider() {
        Provider::Gitlab { .. } => Authorization::Gitlab(GitLab::new(
            http::client().expect("GitLab HTTP client"),
            gitlab_url,
            "fixture-client".to_owned(),
        )),
        Provider::Github { .. } => Authorization::Github(GitHub::new(
            http::client().expect("GitHub HTTP client"),
            gitlab_url,
            "fixture-client".to_owned(),
            Zeroizing::new("fixture-secret".to_owned()),
        )),
    };
    let router = router(AppState {
        authorization,
        cosmian: Cosmian::new(http::client().expect("Cosmian HTTP client"), &kms_url)
            .expect("Cosmian fixture"),
        policy: Arc::new(policy),
    });
    Fixture {
        router,
        state,
        tasks: vec![gitlab_task, kms_task],
    }
}
