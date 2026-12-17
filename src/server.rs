use crate::{
    authorization::{Authorization, Principal},
    cosmian::Grant,
    error::ApiError,
    policy::{Policy, Variable},
    policy_store::{PolicyError, PolicyStore},
};
use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, header},
    routing::{get, post, put},
};
use keyhoster_sdk::{
    config::{LoginConfig, Provider},
    types::{Environment, ReadRequest, StoreRequest, Stored, valid_variable_name},
};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};
use url::Url;

/// Answers while the process serves, whatever the state of Cosmian or the provider.
pub const HEALTH_PATH: &str = "/healthz";

/// The largest store a client may send.
const MAX_STORE_BYTES: usize = 1024 * 1024;

const RESPONSE_HEADERS: [(header::HeaderName, &str); 2] = [
    (header::CACHE_CONTROL, "no-store"),
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
];

#[derive(Clone)]
pub struct AppState {
    pub login: LoginConfig,
    pub policy: PolicyStore,
    pub authorization: Authorization,
    /// The Cosmian identity that owns the policy. The server owns every value
    /// it stores and grants this identity reading and destroying them.
    pub operator: String,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route(HEALTH_PATH, get(|| async { "ok" }))
        .route("/v1/login", get(login))
        .route("/v1/projects/{project_id}/sets/{set}", put(store))
        .route(
            "/v1/projects/{project_id}/sets/{set}/read",
            post(environment),
        )
        .layer(DefaultBodyLimit::max(MAX_STORE_BYTES))
        .layer(tower::limit::ConcurrencyLimitLayer::new(64))
        .with_state(state)
}

/// Check the health of a server on this machine listening on `listen`, as the image's
/// health check does; an unspecified address is reached on loopback.
pub async fn probe(client: &reqwest::Client, listen: SocketAddr) -> Result<()> {
    let address = match listen {
        SocketAddr::V4(address) if address.ip().is_unspecified() => {
            SocketAddr::from((Ipv4Addr::LOCALHOST, address.port()))
        }
        SocketAddr::V6(address) if address.ip().is_unspecified() => {
            SocketAddr::from((Ipv6Addr::LOCALHOST, address.port()))
        }
        SocketAddr::V4(_) | SocketAddr::V6(_) => listen,
    };
    let url = Url::parse(&format!("http://{address}{HEALTH_PATH}"))
        .context("construct health check URL")?;
    client
        .get(url.clone())
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .with_context(|| format!("{url} is not healthy"))?;
    Ok(())
}

/// Public provider settings, so clients need no configuration beyond the server URL.
async fn login(State(state): State<AppState>) -> Json<Provider> {
    Json(state.login.provider().clone())
}

/// The request's bearer token, refused before any provider call when malformed.
fn bearer(headers: &HeaderMap) -> Result<&str, ApiError> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|token| {
            !token.is_empty() && token.len() <= 4096 && !token.chars().any(char::is_whitespace)
        })
        .ok_or(ApiError::Unauthorized)
}

/// The caller's identity and the current policy, read in that order so an
/// unauthenticated request never reaches Cosmian.
async fn authenticated(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Principal, Policy), ApiError> {
    let user = state.authorization.authenticate(bearer(headers)?).await?;
    Ok((user, current_policy(state).await?))
}

async fn current_policy(state: &AppState) -> Result<Policy, ApiError> {
    state.policy.load().await.map_err(|cause| {
        match &cause {
            PolicyError::NotProvisioned | PolicyError::Invalid(_) => {
                tracing::error!(%cause, "policy unusable");
            }
            // KMIP errors can contain key material; record only the operation context.
            PolicyError::Cosmian(_) | PolicyError::Conflict { .. } => {
                tracing::error!("policy retrieval failed");
            }
        }
        ApiError::Unavailable("policy")
    })
}

/// The first line of a Cosmian error: KMIP errors can carry key material further down.
fn operation_context(cause: &anyhow::Error) -> String {
    cause
        .chain()
        .next()
        .map(ToString::to_string)
        .unwrap_or_default()
}

/// The values of the variables the request names that the set lists.
async fn environment(
    State(state): State<AppState>,
    Path((project_id, set_name)): Path<(u64, String)>,
    headers: HeaderMap,
    Json(request): Json<ReadRequest>,
) -> Result<([(header::HeaderName, &'static str); 2], Json<Environment>), ApiError> {
    let (user, policy) = authenticated(&state, &headers).await?;
    let token = bearer(&headers)?;
    let (project, set) = policy
        .set(project_id, &set_name)
        .filter(|(_, set)| !set.variables.is_empty())
        .ok_or(ApiError::NotFound)?;
    state
        .authorization
        .authorize(token, &user, project, set.minimum_access_level)
        .await?;
    if !request.is_valid() {
        return Err(ApiError::Unprocessable(
            "a read must name valid variables, at least one and not too many",
        ));
    }
    let mut variables = BTreeMap::new();
    let asked = set
        .variables
        .iter()
        .filter(|variable| request.variables.contains(&variable.name));
    for variable in asked {
        let value = state
            .policy
            .cosmian()
            .find(&variable.object_id)
            .await
            .map_err(|cause| {
                tracing::error!(project_id, set = %set_name, variable = %variable.name, cause = %operation_context(&cause), "secret retrieval failed");
                ApiError::Unavailable("Cosmian Get")
            })?
            .ok_or_else(|| {
                tracing::warn!(project_id, set = %set_name, variable = %variable.name, "listed variable has no stored value");
                ApiError::Incomplete
            })?;
        variables.insert(variable.name.clone(), value);
    }
    tracing::info!(user_id = user.id, username = %user.username, project_id, set = %set_name, "environment retrieved");
    Ok((
        RESPONSE_HEADERS,
        Json(Environment {
            project_id,
            set: set_name,
            variables,
        }),
    ))
}

/// Replace the values of variables the set lists. Each is stored as the
/// server's own object, since Cosmian lets only an object's owner replace it.
/// Names each variable just stored that the set no longer lists as it was,
/// and destroys its value when no set references the object at all. An
/// operator's delete saves the policy before it destroys, so a write racing it
/// is caught here rather than left as an object nothing lists; a renamed or
/// moved variable keeps its object.
async fn withdraw_unlisted(
    state: &AppState,
    project_id: u64,
    set_name: &str,
    stored: &[&Variable],
) -> Result<Vec<String>, ApiError> {
    if stored.is_empty() {
        return Ok(Vec::new());
    }
    let current = current_policy(state).await?;
    let listed = current
        .set(project_id, set_name)
        .map(|(_, set)| set.variables.as_slice())
        .unwrap_or_default();
    let referenced = |object_id: &str| {
        current
            .projects()
            .iter()
            .flat_map(|project| &project.sets)
            .flat_map(|set| &set.variables)
            .any(|other| other.object_id == object_id)
    };
    let mut withdrawn = Vec::new();
    for variable in stored {
        if listed.contains(variable) {
            continue;
        }
        withdrawn.push(variable.name.clone());
        if referenced(&variable.object_id) {
            continue;
        }
        if let Err(cause) = state.policy.cosmian().destroy(&variable.object_id).await {
            tracing::error!(project_id, set = %set_name, variable = %variable.name, cause = %operation_context(&cause), "destroying a value the set stopped listing failed");
            return Err(ApiError::Unavailable("Cosmian Destroy"));
        }
        tracing::warn!(project_id, set = %set_name, variable = %variable.name, "destroyed a value no set lists any longer");
    }
    Ok(withdrawn)
}

async fn store(
    State(state): State<AppState>,
    Path((project_id, set_name)): Path<(u64, String)>,
    headers: HeaderMap,
    Json(request): Json<StoreRequest>,
) -> Result<([(header::HeaderName, &'static str); 2], Json<Stored>), ApiError> {
    let (user, policy) = authenticated(&state, &headers).await?;
    let token = bearer(&headers)?;
    let (project, set) = policy
        .set(project_id, &set_name)
        .ok_or(ApiError::NotFound)?;
    state
        .authorization
        .authorize(token, &user, project, set.minimum_write_access_level)
        .await?;
    if request.variables.is_empty() {
        return Err(ApiError::Unprocessable("no values to store"));
    }
    let mut targets = Vec::with_capacity(request.variables.len());
    for (name, value) in &request.variables {
        if !valid_variable_name(name) || value.contains('\0') {
            return Err(ApiError::Unprocessable("invalid environment variable"));
        }
        let variable = set
            .variables
            .iter()
            .find(|variable| variable.name == *name)
            .ok_or(ApiError::Unprocessable(
                "variable is not listed in this environment set",
            ))?;
        targets.push((variable, value));
    }
    let mut stored = Vec::with_capacity(targets.len());
    let mut failed = false;
    for (variable, value) in targets {
        if let Err(cause) = state
            .policy
            .cosmian()
            .import(&variable.object_id, value, &state.operator, Grant::Manage)
            .await
        {
            tracing::error!(user_id = user.id, username = %user.username, project_id, set = %set_name, variable = %variable.name, stored = ?stored.iter().map(|written: &&Variable| written.name.as_str()).collect::<Vec<&str>>(), cause = %operation_context(&cause), "storing a value failed; the ones before it were stored");
            failed = true;
            break;
        }
        stored.push(variable);
    }
    let withdrawn = withdraw_unlisted(&state, project_id, &set_name, &stored).await?;
    if failed {
        return Err(ApiError::Unavailable("Cosmian Import"));
    }
    if !withdrawn.is_empty() {
        tracing::warn!(user_id = user.id, username = %user.username, project_id, set = %set_name, withdrawn = ?withdrawn, "the set changed while these variables were stored");
        return Err(ApiError::Changed);
    }
    let stored: Vec<String> = stored
        .into_iter()
        .map(|variable| variable.name.clone())
        .collect();
    tracing::info!(user_id = user.id, username = %user.username, project_id, set = %set_name, variables = ?stored, "environment values stored");
    Ok((
        RESPONSE_HEADERS,
        Json(Stored {
            project_id,
            set: set_name,
            variables: stored,
        }),
    ))
}
