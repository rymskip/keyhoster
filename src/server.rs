use crate::{
    authorization::Authorization,
    error::ApiError,
    policy_store::{PolicyError, PolicyStore},
};
use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, header},
    routing::get,
};
use keyhoster_sdk::{
    config::{LoginConfig, Provider},
    types::Environment,
};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};
use url::Url;

/// Answers while the process serves, whatever the state of Cosmian or the provider.
pub const HEALTH_PATH: &str = "/healthz";

#[derive(Clone)]
pub struct AppState {
    pub login: LoginConfig,
    pub policy: PolicyStore,
    pub authorization: Authorization,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route(HEALTH_PATH, get(|| async { "ok" }))
        .route("/v1/login", get(login))
        .route("/v1/projects/{project_id}/sets/{set}", get(environment))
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

async fn environment(
    State(state): State<AppState>,
    Path((project_id, set_name)): Path<(u64, String)>,
    headers: HeaderMap,
) -> Result<([(header::HeaderName, &'static str); 2], Json<Environment>), ApiError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|token| {
            !token.is_empty() && token.len() <= 4096 && !token.chars().any(char::is_whitespace)
        })
        .ok_or(ApiError::Unauthorized)?;
    let user = state.authorization.authenticate(token).await?;
    let policy = state.policy.load().await.map_err(|cause| {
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
    })?;
    let (project, set) = policy
        .set(project_id, &set_name)
        .filter(|(_, set)| !set.variables.is_empty())
        .ok_or(ApiError::NotFound)?;
    state
        .authorization
        .authorize(token, &user, project, set.minimum_access_level)
        .await?;
    let mut variables = BTreeMap::new();
    for variable in &set.variables {
        let value = state.policy.cosmian().get(&variable.object_id).await.map_err(|cause| {
            // KMIP errors can contain key material; record only the operation context.
            tracing::error!(project_id, set = %set_name, variable = %variable.name, cause = %cause.chain().next().map(ToString::to_string).unwrap_or_default(), "secret retrieval failed");
            ApiError::Unavailable("Cosmian Get")
        })?;
        variables.insert(variable.name.clone(), value);
    }
    tracing::info!(user_id = user.id, username = %user.username, project_id, set = %set_name, "environment retrieved");
    Ok((
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Json(Environment {
            project_id,
            set: set_name,
            variables,
        }),
    ))
}
