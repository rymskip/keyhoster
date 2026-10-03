use crate::{authorization::Authorization, cosmian::Cosmian, error::ApiError, policy::Policy};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, header},
    routing::get,
};
use keyhoster_sdk::types::Environment;
use std::{collections::BTreeMap, sync::Arc};

#[derive(Clone)]
pub struct AppState {
    pub policy: Arc<Policy>,
    pub authorization: Authorization,
    pub cosmian: Cosmian,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/projects/{project_id}/sets/{set}", get(environment))
        .layer(tower::limit::ConcurrencyLimitLayer::new(64))
        .with_state(state)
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
    let project = state
        .policy
        .projects
        .iter()
        .find(|project| project.id == project_id)
        .ok_or(ApiError::NotFound)?;
    let set = project
        .sets
        .iter()
        .find(|set| set.name == set_name)
        .ok_or(ApiError::NotFound)?;
    state
        .authorization
        .authorize(token, &user, project, set.minimum_access_level)
        .await?;
    let mut variables = BTreeMap::new();
    for variable in &set.variables {
        let value = state.cosmian.get(&variable.object_id).await.map_err(|cause| {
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
