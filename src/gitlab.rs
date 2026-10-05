use crate::{authorization::Principal, error::ApiError};
use chrono::{NaiveDate, Utc};
use keyhoster_policy::AccessLevel;
use keyhoster_sdk::http;
use reqwest::{Client, StatusCode};
use serde::{Deserialize, de::DeserializeOwned};
use url::Url;

#[derive(Clone)]
pub struct GitLab {
    client: Client,
    base: Url,
    application_id: String,
}

#[derive(Deserialize)]
struct TokenInfo {
    resource_owner_id: u64,
    scope: Vec<String>,
    expires_in: Option<i64>,
    application: Application,
}

#[derive(Deserialize)]
struct Application {
    uid: String,
}

#[derive(Deserialize)]
struct User {
    id: u64,
    username: String,
    state: String,
}

#[derive(Deserialize)]
struct Membership {
    id: u64,
    state: String,
    access_level: u8,
    expires_at: Option<NaiveDate>,
}

impl GitLab {
    pub fn new(client: Client, base: Url, application_id: String) -> Self {
        Self {
            client,
            base,
            application_id,
        }
    }

    async fn get<Body: DeserializeOwned>(&self, token: &str, path: &str) -> Result<Body, ApiError> {
        let url = http::endpoint(&self.base, path).map_err(|cause| {
            tracing::error!(%cause, "GitLab endpoint construction failed");
            ApiError::Unavailable("GitLab endpoint")
        })?;
        let response = self
            .client
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|cause| {
                tracing::error!(cause = %cause.without_url(), "GitLab request failed");
                ApiError::Unavailable("GitLab request")
            })?;
        match response.status() {
            StatusCode::UNAUTHORIZED => return Err(ApiError::Unauthorized),
            StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => return Err(ApiError::Forbidden),
            status if !status.is_success() => {
                tracing::error!(%status, "GitLab returned an error");
                return Err(ApiError::Unavailable("GitLab status"));
            }
            _ => {}
        }
        http::json(response).await.map_err(|cause| {
            tracing::error!(%cause, "GitLab response decoding failed");
            ApiError::Unavailable("GitLab response")
        })
    }

    pub async fn authenticate(&self, token: &str) -> Result<Principal, ApiError> {
        let info: TokenInfo = self.get(token, "oauth/token/info").await?;
        if info.application.uid != self.application_id
            || !info.scope.iter().any(|scope| scope == "read_api")
            || !info.expires_in.is_some_and(|remaining| remaining > 0)
        {
            return Err(ApiError::Unauthorized);
        }
        let user: User = self.get(token, "api/v4/user").await?;
        if user.id != info.resource_owner_id || user.state != "active" {
            return Err(ApiError::Unauthorized);
        }
        Ok(Principal {
            id: user.id,
            username: user.username,
        })
    }

    pub async fn authorize(
        &self,
        token: &str,
        user: &Principal,
        project_id: u64,
        minimum_access_level: AccessLevel,
    ) -> Result<(), ApiError> {
        let membership: Membership = self
            .get(
                token,
                &format!("api/v4/projects/{project_id}/members/all/{}", user.id),
            )
            .await?;
        if membership.id != user.id
            || membership.state != "active"
            || membership.access_level < u8::from(minimum_access_level)
            || membership
                .expires_at
                .is_some_and(|expiry| expiry < Utc::now().date_naive())
        {
            tracing::warn!(user_id = user.id, project_id, "environment access denied");
            return Err(ApiError::Forbidden);
        }
        Ok(())
    }
}
