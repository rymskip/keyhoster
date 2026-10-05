use crate::{
    authorization::Principal,
    error::ApiError,
    policy::{AccessLevel, Project},
};
use chrono::{DateTime, Utc};
use keyhoster_sdk::http;
use reqwest::{Client, RequestBuilder, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::sync::Arc;
use url::Url;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct GitHub {
    client: Client,
    base: Url,
    application_id: String,
    application_secret: Arc<Zeroizing<String>>,
}

#[derive(Deserialize)]
struct TokenInfo {
    app: Application,
    scopes: Option<Vec<String>>,
    expires_at: Option<DateTime<Utc>>,
    user: Option<User>,
}

#[derive(Deserialize)]
struct Application {
    client_id: String,
}

#[derive(Deserialize)]
struct User {
    id: u64,
    login: String,
}

#[derive(Serialize)]
struct TokenRequest<'token> {
    access_token: &'token str,
}

#[derive(Deserialize)]
struct Repository {
    id: u64,
    archived: bool,
    disabled: bool,
    permissions: Option<Permissions>,
}

#[derive(Deserialize)]
struct Permissions {
    push: bool,
    admin: bool,
    // Servers without the Maintain role omit the field.
    #[serde(default)]
    maintain: bool,
}

impl GitHub {
    pub fn new(
        client: Client,
        base: Url,
        application_id: String,
        application_secret: Zeroizing<String>,
    ) -> Self {
        Self {
            client,
            base,
            application_id,
            application_secret: Arc::new(application_secret),
        }
    }

    async fn request<Body: DeserializeOwned>(
        &self,
        request: RequestBuilder,
    ) -> Result<Body, ApiError> {
        let response = request
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .header("User-Agent", "keyhoster")
            .send()
            .await
            .map_err(|cause| {
                tracing::error!(cause = %cause.without_url(), "GitHub request failed");
                ApiError::Unavailable("GitHub request")
            })?;
        match response.status() {
            StatusCode::UNAUTHORIZED => return Err(ApiError::Unauthorized),
            StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => return Err(ApiError::Forbidden),
            status if !status.is_success() => {
                tracing::error!(%status, "GitHub returned an error");
                return Err(ApiError::Unavailable("GitHub status"));
            }
            _ => {}
        }
        http::json(response).await.map_err(|cause| {
            tracing::error!(%cause, "GitHub response decoding failed");
            ApiError::Unavailable("GitHub response")
        })
    }

    fn endpoint(&self, path: &str) -> Result<Url, ApiError> {
        http::endpoint(&self.base, path).map_err(|cause| {
            tracing::error!(%cause, "GitHub endpoint construction failed");
            ApiError::Unavailable("GitHub endpoint")
        })
    }

    pub async fn authenticate(&self, token: &str) -> Result<Principal, ApiError> {
        let info: TokenInfo = match self
            .request(
                self.client
                    .post(self.endpoint(&format!("applications/{}/token", self.application_id))?)
                    .basic_auth(&self.application_id, Some(self.application_secret.as_str()))
                    .json(&TokenRequest {
                        access_token: token,
                    }),
            )
            .await
        {
            Err(ApiError::Forbidden) => return Err(ApiError::Unauthorized),
            result => result?,
        };
        if info.app.client_id != self.application_id
            || !info
                .scopes
                .is_some_and(|scopes| scopes.iter().any(|scope| scope == "repo"))
            || !info.expires_at.is_some_and(|expiry| expiry > Utc::now())
        {
            return Err(ApiError::Unauthorized);
        }
        let expected = info.user.ok_or(ApiError::Unauthorized)?;
        let user: User = self
            .request(self.client.get(self.endpoint("user")?).bearer_auth(token))
            .await?;
        if user.id != expected.id || user.login != expected.login {
            return Err(ApiError::Unauthorized);
        }
        Ok(Principal {
            id: user.id,
            username: user.login,
        })
    }

    pub async fn authorize(
        &self,
        token: &str,
        project: &Project,
        minimum_access_level: AccessLevel,
    ) -> Result<(), ApiError> {
        let path = project
            .path
            .as_deref()
            .ok_or(ApiError::Unavailable("GitHub repository policy"))?;
        let repository: Repository = self
            .request(
                self.client
                    .get(self.endpoint(&format!("repos/{path}"))?)
                    .bearer_auth(token),
            )
            .await?;
        let permissions = repository.permissions.ok_or(ApiError::Forbidden)?;
        let allowed = match minimum_access_level {
            AccessLevel::Developer => permissions.push,
            AccessLevel::Maintainer => permissions.maintain || permissions.admin,
            AccessLevel::Owner => permissions.admin,
        };
        if repository.id != project.id || repository.archived || repository.disabled || !allowed {
            return Err(ApiError::Forbidden);
        }
        Ok(())
    }
}
