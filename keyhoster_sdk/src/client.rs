use anyhow::{Context, Result, ensure};
use url::Url;
use zeroize::Zeroizing;

use crate::{
    auth::{self, LoginPrompt},
    config::{LoginConfig, validate_https},
    http,
    types::{Environment, valid_variable_name},
};

/// HTTPS client that needs only the Keyhoster URL, never Cosmian or the policy.
#[derive(Clone)]
pub struct Client {
    base: Url,
    transport: reqwest::Client,
}

impl Client {
    pub fn new(base: Url) -> Result<Self> {
        validate_https(&base).context("validate Keyhoster URL")?;
        Ok(Self {
            base,
            transport: http::client().context("initialize Keyhoster HTTP client")?,
        })
    }

    /// Fetch the server's public identity-provider settings.
    pub async fn login_config(&self) -> Result<LoginConfig> {
        let response = self
            .transport
            .get(http::endpoint(&self.base, "v1/login").context("construct login URL")?)
            .send()
            .await
            .context("request login configuration")?
            .error_for_status()
            .context("Keyhoster refused login configuration")?;
        http::json(response)
            .await
            .context("decode and validate login configuration")
    }

    /// Authenticate through GitLab PKCE or GitHub device authorization.
    ///
    /// `on_prompt` receives what the user must open; login stops with an error
    /// once `cancelled` resolves.
    pub async fn authenticate(
        &self,
        config: &LoginConfig,
        on_prompt: impl FnOnce(LoginPrompt) + Send,
        cancelled: impl Future<Output = Result<()>> + Send,
    ) -> Result<Zeroizing<String>> {
        auth::login(config, &self.transport, on_prompt, cancelled)
            .await
            .context("authenticate repository identity")
    }

    /// Retrieve exactly the requested project and environment set.
    pub async fn retrieve(&self, token: &str, project_id: u64, set: &str) -> Result<Environment> {
        ensure!(!token.is_empty(), "missing access token");
        let mut endpoint =
            http::endpoint(&self.base, "v1/projects/").context("construct environment URL")?;
        endpoint
            .path_segments_mut()
            .map_err(|()| anyhow::anyhow!("Keyhoster URL cannot hold path segments"))?
            .pop_if_empty()
            .push(&project_id.to_string())
            .push("sets")
            .push(set);
        let response = self
            .transport
            .get(endpoint)
            .bearer_auth(token)
            .send()
            .await
            .context("retrieve environment")?;
        let response = response
            .error_for_status()
            .context("Keyhoster refused environment retrieval")?;
        let environment: Environment = http::json(response).await.context("decode environment")?;
        ensure!(
            environment.project_id == project_id && environment.set == set,
            "Keyhoster returned a different project or environment set"
        );
        ensure!(
            !environment.variables.is_empty(),
            "Keyhoster returned an empty environment"
        );
        for (name, value) in &environment.variables {
            ensure!(
                valid_variable_name(name) && !value.contains('\0'),
                "Keyhoster returned an invalid environment variable"
            );
        }
        Ok(environment)
    }
}
