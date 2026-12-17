use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet};
use url::Url;
use zeroize::Zeroizing;

use crate::{
    auth::{self, LoginPrompt},
    config::{LoginConfig, validate_https},
    http,
    types::{Environment, ReadRequest, StoreRequest, Stored, valid_variable_name},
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

    /// Retrieve the values of `variables` that the project's environment set
    /// lists. The set's other variables never leave the server.
    pub async fn retrieve(
        &self,
        token: &str,
        project_id: u64,
        set: &str,
        variables: BTreeSet<String>,
    ) -> Result<Environment> {
        ensure!(!token.is_empty(), "missing access token");
        let request = ReadRequest { variables };
        ensure!(
            request.is_valid(),
            "a read must name valid variables, at least one and not too many"
        );
        let mut endpoint = self.set_endpoint(project_id, set)?;
        endpoint
            .path_segments_mut()
            .map_err(|()| anyhow::anyhow!("Keyhoster URL cannot hold path segments"))?
            .push("read");
        let response = self
            .transport
            .post(endpoint)
            .bearer_auth(token)
            .json(&request)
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
        for (name, value) in &environment.variables {
            ensure!(
                request.variables.contains(name) && !value.contains('\0'),
                "Keyhoster returned a variable the read did not ask for, or an invalid value"
            );
        }
        Ok(environment)
    }

    /// Replace the values of variables the set already lists. Adding a variable
    /// to a set is an operator's change to the policy, not a store.
    pub async fn store(
        &self,
        token: &str,
        project_id: u64,
        set: &str,
        variables: BTreeMap<String, Zeroizing<String>>,
    ) -> Result<Stored> {
        ensure!(!token.is_empty(), "missing access token");
        ensure!(!variables.is_empty(), "no values to store");
        for (name, value) in &variables {
            ensure!(
                valid_variable_name(name) && !value.contains('\0'),
                "{name} is not a valid environment variable"
            );
        }
        let names: Vec<String> = variables.keys().cloned().collect();
        let response = self
            .transport
            .put(self.set_endpoint(project_id, set)?)
            .bearer_auth(token)
            .json(&StoreRequest { variables })
            .send()
            .await
            .context("store environment values")?
            .error_for_status()
            .context("Keyhoster refused to store the values")?;
        let stored: Stored = http::json(response).await.context("decode store receipt")?;
        ensure!(
            stored.project_id == project_id && stored.set == set && stored.variables == names,
            "Keyhoster reported storing other variables than it was sent"
        );
        Ok(stored)
    }

    fn set_endpoint(&self, project_id: u64, set: &str) -> Result<Url> {
        let mut endpoint =
            http::endpoint(&self.base, "v1/projects/").context("construct environment URL")?;
        endpoint
            .path_segments_mut()
            .map_err(|()| anyhow::anyhow!("Keyhoster URL cannot hold path segments"))?
            .pop_if_empty()
            .push(&project_id.to_string())
            .push("sets")
            .push(set);
        Ok(endpoint)
    }
}
