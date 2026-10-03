use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use url::Url;

/// Login configuration containing no secret credentials.
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "provider", rename_all = "snake_case", deny_unknown_fields)]
pub enum LoginConfig {
    Gitlab {
        base_url: Url,
        client_id: String,
        redirect_uri: Url,
    },
    Github {
        web_url: Url,
        api_url: Url,
        client_id: String,
    },
}

impl LoginConfig {
    /// Reject unsafe endpoint URLs and unsupported callback shapes.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Gitlab {
                base_url,
                client_id,
                redirect_uri,
            } => {
                validate_https(base_url).context("validate GitLab URL")?;
                ensure!(!client_id.trim().is_empty(), "missing OAuth client ID");
                ensure!(
                    redirect_uri.scheme() == "http"
                        && redirect_uri.host_str() == Some("127.0.0.1")
                        && redirect_uri.port().is_some()
                        && redirect_uri.path() == "/callback"
                        && redirect_uri.username().is_empty()
                        && redirect_uri.password().is_none()
                        && redirect_uri.query().is_none()
                        && redirect_uri.fragment().is_none(),
                    "redirect_uri must be http://127.0.0.1:<port>/callback"
                );
            }
            Self::Github {
                web_url,
                api_url,
                client_id,
            } => {
                validate_https(web_url).context("validate GitHub web URL")?;
                validate_https(api_url).context("validate GitHub API URL")?;
                ensure!(!client_id.trim().is_empty(), "missing OAuth client ID");
            }
        }
        Ok(())
    }
}

pub fn validate_https(url: &Url) -> Result<()> {
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "endpoint must use HTTPS without credentials, query, or fragment"
    );
    Ok(())
}
