use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use url::Url;

/// Identity provider settings as written in configuration, before validation.
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "provider", rename_all = "snake_case", deny_unknown_fields)]
pub enum Provider {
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

/// Validated login configuration containing no secret credentials.
#[derive(Clone, Serialize)]
#[serde(into = "Provider")]
pub struct LoginConfig {
    provider: Provider,
}

impl LoginConfig {
    /// Reject unsafe endpoint URLs and unsupported callback shapes.
    pub fn new(provider: Provider) -> Result<Self> {
        match &provider {
            Provider::Gitlab {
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
            Provider::Github {
                web_url,
                api_url,
                client_id,
            } => {
                validate_https(web_url).context("validate GitHub web URL")?;
                validate_https(api_url).context("validate GitHub API URL")?;
                ensure!(!client_id.trim().is_empty(), "missing OAuth client ID");
            }
        }
        Ok(Self { provider })
    }

    pub fn provider(&self) -> &Provider {
        &self.provider
    }
}

impl Provider {
    pub fn kind(&self) -> ProviderKind {
        match self {
            Self::Gitlab { .. } => ProviderKind::Gitlab,
            Self::Github { .. } => ProviderKind::Github,
        }
    }
}

/// Which identity provider a deployment authenticates against.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    Gitlab,
    Github,
}

impl std::str::FromStr for ProviderKind {
    type Err = anyhow::Error;

    fn from_str(name: &str) -> Result<Self> {
        match name {
            "gitlab" => Ok(Self::Gitlab),
            "github" => Ok(Self::Github),
            other => anyhow::bail!("unknown provider {other:?}; expected gitlab or github"),
        }
    }
}

impl std::fmt::Display for ProviderKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Gitlab => "gitlab",
            Self::Github => "github",
        })
    }
}

impl<'de> Deserialize<'de> for LoginConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(Provider::deserialize(deserializer)?)
            .map_err(|cause| D::Error::custom(format_args!("{cause:#}")))
    }
}

impl From<LoginConfig> for Provider {
    fn from(config: LoginConfig) -> Self {
        config.provider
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
