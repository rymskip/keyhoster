use anyhow::{Context, Result};
use clap::{Args as ClapArgs, Parser, Subcommand};
use keyhoster::{
    authorization::Authorization,
    cosmian::{Cosmian, Endpoint},
    github::GitHub,
    gitlab::GitLab,
    local_environment::LocalTarget,
    policy_store::{DEFAULT_POLICY_OBJECT, PolicyStore},
    provision::{self, Scope},
    server::{AppState, probe, router},
    tui::{
        self,
        config::{OperatorConfig, Session, TuiConfig},
        log::LogSink,
    },
};
use keyhoster_sdk::{
    client::Client,
    config::{LoginConfig, Provider, ProviderKind},
    http,
};
use std::{net::SocketAddr, path::PathBuf};
use tokio::{net::TcpListener, sync::mpsc::unbounded_channel};
use url::Url;
use zeroize::Zeroizing;

// Dependencies can log KMIP key material at trace level.
const LOG_FILTER: &str = "keyhoster=info,keyhoster_sdk=info";

#[derive(Parser)]
#[command(
    version,
    about = "Repository-authorized environment sharing backed by Cosmian"
)]
struct Args {
    /// Without a subcommand, the interactive terminal UI starts.
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Manage keys and pull environments interactively.
    Tui {
        #[command(flatten)]
        operator: OptionalOperatorArgs,
    },
    /// Serve environment retrieval to authenticated developers.
    Serve(Box<ServeArgs>),
    /// Exit successfully when the server listening here answers its health check.
    Health {
        #[arg(long, env = "KEYHOSTER_LISTEN", default_value = DEFAULT_LISTEN)]
        listen: SocketAddr,
    },
    /// Pull one environment set into a .env file or your own Cosmian.
    Pull {
        #[arg(long, env = "KEYHOSTER_URL")]
        server: Url,
        #[arg(long)]
        project: u64,
        #[arg(long, default_value = "development")]
        set: String,
        /// The variables to pull, as NAME,NAME or the path of a .csv file of
        /// names; the set's others are never sent.
        #[arg(long)]
        variables: String,
        /// The .env file to write; `.env` unless a local Cosmian is named.
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        template: Option<PathBuf>,
        #[command(flatten)]
        local: LocalCosmianArgs,
    },
    /// Import a set's variables from a .env file or your own Cosmian: new
    /// variables join the policy in Cosmian and every value is stored through
    /// the server.
    Provision {
        #[arg(long, env = "KEYHOSTER_URL")]
        server: Url,
        #[command(flatten)]
        cosmian: CosmianArgs,
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long)]
        project: u64,
        #[arg(long, default_value = "development")]
        set: String,
        /// The .env file to read, when no local Cosmian is named.
        #[arg(long)]
        source: Option<PathBuf>,
        #[command(flatten)]
        local: LocalCosmianArgs,
        /// Also add the source's variables the set does not list yet.
        #[arg(long)]
        adopt: bool,
        #[arg(long, env = "KEYHOSTER_READER")]
        reader: String,
    },
}

/// The developer's own Cosmian, holding one SecretData object per variable named by it.
#[derive(ClapArgs)]
struct LocalCosmianArgs {
    #[arg(long, env = "LOCAL_COSMIAN_KMS_URL")]
    local_kms_url: Option<Url>,
    #[arg(long, env = "LOCAL_COSMIAN_CLIENT_CERT_PATH")]
    local_kms_cert: Option<PathBuf>,
    #[arg(long, env = "LOCAL_COSMIAN_CLIENT_KEY_PATH")]
    local_kms_key: Option<PathBuf>,
    #[arg(long, env = "LOCAL_COSMIAN_CA_PATH")]
    local_kms_ca: Option<PathBuf>,
}

impl LocalCosmianArgs {
    /// The named instance, `None` when none is, or which settings are missing.
    fn endpoint(self) -> Result<Option<Endpoint>> {
        match (
            self.local_kms_url,
            self.local_kms_cert,
            self.local_kms_key,
            self.local_kms_ca,
        ) {
            (None, None, None, None) => Ok(None),
            (Some(url), Some(client_cert), Some(client_key), Some(ca)) => Ok(Some(Endpoint {
                url,
                client_cert,
                client_key,
                ca,
            })),
            (url, cert, key, ca) => {
                let missing: Vec<&str> = [
                    ("LOCAL_COSMIAN_KMS_URL", url.is_none()),
                    ("LOCAL_COSMIAN_CLIENT_CERT_PATH", cert.is_none()),
                    ("LOCAL_COSMIAN_CLIENT_KEY_PATH", key.is_none()),
                    ("LOCAL_COSMIAN_CA_PATH", ca.is_none()),
                ]
                .into_iter()
                .filter_map(|(name, absent)| absent.then_some(name))
                .collect();
                anyhow::bail!(
                    "a local Cosmian needs all four settings; set {}",
                    missing.join(", ")
                )
            }
        }
    }
}

const DEFAULT_LISTEN: &str = "127.0.0.1:8080";

#[derive(ClapArgs)]
struct ServeArgs {
    #[arg(long, env = "KEYHOSTER_LISTEN", default_value = DEFAULT_LISTEN)]
    listen: SocketAddr,
    #[command(flatten)]
    cosmian: CosmianArgs,
    #[command(flatten)]
    store: StoreArgs,
    #[command(flatten)]
    login: LoginArgs,
    #[arg(long, env = "GITHUB_CLIENT_SECRET_PATH")]
    github_client_secret: Option<PathBuf>,
    /// The Cosmian identity that owns the policy, granted the values the server stores.
    #[arg(long, env = "KEYHOSTER_OPERATOR")]
    operator: String,
}

#[derive(ClapArgs)]
struct CosmianArgs {
    #[arg(long, env = "COSMIAN_KMS_URL")]
    kms_url: Url,
    #[arg(long, env = "COSMIAN_CLIENT_CERT_PATH")]
    client_cert: PathBuf,
    #[arg(long, env = "COSMIAN_CLIENT_KEY_PATH")]
    client_key: PathBuf,
    #[arg(long, env = "COSMIAN_CA_PATH")]
    ca: PathBuf,
}

impl CosmianArgs {
    fn connect(self) -> Result<Cosmian> {
        Endpoint {
            url: self.kms_url,
            client_cert: self.client_cert,
            client_key: self.client_key,
            ca: self.ca,
        }
        .connect()
        .context("initialize Cosmian")
    }
}

#[derive(ClapArgs)]
struct StoreArgs {
    #[arg(long, env = "KEYHOSTER_PROVIDER")]
    provider: ProviderKind,
    #[arg(long, env = "KEYHOSTER_POLICY_OBJECT", default_value = DEFAULT_POLICY_OBJECT)]
    policy_object: String,
}

impl StoreArgs {
    fn open(self, cosmian: Cosmian) -> PolicyStore {
        PolicyStore::new(cosmian, self.policy_object, self.provider)
    }
}

/// Provider settings the server publishes to clients at `/v1/login`.
#[derive(ClapArgs)]
struct LoginArgs {
    #[arg(long, env = "GITLAB_URL", default_value = "https://gitlab.com/")]
    gitlab_url: Url,
    #[arg(long, env = "GITLAB_CLIENT_ID")]
    gitlab_client_id: Option<String>,
    #[arg(long, env = "GITLAB_REDIRECT_URI")]
    gitlab_redirect_uri: Option<Url>,
    #[arg(long, env = "GITHUB_WEB_URL", default_value = "https://github.com/")]
    github_web_url: Url,
    #[arg(
        long,
        env = "GITHUB_API_URL",
        default_value = "https://api.github.com/"
    )]
    github_api_url: Url,
    #[arg(long, env = "GITHUB_CLIENT_ID")]
    github_client_id: Option<String>,
}

impl LoginArgs {
    fn config(self, provider: ProviderKind) -> Result<LoginConfig> {
        let provider = match provider {
            ProviderKind::Gitlab => {
                anyhow::ensure!(
                    self.github_client_id.is_none(),
                    "GITHUB_CLIENT_ID is set but KEYHOSTER_PROVIDER is gitlab"
                );
                Provider::Gitlab {
                    base_url: self.gitlab_url,
                    client_id: self
                        .gitlab_client_id
                        .context("set GITLAB_CLIENT_ID for GitLab login")?,
                    redirect_uri: self
                        .gitlab_redirect_uri
                        .context("set GITLAB_REDIRECT_URI for GitLab login")?,
                }
            }
            ProviderKind::Github => {
                anyhow::ensure!(
                    self.gitlab_client_id.is_none() && self.gitlab_redirect_uri.is_none(),
                    "GitLab settings are set but KEYHOSTER_PROVIDER is github"
                );
                Provider::Github {
                    web_url: self.github_web_url,
                    api_url: self.github_api_url,
                    client_id: self
                        .github_client_id
                        .context("set GITHUB_CLIENT_ID for GitHub login")?,
                }
            }
        };
        LoginConfig::new(provider).context("validate login configuration")
    }
}

/// Operator settings for the TUI; missing ones leave key management disabled.
#[derive(Parser)]
struct OptionalOperatorArgs {
    #[arg(long, env = "KEYHOSTER_URL")]
    server: Option<Url>,
    #[arg(long, env = "KEYHOSTER_PROVIDER")]
    provider: Option<ProviderKind>,
    #[arg(long, env = "KEYHOSTER_POLICY_OBJECT", default_value = DEFAULT_POLICY_OBJECT)]
    policy_object: String,
    #[arg(long, env = "KEYHOSTER_READER")]
    reader: Option<String>,
    #[arg(long, env = "COSMIAN_KMS_URL")]
    kms_url: Option<Url>,
    #[arg(long, env = "COSMIAN_CLIENT_CERT_PATH")]
    client_cert: Option<PathBuf>,
    #[arg(long, env = "COSMIAN_CLIENT_KEY_PATH")]
    client_key: Option<PathBuf>,
    #[arg(long, env = "COSMIAN_CA_PATH")]
    ca: Option<PathBuf>,
    #[command(flatten)]
    local: LocalCosmianArgs,
}

impl OptionalOperatorArgs {
    fn into_config(self) -> TuiConfig {
        let local_cosmian = self.local.endpoint().unwrap_or_else(|cause| {
            tracing::warn!(cause = %format!("{cause:#}"), "the local Cosmian is not prefilled");
            None
        });
        let missing: Vec<&str> = [
            ("KEYHOSTER_PROVIDER", self.provider.is_none()),
            ("KEYHOSTER_READER", self.reader.is_none()),
            ("COSMIAN_KMS_URL", self.kms_url.is_none()),
            ("COSMIAN_CLIENT_CERT_PATH", self.client_cert.is_none()),
            ("COSMIAN_CLIENT_KEY_PATH", self.client_key.is_none()),
            ("COSMIAN_CA_PATH", self.ca.is_none()),
        ]
        .into_iter()
        .filter_map(|(name, absent)| absent.then_some(name))
        .collect();
        let operator = match (
            self.provider,
            self.reader,
            self.kms_url,
            self.client_cert,
            self.client_key,
            self.ca,
        ) {
            (
                Some(provider),
                Some(reader),
                Some(kms_url),
                Some(client_cert),
                Some(client_key),
                Some(ca),
            ) => provision::validate_identity(&reader)
                .and_then(|()| Cosmian::mtls(&kms_url, &client_cert, &client_key, &ca))
                .map(|cosmian| OperatorConfig {
                    store: PolicyStore::new(cosmian, self.policy_object, provider),
                    reader,
                    session: Session::new(self.server.clone()),
                })
                .map_err(|cause| format!("Operator access failed: {cause:#}")),
            (_, _, _, _, _, _) => Err(format!("Set {} to manage keys.", missing.join(", "))),
        };
        TuiConfig {
            server: self.server,
            operator,
            local_cosmian,
        }
    }
}

fn init_terminal_logging() {
    tracing_subscriber::fmt().with_env_filter(LOG_FILTER).init();
}

/// Sign in through the server's provider in the browser; Ctrl-C abandons it.
async fn sign_in(client: &Client) -> Result<Zeroizing<String>> {
    let login = client
        .login_config()
        .await
        .context("fetch server login configuration")?;
    client
        .authenticate(
            &login,
            |prompt| {
                match &prompt {
                    keyhoster_sdk::auth::LoginPrompt::Browser { url } => {
                        eprintln!("Sign in with GitLab: {url}");
                    }
                    keyhoster_sdk::auth::LoginPrompt::DeviceCode {
                        verification_uri,
                        user_code,
                    } => eprintln!(
                        "Sign in at {verification_uri} and enter code {}",
                        user_code.as_str()
                    ),
                }
                if let Err(cause) = prompt.open_in_browser() {
                    tracing::warn!(cause = %format!("{cause:#}"), "could not open browser; use the printed URL");
                }
            },
            async {
                tokio::signal::ctrl_c()
                    .await
                    .context("wait for interrupt")
            },
        )
        .await
        .context("authenticate with repository provider")
}

#[tokio::main]
async fn main() -> Result<()> {
    let command = match Args::parse().command {
        Some(command) => command,
        None => Command::Tui {
            operator: OptionalOperatorArgs::try_parse_from(["keyhoster"])
                .context("read TUI settings from the environment")?,
        },
    };
    match command {
        Command::Tui { operator } => {
            let (sender, receiver) = unbounded_channel();
            tracing_subscriber::fmt()
                .with_env_filter(LOG_FILTER)
                .with_ansi(false)
                .with_target(false)
                .without_time()
                .with_writer(LogSink::new(sender))
                .init();
            tui::run(operator.into_config(), receiver).await?;
        }
        Command::Health { listen } => {
            probe(
                &http::client().context("initialize HTTP transport")?,
                listen,
            )
            .await?;
        }
        Command::Serve(arguments) => {
            let ServeArgs {
                listen,
                cosmian,
                store,
                login,
                github_client_secret,
                operator,
            } = *arguments;
            init_terminal_logging();
            provision::validate_identity(&operator).context("KEYHOSTER_OPERATOR")?;
            let login = login.config(store.provider)?;
            let http_client = http::client().context("initialize HTTP transport")?;
            let authorization = match login.provider() {
                Provider::Gitlab {
                    base_url,
                    client_id,
                    ..
                } => Authorization::Gitlab(GitLab::new(
                    http_client,
                    base_url.clone(),
                    client_id.clone(),
                )),
                Provider::Github {
                    api_url, client_id, ..
                } => {
                    let path = github_client_secret
                        .context("set GITHUB_CLIENT_SECRET_PATH for GitHub token validation")?;
                    let secret = Zeroizing::new(
                        std::fs::read_to_string(path)
                            .context("read GitHub OAuth application secret")?,
                    );
                    anyhow::ensure!(
                        !secret.trim().is_empty(),
                        "GitHub OAuth application secret is empty"
                    );
                    Authorization::Github(GitHub::new(
                        http_client,
                        api_url.clone(),
                        client_id.clone(),
                        Zeroizing::new(secret.trim().to_owned()),
                    ))
                }
            };
            let state = AppState {
                login,
                policy: store.open(
                    cosmian
                        .connect()
                        .context("configure server Cosmian identity")?,
                ),
                authorization,
                operator,
            };
            let listener = TcpListener::bind(listen)
                .await
                .context("bind Keyhoster listener")?;
            tracing::info!(%listen, "Keyhoster listening");
            axum::serve(listener, router(state))
                .with_graceful_shutdown(async {
                    if let Err(cause) = tokio::signal::ctrl_c().await {
                        tracing::error!(%cause, "shutdown signal listener failed");
                    }
                })
                .await
                .context("serve Keyhoster")?;
        }
        Command::Pull {
            server,
            project,
            set,
            variables,
            output,
            template,
            local,
        } => {
            init_terminal_logging();
            let variables = keyhoster::variable_list::parse(&variables)?;
            let destination = match (local.endpoint()?, output) {
                (Some(_), Some(_)) => {
                    anyhow::bail!("name either --output or a local Cosmian, not both")
                }
                (Some(endpoint), None) => {
                    anyhow::ensure!(template.is_none(), "a template only fills a .env file");
                    LocalTarget::Cosmian(Box::new(endpoint))
                }
                (None, output) => {
                    LocalTarget::File(output.unwrap_or_else(|| PathBuf::from(".env")))
                }
            };
            let client = Client::new(server).context("configure Keyhoster SDK")?;
            let token = sign_in(&client).await?;
            let environment = client
                .retrieve(&token, project, &set, variables)
                .await
                .context("pull project environment")?;
            destination
                .open()?
                .write(template.as_deref(), environment)
                .await
                .context("save project environment")?;
            eprintln!("Environment saved to {destination}");
        }
        Command::Provision {
            server,
            cosmian,
            store,
            project,
            set,
            source,
            local,
            adopt,
            reader,
        } => {
            init_terminal_logging();
            let source = match (local.endpoint()?, source) {
                (Some(_), Some(_)) => {
                    anyhow::bail!("name either --source or a local Cosmian, not both")
                }
                (Some(endpoint), None) => LocalTarget::Cosmian(Box::new(endpoint)),
                (None, Some(path)) => LocalTarget::File(path),
                (None, None) => anyhow::bail!("name --source or a local Cosmian to read from"),
            };
            let store = store.open(
                cosmian
                    .connect()
                    .context("configure provisioning identity")?,
            );
            let policy = store.load().await.context("load policy from Cosmian")?;
            let values = source
                .open()?
                .read()
                .await
                .context("read the provisioning source")?;
            let plan = provision::plan(
                &policy,
                store.cosmian(),
                project,
                &set,
                source.to_string(),
                values,
                if adopt { Scope::Adopt } else { Scope::Listed },
            )
            .await
            .context("compare the source with the stored values")?;
            if !plan.absent.is_empty() {
                eprintln!("Kept, not in the source: {}", plan.absent.join(", "));
            }
            let unchanged = plan.entries.len().saturating_sub(plan.writes());
            if plan.writes() > 0 {
                let client = Client::new(server).context("configure Keyhoster SDK")?;
                let token = sign_in(&client).await?;
                provision::stage(&store, &reader, plan)
                    .await
                    .context("list the new variables")?
                    .store(&client, &token, |name| eprintln!("Provisioned {name}"))
                    .await
                    .context("provision environment variables")?;
            }
            eprintln!("{unchanged} values were already stored");
        }
    }
    Ok(())
}
