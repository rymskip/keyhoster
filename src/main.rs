use anyhow::{Context, Result};
use clap::{Args as ClapArgs, Parser, Subcommand};
use keyhoster::{
    authorization::Authorization,
    cosmian::Cosmian,
    embedded_policy,
    github::GitHub,
    gitlab::GitLab,
    provision,
    server::{AppState, router},
};
use keyhoster_sdk::{client::Client, config::Provider, environment_file, http};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::net::TcpListener;
use url::Url;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    version,
    about = "Repository-authorized environment sharing backed by Cosmian"
)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Serve {
        #[arg(long, env = "KEYHOSTER_LISTEN", default_value = "127.0.0.1:8080")]
        listen: SocketAddr,
        #[command(flatten)]
        cosmian: CosmianArgs,
        #[arg(long, env = "GITHUB_CLIENT_SECRET_PATH")]
        github_client_secret: Option<PathBuf>,
    },
    Pull {
        #[arg(long, env = "KEYHOSTER_URL")]
        server: Url,
        #[arg(long)]
        project: u64,
        #[arg(long, default_value = "development")]
        set: String,
        #[arg(long, default_value = ".env")]
        output: PathBuf,
        #[arg(long)]
        template: Option<PathBuf>,
    },
    Provision {
        #[command(flatten)]
        cosmian: CosmianArgs,
        #[arg(long)]
        project: u64,
        #[arg(long, default_value = "development")]
        set: String,
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        reader: String,
    },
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
    fn connect(&self) -> Result<Cosmian> {
        Cosmian::mtls(&self.kms_url, &self.client_cert, &self.client_key, &self.ca)
            .context("initialize Cosmian")
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // Dependencies can log KMIP key material at trace level.
    tracing_subscriber::fmt()
        .with_env_filter("keyhoster=info,keyhoster_sdk=info")
        .init();
    let policy = embedded_policy().context("load compiled policy")?;
    match Args::parse().command {
        Command::Serve {
            listen,
            cosmian,
            github_client_secret,
        } => {
            let http_client = http::client().context("initialize HTTP transport")?;
            let authorization = match policy.auth().provider() {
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
                authorization,
                cosmian: cosmian
                    .connect()
                    .context("configure server Cosmian identity")?,
                policy: Arc::new(policy),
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
            output,
            template,
        } => {
            let client = Client::new(server).context("configure Keyhoster SDK")?;
            let token = client
                .authenticate(policy.auth())
                .await
                .context("authenticate with repository provider")?;
            let environment = client
                .retrieve(&token, project, &set)
                .await
                .context("pull project environment")?;
            environment_file::write(&output, template.as_deref(), environment)
                .context("save project environment")?;
            eprintln!("Environment saved to {}", output.display());
        }
        Command::Provision {
            cosmian,
            project,
            set,
            source,
            reader,
        } => {
            provision::provision(
                &policy,
                &cosmian
                    .connect()
                    .context("configure provisioning identity")?,
                project,
                &set,
                &source,
                &reader,
            )
            .await
            .context("provision environment variables")?;
        }
    }
    Ok(())
}
