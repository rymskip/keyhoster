use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    extract::{Query, State},
    http::StatusCode,
    routing::get,
};
use oauth2::{
    AuthUrl, AuthorizationCode, ClientId, CsrfToken, PkceCodeChallenge, RedirectUrl, Scope,
    TokenResponse, TokenUrl, basic::BasicClient,
};
use reqwest::Client;
use serde::Deserialize;
use std::{sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{Mutex, oneshot},
};
use url::Url;
use zeroize::Zeroizing;

use crate::{
    config::{LoginConfig, Provider},
    http,
};

type CallbackSender = oneshot::Sender<Result<String, String>>;

#[derive(Clone)]
struct CallbackState {
    csrf: CsrfToken,
    sender: Arc<Mutex<Option<CallbackSender>>>,
}

#[derive(Deserialize)]
struct Callback {
    state: String,
    code: Option<String>,
    error: Option<String>,
}

async fn callback(
    State(state): State<CallbackState>,
    Query(query): Query<Callback>,
) -> (StatusCode, &'static str) {
    if CsrfToken::new(query.state) != state.csrf {
        return (StatusCode::BAD_REQUEST, "Invalid login state.");
    }
    let result = match (query.code, query.error) {
        (Some(code), None) if !code.is_empty() => Ok(code),
        (None, Some(error)) => Err(format!("GitLab denied authorization: {error}")),
        _ => return (StatusCode::BAD_REQUEST, "Invalid authorization response."),
    };
    let Some(sender) = state.sender.lock().await.take() else {
        return (StatusCode::CONFLICT, "Login already completed.");
    };
    if sender.send(result).is_err() {
        tracing::warn!("login callback arrived after client stopped waiting");
        return (StatusCode::GONE, "Login request expired.");
    }
    (
        StatusCode::OK,
        "GitLab authorization received. You can return to your terminal.",
    )
}

/// What the user must do in a browser to finish signing in.
pub enum LoginPrompt {
    /// Open this GitLab authorization URL; the loopback callback completes login.
    Browser { url: Url },
    /// Open the GitHub verification page and enter the code.
    DeviceCode {
        verification_uri: Url,
        user_code: Zeroizing<String>,
    },
}

impl LoginPrompt {
    /// The page the user must visit.
    pub fn url(&self) -> &Url {
        match self {
            Self::Browser { url } => url,
            Self::DeviceCode {
                verification_uri, ..
            } => verification_uri,
        }
    }

    /// Launch the system browser without blocking and without writing to the terminal.
    pub fn open_in_browser(&self) -> Result<()> {
        open::that_detached(self.url().as_str()).context("launch system browser")
    }
}

pub async fn login(
    config: &LoginConfig,
    http_client: &Client,
    on_prompt: impl FnOnce(LoginPrompt) + Send,
    cancelled: impl Future<Output = Result<()>> + Send,
) -> Result<Zeroizing<String>> {
    match config.provider() {
        Provider::Gitlab {
            base_url,
            client_id,
            redirect_uri,
        } => gitlab_login(
            base_url,
            client_id,
            redirect_uri,
            http_client,
            on_prompt,
            cancelled,
        )
        .await
        .context("complete GitLab login"),
        Provider::Github {
            web_url, client_id, ..
        } => github_login(web_url, client_id, http_client, on_prompt, cancelled)
            .await
            .context("complete GitHub device login"),
    }
}

async fn cancellation(cancelled: impl Future<Output = Result<()>>) -> anyhow::Error {
    match cancelled.await {
        Ok(()) => anyhow::anyhow!("login cancelled"),
        Err(cause) => cause.context("wait for login cancellation"),
    }
}

async fn gitlab_login(
    base_url: &Url,
    client_id: &str,
    redirect_uri: &Url,
    http_client: &Client,
    on_prompt: impl FnOnce(LoginPrompt),
    cancelled: impl Future<Output = Result<()>>,
) -> Result<Zeroizing<String>> {
    let client = BasicClient::new(ClientId::new(client_id.to_owned()))
        .set_auth_uri(AuthUrl::from_url(
            http::endpoint(base_url, "oauth/authorize")
                .context("locate GitLab authorization endpoint")?,
        ))
        .set_token_uri(TokenUrl::from_url(
            http::endpoint(base_url, "oauth/token").context("locate GitLab token endpoint")?,
        ))
        .set_redirect_uri(RedirectUrl::from_url(redirect_uri.clone()));
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let (authorization_url, csrf) = client
        .authorize_url(CsrfToken::new_random)
        .add_scope(Scope::new("read_api".to_owned()))
        .set_pkce_challenge(challenge)
        .url();
    let listener = TcpListener::bind((
        "127.0.0.1",
        redirect_uri.port().context("redirect URI has no port")?,
    ))
    .await
    .context("bind OAuth loopback callback")?;
    let (sender, receiver) = oneshot::channel();
    let router = Router::new()
        .route("/callback", get(callback))
        .with_state(CallbackState {
            csrf,
            sender: Arc::new(Mutex::new(Some(sender))),
        });
    let (shutdown_sender, shutdown_receiver) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                if shutdown_receiver.await.is_err() {
                    tracing::warn!("OAuth callback shutdown sender disconnected");
                }
            })
            .await
            .context("serve OAuth callback")
    });
    on_prompt(LoginPrompt::Browser {
        url: authorization_url,
    });
    let result = tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(300), receiver) => {
            result.context("GitLab login timed out")
                .and_then(|result| result.context("OAuth callback disconnected"))
                .and_then(|result| result.map_err(anyhow::Error::msg))
        }
        cause = cancellation(cancelled) => Err(cause),
    };
    shutdown_sender
        .send(())
        .map_err(|()| anyhow::anyhow!("OAuth callback server stopped before shutdown"))?;
    server
        .await
        .context("join OAuth callback server")?
        .context("finish OAuth callback server")?;
    let token = client
        .exchange_code(AuthorizationCode::new(
            result.context("complete GitLab login")?,
        ))
        .set_pkce_verifier(verifier)
        .request_async(&http::OAuthTransport::new(http_client))
        .await
        .context("exchange GitLab authorization code")?;
    Ok(Zeroizing::new(token.access_token().secret().clone()))
}

async fn github_login(
    web_url: &Url,
    client_id: &str,
    http_client: &Client,
    on_prompt: impl FnOnce(LoginPrompt),
    cancelled: impl Future<Output = Result<()>>,
) -> Result<Zeroizing<String>> {
    use oauth2::{DeviceAuthorizationUrl, StandardDeviceAuthorizationResponse};
    let client = BasicClient::new(ClientId::new(client_id.to_owned()))
        .set_device_authorization_url(DeviceAuthorizationUrl::from_url(
            http::endpoint(web_url, "login/device/code")
                .context("locate GitHub device endpoint")?,
        ))
        .set_token_uri(TokenUrl::from_url(
            http::endpoint(web_url, "login/oauth/access_token")
                .context("locate GitHub token endpoint")?,
        ));
    let details: StandardDeviceAuthorizationResponse = client
        .exchange_device_code()
        .add_scope(Scope::new("repo".to_owned()))
        .add_scope(Scope::new("offline_access".to_owned()))
        .request_async(&http::OAuthTransport::new(http_client))
        .await
        .context("request GitHub device authorization")?;
    ensure!(
        details.verification_uri().url().scheme() == "https",
        "GitHub returned an insecure verification URL"
    );
    on_prompt(LoginPrompt::DeviceCode {
        verification_uri: details.verification_uri().url().clone(),
        user_code: Zeroizing::new(details.user_code().secret().clone()),
    });
    let transport = http::OAuthTransport::new(http_client);
    let token = tokio::select! {
        token = client.exchange_device_access_token(&details).request_async(&transport, tokio::time::sleep, None) => token.context("complete GitHub device authorization")?,
        cause = cancellation(cancelled) => return Err(cause),
    };
    Ok(Zeroizing::new(token.access_token().secret().clone()))
}

#[cfg(test)]
mod tests {
    use super::{CallbackState, LoginPrompt, callback, gitlab_login};
    use axum::{
        Router,
        body::Body,
        http::{Request, StatusCode},
        routing::get,
    };
    use oauth2::CsrfToken;
    use std::sync::Arc;
    use tokio::sync::{Mutex, oneshot};
    use tower::ServiceExt;

    #[tokio::test]
    async fn callback_rejects_forged_state_and_consumes_valid_code_once() {
        let (sender, receiver) = oneshot::channel();
        let router = Router::new()
            .route("/callback", get(callback))
            .with_state(CallbackState {
                csrf: CsrfToken::new("expected".to_owned()),
                sender: Arc::new(Mutex::new(Some(sender))),
            });
        for (uri, expected) in [
            (
                "/callback?state=forged&code=stolen",
                StatusCode::BAD_REQUEST,
            ),
            ("/callback?state=expected&code=valid", StatusCode::OK),
            (
                "/callback?state=expected&code=replayed",
                StatusCode::CONFLICT,
            ),
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .body(Body::empty())
                        .expect("callback request"),
                )
                .await
                .expect("callback response");
            assert_eq!(response.status(), expected);
        }
        assert_eq!(
            receiver
                .await
                .expect("callback received")
                .expect("valid code"),
            "valid"
        );
    }

    #[tokio::test]
    async fn cancelled_gitlab_login_reports_prompt_and_releases_callback_port() {
        let port = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("probe port")
            .local_addr()
            .expect("probe address")
            .port();
        let redirect =
            url::Url::parse(&format!("http://127.0.0.1:{port}/callback")).expect("redirect URI");
        let base = url::Url::parse("https://gitlab.example/").expect("GitLab URL");
        let (prompt_sender, prompt_receiver) = oneshot::channel();
        let Err(error) = gitlab_login(
            &base,
            "client",
            &redirect,
            &crate::http::client().expect("HTTP client"),
            move |prompt| {
                assert!(
                    prompt_sender.send(prompt).is_ok(),
                    "prompt receiver dropped"
                );
            },
            async { Ok(()) },
        )
        .await
        else {
            panic!("cancelled login must fail");
        };
        assert!(format!("{error:#}").contains("login cancelled"));
        let LoginPrompt::Browser { url } = prompt_receiver.await.expect("prompt sent") else {
            panic!("GitLab prompts with a browser URL");
        };
        assert!(
            url.as_str()
                .starts_with("https://gitlab.example/oauth/authorize")
        );
        tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("callback port released after cancellation");
    }
}
