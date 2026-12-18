use anyhow::{Context, Result, ensure};
use oauth2::{
    ClientId, DeviceAuthorizationUrl, Scope, StandardDeviceAuthorizationResponse, TokenResponse,
    TokenUrl, basic::BasicClient,
};
use reqwest::Client;
use url::Url;
use zeroize::Zeroizing;

use crate::{
    config::{LoginConfig, Provider},
    http,
};

/// What the user must do in a browser to finish signing in: open the
/// provider's verification page, on any device, and enter the code.
pub struct LoginPrompt {
    pub verification_uri: Url,
    pub user_code: Zeroizing<String>,
}

impl LoginPrompt {
    /// The page the user must visit.
    pub fn url(&self) -> &Url {
        &self.verification_uri
    }

    /// Launch the system browser without blocking and without writing to the terminal.
    pub fn open_in_browser(&self) -> Result<()> {
        open::that_detached(self.url().as_str()).context("launch system browser")
    }
}

/// Where one provider's device authorization grant is served, and what it asks for.
struct DeviceGrant<'scopes> {
    provider: &'static str,
    device_url: Url,
    token_url: Url,
    scopes: &'scopes [&'scopes str],
}

pub async fn login(
    config: &LoginConfig,
    http_client: &Client,
    on_prompt: impl FnOnce(LoginPrompt) + Send,
    cancelled: impl Future<Output = Result<()>> + Send,
) -> Result<Zeroizing<String>> {
    let (grant, client_id) = match config.provider() {
        Provider::Gitlab {
            base_url,
            client_id,
        } => (gitlab_grant(base_url)?, client_id),
        // GitHub's OAuth private-repository access is broader than GitLab's `read_api`.
        Provider::Github {
            web_url, client_id, ..
        } => (
            DeviceGrant {
                provider: "GitHub",
                device_url: http::endpoint(web_url, "login/device/code")
                    .context("locate GitHub device endpoint")?,
                token_url: http::endpoint(web_url, "login/oauth/access_token")
                    .context("locate GitHub token endpoint")?,
                scopes: &["repo", "offline_access"],
            },
            client_id,
        ),
    };
    let provider = grant.provider;
    device_login(grant, client_id, http_client, on_prompt, cancelled)
        .await
        .with_context(|| format!("complete {provider} device login"))
}

fn gitlab_grant(base_url: &Url) -> Result<DeviceGrant<'static>> {
    Ok(DeviceGrant {
        provider: "GitLab",
        device_url: http::endpoint(base_url, "oauth/authorize_device")
            .context("locate GitLab device endpoint")?,
        token_url: http::endpoint(base_url, "oauth/token")
            .context("locate GitLab token endpoint")?,
        scopes: &["read_api"],
    })
}

async fn cancellation(cancelled: impl Future<Output = Result<()>>) -> anyhow::Error {
    match cancelled.await {
        Ok(()) => anyhow::anyhow!("login cancelled"),
        Err(cause) => cause.context("wait for login cancellation"),
    }
}

/// The device authorization grant (RFC 8628). Nothing listens on this machine, so
/// the browser that approves the code can be on another device.
async fn device_login(
    grant: DeviceGrant<'_>,
    client_id: &str,
    http_client: &Client,
    on_prompt: impl FnOnce(LoginPrompt),
    cancelled: impl Future<Output = Result<()>>,
) -> Result<Zeroizing<String>> {
    let DeviceGrant {
        provider,
        device_url,
        token_url,
        scopes,
    } = grant;
    let client = BasicClient::new(ClientId::new(client_id.to_owned()))
        .set_device_authorization_url(DeviceAuthorizationUrl::from_url(device_url))
        .set_token_uri(TokenUrl::from_url(token_url));
    let transport = http::OAuthTransport::new(http_client);
    let details: StandardDeviceAuthorizationResponse = client
        .exchange_device_code()
        .add_scopes(scopes.iter().map(|scope| Scope::new((*scope).to_owned())))
        .request_async(&transport)
        .await
        .with_context(|| format!("request {provider} device authorization"))?;
    ensure!(
        details.verification_uri().url().scheme() == "https",
        "{provider} returned an insecure verification URL"
    );
    on_prompt(LoginPrompt {
        verification_uri: details.verification_uri().url().clone(),
        user_code: Zeroizing::new(details.user_code().secret().clone()),
    });
    let token = tokio::select! {
        token = client
            .exchange_device_access_token(&details)
            .request_async(&transport, tokio::time::sleep, None) => {
            token.with_context(|| format!("complete {provider} device authorization"))?
        }
        cause = cancellation(cancelled) => return Err(cause),
    };
    Ok(Zeroizing::new(token.access_token().secret().clone()))
}

#[cfg(test)]
mod tests {
    use super::{DeviceGrant, LoginPrompt, device_login, gitlab_grant};
    use axum::{Form, Json, Router, extract::State, http::StatusCode, routing::post};
    use serde_json::{Value, json};
    use std::{
        collections::HashMap,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };
    use tokio::sync::oneshot;
    use url::Url;

    /// What the fake provider answers once the user acts on the code.
    #[derive(Clone, Copy)]
    enum Outcome {
        Approve,
        Deny,
    }

    #[derive(Clone)]
    struct Provider {
        verification_uri: &'static str,
        outcome: Outcome,
        polls: Arc<AtomicUsize>,
    }

    async fn authorize_device(
        State(provider): State<Provider>,
        Form(form): Form<HashMap<String, String>>,
    ) -> (StatusCode, Json<Value>) {
        if form.get("client_id").map(String::as_str) != Some("fixture-client")
            || form.get("scope").map(String::as_str) != Some("read_api")
        {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "invalid_request"})),
            );
        }
        (
            StatusCode::OK,
            Json(json!({
                "device_code": "fixture-device-code",
                "user_code": "0A44L90H",
                "verification_uri": provider.verification_uri,
                "expires_in": 300,
                "interval": 1,
            })),
        )
    }

    /// Pending on the first poll, then the outcome: the client must keep polling.
    async fn token(
        State(provider): State<Provider>,
        Form(form): Form<HashMap<String, String>>,
    ) -> (StatusCode, Json<Value>) {
        if form.get("grant_type").map(String::as_str)
            != Some("urn:ietf:params:oauth:grant-type:device_code")
            || form.get("device_code").map(String::as_str) != Some("fixture-device-code")
            || form.get("client_id").map(String::as_str) != Some("fixture-client")
        {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "invalid_grant"})),
            );
        }
        if provider.polls.fetch_add(1, Ordering::SeqCst) == 0 {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "authorization_pending"})),
            );
        }
        match provider.outcome {
            Outcome::Approve => (
                StatusCode::OK,
                Json(json!({
                    "access_token": "fixture-token",
                    "token_type": "Bearer",
                    "expires_in": 7200,
                    "scope": "read_api",
                })),
            ),
            Outcome::Deny => (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "access_denied"})),
            ),
        }
    }

    /// A GitLab on loopback serving the device grant's two endpoints.
    async fn gitlab(verification_uri: &'static str, outcome: Outcome) -> (Url, Arc<AtomicUsize>) {
        let polls = Arc::new(AtomicUsize::new(0));
        let router = Router::new()
            .route("/oauth/authorize_device", post(authorize_device))
            .route("/oauth/token", post(token))
            .with_state(Provider {
                verification_uri,
                outcome,
                polls: Arc::clone(&polls),
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake GitLab");
        let address = listener.local_addr().expect("fake GitLab address");
        tokio::spawn(async move { axum::serve(listener, router).await });
        (
            Url::parse(&format!("http://{address}/")).expect("fake GitLab URL"),
            polls,
        )
    }

    fn grant(base: &Url) -> DeviceGrant<'static> {
        gitlab_grant(base).expect("GitLab device grant")
    }

    #[tokio::test]
    async fn gitlab_login_prompts_with_the_code_and_polls_until_approved() {
        let (base, polls) = gitlab("https://gitlab.example/oauth/device", Outcome::Approve).await;
        let (prompt_sender, prompt_receiver) = oneshot::channel();
        let token = device_login(
            grant(&base),
            "fixture-client",
            &crate::http::client().expect("HTTP client"),
            move |prompt| {
                assert!(
                    prompt_sender.send(prompt).is_ok(),
                    "prompt receiver dropped"
                );
            },
            std::future::pending(),
        )
        .await
        .expect("approved login");
        assert_eq!(token.as_str(), "fixture-token");
        assert_eq!(polls.load(Ordering::SeqCst), 2);
        let LoginPrompt {
            verification_uri,
            user_code,
        } = prompt_receiver.await.expect("prompt sent");
        assert_eq!(
            verification_uri.as_str(),
            "https://gitlab.example/oauth/device"
        );
        assert_eq!(user_code.as_str(), "0A44L90H");
    }

    #[tokio::test]
    async fn denied_gitlab_login_fails() {
        let (base, _) = gitlab("https://gitlab.example/oauth/device", Outcome::Deny).await;
        let Err(error) = device_login(
            grant(&base),
            "fixture-client",
            &crate::http::client().expect("HTTP client"),
            |_| {},
            std::future::pending(),
        )
        .await
        else {
            panic!("a denied login must fail");
        };
        assert!(format!("{error:#}").contains("access_denied"), "{error:#}");
    }

    #[tokio::test]
    async fn cancelled_gitlab_login_stops_polling() {
        let (base, _) = gitlab("https://gitlab.example/oauth/device", Outcome::Approve).await;
        let Err(error) = device_login(
            grant(&base),
            "fixture-client",
            &crate::http::client().expect("HTTP client"),
            |_| {},
            async { Ok(()) },
        )
        .await
        else {
            panic!("a cancelled login must fail");
        };
        assert!(
            format!("{error:#}").contains("login cancelled"),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn an_insecure_verification_page_is_refused_before_prompting() {
        let (base, polls) = gitlab("http://gitlab.example/oauth/device", Outcome::Approve).await;
        let Err(error) = device_login(
            grant(&base),
            "fixture-client",
            &crate::http::client().expect("HTTP client"),
            |_| panic!("an insecure page must not be shown"),
            std::future::pending(),
        )
        .await
        else {
            panic!("an insecure verification page must fail");
        };
        assert!(format!("{error:#}").contains("insecure"), "{error:#}");
        assert_eq!(polls.load(Ordering::SeqCst), 0);
    }
}
