use anyhow::{Context, Result};
use reqwest::{Client, Response};
use serde::de::DeserializeOwned;
use std::{fmt, pin::Pin, time::Duration};
use url::Url;
use zeroize::Zeroizing;

pub fn client() -> Result<Client> {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .context("construct HTTP client")
}

pub fn endpoint(base: &Url, path: &str) -> Result<Url> {
    let mut base = base.clone();
    base.set_path(&format!("{}/", base.path().trim_end_matches('/')));
    base.join(path).context("construct endpoint")
}

/// The largest response body read from any upstream.
const MAX_BODY: usize = 1024 * 1024;

/// Why an upstream exchange failed. oauth2 requires its transport's error to be a
/// standard error, so this is a type rather than an `anyhow` context.
#[derive(Debug)]
pub enum TransportError {
    Request(reqwest::Error),
    TooLarge,
}

impl fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request(cause) => write!(formatter, "upstream request failed: {cause}"),
            Self::TooLarge => write!(formatter, "upstream response exceeds {MAX_BODY} bytes"),
        }
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Request(cause) => Some(cause),
            Self::TooLarge => None,
        }
    }
}

async fn bounded(mut response: Response) -> Result<Zeroizing<Vec<u8>>, TransportError> {
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(TransportError::Request)? {
        if !bytes
            .len()
            .checked_add(chunk.len())
            .is_some_and(|total| total <= MAX_BODY)
        {
            return Err(TransportError::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub async fn body(response: Response) -> Result<Zeroizing<Vec<u8>>> {
    bounded(response).await.context("read upstream response")
}

/// oauth2's HTTP client over this crate's reqwest. A named type rather than a
/// closure: oauth2's impl for closures is higher-ranked, which keeps a caller's
/// future from proving `Send`.
/// It owns its client, as oauth2's needs no lifetime of its own.
pub struct OAuthTransport(Client);

impl OAuthTransport {
    pub fn new(client: &Client) -> Self {
        Self(client.clone())
    }
}

impl<'call> oauth2::AsyncHttpClient<'call> for OAuthTransport {
    type Error = TransportError;
    type Future = Pin<
        Box<
            dyn Future<Output = Result<oauth2::HttpResponse, TransportError>> + Send + Sync + 'call,
        >,
    >;

    fn call(&'call self, request: oauth2::HttpRequest) -> Self::Future {
        Box::pin(exchange(&self.0, request))
    }
}

async fn exchange(
    client: &Client,
    request: oauth2::HttpRequest,
) -> Result<oauth2::HttpResponse, TransportError> {
    let request = reqwest::Request::try_from(request).map_err(TransportError::Request)?;
    let response = client
        .execute(request)
        .await
        .map_err(TransportError::Request)?;
    let status = response.status();
    let headers = response.headers().clone();
    let mut reply = oauth2::HttpResponse::new(bounded(response).await?.to_vec());
    *reply.status_mut() = status;
    *reply.headers_mut() = headers;
    Ok(reply)
}

pub async fn json<Body: DeserializeOwned>(response: Response) -> Result<Body> {
    serde_json::from_slice(&body(response).await.context("read JSON response")?).map_err(|cause| {
        anyhow::anyhow!(
            "typed response decoding failed: {:?} at line {}, column {}",
            cause.classify(),
            cause.line(),
            cause.column()
        )
    })
}
