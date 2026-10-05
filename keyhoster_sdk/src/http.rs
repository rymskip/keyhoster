use anyhow::{Context, Result, ensure};
use reqwest::{Client, Response};
use serde::de::DeserializeOwned;
use std::time::Duration;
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

pub async fn body(mut response: Response) -> Result<Zeroizing<Vec<u8>>> {
    const MAX_BODY: usize = 1024 * 1024;
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.context("read upstream response")? {
        ensure!(
            bytes
                .len()
                .checked_add(chunk.len())
                .is_some_and(|total| total <= MAX_BODY),
            "upstream response exceeds size limit"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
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
