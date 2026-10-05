# keyhoster_sdk

A Rust client for Keyhoster. Authenticate using GitLab PKCE or GitHub device
authorization, retrieve a repository's environment set, and atomically merge it
with a local `.env` template and machine-specific values.

The SDK does not depend on Cosmian, server configuration, or a build-time policy.
It accepts a Keyhoster HTTPS URL and public login configuration at runtime.
Both packages remain private with publication disabled until release is approved.

## Use

```toml
[dependencies]
keyhoster_sdk = { git = "https://gitlab.com/rymskip/keyhoster.git" }
```

```rust,no_run
use anyhow::{Context, Result};
use keyhoster_sdk::{
    client::Client,
    config::{LoginConfig, Provider},
    environment_file,
};
use std::path::Path;
use url::Url;

async fn initialize() -> Result<()> {
    let client = Client::new(Url::parse("https://keys.example.com/")
        .context("parse key service URL")?).context("configure SDK")?;
    let login = LoginConfig::new(Provider::Gitlab {
        base_url: Url::parse("https://gitlab.com/").context("parse GitLab URL")?,
        client_id: "registered-application-id".to_owned(),
        redirect_uri: Url::parse("http://127.0.0.1:8765/callback")
            .context("parse callback URL")?,
    })
    .context("validate login configuration")?;
    let token = client.authenticate(&login).await.context("sign in")?;
    let environment = client.retrieve(&token, 123456, "development")
        .await.context("retrieve repository environment")?;
    environment_file::write(Path::new(".env"), Some(Path::new(".env.example")), environment)
        .context("save environment")?;
    Ok(())
}
```

For GitHub, use `Provider::Github` with the web URL, API URL, and client ID of
a device-enabled OAuth app. Device login requests `repo` and `offline_access`:
GitHub's OAuth private-repository access is broader than GitLab's `read_api`.
The workstation receives no application secret. Keyhoster validates tokens using
the server's application secret and checks current repository permissions.

Returned token and environment values are zeroized when dropped. They have no
`Debug` implementation on the environment response. Tokens are not saved by the
SDK. Authentication opens the browser and prints the login URL or device code.
Existing tokens may be supplied directly to `Client::retrieve`.

Disable default features to consume just the login configuration and wire types.
