# keyhoster_sdk

A Rust client for Keyhoster. Authenticate using GitLab PKCE or GitHub device
authorization, retrieve a repository's environment set, and atomically merge it
with a local `.env` template and machine-specific values.

The SDK does not depend on Cosmian or the server's policy. It needs only a
Keyhoster HTTPS URL; the server publishes its login configuration at `/v1/login`.
Both packages remain private with publication disabled until release is approved.

## Use

```toml
[dependencies]
keyhoster_sdk = { git = "https://gitlab.com/rymskip/keyhoster.git" }
```

```rust,no_run
use anyhow::{Context, Result};
use keyhoster_sdk::{client::Client, environment_file};
use std::path::Path;
use url::Url;

async fn initialize() -> Result<()> {
    let client = Client::new(Url::parse("https://keys.example.com/")
        .context("parse key service URL")?).context("configure SDK")?;
    let login = client.login_config().await.context("fetch login configuration")?;
    let token = client
        .authenticate(
            &login,
            |prompt| {
                eprintln!("Sign in at {}", prompt.url());
                if let Err(cause) = prompt.open_in_browser() {
                    eprintln!("Open the URL manually: {cause:#}");
                }
            },
            async { tokio::signal::ctrl_c().await.context("wait for interrupt") },
        )
        .await
        .context("sign in")?;
    let environment = client.retrieve(&token, 123456, "development")
        .await.context("retrieve repository environment")?;
    environment_file::write(Path::new(".env"), Some(Path::new(".env.example")), environment)
        .context("save environment")?;
    Ok(())
}
```

`LoginConfig::new` with a `Provider` builds the configuration directly instead.
For GitHub, the prompt is `LoginPrompt::DeviceCode`, carrying the code to enter on the
verification page. Device login requests `repo` and `offline_access`:
GitHub's OAuth private-repository access is broader than GitLab's `read_api`.
The workstation receives no application secret. Keyhoster validates tokens using
the server's application secret and checks current repository permissions.

Returned token and environment values are zeroized when dropped. They have no
`Debug` implementation on the environment response. Tokens are not saved by the
SDK. Authentication never writes to the terminal: the caller decides how to show the
prompt, and login stops with an error once the cancellation future resolves.
Existing tokens may be supplied directly to `Client::retrieve`.

Disable default features to consume just the login configuration and wire types.
