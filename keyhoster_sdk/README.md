# keyhoster_sdk

A Rust client for Keyhoster. Authenticate through GitLab's or GitHub's device
authorization grant, retrieve a repository's environment set, store new values for the
variables it lists, and atomically merge a set with a local `.env` template and
machine-specific values.

The SDK does not depend on Cosmian or the server's policy. It needs only a
Keyhoster HTTPS URL; the server publishes its login configuration at `/v1/login`.

## Use

```toml
[dependencies]
keyhoster_sdk = { git = "https://github.com/rymskip/keyhoster.git" }
```

```rust,no_run
use anyhow::{Context, Result};
use keyhoster_sdk::{client::Client, environment_file};
use std::{collections::BTreeSet, path::Path};
use url::Url;

async fn initialize() -> Result<()> {
    let client = Client::new(Url::parse("https://keys.example.com/")
        .context("parse key service URL")?).context("configure SDK")?;
    let login = client.login_config().await.context("fetch login configuration")?;
    let token = client
        .authenticate(
            &login,
            |prompt| {
                eprintln!("Sign in at {} with the code {}", prompt.url(), prompt.user_code.as_str());
                if let Err(cause) = prompt.open_in_browser() {
                    eprintln!("Open the URL manually: {cause:#}");
                }
            },
            async { tokio::signal::ctrl_c().await.context("wait for interrupt") },
        )
        .await
        .context("sign in")?;
    let variables = BTreeSet::from(["DATABASE_URL".to_owned(), "API_KEY".to_owned()]);
    let environment = client.retrieve(&token, 123456, "development", variables)
        .await.context("retrieve repository environment")?;
    environment_file::write(Path::new(".env"), Some(Path::new(".env.example")), environment)
        .context("save environment")?;
    Ok(())
}
```

`LoginConfig::new` with a `Provider` builds the configuration directly instead.
Both providers sign in with the device authorization grant: the prompt carries the
verification page and the code to enter there, so the browser can be on another
device. GitLab login requests `read_api`; GitHub login requests `repo` and
`offline_access`, as GitHub's OAuth private-repository access is broader.
The workstation receives no application secret. Keyhoster validates tokens using
the server's application secret and checks current repository permissions.

Returned token and environment values are zeroized when dropped. They have no
`Debug` implementation on the environment response. Tokens are not saved by the
SDK. Authentication never writes to the terminal: the caller decides how to show the
prompt, and login stops with an error once the cancellation future resolves.
Existing tokens may be supplied directly to `Client::retrieve`.

`Client::retrieve` names the variables it reads, and the server returns only those
the set lists: a set's other values never reach the client. It refuses a response
holding a variable it did not ask for.

`Client::store(&token, project_id, set, variables)` replaces the values of variables
the set already lists and needs the set's write role. It confirms the server stored
exactly the variables it sent. Adding a variable to a set is an operator's policy
edit, not a store.

Disable default features to consume just the login configuration and wire types.
