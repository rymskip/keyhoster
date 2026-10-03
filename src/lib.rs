pub mod authorization;
pub mod cosmian;
pub mod error;
pub mod github;
pub mod gitlab;
pub mod policy;
pub mod provision;
pub mod server;

use anyhow::{Context, Result};
use policy::Policy;

pub fn embedded_policy() -> Result<Policy> {
    let policy: Policy =
        serde_json::from_str(include_str!(concat!(env!("OUT_DIR"), "/policy.json")))
            .context("read embedded policy")?;
    policy.validate().context("validate embedded policy")?;
    Ok(policy)
}
