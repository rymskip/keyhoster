pub mod authorization;
pub mod cosmian;
pub mod error;
pub mod github;
pub mod gitlab;
pub mod provision;
pub mod server;

use anyhow::{Context, Result};
use keyhoster_policy::Policy;

pub fn embedded_policy() -> Result<Policy> {
    serde_json::from_str(include_str!(concat!(env!("OUT_DIR"), "/policy.json")))
        .context("read and validate embedded policy")
}
