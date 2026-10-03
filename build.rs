#[path = "src/policy.rs"]
mod policy;

use anyhow::{Context, Result};
use std::path::PathBuf;

fn main() -> Result<()> {
    println!("cargo:rerun-if-env-changed=KEYHOSTER_POLICY");
    let path = std::env::var_os("KEYHOSTER_POLICY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("policy.toml"));
    println!("cargo:rerun-if-changed={}", path.display());
    let source = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "read build policy {} (set KEYHOSTER_POLICY)",
            path.display()
        )
    })?;
    let policy: policy::Policy = toml::from_str(&source).context("parse build policy")?;
    policy.validate().context("validate build policy")?;
    let output = PathBuf::from(std::env::var_os("OUT_DIR").context("locate build output")?);
    std::fs::write(
        output.join("policy.json"),
        serde_json::to_vec(&policy).context("serialize build policy")?,
    )
    .context("embed build policy")?;
    Ok(())
}
