use anyhow::{Context, Result, ensure};
use keyhoster_sdk::{config::LoginConfig, types::valid_variable_name};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub auth: LoginConfig,
    pub projects: Vec<Project>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    pub id: u64,
    pub path: Option<String>,
    pub sets: Vec<EnvironmentSet>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentSet {
    pub name: String,
    pub minimum_access_level: AccessLevel,
    pub variables: Vec<Variable>,
}

/// Minimum repository role, on GitLab's numeric access-level scale.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "u8", into = "u8")]
pub enum AccessLevel {
    Developer,
    Maintainer,
    Owner,
}

impl TryFrom<u8> for AccessLevel {
    type Error = anyhow::Error;

    fn try_from(level: u8) -> Result<Self> {
        match level {
            30 => Ok(Self::Developer),
            40 => Ok(Self::Maintainer),
            50 => Ok(Self::Owner),
            other => anyhow::bail!(
                "minimum role {other} must be Developer (30), Maintainer (40), or Owner (50)"
            ),
        }
    }
}

impl From<AccessLevel> for u8 {
    fn from(level: AccessLevel) -> Self {
        match level {
            AccessLevel::Developer => 30,
            AccessLevel::Maintainer => 40,
            AccessLevel::Owner => 50,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Variable {
    pub name: String,
    pub object_id: String,
}

impl Policy {
    pub fn validate(&self) -> Result<()> {
        self.auth
            .validate()
            .context("validate provider configuration")?;
        ensure!(
            !self.projects.is_empty(),
            "policy must host at least one project"
        );
        let mut project_ids = BTreeSet::new();
        let mut object_ids = BTreeSet::new();
        for project in &self.projects {
            if matches!(self.auth, LoginConfig::Github { .. }) {
                let path = project
                    .path
                    .as_deref()
                    .context("GitHub projects require an owner/repository path")?;
                ensure!(
                    path.split('/').count() == 2
                        && path.split('/').all(|part| !part.is_empty()
                            && part != "."
                            && part != ".."
                            && part.chars().all(|letter| letter.is_ascii_alphanumeric()
                                || matches!(letter, '.' | '-' | '_'))),
                    "GitHub path must be owner/repository"
                );
            }
            ensure!(
                project.id > 0 && project_ids.insert(project.id),
                "invalid or duplicate project ID"
            );
            ensure!(
                !project.sets.is_empty(),
                "project {} has no environment sets",
                project.id
            );
            let mut set_names = BTreeSet::new();
            for set in &project.sets {
                ensure!(
                    valid_set_name(&set.name) && set_names.insert(&set.name),
                    "invalid or duplicate set name"
                );
                ensure!(
                    !set.variables.is_empty(),
                    "environment set has no variables"
                );
                let mut names = BTreeSet::new();
                for variable in &set.variables {
                    ensure!(
                        valid_variable_name(&variable.name) && names.insert(&variable.name),
                        "invalid or duplicate environment variable name"
                    );
                    ensure!(
                        !variable.object_id.trim().is_empty()
                            && object_ids.insert(&variable.object_id),
                        "object IDs must be nonempty and belong to exactly one project and environment set"
                    );
                }
            }
        }
        Ok(())
    }
}

fn valid_set_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|letter| letter.is_ascii_alphanumeric() || letter == '-' || letter == '_')
}
