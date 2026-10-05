use anyhow::{Context, Result, ensure};
use keyhoster_sdk::{
    config::{LoginConfig, Provider},
    types::valid_variable_name,
};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use std::collections::BTreeSet;

/// Policy as written in configuration, before cross-project validation.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDefinition {
    pub auth: LoginConfig,
    pub projects: Vec<Project>,
}

/// A validated policy: unambiguous mappings for the configured provider.
#[derive(Clone, Serialize)]
#[serde(into = "PolicyDefinition")]
pub struct Policy {
    definition: PolicyDefinition,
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
    pub fn new(definition: PolicyDefinition) -> Result<Self> {
        ensure!(
            !definition.projects.is_empty(),
            "policy must host at least one project"
        );
        let mut project_ids = BTreeSet::new();
        let mut object_ids = BTreeSet::new();
        for project in &definition.projects {
            if matches!(definition.auth.provider(), Provider::Github { .. }) {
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
        Ok(Self { definition })
    }

    pub fn auth(&self) -> &LoginConfig {
        &self.definition.auth
    }

    pub fn projects(&self) -> &[Project] {
        &self.definition.projects
    }

    pub fn set(&self, project_id: u64, set_name: &str) -> Option<(&Project, &EnvironmentSet)> {
        let project = self
            .definition
            .projects
            .iter()
            .find(|project| project.id == project_id)?;
        let set = project.sets.iter().find(|set| set.name == set_name)?;
        Some((project, set))
    }
}

impl<'de> Deserialize<'de> for Policy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(PolicyDefinition::deserialize(deserializer)?)
            .map_err(|cause| D::Error::custom(format_args!("{cause:#}")))
    }
}

impl From<Policy> for PolicyDefinition {
    fn from(policy: Policy) -> Self {
        policy.definition
    }
}

fn valid_set_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|letter| letter.is_ascii_alphanumeric() || letter == '-' || letter == '_')
}
