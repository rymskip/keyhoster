use anyhow::{Context, Result, ensure};
use keyhoster_sdk::{config::ProviderKind, types::valid_variable_name};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Policy as stored in Cosmian, before validation.
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDefinition {
    /// Incremented on every save, so a stale editor cannot overwrite newer edits.
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub projects: Vec<Project>,
    /// Object IDs removed from the policy whose Cosmian objects still await destruction.
    #[serde(default)]
    pub retired_objects: Vec<String>,
}

/// A validated policy: unambiguous mappings for the deployment's provider.
#[derive(Clone)]
pub struct Policy {
    definition: PolicyDefinition,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    pub id: u64,
    pub path: Option<String>,
    #[serde(default)]
    pub sets: Vec<EnvironmentSet>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentSet {
    pub name: String,
    /// The role that retrieves the set.
    pub minimum_access_level: AccessLevel,
    /// The role that stores its values; never below the one that retrieves them.
    #[serde(default = "AccessLevel::highest")]
    pub minimum_write_access_level: AccessLevel,
    #[serde(default)]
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

impl AccessLevel {
    pub const ALL: [Self; 3] = [Self::Developer, Self::Maintainer, Self::Owner];

    fn highest() -> Self {
        Self::Owner
    }

    /// Whether this role includes everything `other` may do.
    pub fn includes(self, other: Self) -> bool {
        u8::from(self) >= u8::from(other)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Developer => "Developer",
            Self::Maintainer => "Maintainer",
            Self::Owner => "Owner",
        }
    }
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

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Variable {
    pub name: String,
    pub object_id: String,
}

impl Policy {
    pub fn new(definition: PolicyDefinition, provider: ProviderKind) -> Result<Self> {
        let mut project_ids = BTreeSet::new();
        let mut object_ids = BTreeSet::new();
        for project in &definition.projects {
            ensure!(
                project.id > 0 && project_ids.insert(project.id),
                "invalid or duplicate project ID {}",
                project.id
            );
            match provider {
                ProviderKind::Github => {
                    let path = project.path.as_deref().with_context(|| {
                        format!(
                            "GitHub project {} requires an owner/repository path",
                            project.id
                        )
                    })?;
                    ensure!(
                        valid_github_path(path),
                        "GitHub path of project {} must be owner/repository",
                        project.id
                    );
                }
                ProviderKind::Gitlab => {}
            }
            let mut set_names = BTreeSet::new();
            for set in &project.sets {
                ensure!(
                    valid_set_name(&set.name) && set_names.insert(&set.name),
                    "invalid or duplicate set name in project {}",
                    project.id
                );
                ensure!(
                    set.minimum_write_access_level
                        .includes(set.minimum_access_level),
                    "set {} lets {} store values it cannot retrieve",
                    set.name,
                    set.minimum_write_access_level.label()
                );
                let mut names = BTreeSet::new();
                for variable in &set.variables {
                    ensure!(
                        valid_variable_name(&variable.name) && names.insert(&variable.name),
                        "invalid or duplicate environment variable name in set {}",
                        set.name
                    );
                    ensure!(
                        valid_object_id(&variable.object_id)
                            && object_ids.insert(&variable.object_id),
                        "object ID of {} must be valid and belong to exactly one variable",
                        variable.name
                    );
                }
            }
        }
        for object_id in &definition.retired_objects {
            ensure!(
                valid_object_id(object_id) && object_ids.insert(object_id),
                "retired object IDs must be valid and no longer referenced"
            );
        }
        Ok(Self { definition })
    }

    pub fn revision(&self) -> u64 {
        self.definition.revision
    }

    pub fn projects(&self) -> &[Project] {
        &self.definition.projects
    }

    pub fn retired_objects(&self) -> &[String] {
        &self.definition.retired_objects
    }

    pub fn definition(&self) -> &PolicyDefinition {
        &self.definition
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

/// A policy file in the legacy compiled format, used once to seed the Cosmian policy.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySeed {
    /// Provider settings from the compiled era; they now come from the server
    /// environment, so only the provider is read, to refuse a seed for the other one.
    pub auth: Option<LegacyAuth>,
    #[serde(default)]
    pub projects: Vec<Project>,
}

/// A legacy seed's `[auth]` table. Its other fields named an OAuth setup that no
/// longer exists, so they are accepted and ignored.
#[derive(Deserialize)]
pub struct LegacyAuth {
    pub provider: ProviderKind,
}

impl PolicySeed {
    pub fn into_definition(self) -> PolicyDefinition {
        PolicyDefinition {
            revision: 0,
            projects: self.projects,
            retired_objects: Vec::new(),
        }
    }
}

pub fn valid_set_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|letter| letter.is_ascii_alphanumeric() || letter == '-' || letter == '_')
}

pub fn valid_object_id(object_id: &str) -> bool {
    !object_id.is_empty()
        && object_id.len() <= 256
        && !object_id
            .chars()
            .any(|letter| letter.is_control() || letter.is_whitespace())
}

pub fn valid_github_path(path: &str) -> bool {
    path.split('/').count() == 2
        && path.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part.chars().all(|letter| {
                    letter.is_ascii_alphanumeric() || matches!(letter, '.' | '-' | '_')
                })
        })
}

#[cfg(test)]
mod tests {
    use super::{AccessLevel, EnvironmentSet, Policy, PolicyDefinition, Project, Variable};
    use keyhoster_sdk::config::ProviderKind;

    fn definition() -> PolicyDefinition {
        PolicyDefinition {
            revision: 3,
            projects: [1, 2]
                .into_iter()
                .map(|id| Project {
                    id,
                    path: Some(format!("fixture/project-{id}")),
                    sets: vec![EnvironmentSet {
                        name: "development".to_owned(),
                        minimum_access_level: AccessLevel::Developer,
                        minimum_write_access_level: AccessLevel::Owner,
                        variables: vec![Variable {
                            name: "DATABASE_PASSWORD".to_owned(),
                            object_id: format!("project-{id}/DATABASE_PASSWORD"),
                        }],
                    }],
                })
                .collect(),
            retired_objects: Vec::new(),
        }
    }

    #[test]
    fn rejects_ambiguous_mappings() {
        Policy::new(definition(), ProviderKind::Gitlab).expect("valid policy");
        let mut duplicate_object = definition();
        duplicate_object.projects[1].sets[0].variables[0].object_id =
            duplicate_object.projects[0].sets[0].variables[0]
                .object_id
                .clone();
        assert!(Policy::new(duplicate_object, ProviderKind::Gitlab).is_err());
        let mut duplicate_project = definition();
        duplicate_project.projects[1].id = 1;
        assert!(Policy::new(duplicate_project, ProviderKind::Gitlab).is_err());
        let mut duplicate_set = definition();
        let copy = duplicate_set.projects[0].sets[0].clone();
        duplicate_set.projects[0].sets.push(EnvironmentSet {
            variables: Vec::new(),
            ..copy
        });
        assert!(Policy::new(duplicate_set, ProviderKind::Gitlab).is_err());
        let mut invalid_name = definition();
        invalid_name.projects[0].sets[0].variables[0].name = "PASSWORD\nINJECTED".to_owned();
        assert!(Policy::new(invalid_name, ProviderKind::Gitlab).is_err());
        let mut spaced_object = definition();
        spaced_object.projects[0].sets[0].variables[0].object_id = "has space".to_owned();
        assert!(Policy::new(spaced_object, ProviderKind::Gitlab).is_err());
        let mut zero_project = definition();
        zero_project.projects[0].id = 0;
        assert!(Policy::new(zero_project, ProviderKind::Gitlab).is_err());
    }

    #[test]
    fn empty_policies_projects_and_sets_are_editable_states() {
        Policy::new(PolicyDefinition::default(), ProviderKind::Gitlab).expect("empty policy");
        let mut empty_set = definition();
        empty_set.projects[0].sets[0].variables.clear();
        empty_set.projects[1].sets.clear();
        Policy::new(empty_set, ProviderKind::Gitlab).expect("empty project and set");
    }

    #[test]
    fn github_requires_owner_repository_paths() {
        Policy::new(definition(), ProviderKind::Github).expect("pathed GitHub policy");
        let mut unpathed = definition();
        unpathed.projects[0].path = None;
        assert!(Policy::new(unpathed.clone(), ProviderKind::Github).is_err());
        Policy::new(unpathed, ProviderKind::Gitlab).expect("GitLab needs no path");
        for path in [
            "owner",
            "owner/repo/extra",
            "../repo",
            "owner/..",
            "own er/repo",
        ] {
            let mut invalid = definition();
            invalid.projects[0].path = Some(path.to_owned());
            assert!(
                Policy::new(invalid, ProviderKind::Github).is_err(),
                "path {path}"
            );
        }
    }

    #[test]
    fn retired_objects_are_unique_and_unreferenced() {
        let mut retired = definition();
        retired.retired_objects = vec!["old/object".to_owned()];
        Policy::new(retired.clone(), ProviderKind::Gitlab).expect("retired object");
        retired.retired_objects.push("old/object".to_owned());
        assert!(Policy::new(retired, ProviderKind::Gitlab).is_err());
        let mut referenced = definition();
        referenced.retired_objects = vec!["project-1/DATABASE_PASSWORD".to_owned()];
        assert!(Policy::new(referenced, ProviderKind::Gitlab).is_err());
    }

    #[test]
    fn a_set_cannot_be_written_below_the_role_that_reads_it() {
        let mut maintainer_set = definition();
        maintainer_set.projects[0].sets[0].minimum_access_level = AccessLevel::Maintainer;
        for (write, accepted) in [
            (AccessLevel::Developer, false),
            (AccessLevel::Maintainer, true),
            (AccessLevel::Owner, true),
        ] {
            let mut candidate = maintainer_set.clone();
            candidate.projects[0].sets[0].minimum_write_access_level = write;
            assert_eq!(
                Policy::new(candidate, ProviderKind::Gitlab).is_ok(),
                accepted,
                "write role {}",
                write.label()
            );
        }
    }

    #[test]
    fn a_set_stored_before_write_roles_is_written_by_owners() {
        let set: EnvironmentSet = serde_json::from_str(
            r#"{"name":"development","minimum_access_level":30,"variables":[]}"#,
        )
        .expect("set without a write role");
        assert_eq!(set.minimum_write_access_level, AccessLevel::Owner);
    }

    #[test]
    fn roles_below_developer_do_not_parse() {
        for level in [0, 10, 20, 35, 60] {
            let set = format!(
                r#"{{"name":"development","minimum_access_level":{level},"variables":[]}}"#
            );
            assert!(serde_json::from_str::<EnvironmentSet>(&set).is_err());
        }
        for (level, expected) in [
            (30, AccessLevel::Developer),
            (40, AccessLevel::Maintainer),
            (50, AccessLevel::Owner),
        ] {
            assert_eq!(
                AccessLevel::try_from(level).expect("supported role"),
                expected
            );
            assert_eq!(u8::from(expected), level);
        }
    }

    #[test]
    fn legacy_seed_drops_auth_and_keeps_projects() {
        let seed: super::PolicySeed = toml::from_str(
            r#"
[auth]
provider = "gitlab"
base_url = "https://gitlab.com/"
client_id = "client"
redirect_uri = "http://127.0.0.1:8765/callback"

[[projects]]
id = 1

[[projects.sets]]
name = "development"
minimum_access_level = 30

[[projects.sets.variables]]
name = "DATABASE_PASSWORD"
object_id = "gitlab/project-1/development/DATABASE_PASSWORD"
"#,
        )
        .expect("legacy policy");
        assert_eq!(
            seed.auth.as_ref().map(|auth| auth.provider),
            Some(ProviderKind::Gitlab)
        );
        let policy =
            Policy::new(seed.into_definition(), ProviderKind::Gitlab).expect("seeded policy");
        assert_eq!(policy.revision(), 0);
        assert!(policy.set(1, "development").is_some());
    }
}
