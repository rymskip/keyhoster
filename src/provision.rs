use anyhow::{Context, Result, ensure};
use futures_util::{StreamExt, TryStreamExt, stream};
use std::collections::BTreeMap;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    cosmian::Cosmian,
    local_environment::{Change, Values},
    policy::{Policy, Variable},
    policy_store::PolicyStore,
};

/// How many stored values are compared at once.
const CONCURRENCY: usize = 16;

/// Reject reader identities that would grant access to everyone.
pub fn validate_reader(reader: &str) -> Result<()> {
    ensure!(
        !reader.trim().is_empty() && reader != "*",
        "reader must be a named Cosmian identity"
    );
    Ok(())
}

/// Which of the source's variables an import takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// The set's variables, every one of which the source must hold.
    Listed,
    /// Everything the source holds; variables the set does not list are added to it.
    Adopt,
}

/// One value an import would store.
pub struct PlannedValue {
    pub name: String,
    /// `New` when the set does not list the variable yet.
    pub change: Change,
    pub include: bool,
    value: Zeroizing<String>,
}

impl PlannedValue {
    pub fn new(name: String, change: Change, value: Zeroizing<String>) -> Self {
        Self {
            name,
            change,
            include: true,
            value,
        }
    }

    /// Whether applying the plan writes this value.
    pub fn writes(&self) -> bool {
        self.include && self.change != Change::Unchanged
    }
}

/// What importing a source into one set would do, made against one policy revision.
pub struct ImportPlan {
    pub project_id: u64,
    pub set: String,
    pub revision: u64,
    pub source: String,
    pub entries: Vec<PlannedValue>,
    /// Variables of the set the source does not hold; their stored values stay.
    pub absent: Vec<String>,
}

impl ImportPlan {
    pub fn writes(&self) -> usize {
        self.entries.iter().filter(|entry| entry.writes()).count()
    }
}

/// Classify `values` against the set's stored ones, writing nothing.
pub async fn plan(
    policy: &Policy,
    cosmian: &Cosmian,
    project_id: u64,
    set_name: &str,
    source: String,
    mut values: Values,
    scope: Scope,
) -> Result<ImportPlan> {
    let (_, set) = policy
        .set(project_id, set_name)
        .context("project or environment set is not hosted")?;
    let listed: BTreeMap<&str, &str> = set
        .variables
        .iter()
        .map(|variable| (variable.name.as_str(), variable.object_id.as_str()))
        .collect();
    let absent: Vec<String> = listed
        .keys()
        .filter(|name| !values.contains_key(**name))
        .map(|name| (*name).to_owned())
        .collect();
    match scope {
        Scope::Listed => {
            ensure!(!listed.is_empty(), "environment set has no variables");
            ensure!(
                absent.is_empty(),
                "the source is missing {}",
                absent.join(", ")
            );
            values.retain(|name, _| listed.contains_key(name.as_str()));
        }
        Scope::Adopt => ensure!(!values.is_empty(), "the source holds no variables"),
    }
    let entries = stream::iter(values)
        .map(|(name, value)| {
            let object_id = listed.get(name.as_str()).copied();
            async move {
                let change = match object_id {
                    None => Change::New,
                    Some(object_id) => {
                        let stored = cosmian
                            .find(object_id)
                            .await
                            .with_context(|| format!("read the stored {name}"))?;
                        match Change::of(stored.as_ref().map(|value| value.as_str()), &value) {
                            // A listed variable without a stored value is still one to write.
                            Change::New | Change::Changed => Change::Changed,
                            Change::Unchanged => Change::Unchanged,
                        }
                    }
                };
                Ok::<_, anyhow::Error>(PlannedValue::new(name, change, value))
            }
        })
        .buffered(CONCURRENCY)
        .try_collect()
        .await?;
    Ok(ImportPlan {
        project_id,
        set: set_name.to_owned(),
        revision: policy.revision(),
        source,
        entries,
        absent: match scope {
            Scope::Listed => Vec::new(),
            Scope::Adopt => absent,
        },
    })
}

/// Store the plan's included values, adding its new variables to the set.
///
/// A new variable's object ID is reserved in the policy before its value is
/// stored, so an interrupted import leaves retired entries for cleanup rather
/// than orphans; rerunning the import finishes it.
pub async fn apply(
    store: &PolicyStore,
    reader: &str,
    plan: ImportPlan,
    mut on_imported: impl FnMut(&str),
) -> Result<Policy> {
    validate_reader(reader)?;
    let policy = store.load().await?;
    ensure!(
        policy.revision() == plan.revision,
        "the policy changed since this import was reviewed (revision {} then, {} now); review it again",
        plan.revision,
        policy.revision()
    );
    let (_, set) = policy
        .set(plan.project_id, &plan.set)
        .context("environment set disappeared since the review")?;
    let mut targets = Vec::new();
    let mut added = Vec::new();
    for entry in plan.entries.iter().filter(|entry| entry.writes()) {
        let object_id = match set
            .variables
            .iter()
            .find(|variable| variable.name == entry.name)
        {
            Some(variable) => variable.object_id.clone(),
            None => {
                let object_id = format!("keyhoster/{}", Uuid::new_v4());
                added.push(Variable {
                    name: entry.name.clone(),
                    object_id: object_id.clone(),
                });
                object_id
            }
        };
        targets.push((entry, object_id));
    }
    let mut current = policy;
    if !added.is_empty() {
        let mut reserved = current.definition().clone();
        reserved
            .retired_objects
            .extend(added.iter().map(|variable| variable.object_id.clone()));
        current = store
            .save(reserved, Some(current.revision()), reader)
            .await?;
    }
    for (entry, object_id) in targets {
        store
            .cosmian()
            .import(&object_id, &entry.value, reader)
            .await
            .with_context(|| {
                format!(
                    "import {} (rerunning the import finishes it; press c in Keys to clean up)",
                    entry.name
                )
            })?;
        tracing::info!(
            project_id = plan.project_id,
            set = plan.set,
            variable = %entry.name,
            "variable imported"
        );
        on_imported(&entry.name);
    }
    if added.is_empty() {
        return Ok(current);
    }
    let mut definition = current.definition().clone();
    definition.retired_objects.retain(|object_id| {
        !added
            .iter()
            .any(|variable| variable.object_id == *object_id)
    });
    definition
        .projects
        .iter_mut()
        .find(|project| project.id == plan.project_id)
        .and_then(|project| project.sets.iter_mut().find(|set| set.name == plan.set))
        .context("environment set disappeared while importing")?
        .variables
        .extend(added);
    Ok(store
        .save(definition, Some(current.revision()), reader)
        .await?)
}
