use anyhow::{Context, Result, ensure};
use futures_util::{StreamExt, TryStreamExt, stream};
use keyhoster_sdk::client::Client;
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

/// Reject a grantee that would grant access to everyone.
pub fn validate_identity(identity: &str) -> Result<()> {
    ensure!(
        !identity.trim().is_empty() && identity != "*",
        "a grantee must be a named Cosmian identity"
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

/// The values an import stores, once the policy lists every variable they belong to.
pub struct StagedValues {
    /// The policy after the import listed its new variables.
    pub policy: Policy,
    pub project_id: u64,
    pub set: String,
    values: BTreeMap<String, Zeroizing<String>>,
}

impl StagedValues {
    pub fn names(&self) -> Vec<&str> {
        self.values.keys().map(String::as_str).collect()
    }

    pub fn value(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(|value| value.as_str())
    }

    /// Store the values through the server, which owns them in Cosmian.
    pub async fn store(
        self,
        server: &Client,
        token: &str,
        mut on_imported: impl FnMut(&str),
    ) -> Result<Policy> {
        if self.values.is_empty() {
            return Ok(self.policy);
        }
        let stored = server
            .store(token, self.project_id, &self.set, self.values)
            .await
            .context("store the values through Keyhoster (rerunning the import finishes it)")?;
        for name in &stored.variables {
            tracing::info!(
                project_id = self.project_id,
                set = self.set,
                variable = %name,
                "variable imported"
            );
            on_imported(name);
        }
        Ok(self.policy)
    }
}

/// List the plan's new variables in the set and return the values to store.
///
/// The server stores values only for variables a set lists, so new ones are
/// listed first. An interrupted import leaves them listed without a value,
/// which the set's retrieval reports until rerunning the import stores it.
pub async fn stage(store: &PolicyStore, reader: &str, plan: ImportPlan) -> Result<StagedValues> {
    validate_identity(reader)?;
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
    let added: Vec<Variable> = plan
        .entries
        .iter()
        .filter(|entry| entry.writes())
        .filter(|entry| {
            !set.variables
                .iter()
                .any(|variable| variable.name == entry.name)
        })
        .map(|entry| Variable {
            name: entry.name.clone(),
            object_id: format!("keyhoster/{}", Uuid::new_v4()),
        })
        .collect();
    let policy = if added.is_empty() {
        policy
    } else {
        let mut definition = policy.definition().clone();
        definition
            .projects
            .iter_mut()
            .find(|project| project.id == plan.project_id)
            .and_then(|project| project.sets.iter_mut().find(|set| set.name == plan.set))
            .context("environment set disappeared since the review")?
            .variables
            .extend(added);
        store
            .save(definition, Some(policy.revision()), reader)
            .await?
    };
    Ok(StagedValues {
        policy,
        project_id: plan.project_id,
        set: plan.set,
        values: plan
            .entries
            .into_iter()
            .filter(PlannedValue::writes)
            .map(|entry| (entry.name, entry.value))
            .collect(),
    })
}
