use crate::{
    local_environment::{self, Change, LocalTarget},
    policy::{Policy, PolicyDefinition, PolicySeed, Variable},
    provision::{self, ImportPlan, Scope},
    tui::config::OperatorConfig,
};
use anyhow::{Context, Result, ensure};
use keyhoster_sdk::{auth::LoginPrompt, client::Client, types::Environment};
use reqwest::StatusCode;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};
use tokio::sync::{mpsc::UnboundedSender, oneshot};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Work the TUI hands to a background task, one at a time.
pub enum Job {
    LoadPolicy,
    Reveal {
        object_id: String,
    },
    /// Save an edited policy; objects it retires are destroyed afterwards.
    SaveDefinition {
        definition: PolicyDefinition,
        expected: Option<u64>,
        done: String,
    },
    AddVariable {
        definition: PolicyDefinition,
        expected: Option<u64>,
        project_id: u64,
        set: String,
        name: String,
        value: Zeroizing<String>,
    },
    SetValue {
        project_id: u64,
        set: String,
        name: String,
        value: Zeroizing<String>,
    },
    Cleanup,
    ImportSeed {
        path: PathBuf,
    },
    /// Read a source and classify its values against the set; writes nothing.
    PlanImport {
        project_id: u64,
        set: String,
        source: LocalTarget,
    },
    ApplyImport(ImportPlan),
    Pull(PullRequest),
    WritePull(PullPreview),
}

pub struct PullRequest {
    pub server: Url,
    pub project_id: u64,
    pub set: String,
    /// The variables to pull; the set's others are never sent.
    pub variables: BTreeSet<String>,
    pub destination: LocalTarget,
    pub template: Option<PathBuf>,
}

/// A retrieved environment awaiting the user's confirmation to write it.
pub struct PullPreview {
    pub environment: Environment,
    pub changes: Vec<(String, Change)>,
    pub destination: LocalTarget,
    pub template: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectStatus {
    Stored,
    Missing,
    Error(String),
}

pub struct Refresh {
    pub policy: Option<Policy>,
    pub statuses: BTreeMap<String, ObjectStatus>,
}

pub enum JobEvent {
    Progress(String),
    LoginPrompt(LoginPrompt),
    Refreshed(Refresh),
    Revealed {
        object_id: String,
        value: Option<Zeroizing<String>>,
    },
    PullReady(PullPreview),
    ImportReady(ImportPlan),
    Done(String),
    Failed(String),
}

impl Job {
    pub fn label(&self) -> &'static str {
        match self {
            Self::LoadPolicy => "Loading policy",
            Self::Reveal { .. } => "Fetching value",
            Self::SaveDefinition { .. } => "Saving policy",
            Self::AddVariable { .. } => "Adding variable",
            Self::SetValue { .. } => "Storing value",
            Self::Cleanup => "Destroying retired objects",
            Self::ImportSeed { .. } => "Importing policy",
            Self::PlanImport { .. } => "Reading the import source",
            Self::ApplyImport(_) => "Importing values",
            Self::Pull(_) => "Pulling environment",
            Self::WritePull(_) => "Writing environment",
        }
    }

    /// Whether the policy view is reloaded once the job ends, whatever its outcome.
    fn refreshes(&self) -> bool {
        match self {
            Self::LoadPolicy
            | Self::SaveDefinition { .. }
            | Self::AddVariable { .. }
            | Self::SetValue { .. }
            | Self::Cleanup
            | Self::ImportSeed { .. }
            | Self::ApplyImport(_) => true,
            Self::Reveal { .. } | Self::PlanImport { .. } | Self::Pull(_) | Self::WritePull(_) => {
                false
            }
        }
    }
}

#[derive(Clone)]
struct Reporter(UnboundedSender<JobEvent>);

impl Reporter {
    fn send(&self, event: JobEvent) {
        if self.0.send(event).is_err() {
            tracing::warn!("TUI stopped listening before a job reported its result");
        }
    }

    fn progress(&self, line: impl Into<String>) {
        self.send(JobEvent::Progress(line.into()));
    }
}

pub async fn run(
    job: Job,
    operator: Option<OperatorConfig>,
    events: UnboundedSender<JobEvent>,
    cancel: oneshot::Receiver<()>,
) {
    let reporter = Reporter(events);
    let refreshes = job.refreshes();
    match execute(job, operator.as_ref(), &reporter, cancel).await {
        Ok(Some(message)) => reporter.send(JobEvent::Done(message)),
        Ok(None) => {}
        Err(cause) => reporter.send(JobEvent::Failed(format!("{cause:#}"))),
    }
    if refreshes && let Some(operator) = &operator {
        match refresh(operator).await {
            Ok(refresh) => reporter.send(JobEvent::Refreshed(refresh)),
            Err(cause) => reporter.send(JobEvent::Failed(format!("{cause:#}"))),
        }
    }
}

fn require(operator: Option<&OperatorConfig>) -> Result<&OperatorConfig> {
    operator.context("operator access is not configured")
}

async fn execute(
    job: Job,
    operator: Option<&OperatorConfig>,
    reporter: &Reporter,
    cancel: oneshot::Receiver<()>,
) -> Result<Option<String>> {
    match job {
        Job::LoadPolicy => {
            require(operator)?;
            Ok(None)
        }
        Job::Reveal { object_id } => {
            let value = require(operator)?
                .store
                .cosmian()
                .find(&object_id)
                .await
                .context("fetch value")?;
            reporter.send(JobEvent::Revealed { object_id, value });
            Ok(None)
        }
        Job::SaveDefinition {
            definition,
            expected,
            done,
        } => {
            let operator = require(operator)?;
            let saved = operator
                .store
                .save(definition, expected, &operator.reader)
                .await?;
            cleanup(operator, saved, reporter).await?;
            Ok(Some(done))
        }
        Job::AddVariable {
            definition,
            expected,
            project_id,
            set,
            name,
            value,
        } => {
            let operator = require(operator)?;
            let saved =
                add_variable(operator, definition, expected, project_id, &set, &name).await?;
            cleanup(operator, saved, reporter).await?;
            store_values(
                operator,
                reporter,
                cancel,
                project_id,
                &set,
                [(name.clone(), value)],
            )
            .await
            .with_context(|| format!("{name} is listed; set its value to finish"))?;
            Ok(Some(format!("Stored {name}")))
        }
        Job::SetValue {
            project_id,
            set,
            name,
            value,
        } => {
            let operator = require(operator)?;
            store_values(
                operator,
                reporter,
                cancel,
                project_id,
                &set,
                [(name.clone(), value)],
            )
            .await?;
            Ok(Some(format!("Updated {name}")))
        }
        Job::Cleanup => {
            let operator = require(operator)?;
            let policy = operator.store.load().await?;
            cleanup(operator, policy, reporter).await?;
            Ok(Some("Retired objects destroyed".to_owned()))
        }
        Job::ImportSeed { path } => {
            let operator = require(operator)?;
            import_seed(operator, &path).await.map(Some)
        }
        Job::PlanImport {
            project_id,
            set,
            source,
        } => {
            let operator = require(operator)?;
            let policy = operator.store.load().await?;
            reporter.progress(format!("Reading {source}"));
            let values = source.open()?.read().await?;
            let plan = provision::plan(
                &policy,
                operator.store.cosmian(),
                project_id,
                &set,
                source.to_string(),
                values,
                Scope::Adopt,
            )
            .await?;
            reporter.send(JobEvent::ImportReady(plan));
            Ok(None)
        }
        Job::ApplyImport(plan) => {
            let operator = require(operator)?;
            let summary = format!(
                "Imported {} values into project {} set {} from {}",
                plan.writes(),
                plan.project_id,
                plan.set,
                plan.source
            );
            let staged = provision::stage(&operator.store, &operator.reader, plan).await?;
            let (client, token) = signed_in(operator, reporter, cancel).await?;
            staged
                .store(client, &token, |name| {
                    reporter.progress(format!("Imported {name}"));
                })
                .await
                .inspect_err(|cause| forget_if_refused(operator, cause))?;
            Ok(Some(summary))
        }
        Job::Pull(request) => {
            pull(request, reporter, cancel).await?;
            Ok(None)
        }
        Job::WritePull(preview) => {
            preview
                .destination
                .open()?
                .write(preview.template.as_deref(), preview.environment)
                .await
                .context("save project environment")?;
            Ok(Some(format!(
                "Environment saved to {}",
                preview.destination
            )))
        }
    }
}

/// List the variable in the policy. Its value is stored through the server
/// next, which stores values only for variables a set lists.
async fn add_variable(
    operator: &OperatorConfig,
    mut definition: PolicyDefinition,
    expected: Option<u64>,
    project_id: u64,
    set_name: &str,
    name: &str,
) -> Result<Policy> {
    definition
        .projects
        .iter_mut()
        .find(|project| project.id == project_id)
        .and_then(|project| project.sets.iter_mut().find(|set| set.name == set_name))
        .context("environment set disappeared while adding the variable")?
        .variables
        .push(Variable {
            name: name.to_owned(),
            object_id: format!("keyhoster/{}", Uuid::new_v4()),
        });
    Ok(operator
        .store
        .save(definition, expected, &operator.reader)
        .await?)
}

/// Store values through the server, signing in first when the session has no token.
async fn store_values(
    operator: &OperatorConfig,
    reporter: &Reporter,
    cancel: oneshot::Receiver<()>,
    project_id: u64,
    set: &str,
    values: impl IntoIterator<Item = (String, Zeroizing<String>)>,
) -> Result<()> {
    let (client, token) = signed_in(operator, reporter, cancel).await?;
    reporter.progress("Storing through Keyhoster");
    client
        .store(&token, project_id, set, values.into_iter().collect())
        .await
        .inspect_err(|cause| forget_if_refused(operator, cause))?;
    Ok(())
}

/// The server client and a token for it, signing in when the session has none.
async fn signed_in<'operator>(
    operator: &'operator OperatorConfig,
    reporter: &Reporter,
    cancel: oneshot::Receiver<()>,
) -> Result<(&'operator Client, Zeroizing<String>)> {
    let client = operator
        .session
        .client()
        .map_err(|reason| anyhow::anyhow!(reason))?;
    if let Some(token) = operator.session.token() {
        return Ok((client, token));
    }
    let token = authenticate(client, reporter, cancel).await?;
    operator.session.keep(token.clone());
    Ok((client, token))
}

/// Forget the session's token when the server refused it, so the next store signs in.
fn forget_if_refused(operator: &OperatorConfig, cause: &anyhow::Error) {
    let refused = cause
        .chain()
        .filter_map(|source| source.downcast_ref::<reqwest::Error>())
        .any(|source| source.status() == Some(StatusCode::UNAUTHORIZED));
    if refused {
        operator.session.forget();
    }
}

/// Sign in through the server's provider, reporting what the user must open.
async fn authenticate(
    client: &Client,
    reporter: &Reporter,
    cancel: oneshot::Receiver<()>,
) -> Result<Zeroizing<String>> {
    reporter.progress("Fetching login configuration");
    let login = client.login_config().await?;
    let prompts = reporter.clone();
    client
        .authenticate(
            &login,
            move |prompt| {
                if let Err(cause) = prompt.open_in_browser() {
                    tracing::warn!(cause = %format!("{cause:#}"), "open the login URL manually");
                }
                prompts.send(JobEvent::LoginPrompt(prompt));
            },
            async { cancel.await.context("login cancellation channel closed") },
        )
        .await
}

/// Destroy retired objects and drop the ones that are gone from the policy.
async fn cleanup(operator: &OperatorConfig, policy: Policy, reporter: &Reporter) -> Result<()> {
    if policy.retired_objects().is_empty() {
        return Ok(());
    }
    let mut destroyed = BTreeSet::new();
    let mut failures = Vec::new();
    for object_id in policy.retired_objects() {
        match operator.store.cosmian().destroy(object_id).await {
            Ok(()) => {
                reporter.progress(format!("Destroyed {object_id}"));
                destroyed.insert(object_id.clone());
            }
            Err(cause) => failures.push(format!("{object_id} ({cause:#})")),
        }
    }
    if !destroyed.is_empty() {
        let mut definition = policy.definition().clone();
        definition
            .retired_objects
            .retain(|object_id| !destroyed.contains(object_id));
        operator
            .store
            .save(definition, Some(policy.revision()), &operator.reader)
            .await?;
    }
    ensure!(
        failures.is_empty(),
        "could not destroy {}; press c to retry",
        failures.join(", ")
    );
    Ok(())
}

async fn import_seed(operator: &OperatorConfig, path: &std::path::Path) -> Result<String> {
    ensure!(
        operator.store.find().await?.is_none(),
        "a policy already exists in Cosmian; importing only seeds an empty store"
    );
    let source = std::fs::read_to_string(path)
        .with_context(|| format!("read policy file {}", path.display()))?;
    let seed: PolicySeed = toml::from_str(&source).context("parse policy TOML")?;
    if let Some(auth) = &seed.auth {
        ensure!(
            auth.provider == operator.store.provider(),
            "policy was written for {} but KEYHOSTER_PROVIDER is {}",
            auth.provider,
            operator.store.provider()
        );
    }
    let saved = operator
        .store
        .save(seed.into_definition(), None, &operator.reader)
        .await?;
    let count = saved.projects().len();
    Ok(format!(
        "Imported {count} project{} from {}",
        if count == 1 { "" } else { "s" },
        path.display()
    ))
}

pub async fn refresh(operator: &OperatorConfig) -> Result<Refresh> {
    let policy = operator.store.find().await?;
    let mut statuses = BTreeMap::new();
    let variables = policy
        .iter()
        .flat_map(|policy| policy.projects())
        .flat_map(|project| &project.sets)
        .flat_map(|set| &set.variables);
    for variable in variables {
        let status = match operator.store.cosmian().exists(&variable.object_id).await {
            Ok(true) => ObjectStatus::Stored,
            Ok(false) => ObjectStatus::Missing,
            Err(cause) => ObjectStatus::Error(format!("{cause:#}")),
        };
        statuses.insert(variable.object_id.clone(), status);
    }
    Ok(Refresh { policy, statuses })
}

async fn pull(
    request: PullRequest,
    reporter: &Reporter,
    cancel: oneshot::Receiver<()>,
) -> Result<()> {
    let client = Client::new(request.server).context("configure Keyhoster client")?;
    let token = authenticate(&client, reporter, cancel).await?;
    reporter.progress("Retrieving environment");
    let environment = client
        .retrieve(&token, request.project_id, &request.set, request.variables)
        .await?;
    reporter.progress(format!("Comparing with {}", request.destination));
    let current = request
        .destination
        .open()?
        .current()
        .await
        .context("read the destination's current values")?;
    let changes = local_environment::compare(&environment, &current);
    reporter.send(JobEvent::PullReady(PullPreview {
        environment,
        changes,
        destination: request.destination,
        template: request.template,
    }));
    Ok(())
}
