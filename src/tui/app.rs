use crate::{
    cosmian::Endpoint,
    local_environment::{Change, LocalTarget},
    policy::{AccessLevel, EnvironmentSet, Policy, PolicyDefinition, Project, Variable},
    provision::ImportPlan,
    tui::{
        config::TuiConfig,
        form::{Field, Form, FormInput, Key},
        jobs::{Job, JobEvent, ObjectStatus, PullPreview, PullRequest, Refresh},
    },
};
use crossterm::event::KeyEvent;
use keyhoster_sdk::{auth::LoginPrompt, config::ProviderKind, types::valid_variable_name};
use std::{
    collections::{BTreeMap, VecDeque},
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::task::JoinError;
use url::Url;
use zeroize::Zeroizing;

const LOG_LINES: usize = 200;
const STATUS_TTL: Duration = Duration::from_secs(8);
const ROLE_LABELS: &[&str] = &["Developer (30)", "Maintainer (40)", "Owner (50)"];

/// The import form's `.env` path field, then its Cosmian URL, certificate, key and CA.
const IMPORT_FILE: usize = 2;
const IMPORT_COSMIAN: [usize; 4] = [3, 4, 5, 6];
/// The pull form's variables, output, template, then its Cosmian URL,
/// certificate, key and CA.
const PULL_VARIABLES: usize = 3;
const PULL_OUTPUT: usize = 4;
const PULL_TEMPLATE: usize = 5;
const PULL_COSMIAN: [usize; 4] = [6, 7, 8, 9];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screen {
    Keys,
    Import,
    Pull,
    Help,
}

impl Screen {
    pub const ALL: [Self; 4] = [Self::Keys, Self::Import, Self::Pull, Self::Help];

    pub fn title(self) -> &'static str {
        match self {
            Self::Keys => "Keys",
            Self::Import => "Import",
            Self::Pull => "Pull",
            Self::Help => "Help",
        }
    }

    pub fn index(self) -> usize {
        match self {
            Self::Keys => 0,
            Self::Import => 1,
            Self::Pull => 2,
            Self::Help => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pane {
    Projects,
    Sets,
    Variables,
}

pub enum PolicyView {
    Unavailable(String),
    Loading,
    Missing,
    Loaded(Policy),
    Failed(String),
}

pub enum FormAction {
    NewProject,
    EditProject {
        project_id: u64,
    },
    NewSet {
        project_id: u64,
    },
    EditSet {
        project_id: u64,
        set: String,
    },
    NewVariable {
        project_id: u64,
        set: String,
    },
    RenameVariable {
        project_id: u64,
        set: String,
        name: String,
    },
    SetValue {
        project_id: u64,
        set: String,
        name: String,
    },
    ImportSeed,
}

pub enum ConfirmAction {
    DeleteProject {
        project_id: u64,
    },
    DeleteSet {
        project_id: u64,
        set: String,
    },
    DeleteVariable {
        project_id: u64,
        set: String,
        name: String,
    },
    ApplyImport,
    WritePull,
}

pub enum Popup {
    Form(Form, FormAction),
    Confirm {
        message: String,
        action: ConfirmAction,
    },
    Message {
        title: String,
        body: String,
    },
    Login {
        url: String,
        code: Option<Zeroizing<String>>,
    },
}

/// What the event loop must do after a key press.
pub enum Effect {
    Start(Job),
    Cancel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Info,
    Success,
    Error,
}

pub struct Status {
    pub text: String,
    pub tone: Tone,
    at: Instant,
}

/// A value fetched for display; dropped as soon as the selection moves.
pub struct Revealed {
    pub object_id: String,
    pub value: Zeroizing<String>,
}

pub struct App {
    pub screen: Screen,
    pub pane: Pane,
    pub policy: PolicyView,
    pub provider: Option<ProviderKind>,
    pub selected_project: Option<u64>,
    pub selected_set: Option<String>,
    pub selected_variable: Option<String>,
    pub statuses: BTreeMap<String, ObjectStatus>,
    pub revealed: Option<Revealed>,
    pub popup: Option<Popup>,
    pub import_form: Form,
    /// A read source awaiting review; while it is set the Import screen edits it, not the form.
    pub import_plan: Option<ImportPlan>,
    pub import_cursor: usize,
    pub import_progress: Vec<String>,
    pub pull_form: Form,
    pub pull_preview: Option<PullPreview>,
    pub pull_progress: Vec<String>,
    pub status: Option<Status>,
    pub busy: Option<&'static str>,
    pub log: VecDeque<String>,
    pub should_quit: bool,
}

impl App {
    pub fn new(config: &TuiConfig) -> Self {
        let (policy, provider) = match &config.operator {
            Ok(operator) => (PolicyView::Loading, Some(operator.store.provider())),
            Err(reason) => (PolicyView::Unavailable(reason.clone()), None),
        };
        Self {
            screen: if provider.is_some() {
                Screen::Keys
            } else {
                Screen::Pull
            },
            pane: Pane::Projects,
            policy,
            provider,
            selected_project: None,
            selected_set: None,
            selected_variable: None,
            statuses: BTreeMap::new(),
            revealed: None,
            popup: None,
            import_form: Form::new(
                "Import values from a .env file or a Cosmian instance",
                [
                    Field::text("Project ID", ""),
                    Field::text("Set", "development"),
                    Field::text("Source .env", ".env"),
                ]
                .into_iter()
                .chain(cosmian_fields(config.local_cosmian.as_ref()))
                .collect(),
            ),
            import_plan: None,
            import_cursor: 0,
            import_progress: Vec::new(),
            pull_form: Form::new(
                "Pull an environment",
                vec![
                    Field::text(
                        "Keyhoster URL",
                        config
                            .server
                            .as_ref()
                            .map_or_else(String::new, Url::to_string),
                    ),
                    Field::text("Project ID", ""),
                    Field::text("Set", "development"),
                    Field::text("Variables (NAME,NAME or names.csv)", ""),
                    Field::text("Output .env", ".env"),
                    Field::text("Template (optional)", ""),
                ]
                .into_iter()
                .chain(cosmian_fields(config.local_cosmian.as_ref()))
                .collect(),
            ),
            pull_preview: None,
            pull_progress: Vec::new(),
            status: None,
            busy: None,
            log: VecDeque::new(),
            should_quit: false,
        }
    }

    /// The job to run at startup, if operator access is configured.
    pub fn initial_job(&self) -> Option<Job> {
        self.provider.map(|_| Job::LoadPolicy)
    }

    pub fn set_status(&mut self, text: impl Into<String>, tone: Tone) {
        self.status = Some(Status {
            text: text.into(),
            tone,
            at: Instant::now(),
        });
    }

    pub fn tick(&mut self) {
        if self
            .status
            .as_ref()
            .is_some_and(|status| status.at.elapsed() > STATUS_TTL)
        {
            self.status = None;
        }
    }

    pub fn push_log(&mut self, line: String) {
        if self.log.len() >= LOG_LINES {
            self.log.pop_front();
        }
        self.log.push_back(line);
    }

    pub fn job_started(&mut self, label: &'static str) {
        self.busy = Some(label);
    }

    pub fn job_rejected(&mut self) {
        let running = self.busy.unwrap_or("Another task");
        self.set_status(format!("{running} is still running"), Tone::Error);
    }

    pub fn job_finished(&mut self, result: Result<(), JoinError>) {
        self.busy = None;
        if let Err(cause) = result {
            self.show_error(
                "Task crashed",
                format!("The background task failed: {cause}"),
            );
        }
    }

    fn show_error(&mut self, title: &str, body: String) {
        self.set_status(body.clone(), Tone::Error);
        self.popup = Some(Popup::Message {
            title: title.to_owned(),
            body,
        });
    }

    fn close_login(&mut self) {
        if matches!(self.popup, Some(Popup::Login { .. })) {
            self.popup = None;
        }
    }

    pub fn apply(&mut self, event: JobEvent) {
        match event {
            JobEvent::Progress(line) => {
                match self.screen {
                    Screen::Import => self.import_progress.push(line.clone()),
                    Screen::Pull => self.pull_progress.push(line.clone()),
                    Screen::Keys | Screen::Help => {}
                }
                self.set_status(line, Tone::Info);
            }
            JobEvent::LoginPrompt(prompt) => {
                let code = match prompt {
                    LoginPrompt::Browser { .. } => None,
                    LoginPrompt::DeviceCode { ref user_code, .. } => Some(user_code.clone()),
                };
                self.popup = Some(Popup::Login {
                    url: prompt.url().to_string(),
                    code,
                });
            }
            JobEvent::Refreshed(refresh) => self.refreshed(refresh),
            JobEvent::Revealed { object_id, value } => {
                if self.selected_object_id().as_deref() != Some(object_id.as_str()) {
                    return;
                }
                match value {
                    Some(value) => self.revealed = Some(Revealed { object_id, value }),
                    None => self.set_status("No value is stored in Cosmian", Tone::Error),
                }
            }
            JobEvent::PullReady(preview) => {
                self.close_login();
                let count = |wanted: Change| {
                    preview
                        .changes
                        .iter()
                        .filter(|(_, change)| *change == wanted)
                        .count()
                };
                let message = format!(
                    "Write {} variables to {} ({} new, {} changed, {} unchanged)?",
                    preview.changes.len(),
                    preview.destination,
                    count(Change::New),
                    count(Change::Changed),
                    count(Change::Unchanged)
                );
                self.pull_preview = Some(preview);
                self.popup = Some(Popup::Confirm {
                    message,
                    action: ConfirmAction::WritePull,
                });
            }
            JobEvent::ImportReady(plan) => {
                let message = format!(
                    "Read {} variables from {}: review them below",
                    plan.entries.len(),
                    plan.source
                );
                self.import_progress.push(message.clone());
                self.set_status(message, Tone::Info);
                self.import_plan = Some(plan);
                self.import_cursor = 0;
            }
            JobEvent::Done(message) => {
                self.close_login();
                match self.screen {
                    Screen::Import => self.import_progress.push(message.clone()),
                    Screen::Pull => self.pull_progress.push(message.clone()),
                    Screen::Keys | Screen::Help => {}
                }
                self.set_status(message, Tone::Success);
            }
            JobEvent::Failed(message) => {
                self.close_login();
                self.show_error("Error", message);
            }
        }
    }

    fn refreshed(&mut self, refresh: Refresh) {
        self.statuses = refresh.statuses;
        self.policy = match refresh.policy {
            Some(policy) => PolicyView::Loaded(policy),
            None => PolicyView::Missing,
        };
        self.repair_selection();
        if let Some(revealed) = &self.revealed
            && self.selected_object_id().as_deref() != Some(revealed.object_id.as_str())
        {
            self.revealed = None;
        }
    }

    pub fn loaded(&self) -> Option<&Policy> {
        match &self.policy {
            PolicyView::Loaded(policy) => Some(policy),
            PolicyView::Unavailable(_)
            | PolicyView::Loading
            | PolicyView::Missing
            | PolicyView::Failed(_) => None,
        }
    }

    pub fn projects(&self) -> &[Project] {
        self.loaded().map_or(&[], Policy::projects)
    }

    pub fn selected_project(&self) -> Option<&Project> {
        let id = self.selected_project?;
        self.projects().iter().find(|project| project.id == id)
    }

    pub fn selected_set(&self) -> Option<&EnvironmentSet> {
        let name = self.selected_set.as_deref()?;
        self.selected_project()?
            .sets
            .iter()
            .find(|set| set.name == name)
    }

    pub fn selected_variable(&self) -> Option<&Variable> {
        let name = self.selected_variable.as_deref()?;
        self.selected_set()?
            .variables
            .iter()
            .find(|variable| variable.name == name)
    }

    fn selected_object_id(&self) -> Option<String> {
        self.selected_variable()
            .map(|variable| variable.object_id.clone())
    }

    /// Keep selections pointing at entries that still exist, falling back to the first.
    fn repair_selection(&mut self) {
        if self.selected_project().is_none() {
            self.selected_project = self.projects().first().map(|project| project.id);
        }
        if self.selected_set().is_none() {
            self.selected_set = self
                .selected_project()
                .and_then(|project| project.sets.first())
                .map(|set| set.name.clone());
        }
        if self.selected_variable().is_none() {
            self.selected_variable = self
                .selected_set()
                .and_then(|set| set.variables.first())
                .map(|variable| variable.name.clone());
        }
    }

    pub fn handle_key(&mut self, event: KeyEvent) -> Option<Effect> {
        let key = Key::from_event(event)?;
        self.handle(key)
    }

    pub fn handle_paste(&mut self, text: &str) {
        match (&mut self.popup, self.screen) {
            (Some(Popup::Form(form, _)), _) => form.paste(text),
            (None, Screen::Import) if self.import_plan.is_none() => self.import_form.paste(text),
            (None, Screen::Pull) => self.pull_form.paste(text),
            (Some(_) | None, _) => {}
        }
    }

    pub fn handle(&mut self, key: Key) -> Option<Effect> {
        if key == Key::Ctrl('c') || key == Key::Ctrl('q') {
            self.should_quit = true;
            return None;
        }
        if let Some(popup) = self.popup.take() {
            return self.handle_popup(popup, key);
        }
        if key == Key::Tab {
            self.switch_screen(true);
            return None;
        }
        if key == Key::BackTab {
            self.switch_screen(false);
            return None;
        }
        match self.screen {
            Screen::Keys => self.keys_screen(key),
            Screen::Import => self.import_screen(key),
            Screen::Pull => self.pull_screen(key),
            Screen::Help => {
                if key == Key::Char('q') {
                    self.should_quit = true;
                }
                None
            }
        }
    }

    fn switch_screen(&mut self, forward: bool) {
        let count = Screen::ALL.len();
        let index = self.screen.index();
        let next = if forward {
            index.saturating_add(1).checked_rem(count).unwrap_or(0)
        } else if index == 0 {
            count.saturating_sub(1)
        } else {
            index.saturating_sub(1)
        };
        if let Some(screen) = Screen::ALL.get(next) {
            self.screen = *screen;
        }
        self.revealed = None;
    }

    fn handle_popup(&mut self, popup: Popup, key: Key) -> Option<Effect> {
        match popup {
            Popup::Form(mut form, action) => match form.handle(key) {
                FormInput::Editing => {
                    self.popup = Some(Popup::Form(form, action));
                    None
                }
                FormInput::Cancelled => None,
                FormInput::Submitted => match self.submit(&mut form, &action) {
                    Ok(effect) => effect,
                    Err(message) => {
                        self.set_status(message, Tone::Error);
                        self.popup = Some(Popup::Form(form, action));
                        None
                    }
                },
            },
            Popup::Confirm { message, action } => match key {
                Key::Char('y' | 'Y') => self.confirm(action),
                Key::Char('n' | 'N') | Key::Esc => {
                    // A declined import goes back to its review; a declined pull is dropped.
                    if matches!(action, ConfirmAction::WritePull) {
                        self.pull_preview = None;
                    }
                    self.set_status("Cancelled", Tone::Info);
                    None
                }
                Key::Char(_)
                | Key::Ctrl(_)
                | Key::Enter
                | Key::Backspace
                | Key::Up
                | Key::Down
                | Key::Left
                | Key::Right
                | Key::Tab
                | Key::BackTab
                | Key::Help => {
                    self.popup = Some(Popup::Confirm { message, action });
                    None
                }
            },
            Popup::Message { .. } => None,
            Popup::Login { url, code } => {
                self.popup = Some(Popup::Login { url, code });
                if key == Key::Esc {
                    self.set_status("Cancelling login", Tone::Info);
                    Some(Effect::Cancel)
                } else {
                    None
                }
            }
        }
    }

    fn keys_screen(&mut self, key: Key) -> Option<Effect> {
        match key {
            Key::Char('q') => {
                self.should_quit = true;
                None
            }
            Key::Char('?') | Key::Help => {
                self.screen = Screen::Help;
                None
            }
            Key::Up | Key::Char('k') => {
                self.move_selection(false);
                None
            }
            Key::Down | Key::Char('j') => {
                self.move_selection(true);
                None
            }
            Key::Left | Key::Char('h') => {
                self.move_pane(false);
                None
            }
            Key::Right | Key::Char('l') | Key::Enter => {
                self.move_pane(true);
                None
            }
            Key::Char('r') => self.operator_job(Job::LoadPolicy),
            Key::Char('a' | 'n') => self.add(),
            Key::Char('e') => self.edit(),
            Key::Char('s') => self.set_value(),
            Key::Char('v') => self.toggle_reveal(),
            Key::Char('d') => self.delete(),
            Key::Char('c') => self.cleanup(),
            Key::Char('i') => self.import_seed(),
            Key::Char(_) | Key::Ctrl(_) | Key::Esc | Key::Backspace | Key::Tab | Key::BackTab => {
                None
            }
        }
    }

    fn operator_job(&mut self, job: Job) -> Option<Effect> {
        if let PolicyView::Unavailable(reason) = &self.policy {
            let reason = reason.clone();
            self.set_status(reason, Tone::Error);
            return None;
        }
        Some(Effect::Start(job))
    }

    fn move_pane(&mut self, forward: bool) {
        self.pane = match (self.pane, forward) {
            (Pane::Projects, true) | (Pane::Variables, false) => Pane::Sets,
            (Pane::Sets, true) | (Pane::Variables, true) => Pane::Variables,
            (Pane::Sets, false) | (Pane::Projects, false) => Pane::Projects,
        };
        self.revealed = None;
    }

    fn move_selection(&mut self, forward: bool) {
        self.revealed = None;
        match self.pane {
            Pane::Projects => {
                let ids: Vec<u64> = self.projects().iter().map(|project| project.id).collect();
                self.selected_project = step(&ids, self.selected_project.as_ref(), forward);
                self.selected_set = None;
                self.selected_variable = None;
            }
            Pane::Sets => {
                let names: Vec<String> = self
                    .selected_project()
                    .map(|project| project.sets.iter().map(|set| set.name.clone()).collect())
                    .unwrap_or_default();
                self.selected_set = step(&names, self.selected_set.as_ref(), forward);
                self.selected_variable = None;
            }
            Pane::Variables => {
                let names: Vec<String> = self
                    .selected_set()
                    .map(|set| {
                        set.variables
                            .iter()
                            .map(|variable| variable.name.clone())
                            .collect()
                    })
                    .unwrap_or_default();
                self.selected_variable = step(&names, self.selected_variable.as_ref(), forward);
            }
        }
        self.repair_selection();
    }

    /// The definition to edit and the revision it is based on.
    fn base(&self) -> Result<(PolicyDefinition, Option<u64>), String> {
        match &self.policy {
            PolicyView::Loaded(policy) => {
                Ok((policy.definition().clone(), Some(policy.revision())))
            }
            PolicyView::Missing => Ok((PolicyDefinition::default(), None)),
            PolicyView::Loading => Err("The policy is still loading".to_owned()),
            PolicyView::Unavailable(reason) => Err(reason.clone()),
            PolicyView::Failed(message) => Err(format!(
                "The policy failed to load ({message}); press r to retry"
            )),
        }
    }

    fn validated(&self, definition: PolicyDefinition) -> Result<PolicyDefinition, String> {
        let provider = self
            .provider
            .ok_or_else(|| "Operator access is not configured".to_owned())?;
        Policy::new(definition, provider)
            .map(|policy| policy.definition().clone())
            .map_err(|cause| format!("{cause:#}"))
    }

    fn report<T>(&mut self, result: Result<T, String>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(message) => {
                self.set_status(message, Tone::Error);
                None
            }
        }
    }

    fn open_form(&mut self, form: Form, action: FormAction) -> Option<Effect> {
        self.popup = Some(Popup::Form(form, action));
        None
    }

    fn add(&mut self) -> Option<Effect> {
        self.report(self.base())?;
        match self.pane {
            Pane::Projects => self.open_form(
                Form::new(
                    "New project",
                    vec![
                        Field::text("Project ID", ""),
                        Field::text("Repository path (owner/repository)", ""),
                    ],
                ),
                FormAction::NewProject,
            ),
            Pane::Sets => {
                let project_id = self.report(
                    self.selected_project()
                        .map(|project| project.id)
                        .ok_or_else(|| "Select a project first".to_owned()),
                )?;
                self.open_form(
                    Form::new(
                        format!("New set in project {project_id}"),
                        vec![
                            Field::text("Name", "development"),
                            Field::choice("Minimum role", ROLE_LABELS, 0),
                            Field::choice(
                                "Write role",
                                ROLE_LABELS,
                                role_index(AccessLevel::Owner),
                            ),
                        ],
                    ),
                    FormAction::NewSet { project_id },
                )
            }
            Pane::Variables => {
                let (project_id, set) = self.report(
                    self.selected_project
                        .zip(self.selected_set().map(|set| set.name.clone()))
                        .ok_or_else(|| "Select a set first".to_owned()),
                )?;
                self.open_form(
                    Form::new(
                        format!("New variable in {set}"),
                        vec![Field::text("Name", ""), Field::secret("Value")],
                    ),
                    FormAction::NewVariable { project_id, set },
                )
            }
        }
    }

    fn edit(&mut self) -> Option<Effect> {
        self.report(self.base())?;
        match self.pane {
            Pane::Projects => {
                let (project_id, path) = self.report(
                    self.selected_project()
                        .map(|project| (project.id, project.path.clone().unwrap_or_default()))
                        .ok_or_else(|| "No project selected".to_owned()),
                )?;
                self.open_form(
                    Form::new(
                        format!("Edit project {project_id}"),
                        vec![
                            Field::text("Project ID", project_id.to_string()),
                            Field::text("Repository path (owner/repository)", path),
                        ],
                    ),
                    FormAction::EditProject { project_id },
                )
            }
            Pane::Sets => {
                let (project_id, set, role, write_role) = self.report(
                    self.selected_project
                        .zip(self.selected_set().map(|set| {
                            (
                                set.name.clone(),
                                set.minimum_access_level,
                                set.minimum_write_access_level,
                            )
                        }))
                        .map(|(project_id, (set, role, write_role))| {
                            (project_id, set, role, write_role)
                        })
                        .ok_or_else(|| "No set selected".to_owned()),
                )?;
                self.open_form(
                    Form::new(
                        format!("Edit set {set}"),
                        vec![
                            Field::text("Name", set.clone()),
                            Field::choice("Minimum role", ROLE_LABELS, role_index(role)),
                            Field::choice("Write role", ROLE_LABELS, role_index(write_role)),
                        ],
                    ),
                    FormAction::EditSet { project_id, set },
                )
            }
            Pane::Variables => {
                let (project_id, set, name) = self.report(self.selected_triple())?;
                self.open_form(
                    Form::new(
                        format!("Rename {name}"),
                        vec![Field::text("Name", name.clone())],
                    ),
                    FormAction::RenameVariable {
                        project_id,
                        set,
                        name,
                    },
                )
            }
        }
    }

    fn selected_triple(&self) -> Result<(u64, String, String), String> {
        let project_id = self.selected_project.ok_or("No project selected")?;
        let set = self.selected_set().ok_or("No set selected")?.name.clone();
        let name = self
            .selected_variable()
            .ok_or("No variable selected")?
            .name
            .clone();
        Ok((project_id, set, name))
    }

    fn set_value(&mut self) -> Option<Effect> {
        let selection = if self.pane == Pane::Variables {
            self.selected_triple()
        } else {
            Err("Select a variable to set its value".to_owned())
        };
        let (project_id, set, name) = self.report(selection)?;
        self.open_form(
            Form::new(format!("Set value of {name}"), vec![Field::secret("Value")]),
            FormAction::SetValue {
                project_id,
                set,
                name,
            },
        )
    }

    fn toggle_reveal(&mut self) -> Option<Effect> {
        if self.revealed.take().is_some() {
            return None;
        }
        let object_id = self.report(
            self.selected_variable()
                .filter(|_| self.pane == Pane::Variables)
                .map(|variable| variable.object_id.clone())
                .ok_or_else(|| "Select a variable to reveal".to_owned()),
        )?;
        self.operator_job(Job::Reveal { object_id })
    }

    fn delete(&mut self) -> Option<Effect> {
        self.report(self.base())?;
        let (message, action) = match self.pane {
            Pane::Projects => {
                let (project_id, values) = self.report(
                    self.selected_project()
                        .map(|project| {
                            (
                                project.id,
                                project
                                    .sets
                                    .iter()
                                    .map(|set| set.variables.len())
                                    .sum::<usize>(),
                            )
                        })
                        .ok_or_else(|| "No project selected".to_owned()),
                )?;
                (
                    format!(
                        "Delete project {project_id} and destroy its {values} stored values? Pulls of its sets stop working."
                    ),
                    ConfirmAction::DeleteProject { project_id },
                )
            }
            Pane::Sets => {
                let (project_id, set, values) = self.report(
                    self.selected_project
                        .zip(
                            self.selected_set()
                                .map(|set| (set.name.clone(), set.variables.len())),
                        )
                        .map(|(project_id, (set, values))| (project_id, set, values))
                        .ok_or_else(|| "No set selected".to_owned()),
                )?;
                (
                    format!(
                        "Delete set {set} and destroy its {values} stored values? Pulls of it stop working."
                    ),
                    ConfirmAction::DeleteSet { project_id, set },
                )
            }
            Pane::Variables => {
                let (project_id, set, name) = self.report(self.selected_triple())?;
                (
                    format!(
                        "Delete {name} from {set} and destroy its stored value? Pulls stop receiving it."
                    ),
                    ConfirmAction::DeleteVariable {
                        project_id,
                        set,
                        name,
                    },
                )
            }
        };
        self.popup = Some(Popup::Confirm { message, action });
        None
    }

    fn cleanup(&mut self) -> Option<Effect> {
        let pending = self
            .loaded()
            .map_or(0, |policy| policy.retired_objects().len());
        if pending == 0 {
            self.set_status("No retired objects await cleanup", Tone::Info);
            return None;
        }
        self.operator_job(Job::Cleanup)
    }

    fn import_seed(&mut self) -> Option<Effect> {
        if !matches!(self.policy, PolicyView::Missing) {
            self.set_status("A policy TOML can only seed an empty store", Tone::Error);
            return None;
        }
        self.open_form(
            Form::new(
                "Import policy TOML",
                vec![Field::text("Policy file", "policy.toml")],
            ),
            FormAction::ImportSeed,
        )
    }

    fn submit(&mut self, form: &mut Form, action: &FormAction) -> Result<Option<Effect>, String> {
        let (mut definition, expected) = self.base()?;
        match action {
            FormAction::NewProject => {
                let id = parse_project_id(form.trimmed(0))?;
                definition.projects.push(Project {
                    id,
                    path: optional(form.trimmed(1)),
                    sets: Vec::new(),
                });
                self.selected_project = Some(id);
                self.save(definition, expected, format!("Added project {id}"))
            }
            FormAction::EditProject { project_id } => {
                let id = parse_project_id(form.trimmed(0))?;
                let project = find_project(&mut definition, *project_id)?;
                project.id = id;
                project.path = optional(form.trimmed(1));
                self.selected_project = Some(id);
                self.save(definition, expected, format!("Updated project {id}"))
            }
            FormAction::NewSet { project_id } => {
                let name = form.trimmed(0).to_owned();
                find_project(&mut definition, *project_id)?
                    .sets
                    .push(EnvironmentSet {
                        name: name.clone(),
                        minimum_access_level: role(form.choice(1)),
                        minimum_write_access_level: role(form.choice(2)),
                        variables: Vec::new(),
                    });
                self.selected_set = Some(name.clone());
                self.save(definition, expected, format!("Added set {name}"))
            }
            FormAction::EditSet { project_id, set } => {
                let name = form.trimmed(0).to_owned();
                let entry = find_set(&mut definition, *project_id, set)?;
                entry.name = name.clone();
                entry.minimum_access_level = role(form.choice(1));
                entry.minimum_write_access_level = role(form.choice(2));
                self.selected_set = Some(name.clone());
                self.save(definition, expected, format!("Updated set {name}"))
            }
            FormAction::NewVariable { project_id, set } => {
                let name = form.trimmed(0).to_owned();
                if !valid_variable_name(&name) {
                    return Err(
                        "Variable names use letters, digits and _, not starting with a digit"
                            .to_owned(),
                    );
                }
                if find_set(&mut definition, *project_id, set)?
                    .variables
                    .iter()
                    .any(|variable| variable.name == name)
                {
                    return Err(format!("{set} already has {name}"));
                }
                if form.value(1).is_empty() {
                    return Err("Enter a value".to_owned());
                }
                if form.value(1).contains('\0') {
                    return Err("Values cannot contain NUL".to_owned());
                }
                self.validated(definition.clone())?;
                self.selected_variable = Some(name.clone());
                self.pane = Pane::Variables;
                Ok(self.operator_job(Job::AddVariable {
                    definition,
                    expected,
                    project_id: *project_id,
                    set: set.clone(),
                    name,
                    value: form.take(1),
                }))
            }
            FormAction::RenameVariable {
                project_id,
                set,
                name,
            } => {
                let renamed = form.trimmed(0).to_owned();
                find_set(&mut definition, *project_id, set)?
                    .variables
                    .iter_mut()
                    .find(|variable| variable.name == *name)
                    .ok_or_else(|| format!("{name} no longer exists"))?
                    .name = renamed.clone();
                self.selected_variable = Some(renamed.clone());
                self.save(definition, expected, format!("Renamed {name} to {renamed}"))
            }
            FormAction::SetValue {
                project_id,
                set,
                name,
            } => {
                if form.value(0).is_empty() {
                    return Err("Enter a value".to_owned());
                }
                if form.value(0).contains('\0') {
                    return Err("Values cannot contain NUL".to_owned());
                }
                self.revealed = None;
                Ok(self.operator_job(Job::SetValue {
                    project_id: *project_id,
                    set: set.clone(),
                    name: name.clone(),
                    value: form.take(0),
                }))
            }
            FormAction::ImportSeed => {
                let path = form.trimmed(0);
                if path.is_empty() {
                    return Err("Enter the policy file path".to_owned());
                }
                Ok(self.operator_job(Job::ImportSeed {
                    path: PathBuf::from(path),
                }))
            }
        }
    }

    fn save(
        &mut self,
        definition: PolicyDefinition,
        expected: Option<u64>,
        done: String,
    ) -> Result<Option<Effect>, String> {
        let definition = self.validated(definition)?;
        Ok(self.operator_job(Job::SaveDefinition {
            definition,
            expected,
            done,
        }))
    }

    fn confirm(&mut self, action: ConfirmAction) -> Option<Effect> {
        let removal = match action {
            ConfirmAction::DeleteProject { project_id } => {
                self.base().and_then(|(mut definition, expected)| {
                    let index = definition
                        .projects
                        .iter()
                        .position(|project| project.id == project_id)
                        .ok_or_else(|| format!("Project {project_id} no longer exists"))?;
                    let project = definition.projects.remove(index);
                    retire(
                        &mut definition,
                        project.sets.iter().flat_map(|set| &set.variables),
                    );
                    Ok((
                        definition,
                        expected,
                        format!("Deleted project {project_id}"),
                    ))
                })
            }
            ConfirmAction::DeleteSet { project_id, set } => {
                self.base().and_then(|(mut definition, expected)| {
                    let project = find_project(&mut definition, project_id)?;
                    let index = project
                        .sets
                        .iter()
                        .position(|entry| entry.name == set)
                        .ok_or_else(|| format!("Set {set} no longer exists"))?;
                    let removed = project.sets.remove(index);
                    retire(&mut definition, &removed.variables);
                    Ok((definition, expected, format!("Deleted set {set}")))
                })
            }
            ConfirmAction::DeleteVariable {
                project_id,
                set,
                name,
            } => self.base().and_then(|(mut definition, expected)| {
                let entry = find_set(&mut definition, project_id, &set)?;
                let index = entry
                    .variables
                    .iter()
                    .position(|variable| variable.name == name)
                    .ok_or_else(|| format!("{name} no longer exists"))?;
                let removed = entry.variables.remove(index);
                retire(&mut definition, [&removed]);
                Ok((definition, expected, format!("Deleted {name}")))
            }),
            ConfirmAction::ApplyImport => {
                return match self.import_plan.take() {
                    Some(plan) => {
                        self.import_progress.clear();
                        self.operator_job(Job::ApplyImport(plan))
                    }
                    None => {
                        self.set_status("Nothing to import", Tone::Error);
                        None
                    }
                };
            }
            ConfirmAction::WritePull => {
                return match self.pull_preview.take() {
                    Some(preview) => Some(Effect::Start(Job::WritePull(preview))),
                    None => {
                        self.set_status("Nothing to write", Tone::Error);
                        None
                    }
                };
            }
        };
        let (definition, expected, done) = self.report(removal)?;
        self.revealed = None;
        match self.save(definition, expected, done) {
            Ok(effect) => effect,
            Err(message) => {
                self.set_status(message, Tone::Error);
                None
            }
        }
    }

    fn import_screen(&mut self, key: Key) -> Option<Effect> {
        if self.import_plan.is_some() {
            return self.review_import(key);
        }
        match self.import_form.handle(key) {
            FormInput::Editing | FormInput::Cancelled => None,
            FormInput::Submitted => {
                let request = self.import_request();
                let (project_id, set, source) = self.report(request)?;
                self.import_progress.clear();
                self.operator_job(Job::PlanImport {
                    project_id,
                    set,
                    source,
                })
            }
        }
    }

    fn import_request(&self) -> Result<(u64, String, LocalTarget), String> {
        let policy = self.loaded().ok_or_else(|| match &self.policy {
            PolicyView::Unavailable(reason) => reason.clone(),
            PolicyView::Loading
            | PolicyView::Missing
            | PolicyView::Failed(_)
            | PolicyView::Loaded(_) => "Load or create a policy before importing values".to_owned(),
        })?;
        let project_id = parse_project_id(self.import_form.trimmed(0))?;
        let set_name = self.import_form.trimmed(1);
        policy
            .set(project_id, set_name)
            .ok_or_else(|| format!("Project {project_id} has no set {set_name}"))?;
        let source = local_target(&self.import_form, IMPORT_FILE, IMPORT_COSMIAN)?;
        Ok((project_id, set_name.to_owned(), source))
    }

    /// Keys while a read source is under review: choose what to import, then confirm.
    fn review_import(&mut self, key: Key) -> Option<Effect> {
        let plan = self.import_plan.as_mut()?;
        let count = plan.entries.len();
        match key {
            Key::Up | Key::Char('k') => self.import_cursor = self.import_cursor.saturating_sub(1),
            Key::Down | Key::Char('j') => {
                self.import_cursor = self
                    .import_cursor
                    .saturating_add(1)
                    .min(count.saturating_sub(1));
            }
            Key::Char(' ') => {
                if let Some(entry) = plan.entries.get_mut(self.import_cursor) {
                    entry.include = !entry.include;
                }
            }
            Key::Char('a') => {
                let include = !plan.entries.iter().all(|entry| entry.include);
                for entry in &mut plan.entries {
                    entry.include = include;
                }
            }
            Key::Esc => {
                self.import_plan = None;
                self.set_status("Import discarded", Tone::Info);
            }
            Key::Enter => {
                let writes = plan.writes();
                if writes == 0 {
                    self.set_status("Nothing selected differs from what is stored", Tone::Error);
                    return None;
                }
                let added = plan
                    .entries
                    .iter()
                    .filter(|entry| entry.writes() && entry.change == Change::New)
                    .count();
                let message = format!(
                    "Import {writes} values from {} into project {} set {}? {added} are added to the set; existing values are replaced.",
                    plan.source, plan.project_id, plan.set
                );
                self.popup = Some(Popup::Confirm {
                    message,
                    action: ConfirmAction::ApplyImport,
                });
            }
            Key::Char(_)
            | Key::Ctrl(_)
            | Key::Backspace
            | Key::Left
            | Key::Right
            | Key::Tab
            | Key::BackTab
            | Key::Help => {}
        }
        None
    }

    fn pull_screen(&mut self, key: Key) -> Option<Effect> {
        match self.pull_form.handle(key) {
            FormInput::Editing | FormInput::Cancelled => None,
            FormInput::Submitted => {
                let request = self.pull_request();
                let request = self.report(request)?;
                self.pull_preview = None;
                self.pull_progress.clear();
                Some(Effect::Start(Job::Pull(request)))
            }
        }
    }

    fn pull_request(&self) -> Result<PullRequest, String> {
        let server = Url::parse(self.pull_form.trimmed(0))
            .map_err(|cause| format!("Keyhoster URL is invalid: {cause}"))?;
        let project_id = parse_project_id(self.pull_form.trimmed(1))?;
        let set = self.pull_form.trimmed(2);
        if set.is_empty() {
            return Err("Enter a set name".to_owned());
        }
        let variables = crate::variable_list::parse(self.pull_form.trimmed(PULL_VARIABLES))
            .map_err(|cause| format!("{cause:#}"))?;
        let destination = local_target(&self.pull_form, PULL_OUTPUT, PULL_COSMIAN)?;
        let template = optional(self.pull_form.trimmed(PULL_TEMPLATE)).map(PathBuf::from);
        if template.is_some() && matches!(destination, LocalTarget::Cosmian(_)) {
            return Err(
                "A template only fills a .env file; clear it or the Cosmian URL".to_owned(),
            );
        }
        Ok(PullRequest {
            server,
            project_id,
            set: set.to_owned(),
            variables,
            destination,
            template,
        })
    }
}

fn step<Item: Clone + PartialEq>(
    items: &[Item],
    current: Option<&Item>,
    forward: bool,
) -> Option<Item> {
    let position = current.and_then(|current| items.iter().position(|item| item == current));
    let next = match (position, forward) {
        (None, _) => 0,
        (Some(index), true) => index.saturating_add(1).min(items.len().saturating_sub(1)),
        (Some(index), false) => index.saturating_sub(1),
    };
    items.get(next).cloned()
}

fn retire<'variable>(
    definition: &mut PolicyDefinition,
    variables: impl IntoIterator<Item = &'variable Variable>,
) {
    definition.retired_objects.extend(
        variables
            .into_iter()
            .map(|variable| variable.object_id.clone()),
    );
}

fn parse_project_id(text: &str) -> Result<u64, String> {
    text.parse::<u64>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or_else(|| "Project ID must be a positive number".to_owned())
}

/// Form fields naming a Cosmian instance, prefilled from the configured one.
fn cosmian_fields(defaults: Option<&Endpoint>) -> [Field; 4] {
    let path = |select: fn(&Endpoint) -> &std::path::Path| {
        defaults.map_or_else(String::new, |endpoint| {
            select(endpoint).display().to_string()
        })
    };
    [
        Field::text(
            "Cosmian URL (blank: the .env file)",
            defaults.map_or_else(String::new, |endpoint| endpoint.url.to_string()),
        ),
        Field::text("Client certificate", path(|endpoint| &endpoint.client_cert)),
        Field::text("Client key", path(|endpoint| &endpoint.client_key)),
        Field::text("CA certificate", path(|endpoint| &endpoint.ca)),
    ]
}

/// The Cosmian instance the form names, or its `.env` file when the URL is blank.
fn local_target(form: &Form, file: usize, cosmian: [usize; 4]) -> Result<LocalTarget, String> {
    let [url, cert, key, ca] = cosmian.map(|index| form.trimmed(index));
    if url.is_empty() {
        let file = form.trimmed(file);
        if file.is_empty() {
            return Err("Enter a .env path or a Cosmian URL".to_owned());
        }
        return Ok(LocalTarget::File(PathBuf::from(file)));
    }
    let url = Url::parse(url).map_err(|cause| format!("Cosmian URL is invalid: {cause}"))?;
    let path = |value: &str, label: &str| {
        optional(value)
            .map(PathBuf::from)
            .ok_or_else(|| format!("Enter the {label} for the Cosmian URL"))
    };
    Ok(LocalTarget::Cosmian(Box::new(Endpoint {
        url,
        client_cert: path(cert, "client certificate")?,
        client_key: path(key, "client key")?,
        ca: path(ca, "CA certificate")?,
    })))
}

fn optional(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_owned())
}

fn role_index(role: AccessLevel) -> usize {
    AccessLevel::ALL
        .iter()
        .position(|level| *level == role)
        .unwrap_or(0)
}

fn role(choice: usize) -> AccessLevel {
    AccessLevel::ALL
        .get(choice)
        .copied()
        .unwrap_or(AccessLevel::Developer)
}

fn find_project(
    definition: &mut PolicyDefinition,
    project_id: u64,
) -> Result<&mut Project, String> {
    definition
        .projects
        .iter_mut()
        .find(|project| project.id == project_id)
        .ok_or_else(|| format!("Project {project_id} no longer exists"))
}

fn find_set<'definition>(
    definition: &'definition mut PolicyDefinition,
    project_id: u64,
    set: &str,
) -> Result<&'definition mut EnvironmentSet, String> {
    find_project(definition, project_id)?
        .sets
        .iter_mut()
        .find(|entry| entry.name == set)
        .ok_or_else(|| format!("Set {set} no longer exists"))
}
