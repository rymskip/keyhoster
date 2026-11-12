#![cfg(test)]

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use keyhoster::{
    cosmian::Cosmian,
    policy::{AccessLevel, EnvironmentSet, Policy, PolicyDefinition, Project, Variable},
    policy_store::{DEFAULT_POLICY_OBJECT, PolicyStore},
    tui::{
        app::{App, Effect, Pane, PolicyView, Popup, Screen},
        config::{OperatorConfig, TuiConfig},
        form::Key,
        jobs::{Change, Job, JobEvent, ObjectStatus, PullPreview, Refresh, compare},
        ui,
    },
};
use keyhoster_sdk::{auth::LoginPrompt, config::ProviderKind, http, types::Environment};
use ratatui::{Terminal, backend::TestBackend};
use std::collections::BTreeMap;
use url::Url;
use zeroize::Zeroizing;

fn operator_config() -> TuiConfig {
    let cosmian = Cosmian::new(
        http::client().expect("HTTP client"),
        &Url::parse("https://kms.invalid/").expect("KMS URL"),
    )
    .expect("Cosmian client");
    TuiConfig {
        server: Some(Url::parse("https://keys.example/").expect("server URL")),
        operator: Ok(OperatorConfig {
            store: PolicyStore::new(
                cosmian,
                DEFAULT_POLICY_OBJECT.to_owned(),
                ProviderKind::Gitlab,
            ),
            reader: "keyhoster".to_owned(),
        }),
    }
}

fn definition() -> PolicyDefinition {
    PolicyDefinition {
        revision: 4,
        projects: vec![Project {
            id: 1,
            path: None,
            sets: vec![EnvironmentSet {
                name: "development".to_owned(),
                minimum_access_level: AccessLevel::Developer,
                variables: vec![
                    Variable {
                        name: "DATABASE_PASSWORD".to_owned(),
                        object_id: "object/database".to_owned(),
                    },
                    Variable {
                        name: "API_TOKEN".to_owned(),
                        object_id: "object/api".to_owned(),
                    },
                ],
            }],
        }],
        retired_objects: Vec::new(),
    }
}

fn loaded_app() -> App {
    let mut app = App::new(&operator_config());
    app.apply(JobEvent::Refreshed(Refresh {
        policy: Some(Policy::new(definition(), ProviderKind::Gitlab).expect("policy")),
        statuses: BTreeMap::from([
            ("object/database".to_owned(), ObjectStatus::Stored),
            ("object/api".to_owned(), ObjectStatus::Missing),
        ]),
    }));
    app
}

fn press(app: &mut App, keys: &[Key]) -> Option<Effect> {
    let mut effect = None;
    for key in keys {
        effect = app.handle(*key);
    }
    effect
}

fn type_text(app: &mut App, text: &str) {
    for letter in text.chars() {
        assert!(app.handle(Key::Char(letter)).is_none());
    }
}

fn screen(app: &App) -> String {
    let mut terminal = Terminal::new(TestBackend::new(140, 44)).expect("test terminal");
    terminal
        .draw(|frame| ui::render(frame, app))
        .expect("render");
    terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect()
}

#[test]
fn without_operator_settings_the_tui_opens_on_pull_and_names_missing_settings() {
    let mut app = App::new(&TuiConfig {
        server: None,
        operator: Err("Set KEYHOSTER_PROVIDER, COSMIAN_KMS_URL to manage keys.".to_owned()),
    });
    assert_eq!(app.screen, Screen::Pull);
    assert!(app.initial_job().is_none());
    app.handle(Key::BackTab);
    app.handle(Key::BackTab);
    assert_eq!(app.screen, Screen::Keys);
    assert!(screen(&app).contains("KEYHOSTER_PROVIDER"));
    assert!(app.handle(Key::Char('r')).is_none());
    assert!(app.handle(Key::Char('a')).is_none());
    assert!(app.popup.is_none());
    assert!(screen(&app).contains("pull only"));
}

#[test]
fn first_project_is_created_against_an_empty_store() {
    let mut app = App::new(&operator_config());
    assert!(matches!(app.initial_job(), Some(Job::LoadPolicy)));
    app.apply(JobEvent::Refreshed(Refresh {
        policy: None,
        statuses: BTreeMap::new(),
    }));
    assert!(matches!(app.policy, PolicyView::Missing));
    assert!(screen(&app).contains("No policy is stored"));
    app.handle(Key::Char('a'));
    type_text(&mut app, "12");
    let Some(Effect::Start(Job::SaveDefinition {
        definition,
        expected,
        ..
    })) = app.handle(Key::Enter)
    else {
        panic!("creating a project saves the policy");
    };
    assert_eq!(expected, None);
    assert_eq!(
        definition
            .projects
            .iter()
            .map(|project| project.id)
            .collect::<Vec<_>>(),
        [12]
    );
}

#[test]
fn adding_a_variable_hands_the_value_to_the_job_and_clears_the_form() {
    let mut app = loaded_app();
    press(&mut app, &[Key::Right, Key::Right]);
    assert_eq!(app.pane, Pane::Variables);
    app.handle(Key::Char('a'));
    type_text(&mut app, "SIGNING_KEY");
    app.handle(Key::Down);
    type_text(&mut app, "s3cret value");
    assert!(
        !screen(&app).contains("s3cret value"),
        "the value field is masked while typing"
    );
    let Some(Effect::Start(Job::AddVariable {
        expected,
        project_id,
        set,
        name,
        value,
        ..
    })) = app.handle(Key::Enter)
    else {
        panic!("adding a variable starts the add job");
    };
    assert_eq!(
        (
            expected,
            project_id,
            set.as_str(),
            name.as_str(),
            value.as_str()
        ),
        (Some(4), 1, "development", "SIGNING_KEY", "s3cret value")
    );
    assert!(app.popup.is_none());
}

#[test]
fn invalid_or_duplicate_variables_keep_the_form_open() {
    let mut app = loaded_app();
    press(&mut app, &[Key::Right, Key::Right, Key::Char('a')]);
    type_text(&mut app, "API_TOKEN");
    app.handle(Key::Down);
    type_text(&mut app, "value");
    assert!(app.handle(Key::Enter).is_none());
    assert!(matches!(app.popup, Some(Popup::Form(..))));
    assert!(
        app.status
            .as_ref()
            .is_some_and(|status| status.text.contains("already has API_TOKEN"))
    );
    press(&mut app, &[Key::Up, Key::Ctrl('u')]);
    type_text(&mut app, "9LIVES");
    assert!(app.handle(Key::Enter).is_none());
    assert!(matches!(app.popup, Some(Popup::Form(..))));
}

#[test]
fn deleting_a_variable_retires_its_object_for_destruction() {
    let mut app = loaded_app();
    press(&mut app, &[Key::Right, Key::Right, Key::Down]);
    assert_eq!(app.selected_variable.as_deref(), Some("API_TOKEN"));
    app.handle(Key::Char('d'));
    assert!(matches!(app.popup, Some(Popup::Confirm { .. })));
    let Some(Effect::Start(Job::SaveDefinition {
        definition,
        expected,
        ..
    })) = app.handle(Key::Char('y'))
    else {
        panic!("confirming a delete saves the policy");
    };
    assert_eq!(expected, Some(4));
    let names: Vec<&str> = definition.projects[0].sets[0]
        .variables
        .iter()
        .map(|variable| variable.name.as_str())
        .collect();
    assert_eq!(names, ["DATABASE_PASSWORD"]);
    assert_eq!(definition.retired_objects, ["object/api"]);
}

#[test]
fn deleting_a_project_retires_every_object_in_it() {
    let mut app = loaded_app();
    app.handle(Key::Char('d'));
    let Some(Effect::Start(Job::SaveDefinition { definition, .. })) = app.handle(Key::Char('y'))
    else {
        panic!("confirming a delete saves the policy");
    };
    assert!(definition.projects.is_empty());
    assert_eq!(
        definition.retired_objects,
        ["object/database", "object/api"]
    );
}

#[test]
fn values_stay_masked_until_revealed_and_hide_again_on_move() {
    let mut app = loaded_app();
    press(&mut app, &[Key::Right, Key::Right]);
    let rendered = screen(&app);
    assert!(rendered.contains("stored") && rendered.contains("missing"));
    assert!(rendered.contains("••••••••"));
    let Some(Effect::Start(Job::Reveal { object_id })) = app.handle(Key::Char('v')) else {
        panic!("revealing fetches the value");
    };
    assert_eq!(object_id, "object/database");
    app.apply(JobEvent::Revealed {
        object_id,
        value: Some(Zeroizing::new("hunter2-revealed".to_owned())),
    });
    assert!(screen(&app).contains("hunter2-revealed"));
    app.handle(Key::Down);
    assert!(app.revealed.is_none());
    assert!(!screen(&app).contains("hunter2-revealed"));
}

#[test]
fn a_reveal_arriving_after_the_selection_moved_is_discarded() {
    let mut app = loaded_app();
    press(&mut app, &[Key::Right, Key::Right]);
    app.handle(Key::Char('v'));
    app.handle(Key::Down);
    app.apply(JobEvent::Revealed {
        object_id: "object/database".to_owned(),
        value: Some(Zeroizing::new("late-value".to_owned())),
    });
    assert!(app.revealed.is_none());
    assert!(!screen(&app).contains("late-value"));
}

#[test]
fn setting_a_value_sends_it_to_the_job() {
    let mut app = loaded_app();
    press(&mut app, &[Key::Right, Key::Right, Key::Char('s')]);
    type_text(&mut app, "rotated");
    let Some(Effect::Start(Job::SetValue {
        object_id, value, ..
    })) = app.handle(Key::Enter)
    else {
        panic!("setting a value starts the import job");
    };
    assert_eq!(
        (object_id.as_str(), value.as_str()),
        ("object/database", "rotated")
    );
}

#[test]
fn renaming_keeps_the_object_id() {
    let mut app = loaded_app();
    press(
        &mut app,
        &[Key::Right, Key::Right, Key::Char('e'), Key::Ctrl('u')],
    );
    type_text(&mut app, "DB_PASSWORD");
    let Some(Effect::Start(Job::SaveDefinition { definition, .. })) = app.handle(Key::Enter) else {
        panic!("renaming saves the policy");
    };
    let variable = &definition.projects[0].sets[0].variables[0];
    assert_eq!(
        (variable.name.as_str(), variable.object_id.as_str()),
        ("DB_PASSWORD", "object/database")
    );
}

#[test]
fn bulk_import_confirms_the_variables_it_will_replace() {
    let mut app = loaded_app();
    app.handle(Key::Tab);
    assert_eq!(app.screen, Screen::Import);
    type_text(&mut app, "1");
    press(&mut app, &[Key::Down, Key::Down, Key::Ctrl('u')]);
    type_text(&mut app, "/tmp/values.env");
    assert!(app.handle(Key::Enter).is_none());
    let Some(Popup::Confirm { message, .. }) = &app.popup else {
        panic!("import asks for confirmation");
    };
    assert!(message.contains("DATABASE_PASSWORD, API_TOKEN"));
    let Some(Effect::Start(Job::BulkImport {
        project_id,
        set,
        source,
    })) = app.handle(Key::Char('y'))
    else {
        panic!("confirming starts the import");
    };
    assert_eq!(project_id, 1);
    assert_eq!(set, "development");
    assert_eq!(source.to_str(), Some("/tmp/values.env"));
}

#[test]
fn pull_shows_the_login_prompt_cancels_on_escape_and_previews_names_only() {
    let mut app = loaded_app();
    press(&mut app, &[Key::Tab, Key::Tab]);
    assert_eq!(app.screen, Screen::Pull);
    press(&mut app, &[Key::Down]);
    type_text(&mut app, "1");
    let Some(Effect::Start(Job::Pull(request))) = app.handle(Key::Enter) else {
        panic!("submitting the pull form starts a pull");
    };
    assert_eq!(request.server.as_str(), "https://keys.example/");
    assert_eq!(request.project_id, 1);
    app.apply(JobEvent::LoginPrompt(LoginPrompt::DeviceCode {
        verification_uri: Url::parse("https://github.com/login/device").expect("URL"),
        user_code: Zeroizing::new("ABCD-1234".to_owned()),
    }));
    let rendered = screen(&app);
    assert!(rendered.contains("https://github.com/login/device") && rendered.contains("ABCD-1234"));
    assert!(matches!(app.handle(Key::Esc), Some(Effect::Cancel)));
    app.apply(JobEvent::PullReady(PullPreview {
        environment: Environment {
            project_id: 1,
            set: "development".to_owned(),
            variables: BTreeMap::from([(
                "DATABASE_PASSWORD".to_owned(),
                Zeroizing::new("pulled-secret".to_owned()),
            )]),
        },
        changes: vec![("DATABASE_PASSWORD".to_owned(), Change::New)],
        output: ".env".into(),
        template: None,
    }));
    let rendered = screen(&app);
    assert!(rendered.contains("DATABASE_PASSWORD") && rendered.contains("1 new"));
    assert!(!rendered.contains("pulled-secret"));
    assert!(matches!(
        app.handle(Key::Char('y')),
        Some(Effect::Start(Job::WritePull(_)))
    ));
}

#[test]
fn failures_show_a_dismissable_error_and_ctrl_c_always_quits() {
    let mut app = loaded_app();
    app.apply(JobEvent::Failed(
        "policy changed elsewhere (editing revision 4, stored revision 5); reload and retry"
            .to_owned(),
    ));
    assert!(screen(&app).contains("stored revision 5"));
    app.handle(Key::Char('x'));
    assert!(app.popup.is_none());
    app.handle(Key::Char('a'));
    assert!(matches!(app.popup, Some(Popup::Form(..))));
    app.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
    assert!(app.should_quit);
}

#[test]
fn pull_compare_classifies_without_rewriting_the_file() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let output = directory.path().join(".env");
    std::fs::write(&output, "SAME=one\nCHANGED=old\nLOCAL=mine\n").expect("existing file");
    let environment = Environment {
        project_id: 1,
        set: "development".to_owned(),
        variables: ["SAME=one", "CHANGED=new", "ADDED=value"]
            .into_iter()
            .filter_map(|entry| entry.split_once('='))
            .map(|(name, value)| (name.to_owned(), Zeroizing::new(value.to_owned())))
            .collect(),
    };
    let changes: BTreeMap<String, Change> = compare(&environment, &output)
        .expect("compare")
        .into_iter()
        .collect();
    assert_eq!(
        changes,
        BTreeMap::from([
            ("ADDED".to_owned(), Change::New),
            ("CHANGED".to_owned(), Change::Changed),
            ("SAME".to_owned(), Change::Unchanged),
        ])
    );
    assert_eq!(
        std::fs::read_to_string(&output).expect("file"),
        "SAME=one\nCHANGED=old\nLOCAL=mine\n"
    );
    let fresh = compare(&environment, &directory.path().join("absent.env")).expect("absent");
    assert!(fresh.iter().all(|(_, change)| *change == Change::New));
}
