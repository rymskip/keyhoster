use crate::{
    local_environment::Change,
    tui::{
        app::{App, Pane, PolicyView, Popup, Screen, Tone},
        form::{FieldKind, Form},
        jobs::ObjectStatus,
    },
};
use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Flex, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span, Text},
    widgets::{
        Block, BorderType, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Table,
        TableState, Tabs, Wrap,
    },
};

const MASK: &str = "••••••••";

pub fn render(frame: &mut Frame, app: &App) {
    let [header, body, log, status] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(8),
        Constraint::Length(6),
        Constraint::Length(3),
    ])
    .areas(frame.area());
    render_header(frame, app, header);
    match app.screen {
        Screen::Keys => render_keys(frame, app, body),
        Screen::Import => render_import(frame, app, body),
        Screen::Pull => render_pull(frame, app, body),
        Screen::Help => render_help(frame, body),
    }
    render_log(frame, app, log);
    render_status(frame, app, status);
    if let Some(popup) = &app.popup {
        render_popup(frame, popup);
    }
}

fn block(title: impl Into<Line<'static>>, focused: bool) -> Block<'static> {
    Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(if focused {
            Style::default().fg(Color::Yellow)
        } else {
            Style::default()
        })
}

fn highlight() -> Style {
    Style::default()
        .fg(Color::Black)
        .bg(Color::Cyan)
        .add_modifier(Modifier::BOLD)
}

fn render_header(frame: &mut Frame, app: &App, area: Rect) {
    let tabs = Tabs::new(Screen::ALL.iter().map(|screen| screen.title()))
        .block(
            Block::default()
                .title(" Keyhoster ")
                .title_alignment(Alignment::Center)
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::Cyan)),
        )
        .select(app.screen.index())
        .highlight_style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(tabs, area);
}

fn render_keys(frame: &mut Frame, app: &App, area: Rect) {
    let message = match &app.policy {
        PolicyView::Unavailable(reason) => Some(format!(
            "Key management needs operator access.\n\n{reason}\n\nPull works without it: switch to the Pull tab."
        )),
        PolicyView::Loading => Some("Loading the policy from Cosmian…".to_owned()),
        PolicyView::Failed(message) => Some(format!(
            "The policy could not be loaded:\n\n{message}\n\nPress r to retry."
        )),
        PolicyView::Missing => Some(
            "No policy is stored in Cosmian yet.\n\nPress a to create the first project, or i to import a policy TOML."
                .to_owned(),
        ),
        PolicyView::Loaded(_) => None,
    };
    let [content, hints] =
        Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).areas(area);
    frame.render_widget(
        Paragraph::new(
            "a add · e edit · s set value · v reveal · d delete · r reload · c cleanup · i import TOML · ←→ panes",
        )
        .style(Style::default().fg(Color::DarkGray)),
        hints,
    );
    if let Some(message) = message {
        frame.render_widget(
            Paragraph::new(message)
                .block(block(" Keys ", false))
                .alignment(Alignment::Center)
                .wrap(Wrap { trim: false }),
            content,
        );
        return;
    }
    let [projects, sets, variables] = Layout::horizontal([
        Constraint::Percentage(25),
        Constraint::Percentage(25),
        Constraint::Percentage(50),
    ])
    .areas(content);
    render_projects(frame, app, projects);
    render_sets(frame, app, sets);
    render_variables(frame, app, variables);
}

fn render_projects(frame: &mut Frame, app: &App, area: Rect) {
    let items: Vec<ListItem> = app
        .projects()
        .iter()
        .map(|project| {
            ListItem::new(match &project.path {
                Some(path) => format!("{}  {path}", project.id),
                None => project.id.to_string(),
            })
        })
        .collect();
    let selected = app
        .selected_project
        .and_then(|id| app.projects().iter().position(|project| project.id == id));
    let mut state = ListState::default().with_selected(selected);
    frame.render_stateful_widget(
        List::new(items)
            .block(block(" Projects ", app.pane == Pane::Projects))
            .highlight_style(highlight())
            .highlight_symbol("› "),
        area,
        &mut state,
    );
}

fn render_sets(frame: &mut Frame, app: &App, area: Rect) {
    let sets = app
        .selected_project()
        .map_or(&[][..], |project| project.sets.as_slice());
    let items: Vec<ListItem> = sets
        .iter()
        .map(|set| {
            ListItem::new(format!(
                "{}  (read {}, write {})",
                set.name,
                set.minimum_access_level.label(),
                set.minimum_write_access_level.label()
            ))
        })
        .collect();
    let selected = app
        .selected_set
        .as_ref()
        .and_then(|name| sets.iter().position(|set| set.name == *name));
    let mut state = ListState::default().with_selected(selected);
    frame.render_stateful_widget(
        List::new(items)
            .block(block(" Sets ", app.pane == Pane::Sets))
            .highlight_style(highlight())
            .highlight_symbol("› "),
        area,
        &mut state,
    );
}

fn render_variables(frame: &mut Frame, app: &App, area: Rect) {
    let variables = app
        .selected_set()
        .map_or(&[][..], |set| set.variables.as_slice());
    let rows: Vec<Row> = variables
        .iter()
        .map(|variable| {
            let status = app.statuses.get(&variable.object_id);
            let (label, color) = match status {
                Some(ObjectStatus::Stored) => ("stored", Color::Green),
                Some(ObjectStatus::Missing) => ("missing", Color::Red),
                Some(ObjectStatus::Error(_)) => ("error", Color::Red),
                None => ("unknown", Color::DarkGray),
            };
            let value = match &app.revealed {
                Some(revealed) if revealed.object_id == variable.object_id => {
                    revealed.value.to_string()
                }
                Some(_) | None => match status {
                    Some(ObjectStatus::Stored) => MASK.to_owned(),
                    Some(ObjectStatus::Missing | ObjectStatus::Error(_)) | None => String::new(),
                },
            };
            Row::new([
                Cell::from(variable.name.clone()),
                Cell::from(label).style(Style::default().fg(color)),
                Cell::from(value),
            ])
        })
        .collect();
    let selected = app
        .selected_variable
        .as_ref()
        .and_then(|name| variables.iter().position(|variable| variable.name == *name));
    let pending = app
        .loaded()
        .map_or(0, |policy| policy.retired_objects().len());
    let title = if pending == 0 {
        " Variables ".to_owned()
    } else {
        format!(" Variables · {pending} retired objects await cleanup (c) ")
    };
    let mut state = TableState::default().with_selected(selected);
    frame.render_stateful_widget(
        Table::new(
            rows,
            [
                Constraint::Percentage(40),
                Constraint::Length(8),
                Constraint::Fill(1),
            ],
        )
        .header(
            Row::new(["Name", "Status", "Value"])
                .style(Style::default().add_modifier(Modifier::BOLD)),
        )
        .block(block(title, app.pane == Pane::Variables))
        .row_highlight_style(highlight())
        .highlight_symbol("› "),
        area,
        &mut state,
    );
}

fn form_lines(form: &Form, focused: bool) -> Vec<Line<'static>> {
    form.fields
        .iter()
        .enumerate()
        .map(|(index, field)| {
            let active = focused && index == form.focus;
            let marker = if active { "› " } else { "  " };
            let value_style = if active {
                Style::default().fg(Color::Yellow)
            } else {
                Style::default()
            };
            let cursor = match field.kind {
                FieldKind::Text | FieldKind::Secret if active => "▏",
                FieldKind::Text | FieldKind::Secret | FieldKind::Choice(_) => "",
            };
            Line::from(vec![
                Span::raw(marker),
                Span::styled(
                    format!("{}: ", field.label),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("{}{cursor}", field.display()), value_style),
            ])
        })
        .collect()
}

fn render_form_screen(
    frame: &mut Frame,
    form: &Form,
    progress: &[String],
    hint: &str,
    area: Rect,
) -> Rect {
    let height = u16::try_from(form.fields.len())
        .unwrap_or(u16::MAX)
        .saturating_add(4);
    let [form_area, rest] =
        Layout::vertical([Constraint::Length(height), Constraint::Min(3)]).areas(area);
    let mut lines = form_lines(form, true);
    lines.push(Line::from(""));
    lines.push(Line::styled(
        hint.to_owned(),
        Style::default().fg(Color::DarkGray),
    ));
    frame.render_widget(
        Paragraph::new(lines).block(block(format!(" {} ", form.title), true)),
        form_area,
    );
    if progress.is_empty() {
        return rest;
    }
    let [progress_area, remaining] =
        Layout::vertical([Constraint::Percentage(50), Constraint::Min(3)]).areas(rest);
    let items: Vec<ListItem> = progress
        .iter()
        .map(|line| ListItem::new(line.clone()))
        .collect();
    frame.render_widget(
        List::new(items).block(block(" Progress ", false)),
        progress_area,
    );
    remaining
}

fn change_color(change: Change) -> Color {
    match change {
        Change::New => Color::Green,
        Change::Changed => Color::Yellow,
        Change::Unchanged => Color::DarkGray,
    }
}

fn render_import(frame: &mut Frame, app: &App, area: Rect) {
    let hint = if app.import_plan.is_some() {
        "↑↓ select · Space include or skip · a all or none · Enter import · Esc discard"
    } else {
        "↑↓ fields · Enter read the source and review · a blank Cosmian URL reads the .env file"
    };
    let rest = render_form_screen(frame, &app.import_form, &app.import_progress, hint, area);
    let Some(plan) = &app.import_plan else {
        let summary = match app.loaded().and_then(|policy| {
            app.import_form
                .trimmed(0)
                .parse::<u64>()
                .ok()
                .and_then(|project_id| policy.set(project_id, app.import_form.trimmed(1)))
        }) {
            Some((_, set)) if set.variables.is_empty() => {
                "The set lists no variables yet; every variable the source holds is offered for review.".to_owned()
            }
            Some((_, set)) => format!(
                "The set lists: {}. Every variable the source holds is offered for review; ones the set does not list are added to it.",
                set.variables
                    .iter()
                    .map(|variable| variable.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            None => {
                "Enter a project and set from the policy to see the variables it lists.".to_owned()
            }
        };
        frame.render_widget(
            Paragraph::new(summary)
                .block(block(" Set ", false))
                .wrap(Wrap { trim: true }),
            rest,
        );
        return;
    };
    let items: Vec<ListItem> = plan
        .entries
        .iter()
        .map(|entry| {
            let (mark, label) = match (entry.include, entry.change) {
                (_, Change::Unchanged) => ("   ", "unchanged"),
                (true, Change::New) => ("[x]", "add"),
                (true, Change::Changed) => ("[x]", "replace"),
                (false, Change::New | Change::Changed) => ("[ ]", "skip"),
            };
            let style = if entry.writes() {
                Style::default().fg(change_color(entry.change))
            } else {
                Style::default().fg(Color::DarkGray)
            };
            ListItem::new(Line::from(vec![
                Span::raw(format!("{mark} ")),
                Span::styled(format!("{label:<10}"), style),
                Span::raw(entry.name.clone()),
            ]))
        })
        .collect();
    let title = if plan.absent.is_empty() {
        format!(" Review {}: {} to import ", plan.source, plan.writes())
    } else {
        format!(
            " Review {}: {} to import · kept, not in the source: {} ",
            plan.source,
            plan.writes(),
            plan.absent.join(", ")
        )
    };
    let mut state = ListState::default().with_selected(Some(app.import_cursor));
    frame.render_stateful_widget(
        List::new(items)
            .block(block(title, true))
            .highlight_style(highlight())
            .highlight_symbol("› "),
        rest,
        &mut state,
    );
}

fn render_pull(frame: &mut Frame, app: &App, area: Rect) {
    let rest = render_form_screen(
        frame,
        &app.pull_form,
        &app.pull_progress,
        "↑↓ fields · Enter sign in and pull · values are never displayed",
        area,
    );
    let Some(preview) = &app.pull_preview else {
        return;
    };
    let items: Vec<ListItem> = preview
        .changes
        .iter()
        .map(|(name, change)| {
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{:<10}", change.label()),
                    Style::default().fg(change_color(*change)),
                ),
                Span::raw(name.clone()),
            ]))
        })
        .collect();
    frame.render_widget(List::new(items).block(block(" Retrieved ", false)), rest);
}

fn render_help(frame: &mut Frame, area: Rect) {
    let heading = |text: &'static str| {
        Line::styled(
            text,
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
    };
    let lines = vec![
        heading("Everywhere"),
        Line::from("  Tab / Shift-Tab   switch screens      Ctrl-C / Ctrl-Q   quit"),
        Line::from("  q                 quit (outside forms)  ?  / F1         this help"),
        Line::from(""),
        heading("Keys"),
        Line::from("  ←→ / h l  move between projects, sets and variables   ↑↓ / j k  select"),
        Line::from("  a  add a project, set or variable (in the focused pane)"),
        Line::from("  e  edit the selection (rename a variable without touching its value)"),
        Line::from("  s  set or replace the selected variable's value"),
        Line::from("  v  reveal or hide the selected value (hidden again when you move)"),
        Line::from("  d  delete the selection and destroy its stored values"),
        Line::from(
            "  c  retry destroying retired objects     r  reload     i  import a policy TOML",
        ),
        Line::from(""),
        heading("Import and Pull"),
        Line::from(
            "  A .env file, or a Cosmian instance holding one SecretData object per variable,",
        ),
        Line::from(
            "  its ID the variable's name. Fill the Cosmian URL to use one; leave it blank for the file.",
        ),
        Line::from(""),
        heading("Environment"),
        Line::from("  KEYHOSTER_URL                         default server for Pull"),
        Line::from("  KEYHOSTER_PROVIDER                    gitlab or github (operator screens)"),
        Line::from(
            "  COSMIAN_KMS_URL, COSMIAN_CLIENT_CERT_PATH, COSMIAN_CLIENT_KEY_PATH, COSMIAN_CA_PATH",
        ),
        Line::from("                                        operator mTLS identity"),
        Line::from("  KEYHOSTER_READER                      Cosmian identity granted read access"),
        Line::from(
            "  KEYHOSTER_POLICY_OBJECT               policy object ID (default keyhoster/policy)",
        ),
        Line::from(
            "  LOCAL_COSMIAN_KMS_URL, LOCAL_COSMIAN_CLIENT_CERT_PATH, LOCAL_COSMIAN_CLIENT_KEY_PATH,",
        ),
        Line::from(
            "  LOCAL_COSMIAN_CA_PATH                 your own Cosmian, the default import source and pull destination",
        ),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .block(block(" Help ", false))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn render_log(frame: &mut Frame, app: &App, area: Rect) {
    let visible = usize::from(area.height.saturating_sub(2));
    let lines: Vec<Line> = app
        .log
        .iter()
        .skip(app.log.len().saturating_sub(visible))
        .map(|line| Line::from(line.clone()))
        .collect();
    frame.render_widget(
        Paragraph::new(lines)
            .block(block(" Log ", false))
            .style(Style::default().fg(Color::DarkGray)),
        area,
    );
}

fn render_status(frame: &mut Frame, app: &App, area: Rect) {
    let [left, right] =
        Layout::horizontal([Constraint::Percentage(70), Constraint::Percentage(30)]).areas(area);
    let message = match (&app.busy, &app.status) {
        (Some(label), _) => Text::styled(format!("⟳ {label}…"), Style::default().fg(Color::Yellow)),
        (None, Some(status)) => Text::styled(
            status.text.clone(),
            Style::default().fg(match status.tone {
                Tone::Info => Color::Cyan,
                Tone::Success => Color::Green,
                Tone::Error => Color::Red,
            }),
        ),
        (None, None) => Text::from("Ready"),
    };
    frame.render_widget(Paragraph::new(message).block(block("", false)), left);
    let connection = match (&app.policy, app.provider) {
        (PolicyView::Loaded(policy), Some(provider)) => {
            format!("{provider} · policy rev {}", policy.revision())
        }
        (PolicyView::Missing, Some(provider)) => format!("{provider} · no policy"),
        (_, Some(provider)) => provider.to_string(),
        (_, None) => "pull only".to_owned(),
    };
    frame.render_widget(
        Paragraph::new(connection)
            .alignment(Alignment::Center)
            .style(Style::default().fg(Color::Cyan))
            .block(block("", false)),
        right,
    );
}

fn centered(area: Rect, width_percent: u16, height: u16) -> Rect {
    let [vertical] = Layout::vertical([Constraint::Length(height)])
        .flex(Flex::Center)
        .areas(area);
    let [centered] = Layout::horizontal([Constraint::Percentage(width_percent)])
        .flex(Flex::Center)
        .areas(vertical);
    centered
}

fn render_popup(frame: &mut Frame, popup: &Popup) {
    let (title, lines, color): (String, Vec<Line>, Color) = match popup {
        Popup::Form(form, _) => {
            let mut lines = form_lines(form, true);
            lines.push(Line::from(""));
            lines.push(Line::styled(
                "Enter save · Esc cancel · ↑↓ fields · ←→ choose",
                Style::default().fg(Color::DarkGray),
            ));
            (form.title.clone(), lines, Color::Cyan)
        }
        Popup::Confirm { message, .. } => (
            "Confirm".to_owned(),
            vec![
                Line::from(message.clone()),
                Line::from(""),
                Line::styled("y confirm · n cancel", Style::default().fg(Color::DarkGray)),
            ],
            Color::Yellow,
        ),
        Popup::Message { title, body } => (
            title.clone(),
            vec![
                Line::from(body.clone()),
                Line::from(""),
                Line::styled("Press any key", Style::default().fg(Color::DarkGray)),
            ],
            Color::Red,
        ),
        Popup::Login { url, code } => {
            let mut lines = vec![
                Line::from("Sign in at:"),
                Line::styled(url.clone(), Style::default().fg(Color::Cyan)),
            ];
            if let Some(code) = code {
                lines.push(Line::from(""));
                lines.push(Line::from(vec![
                    Span::raw("and enter the code "),
                    Span::styled(
                        code.to_string(),
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                ]));
            }
            lines.push(Line::from(""));
            lines.push(Line::styled(
                "Waiting for the browser… Esc cancels",
                Style::default().fg(Color::DarkGray),
            ));
            ("Sign in".to_owned(), lines, Color::Cyan)
        }
    };
    let height = u16::try_from(lines.len())
        .unwrap_or(u16::MAX)
        .saturating_add(4);
    let area = centered(frame.area(), 70, height);
    frame.render_widget(Clear, area);
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .title(format!(" {title} "))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(color)),
        ),
        area,
    );
}
