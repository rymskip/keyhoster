pub mod app;
pub mod config;
pub mod form;
pub mod jobs;
pub mod log;
pub mod ui;

use crate::tui::{
    app::{App, Effect},
    config::{OperatorConfig, TuiConfig},
    jobs::{Job, JobEvent},
};
use anyhow::{Context, Result};
use crossterm::{
    event::{DisableBracketedPaste, EnableBracketedPaste, Event, EventStream, KeyEventKind},
    execute,
};
use futures_util::StreamExt;
use ratatui::DefaultTerminal;
use std::time::Duration;
use tokio::{
    sync::{
        mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
        oneshot,
    },
    task::{JoinError, JoinHandle},
};

/// The one background job allowed at a time.
struct Running {
    handle: JoinHandle<()>,
    cancel: Option<oneshot::Sender<()>>,
}

impl Running {
    fn spawn(
        job: Job,
        operator: Option<OperatorConfig>,
        events: UnboundedSender<JobEvent>,
    ) -> Self {
        let (cancel, cancelled) = oneshot::channel();
        Self {
            handle: tokio::spawn(jobs::run(job, operator, events, cancelled)),
            cancel: Some(cancel),
        }
    }

    fn cancel(&mut self) {
        if let Some(cancel) = self.cancel.take()
            && cancel.send(()).is_err()
        {
            tracing::info!("the running task cannot be cancelled");
        }
    }
}

async fn join(running: &mut Option<Running>) -> Result<(), JoinError> {
    match running {
        Some(running) => (&mut running.handle).await,
        None => std::future::pending().await,
    }
}

/// Run the TUI until the user quits, restoring the terminal on every exit path.
pub async fn run(config: TuiConfig, log: UnboundedReceiver<String>) -> Result<()> {
    let mut terminal = ratatui::try_init().context("initialize terminal")?;
    let result = match execute!(std::io::stdout(), EnableBracketedPaste) {
        Ok(()) => event_loop(&mut terminal, config, log).await,
        Err(cause) => Err(anyhow::Error::new(cause).context("enable bracketed paste")),
    };
    let paste =
        execute!(std::io::stdout(), DisableBracketedPaste).context("disable bracketed paste");
    let restore = ratatui::try_restore().context("restore terminal");
    result.and(paste).and(restore)
}

async fn event_loop(
    terminal: &mut DefaultTerminal,
    config: TuiConfig,
    mut log: UnboundedReceiver<String>,
) -> Result<()> {
    let mut app = App::new(&config);
    let operator = config.operator.ok();
    let (sender, mut receiver) = unbounded_channel();
    let mut events = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let mut running: Option<Running> = None;
    let mut pending = app.initial_job().map(Effect::Start);
    let mut failure: Option<anyhow::Error> = None;
    loop {
        if let Some(effect) = pending.take() {
            match effect {
                Effect::Start(job) => {
                    if running.is_some() {
                        app.job_rejected();
                    } else {
                        app.job_started(job.label());
                        running = Some(Running::spawn(job, operator.clone(), sender.clone()));
                    }
                }
                Effect::Cancel => {
                    if let Some(running) = &mut running {
                        running.cancel();
                    }
                }
            }
        }
        if app.should_quit {
            if let Some(mut job) = running.take() {
                job.cancel();
                app.job_started("Finishing the running task before exit");
                terminal
                    .draw(|frame| ui::render(frame, &app))
                    .context("draw terminal")?;
                job.handle.await.context("finish running task")?;
            }
            return failure.map_or(Ok(()), Err);
        }
        terminal
            .draw(|frame| ui::render(frame, &app))
            .context("draw terminal")?;
        pending = tokio::select! {
            event = events.next() => match event {
                Some(Ok(Event::Key(key))) if key.kind == KeyEventKind::Press => app.handle_key(key),
                Some(Ok(Event::Paste(text))) => {
                    app.handle_paste(&text);
                    None
                }
                Some(Ok(Event::Key(_) | Event::FocusGained | Event::FocusLost | Event::Mouse(_) | Event::Resize(..))) => None,
                Some(Err(cause)) => {
                    failure = Some(anyhow::Error::new(cause).context("read terminal event"));
                    app.should_quit = true;
                    None
                }
                None => {
                    app.should_quit = true;
                    None
                }
            },
            Some(event) = receiver.recv() => {
                app.apply(event);
                None
            }
            Some(line) = log.recv() => {
                app.push_log(line);
                None
            }
            joined = join(&mut running) => {
                running = None;
                app.job_finished(joined);
                None
            }
            _ = tick.tick() => {
                app.tick();
                None
            }
        };
    }
}
