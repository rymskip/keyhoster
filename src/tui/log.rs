use std::io::{self, Write};
use tokio::sync::mpsc::UnboundedSender;
use tracing_subscriber::fmt::MakeWriter;

/// Routes formatted tracing events into the TUI's log pane instead of the terminal.
#[derive(Clone)]
pub struct LogSink {
    sender: UnboundedSender<String>,
}

impl LogSink {
    pub fn new(sender: UnboundedSender<String>) -> Self {
        Self { sender }
    }
}

/// Buffers one event and sends it as a line when the formatter drops the writer.
pub struct LineWriter {
    sender: UnboundedSender<String>,
    buffer: Vec<u8>,
}

impl Write for LineWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.buffer.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for LineWriter {
    fn drop(&mut self) {
        let line = String::from_utf8_lossy(&self.buffer).trim_end().to_owned();
        if line.is_empty() {
            return;
        }
        if let Err(unsent) = self.sender.send(line) {
            // The TUI has exited and restored the terminal, so stderr is safe again.
            eprintln!("{}", unsent.0);
        }
    }
}

impl<'writer> MakeWriter<'writer> for LogSink {
    type Writer = LineWriter;

    fn make_writer(&'writer self) -> Self::Writer {
        LineWriter {
            sender: self.sender.clone(),
            buffer: Vec::new(),
        }
    }
}
