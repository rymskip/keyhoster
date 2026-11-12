use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use zeroize::Zeroizing;

/// Keys the TUI distinguishes, decoupled from the terminal library's event shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Ctrl(char),
    Enter,
    Esc,
    Backspace,
    Up,
    Down,
    Left,
    Right,
    Tab,
    BackTab,
    Help,
}

const NAMED_KEYS: [(KeyCode, Key); 11] = [
    (KeyCode::Enter, Key::Enter),
    (KeyCode::Esc, Key::Esc),
    (KeyCode::Backspace, Key::Backspace),
    (KeyCode::Up, Key::Up),
    (KeyCode::Down, Key::Down),
    (KeyCode::Left, Key::Left),
    (KeyCode::Right, Key::Right),
    (KeyCode::Tab, Key::Tab),
    (KeyCode::BackTab, Key::BackTab),
    (KeyCode::F(1), Key::Help),
    (KeyCode::Null, Key::Esc),
];

impl Key {
    pub fn from_event(event: KeyEvent) -> Option<Self> {
        if let KeyCode::Char(letter) = event.code {
            return Some(if event.modifiers.contains(KeyModifiers::CONTROL) {
                Self::Ctrl(letter.to_ascii_lowercase())
            } else {
                Self::Char(letter)
            });
        }
        if event.code == KeyCode::Tab && event.modifiers.contains(KeyModifiers::SHIFT) {
            return Some(Self::BackTab);
        }
        NAMED_KEYS
            .iter()
            .find(|(code, _)| *code == event.code)
            .map(|(_, key)| *key)
    }
}

pub enum FieldKind {
    Text,
    /// Rendered masked; the value is a secret.
    Secret,
    Choice(&'static [&'static str]),
}

pub struct Field {
    pub label: &'static str,
    pub kind: FieldKind,
    pub value: Zeroizing<String>,
    pub choice: usize,
}

impl Field {
    pub fn text(label: &'static str, value: impl Into<String>) -> Self {
        Self {
            label,
            kind: FieldKind::Text,
            value: Zeroizing::new(value.into()),
            choice: 0,
        }
    }

    pub fn secret(label: &'static str) -> Self {
        Self {
            label,
            kind: FieldKind::Secret,
            value: Zeroizing::new(String::new()),
            choice: 0,
        }
    }

    pub fn choice(label: &'static str, options: &'static [&'static str], choice: usize) -> Self {
        Self {
            label,
            kind: FieldKind::Choice(options),
            value: Zeroizing::new(String::new()),
            choice,
        }
    }

    /// What the field shows; secrets render as one bullet per character.
    pub fn display(&self) -> String {
        match self.kind {
            FieldKind::Text => self.value.to_string(),
            FieldKind::Secret => "•".repeat(self.value.chars().count()),
            FieldKind::Choice(options) => options
                .get(self.choice)
                .map_or_else(String::new, |option| format!("◀ {option} ▶")),
        }
    }
}

pub enum FormInput {
    Editing,
    Submitted,
    Cancelled,
}

pub struct Form {
    pub title: String,
    pub fields: Vec<Field>,
    pub focus: usize,
}

impl Form {
    pub fn new(title: impl Into<String>, fields: Vec<Field>) -> Self {
        Self {
            title: title.into(),
            fields,
            focus: 0,
        }
    }

    pub fn handle(&mut self, key: Key) -> FormInput {
        match key {
            Key::Enter => return FormInput::Submitted,
            Key::Esc => return FormInput::Cancelled,
            Key::Down | Key::Tab => self.focus_next(),
            Key::Up | Key::BackTab => self.focus_previous(),
            Key::Left => self.cycle(false),
            Key::Right => self.cycle(true),
            Key::Backspace => {
                if let Some(field) = self.focused_text() {
                    field.value.pop();
                }
            }
            Key::Char(letter) => {
                if let Some(field) = self.focused_text() {
                    field.value.push(letter);
                }
            }
            Key::Ctrl('u') => {
                if let Some(field) = self.focused_text() {
                    field.value.clear();
                }
            }
            Key::Ctrl(_) | Key::Help => {}
        }
        FormInput::Editing
    }

    /// Insert pasted text into the focused field, dropping line breaks.
    pub fn paste(&mut self, text: &str) {
        if let Some(field) = self.focused_text() {
            field.value.extend(
                text.chars()
                    .filter(|letter| *letter != '\n' && *letter != '\r'),
            );
        }
    }

    pub fn value(&self, index: usize) -> &str {
        self.fields
            .get(index)
            .map_or("", |field| field.value.as_str())
    }

    /// The field's value without surrounding whitespace.
    pub fn trimmed(&self, index: usize) -> &str {
        self.value(index).trim()
    }

    /// Take a secret value out of the form, leaving the field empty.
    pub fn take(&mut self, index: usize) -> Zeroizing<String> {
        self.fields.get_mut(index).map_or_else(
            || Zeroizing::new(String::new()),
            |field| std::mem::replace(&mut field.value, Zeroizing::new(String::new())),
        )
    }

    pub fn choice(&self, index: usize) -> usize {
        self.fields.get(index).map_or(0, |field| field.choice)
    }

    fn focused_text(&mut self) -> Option<&mut Field> {
        self.fields
            .get_mut(self.focus)
            .filter(|field| matches!(field.kind, FieldKind::Text | FieldKind::Secret))
    }

    fn focus_next(&mut self) {
        let next = self.focus.saturating_add(1);
        if next < self.fields.len() {
            self.focus = next;
        }
    }

    fn focus_previous(&mut self) {
        self.focus = self.focus.saturating_sub(1);
    }

    fn cycle(&mut self, forward: bool) {
        let Some(field) = self.fields.get_mut(self.focus) else {
            return;
        };
        let FieldKind::Choice(options) = field.kind else {
            return;
        };
        let count = options.len();
        if count == 0 {
            return;
        }
        field.choice = if forward {
            field
                .choice
                .saturating_add(1)
                .checked_rem(count)
                .unwrap_or(0)
        } else if field.choice == 0 {
            count.saturating_sub(1)
        } else {
            field.choice.saturating_sub(1)
        };
    }
}

#[cfg(test)]
mod tests {
    use super::{Field, Form, FormInput, Key};
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    #[test]
    fn secret_fields_render_masked_and_collect_typed_and_pasted_input() {
        let mut form = Form::new(
            "Value",
            vec![
                Field::text("Name", ""),
                Field::secret("Value"),
                Field::choice("Role", &["a", "b", "c"], 0),
            ],
        );
        for letter in "API".chars() {
            assert!(matches!(form.handle(Key::Char(letter)), FormInput::Editing));
        }
        form.handle(Key::Down);
        form.paste("hunter\n2");
        assert_eq!(form.value(0), "API");
        assert_eq!(form.value(1), "hunter2");
        assert_eq!(form.fields[1].display(), "•••••••");
        form.handle(Key::Down);
        form.handle(Key::Left);
        assert_eq!(form.choice(2), 2);
        form.handle(Key::Right);
        assert_eq!(form.choice(2), 0);
        form.handle(Key::Char('x'));
        assert_eq!(form.choice(2), 0, "typing never edits a choice");
        assert!(matches!(form.handle(Key::Enter), FormInput::Submitted));
        assert_eq!(form.take(1).as_str(), "hunter2");
        assert_eq!(form.value(1), "");
    }

    #[test]
    fn terminal_events_map_to_keys() {
        let control = KeyEvent::new(KeyCode::Char('C'), KeyModifiers::CONTROL);
        assert_eq!(Key::from_event(control), Some(Key::Ctrl('c')));
        let shift_tab = KeyEvent::new(KeyCode::Tab, KeyModifiers::SHIFT);
        assert_eq!(Key::from_event(shift_tab), Some(Key::BackTab));
        let home = KeyEvent::new(KeyCode::Home, KeyModifiers::NONE);
        assert_eq!(Key::from_event(home), None);
    }
}
