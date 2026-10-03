use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// A complete environment set returned by Keyhoster.
#[derive(Deserialize, Serialize)]
pub struct Environment {
    pub project_id: u64,
    pub set: String,
    pub variables: BTreeMap<String, Zeroizing<String>>,
}

pub fn valid_variable_name(name: &str) -> bool {
    let mut letters = name.chars();
    letters
        .next()
        .is_some_and(|letter| letter == '_' || letter.is_ascii_alphabetic())
        && letters.all(|letter| letter == '_' || letter.is_ascii_alphanumeric())
}
