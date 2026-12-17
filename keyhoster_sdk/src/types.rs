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

/// New values for variables an environment set already lists.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StoreRequest {
    pub variables: BTreeMap<String, Zeroizing<String>>,
}

/// The variables a store wrote, so a client can confirm all of them landed.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Stored {
    pub project_id: u64,
    pub set: String,
    pub variables: Vec<String>,
}

pub fn valid_variable_name(name: &str) -> bool {
    let mut letters = name.chars();
    letters
        .next()
        .is_some_and(|letter| letter == '_' || letter.is_ascii_alphabetic())
        && letters.all(|letter| letter == '_' || letter.is_ascii_alphanumeric())
}
