use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

/// The most variables one read may ask for.
pub const MAX_READ_VARIABLES: usize = 4096;

/// The variables a read asks for. Only those of them the set lists come back,
/// so a client receives nothing it does not read.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReadRequest {
    pub variables: BTreeSet<String>,
}

impl ReadRequest {
    /// Whether the request names at least one variable, no more than
    /// [`MAX_READ_VARIABLES`], each a valid name.
    pub fn is_valid(&self) -> bool {
        !self.variables.is_empty()
            && self.variables.len() <= MAX_READ_VARIABLES
            && self.variables.iter().all(|name| valid_variable_name(name))
    }
}

/// The values of an environment set's variables a read asked for.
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
