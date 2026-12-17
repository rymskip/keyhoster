use crate::{cosmian::Endpoint, policy_store::PolicyStore};
use keyhoster_sdk::client::Client;
use std::sync::{Arc, Mutex, PoisonError};
use url::Url;
use zeroize::Zeroizing;

/// What the operator screens need: the policy store, the server identity it
/// grants, and the server that stores values.
#[derive(Clone)]
pub struct OperatorConfig {
    pub store: PolicyStore,
    pub reader: String,
    pub session: Session,
}

/// The operator's sign-in to the Keyhoster server, kept for the life of the TUI
/// so each stored value does not ask for another.
#[derive(Clone)]
pub struct Session {
    client: Result<Client, String>,
    token: Arc<Mutex<Option<Zeroizing<String>>>>,
}

impl Session {
    pub fn new(server: Option<Url>) -> Self {
        let client = match server {
            Some(server) => Client::new(server).map_err(|cause| format!("{cause:#}")),
            None => Err("set KEYHOSTER_URL to store values".to_owned()),
        };
        Self {
            client,
            token: Arc::new(Mutex::new(None)),
        }
    }

    /// The client values are stored through, or why there is none.
    pub fn client(&self) -> Result<&Client, String> {
        self.client.as_ref().map_err(Clone::clone)
    }

    pub fn token(&self) -> Option<Zeroizing<String>> {
        self.token
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn keep(&self, token: Zeroizing<String>) {
        *self.token.lock().unwrap_or_else(PoisonError::into_inner) = Some(token);
    }

    /// Drop a token the server refused, so the next store signs in again.
    pub fn forget(&self) {
        *self.token.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// Fixed for the life of the TUI process; built from the environment at startup.
pub struct TuiConfig {
    /// Default Keyhoster URL for pulls.
    pub server: Option<Url>,
    /// Operator access, or why it is unavailable.
    pub operator: Result<OperatorConfig, String>,
    /// The developer's own Cosmian, prefilled as the import source and pull destination.
    pub local_cosmian: Option<Endpoint>,
}
