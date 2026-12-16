use crate::{cosmian::Endpoint, policy_store::PolicyStore};
use url::Url;

/// What the operator screens need: the policy store and the reader to grant.
#[derive(Clone)]
pub struct OperatorConfig {
    pub store: PolicyStore,
    pub reader: String,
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
