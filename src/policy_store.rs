use crate::{
    cosmian::{Cosmian, Grant},
    policy::{Policy, PolicyDefinition},
};
use keyhoster_sdk::config::ProviderKind;
use std::fmt;

pub const DEFAULT_POLICY_OBJECT: &str = "keyhoster/policy";

/// Where the runtime policy lives in Cosmian and how it is validated.
#[derive(Clone)]
pub struct PolicyStore {
    cosmian: Cosmian,
    object_id: String,
    provider: ProviderKind,
}

pub enum PolicyError {
    /// No policy object exists yet.
    NotProvisioned,
    /// The stored revision moved on since the editor loaded it.
    Conflict {
        expected: Option<u64>,
        stored: Option<u64>,
    },
    /// The stored or proposed policy fails validation.
    Invalid(anyhow::Error),
    /// Cosmian could not be reached or answered unexpectedly.
    Cosmian(anyhow::Error),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotProvisioned => formatter.write_str("no policy has been saved to Cosmian yet"),
            Self::Conflict { expected, stored } => write!(
                formatter,
                "policy changed elsewhere (editing revision {}, stored revision {}); reload and retry",
                revision_label(*expected),
                revision_label(*stored)
            ),
            Self::Invalid(cause) => write!(formatter, "invalid policy: {cause:#}"),
            Self::Cosmian(cause) => write!(formatter, "policy storage failed: {cause:#}"),
        }
    }
}

impl fmt::Debug for PolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl std::error::Error for PolicyError {}

fn revision_label(revision: Option<u64>) -> String {
    revision.map_or_else(|| "none".to_owned(), |revision| revision.to_string())
}

impl PolicyStore {
    pub fn new(cosmian: Cosmian, object_id: String, provider: ProviderKind) -> Self {
        Self {
            cosmian,
            object_id,
            provider,
        }
    }

    pub fn provider(&self) -> ProviderKind {
        self.provider
    }

    pub fn object_id(&self) -> &str {
        &self.object_id
    }

    pub fn cosmian(&self) -> &Cosmian {
        &self.cosmian
    }

    pub async fn load(&self) -> Result<Policy, PolicyError> {
        self.find().await?.ok_or(PolicyError::NotProvisioned)
    }

    /// The stored policy, or `None` before the first save.
    pub async fn find(&self) -> Result<Option<Policy>, PolicyError> {
        let Some(stored) = self
            .cosmian
            .find(&self.object_id)
            .await
            .map_err(PolicyError::Cosmian)?
        else {
            return Ok(None);
        };
        let definition: PolicyDefinition = serde_json::from_str(&stored).map_err(|cause| {
            PolicyError::Invalid(anyhow::anyhow!(
                "stored policy is not valid JSON: {:?} at line {}, column {}",
                cause.classify(),
                cause.line(),
                cause.column()
            ))
        })?;
        Policy::new(definition, self.provider)
            .map(Some)
            .map_err(PolicyError::Invalid)
    }

    /// Store `definition` as the next revision after `expected` (`None` creates the first).
    ///
    /// KMIP offers no compare-and-swap, so the revision check catches stale editors
    /// but two saves racing within one round trip can still both land.
    pub async fn save(
        &self,
        mut definition: PolicyDefinition,
        expected: Option<u64>,
        reader: &str,
    ) -> Result<Policy, PolicyError> {
        definition.revision = match expected {
            None => 1,
            Some(revision) => revision.checked_add(1).ok_or_else(|| {
                PolicyError::Invalid(anyhow::anyhow!("policy revision overflowed"))
            })?,
        };
        let policy = Policy::new(definition, self.provider).map_err(PolicyError::Invalid)?;
        let stored = self.find().await?.map(|stored| stored.revision());
        if stored != expected {
            return Err(PolicyError::Conflict { expected, stored });
        }
        let encoded = serde_json::to_string(policy.definition())
            .map_err(|cause| PolicyError::Invalid(anyhow::Error::new(cause)))?;
        self.cosmian
            .import(&self.object_id, &encoded, reader, Grant::Read)
            .await
            .map_err(PolicyError::Cosmian)?;
        Ok(policy)
    }
}
