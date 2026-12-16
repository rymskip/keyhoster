//! A developer's own copy of an environment: a `.env` file, or a Cosmian
//! instance holding each variable as one SecretData object whose ID is the
//! variable's name.

use crate::cosmian::{Cosmian, Endpoint};
use anyhow::{Context, Result, ensure};
use futures_util::{StreamExt, TryStreamExt, stream};
use keyhoster_sdk::{
    environment_file,
    types::{Environment, valid_variable_name},
};
use std::{
    collections::BTreeMap,
    fmt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

/// How many objects are read or stored at once.
const CONCURRENCY: usize = 16;

pub type Values = BTreeMap<String, Zeroizing<String>>;

/// Where a local environment is, before anything is opened.
#[derive(Clone, Debug)]
pub enum LocalTarget {
    File(PathBuf),
    Cosmian(Box<Endpoint>),
}

impl fmt::Display for LocalTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(path) => write!(formatter, "{}", path.display()),
            Self::Cosmian(endpoint) => write!(formatter, "Cosmian at {}", endpoint.url),
        }
    }
}

impl LocalTarget {
    /// Load the Cosmian identity, if it names one; nothing is contacted yet.
    pub fn open(&self) -> Result<LocalEnvironment> {
        Ok(match self {
            Self::File(path) => LocalEnvironment::File(path.clone()),
            Self::Cosmian(endpoint) => LocalEnvironment::Cosmian(
                endpoint
                    .connect()
                    .context("load the local Cosmian identity")?,
            ),
        })
    }
}

pub enum LocalEnvironment {
    File(PathBuf),
    Cosmian(Cosmian),
}

impl LocalEnvironment {
    /// Every variable it holds, as an import source: a missing `.env` file fails.
    pub async fn read(&self) -> Result<Values> {
        match self {
            Self::File(path) => environment_file::read(path).context("read environment file"),
            Self::Cosmian(cosmian) => {
                // Objects whose IDs are not variable names belong to something else.
                let names = cosmian
                    .secret_ids()
                    .await
                    .context("list the local Cosmian's objects")?
                    .into_iter()
                    .filter(|id| valid_variable_name(id));
                stream::iter(names)
                    .map(|name| async move {
                        let value = cosmian
                            .find(&name)
                            .await
                            .with_context(|| format!("read {name}"))?;
                        // Destroyed between the listing and the read: no longer held.
                        Ok::<_, anyhow::Error>(value.map(|value| (name, value)))
                    })
                    .buffer_unordered(CONCURRENCY)
                    .try_filter_map(|entry| async move { Ok(entry) })
                    .try_collect()
                    .await
            }
        }
    }

    /// What it holds now, as a pull destination: a `.env` file not yet written holds nothing.
    pub async fn current(&self) -> Result<Values> {
        match self {
            Self::File(path) if !path.try_exists().context("check environment file")? => {
                Ok(BTreeMap::new())
            }
            Self::File(_) | Self::Cosmian(_) => self.read().await,
        }
    }

    /// Store every retrieved variable, leaving the ones it does not name as they are.
    pub async fn write(&self, template: Option<&Path>, environment: Environment) -> Result<()> {
        match self {
            Self::File(path) => environment_file::write(path, template, environment),
            Self::Cosmian(cosmian) => {
                ensure!(template.is_none(), "a template only fills a .env file");
                stream::iter(environment.variables)
                    .map(|(name, value)| async move {
                        cosmian
                            .store(&name, &value)
                            .await
                            .with_context(|| format!("store {name}"))
                    })
                    .buffer_unordered(CONCURRENCY)
                    .try_collect()
                    .await
            }
        }
    }
}

/// How an incoming value relates to the copy it would replace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    New,
    Changed,
    Unchanged,
}

impl Change {
    pub fn of(current: Option<&str>, incoming: &str) -> Self {
        match current {
            None => Self::New,
            Some(current) if current == incoming => Self::Unchanged,
            Some(_) => Self::Changed,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Changed => "changed",
            Self::Unchanged => "unchanged",
        }
    }
}

/// Classify each retrieved variable against what the destination holds, without exposing values.
pub fn compare(environment: &Environment, current: &Values) -> Vec<(String, Change)> {
    environment
        .variables
        .iter()
        .map(|(name, value)| {
            let change = Change::of(current.get(name).map(|value| value.as_str()), value);
            (name.clone(), change)
        })
        .collect()
}
