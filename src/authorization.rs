use crate::{
    error::ApiError,
    github::GitHub,
    gitlab::GitLab,
    policy::{AccessLevel, Project},
};

pub struct Principal {
    pub id: u64,
    pub username: String,
}

#[derive(Clone)]
pub enum Authorization {
    Gitlab(GitLab),
    Github(GitHub),
}

impl Authorization {
    pub async fn authenticate(&self, token: &str) -> Result<Principal, ApiError> {
        match self {
            Self::Gitlab(provider) => provider.authenticate(token).await,
            Self::Github(provider) => provider.authenticate(token).await,
        }
    }

    pub async fn authorize(
        &self,
        token: &str,
        user: &Principal,
        project: &Project,
        minimum_access_level: AccessLevel,
    ) -> Result<(), ApiError> {
        match self {
            Self::Gitlab(provider) => {
                provider
                    .authorize(token, user, project.id, minimum_access_level)
                    .await
            }
            Self::Github(provider) => {
                provider
                    .authorize(token, project, minimum_access_level)
                    .await
            }
        }
    }
}
