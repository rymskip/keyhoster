#![cfg(test)]

mod support;

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use keyhoster_policy::{AccessLevel, EnvironmentSet, Policy, PolicyDefinition, Variable};
use keyhoster_sdk::{
    config::{LoginConfig, Provider},
    types::Environment,
};
use std::sync::atomic::Ordering;
use support::{definition, fixture};
use tower::ServiceExt;

async fn request(
    fixture: &support::Fixture,
    token: Option<&str>,
    project_id: u64,
) -> axum::response::Response {
    let mut request = Request::builder().uri(format!("/v1/projects/{project_id}/sets/development"));
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    fixture
        .router
        .clone()
        .oneshot(request.body(Body::empty()).expect("request body"))
        .await
        .expect("route response")
}

#[tokio::test]
async fn effective_developer_access_retrieves_only_that_project() {
    let fixture = fixture(definition()).await;
    let response = request(&fixture, Some("allowed"), 1).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let environment: Environment = serde_json::from_slice(
        &to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("response bytes"),
    )
    .expect("environment response");
    assert_eq!(environment.project_id, 1);
    assert_eq!(
        environment
            .variables
            .get("DATABASE_PASSWORD")
            .map(|value| value.as_str()),
        Some("fixture-secret")
    );
    let calls = fixture.state.kms_calls.load(Ordering::SeqCst);
    assert_eq!(
        request(&fixture, Some("allowed"), 2).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(fixture.state.kms_calls.load(Ordering::SeqCst), calls);
}

#[tokio::test]
async fn every_pull_rechecks_membership_including_downgrade_and_removal() {
    let fixture = fixture(definition()).await;
    assert_eq!(
        request(&fixture, Some("allowed"), 1).await.status(),
        StatusCode::OK
    );
    fixture.state.roles.lock().expect("role lock").insert(1, 20);
    assert_eq!(
        request(&fixture, Some("allowed"), 1).await.status(),
        StatusCode::FORBIDDEN
    );
    fixture.state.roles.lock().expect("role lock").remove(&1);
    assert_eq!(
        request(&fixture, Some("allowed"), 1).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(fixture.state.kms_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn authentication_and_membership_failures_never_reach_cosmian() {
    let fixture = fixture(definition()).await;
    for token in [
        None,
        Some("invalid"),
        Some("wrong-client"),
        Some("wrong-scope"),
        Some("expired"),
        Some("wrong-user"),
        Some("blocked"),
    ] {
        assert_eq!(
            request(&fixture, token, 1).await.status(),
            StatusCode::UNAUTHORIZED,
            "token case {token:?}"
        );
    }
    for token in ["expired-membership", "pending-membership"] {
        assert_eq!(
            request(&fixture, Some(token), 1).await.status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        request(&fixture, Some("outage"), 1).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        request(&fixture, Some("allowed"), 99).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(fixture.state.kms_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn roles_and_environment_sets_are_checked_independently() {
    let mut definition = definition();
    definition.projects[0].sets[0].minimum_access_level = AccessLevel::Maintainer;
    let fixture = fixture(definition).await;
    for (role, expected) in [
        (5, StatusCode::FORBIDDEN),
        (10, StatusCode::FORBIDDEN),
        (20, StatusCode::FORBIDDEN),
        (30, StatusCode::FORBIDDEN),
        (40, StatusCode::OK),
        (50, StatusCode::OK),
    ] {
        fixture
            .state
            .roles
            .lock()
            .expect("role lock")
            .insert(1, role);
        assert_eq!(
            request(&fixture, Some("allowed"), 1).await.status(),
            expected
        );
    }
    let response = fixture
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/projects/1/sets/production")
                .header("authorization", "Bearer allowed")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn partial_cosmian_failure_returns_no_environment_values() {
    let mut definition = definition();
    definition.projects[0].sets[0].variables.push(Variable {
        name: "MISSING".to_owned(),
        object_id: "project-1/MISSING".to_owned(),
    });
    let fixture = fixture(definition).await;
    let response = request(&fixture, Some("allowed"), 1).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = to_bytes(response.into_body(), 1024)
        .await
        .expect("error bytes");
    assert!(!String::from_utf8_lossy(&bytes).contains("fixture-secret"));
    assert_eq!(fixture.state.kms_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn build_policy_rejects_ambiguous_or_underprivileged_mappings() {
    let valid = definition();
    Policy::new(valid.clone()).expect("valid policy");
    let mut duplicate = valid.clone();
    duplicate.projects[1].sets[0].variables[0].object_id =
        duplicate.projects[0].sets[0].variables[0].object_id.clone();
    assert!(Policy::new(duplicate).is_err());
    let mut invalid_name = valid.clone();
    invalid_name.projects[0].sets[0].variables[0].name = "PASSWORD\nINJECTED".to_owned();
    assert!(Policy::new(invalid_name).is_err());
    let mut unpathed = github_definition();
    unpathed.projects[0].path = None;
    assert!(Policy::new(unpathed).is_err());
    let mut empty = valid;
    empty.projects.clear();
    let serialized = serde_json::to_string(&empty).expect("serialize definition");
    assert!(serde_json::from_str::<Policy>(&serialized).is_err());
    assert!(Policy::new(empty).is_err());
}

#[test]
fn login_configuration_rejects_insecure_provider_urls() {
    assert!(
        LoginConfig::new(Provider::Gitlab {
            base_url: url::Url::parse("http://gitlab.com/").expect("GitLab URL"),
            client_id: "fixture-client".to_owned(),
            redirect_uri: url::Url::parse("http://127.0.0.1:8765/callback").expect("redirect URI"),
        })
        .is_err()
    );
    assert!(
        serde_json::from_str::<LoginConfig>(
            r#"{"provider":"github","web_url":"http://github.com/","api_url":"https://api.github.com/","client_id":"fixture-client"}"#
        )
        .is_err()
    );
}

#[test]
fn build_policy_rejects_roles_below_developer() {
    for level in [0, 10, 20, 35, 60] {
        let set = format!(
            r#"{{"name":"development","minimum_access_level":{level},"variables":[{{"name":"TOKEN","object_id":"object"}}]}}"#
        );
        assert!(serde_json::from_str::<EnvironmentSet>(&set).is_err());
    }
    for (level, expected) in [
        (30, AccessLevel::Developer),
        (40, AccessLevel::Maintainer),
        (50, AccessLevel::Owner),
    ] {
        assert_eq!(
            AccessLevel::try_from(level).expect("supported role"),
            expected
        );
        assert_eq!(u8::from(expected), level);
    }
}

fn github_definition() -> PolicyDefinition {
    let mut definition = definition();
    definition.auth = LoginConfig::new(Provider::Github {
        web_url: url::Url::parse("https://github.com/").expect("GitHub web URL"),
        api_url: url::Url::parse("https://api.github.com/").expect("GitHub API URL"),
        client_id: "fixture-client".to_owned(),
    })
    .expect("GitHub login configuration");
    for project in &mut definition.projects {
        project.path = Some(format!("fixture/project-{}", project.id));
    }
    definition
}

#[tokio::test]
async fn github_requires_current_write_access_and_stable_repository_id() {
    let fixture = fixture(github_definition()).await;
    assert_eq!(
        request(&fixture, Some("allowed"), 1).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        request(&fixture, Some("allowed"), 2).await.status(),
        StatusCode::FORBIDDEN
    );
    for token in ["reassigned", "archived", "disabled", "missing-permissions"] {
        assert_eq!(
            request(&fixture, Some(token), 1).await.status(),
            StatusCode::FORBIDDEN
        );
    }
    fixture.state.roles.lock().expect("role lock").insert(1, 20);
    assert_eq!(
        request(&fixture, Some("allowed"), 1).await.status(),
        StatusCode::FORBIDDEN
    );
    fixture.state.roles.lock().expect("role lock").remove(&1);
    assert_eq!(
        request(&fixture, Some("allowed"), 1).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(fixture.state.kms_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn github_rejects_invalid_app_tokens_scopes_expiry_and_identity() {
    let fixture = fixture(github_definition()).await;
    for token in [
        "invalid",
        "wrong-client",
        "wrong-scope",
        "expired",
        "wrong-user",
    ] {
        assert_eq!(
            request(&fixture, Some(token), 1).await.status(),
            StatusCode::UNAUTHORIZED,
            "token {token}"
        );
    }
    assert_eq!(
        request(&fixture, Some("outage"), 1).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(fixture.state.kms_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn github_maintain_and_admin_thresholds_are_distinct() {
    for (minimum, role, status) in [
        (AccessLevel::Maintainer, 30, StatusCode::FORBIDDEN),
        (AccessLevel::Maintainer, 40, StatusCode::OK),
        (AccessLevel::Maintainer, 50, StatusCode::OK),
        (AccessLevel::Owner, 40, StatusCode::FORBIDDEN),
        (AccessLevel::Owner, 50, StatusCode::OK),
    ] {
        let mut definition = github_definition();
        definition.projects[0].sets[0].minimum_access_level = minimum;
        let fixture = fixture(definition).await;
        fixture
            .state
            .roles
            .lock()
            .expect("role lock")
            .insert(1, role);
        assert_eq!(request(&fixture, Some("allowed"), 1).await.status(), status);
    }
}

#[tokio::test]
async fn github_without_maintain_field_requires_admin_for_maintainer_sets() {
    for (role, status) in [(40, StatusCode::FORBIDDEN), (50, StatusCode::OK)] {
        let mut definition = github_definition();
        definition.projects[0].sets[0].minimum_access_level = AccessLevel::Maintainer;
        let fixture = fixture(definition).await;
        fixture
            .state
            .roles
            .lock()
            .expect("role lock")
            .insert(1, role);
        assert_eq!(
            request(&fixture, Some("without-maintain"), 1)
                .await
                .status(),
            status
        );
    }
}
