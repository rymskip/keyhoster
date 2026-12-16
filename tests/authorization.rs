#![cfg(test)]

mod support;

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use keyhoster::{
    policy::{AccessLevel, EnvironmentSet, PolicyDefinition, Variable},
    server::probe,
};
use keyhoster_sdk::{
    config::{LoginConfig, Provider, ProviderKind},
    types::Environment,
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::atomic::Ordering,
};
use support::{definition, fixture};
use tokio::net::TcpListener;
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
    let fixture = fixture(Some(definition()), ProviderKind::Gitlab).await;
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
    let calls = fixture.state.value_gets.load(Ordering::SeqCst);
    assert_eq!(
        request(&fixture, Some("allowed"), 2).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(fixture.state.value_gets.load(Ordering::SeqCst), calls);
}

#[tokio::test]
async fn every_pull_rechecks_membership_including_downgrade_and_removal() {
    let fixture = fixture(Some(definition()), ProviderKind::Gitlab).await;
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
    assert_eq!(fixture.state.value_gets.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn authentication_and_membership_failures_never_reach_cosmian() {
    let fixture = fixture(Some(definition()), ProviderKind::Gitlab).await;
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
    assert_eq!(fixture.state.value_gets.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn roles_and_environment_sets_are_checked_independently() {
    let mut definition = definition();
    definition.projects[0].sets[0].minimum_access_level = AccessLevel::Maintainer;
    let fixture = fixture(Some(definition), ProviderKind::Gitlab).await;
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
    let fixture = fixture(Some(definition), ProviderKind::Gitlab).await;
    let response = request(&fixture, Some("allowed"), 1).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = to_bytes(response.into_body(), 1024)
        .await
        .expect("error bytes");
    assert!(!String::from_utf8_lossy(&bytes).contains("fixture-secret"));
    assert_eq!(fixture.state.value_gets.load(Ordering::SeqCst), 2);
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

fn github_definition() -> PolicyDefinition {
    let mut definition = definition();
    for project in &mut definition.projects {
        project.path = Some(format!("fixture/project-{}", project.id));
    }
    definition
}

#[tokio::test]
async fn github_requires_current_write_access_and_stable_repository_id() {
    let fixture = fixture(Some(github_definition()), ProviderKind::Github).await;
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
    assert_eq!(fixture.state.value_gets.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn github_rejects_invalid_app_tokens_scopes_expiry_and_identity() {
    let fixture = fixture(Some(github_definition()), ProviderKind::Github).await;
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
    assert_eq!(fixture.state.value_gets.load(Ordering::SeqCst), 0);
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
        let fixture = fixture(Some(definition), ProviderKind::Github).await;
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
        let fixture = fixture(Some(definition), ProviderKind::Github).await;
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

#[tokio::test]
async fn login_endpoint_publishes_only_public_provider_settings() {
    for provider in [ProviderKind::Gitlab, ProviderKind::Github] {
        let fixture = fixture(Some(github_definition()), provider).await;
        let response = fixture
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/login")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let published: LoginConfig = serde_json::from_slice(
            &to_bytes(response.into_body(), 64 * 1024)
                .await
                .expect("login bytes"),
        )
        .expect("validated login configuration");
        assert_eq!(published.provider().kind(), provider);
        assert_eq!(
            serde_json::to_value(published.provider()).expect("published JSON"),
            serde_json::to_value(support::login(provider).provider()).expect("expected JSON")
        );
        assert_eq!(fixture.state.policy_gets.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn unprovisioned_or_invalid_policy_is_unavailable_and_reads_no_values() {
    let fixture = fixture(None, ProviderKind::Gitlab).await;
    assert_eq!(
        request(&fixture, Some("allowed"), 1).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    *fixture.state.policy.lock().expect("policy lock") = Some("not json".to_owned());
    assert_eq!(
        request(&fixture, Some("allowed"), 1).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let mut unpathed = definition();
    unpathed.projects[0].path = None;
    let github = support::fixture(Some(unpathed), ProviderKind::Github).await;
    assert_eq!(
        request(&github, Some("allowed"), 1).await.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "a GitHub deployment rejects a policy without repository paths"
    );
    assert_eq!(fixture.state.policy_gets.load(Ordering::SeqCst), 2);
    assert_eq!(fixture.state.value_gets.load(Ordering::SeqCst), 0);
    assert_eq!(github.state.value_gets.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn unauthenticated_requests_never_read_the_policy() {
    let fixture = fixture(Some(definition()), ProviderKind::Gitlab).await;
    for token in [None, Some("invalid"), Some("expired")] {
        assert_eq!(
            request(&fixture, token, 1).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(fixture.state.policy_gets.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn policy_edits_apply_to_the_next_request_and_empty_sets_are_not_hosted() {
    let fixture = fixture(Some(definition()), ProviderKind::Gitlab).await;
    assert_eq!(
        request(&fixture, Some("allowed"), 1).await.status(),
        StatusCode::OK
    );
    let mut emptied = definition();
    emptied.projects[0].sets[0].variables.clear();
    fixture.state.store_policy(&emptied);
    assert_eq!(
        request(&fixture, Some("allowed"), 1).await.status(),
        StatusCode::NOT_FOUND
    );
    let mut renamed: PolicyDefinition = definition();
    renamed.projects[0].sets[0].variables[0].name = "API_TOKEN".to_owned();
    fixture.state.store_policy(&renamed);
    let response = request(&fixture, Some("allowed"), 1).await;
    assert_eq!(response.status(), StatusCode::OK);
    let environment: Environment = serde_json::from_slice(
        &to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("response bytes"),
    )
    .expect("environment response");
    assert!(environment.variables.contains_key("API_TOKEN"));
    assert!(!environment.variables.contains_key("DATABASE_PASSWORD"));
    let mut added_set = definition();
    added_set.projects[0].sets.push(EnvironmentSet {
        name: "production".to_owned(),
        minimum_access_level: AccessLevel::Developer,
        variables: vec![Variable {
            name: "PRODUCTION_TOKEN".to_owned(),
            object_id: "project-1/PRODUCTION_TOKEN".to_owned(),
        }],
    });
    fixture.state.store_policy(&added_set);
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
    assert_eq!(response.status(), StatusCode::OK);
}

async fn serve(
    router: axum::Router,
    bind: SocketAddr,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(bind).await.expect("bind health listener");
    let address = listener.local_addr().expect("health listener address");
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve");
    });
    (address, task)
}

#[tokio::test]
async fn health_probe_reaches_a_server_listening_on_every_address() {
    let fixture = fixture(None, ProviderKind::Gitlab).await;
    let (address, task) = serve(
        fixture.router.clone(),
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
    )
    .await;
    let client = keyhoster_sdk::http::client().expect("client");
    probe(&client, address)
        .await
        .expect("healthy without a stored policy");
    assert_eq!(
        fixture.state.policy_gets.load(Ordering::SeqCst),
        0,
        "the health check never reaches Cosmian"
    );
    task.abort();
}

#[tokio::test]
async fn health_probe_fails_without_a_server_or_on_an_error_status() {
    let client = keyhoster_sdk::http::client().expect("client");
    let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind")
        .local_addr()
        .expect("address");
    assert!(
        probe(&client, closed).await.is_err(),
        "nothing listens there"
    );
    let failing = axum::Router::new().route(
        keyhoster::server::HEALTH_PATH,
        axum::routing::get(|| async { StatusCode::SERVICE_UNAVAILABLE }),
    );
    let (address, task) = serve(failing, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await;
    let failure = probe(&client, address).await.expect_err("503 is unhealthy");
    assert!(format!("{failure:#}").contains("503"));
    task.abort();
}
