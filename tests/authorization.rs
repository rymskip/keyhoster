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
    types::{Environment, Stored},
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::atomic::Ordering,
};
use support::{definition, fixture};
use tokio::net::TcpListener;
use tower::ServiceExt;

/// Every variable the fixtures' sets list, so a read asks for all of them.
const EVERY_VARIABLE: &str =
    r#"{"variables":["API_TOKEN","DATABASE_PASSWORD","MISSING","PRODUCTION_TOKEN"]}"#;

async fn request(
    fixture: &support::Fixture,
    token: Option<&str>,
    project_id: u64,
) -> axum::response::Response {
    read_request(fixture, token, project_id, "development", EVERY_VARIABLE).await
}

async fn read_request(
    fixture: &support::Fixture,
    token: Option<&str>,
    project_id: u64,
    set: &str,
    body: &str,
) -> axum::response::Response {
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("/v1/projects/{project_id}/sets/{set}/read"))
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    fixture
        .router
        .clone()
        .oneshot(
            request
                .body(Body::from(body.to_owned()))
                .expect("request body"),
        )
        .await
        .expect("route response")
}

async fn store_request(
    fixture: &support::Fixture,
    token: Option<&str>,
    project_id: u64,
    body: &str,
) -> axum::response::Response {
    let mut request = Request::builder()
        .method("PUT")
        .uri(format!("/v1/projects/{project_id}/sets/development"))
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    fixture
        .router
        .clone()
        .oneshot(
            request
                .body(Body::from(body.to_owned()))
                .expect("request body"),
        )
        .await
        .expect("route response")
}

async fn body_text(response: axum::response::Response) -> String {
    String::from_utf8(
        to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("response bytes")
            .to_vec(),
    )
    .expect("UTF-8 body")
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
    let response = read_request(&fixture, Some("allowed"), 1, "production", EVERY_VARIABLE).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_listed_variable_without_a_value_returns_no_environment_values() {
    let mut definition = definition();
    definition.projects[0].sets[0].variables.push(Variable {
        name: "MISSING".to_owned(),
        object_id: "project-1/MISSING".to_owned(),
    });
    let fixture = fixture(Some(definition), ProviderKind::Gitlab).await;
    let response = request(&fixture, Some("allowed"), 1).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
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
        minimum_write_access_level: AccessLevel::Owner,
        variables: vec![Variable {
            name: "PRODUCTION_TOKEN".to_owned(),
            object_id: "project-1/PRODUCTION_TOKEN".to_owned(),
        }],
    });
    fixture.state.store_policy(&added_set);
    let response = read_request(&fixture, Some("allowed"), 1, "production", EVERY_VARIABLE).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn storing_needs_the_write_role_and_stores_as_the_server() {
    let mut definition = definition();
    definition.projects[0].sets[0].minimum_write_access_level = AccessLevel::Maintainer;
    let fixture = fixture(Some(definition), ProviderKind::Gitlab).await;
    let body = r#"{"variables":{"DATABASE_PASSWORD":"rotated"}}"#;
    assert_eq!(
        request(&fixture, Some("allowed"), 1).await.status(),
        StatusCode::OK,
        "a Developer retrieves the set"
    );
    assert_eq!(
        store_request(&fixture, Some("allowed"), 1, body)
            .await
            .status(),
        StatusCode::FORBIDDEN,
        "a Developer cannot store into it"
    );
    assert!(fixture.state.stored.lock().expect("stored lock").is_empty());
    fixture.state.roles.lock().expect("role lock").insert(1, 40);
    let response = store_request(&fixture, Some("allowed"), 1, body).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let stored: Stored = serde_json::from_str(&body_text(response).await).expect("receipt");
    assert_eq!(
        (stored.project_id, stored.set.as_str(), stored.variables),
        (1, "development", vec!["DATABASE_PASSWORD".to_owned()])
    );
    assert_eq!(
        fixture
            .state
            .stored
            .lock()
            .expect("stored lock")
            .get("project-1/DATABASE_PASSWORD")
            .map(String::as_str),
        Some("rotated")
    );
    assert_eq!(
        *fixture.state.grants.lock().expect("grant lock"),
        [(
            "project-1/DATABASE_PASSWORD".to_owned(),
            "operator".to_owned()
        )]
    );
    let environment: Environment =
        serde_json::from_str(&body_text(request(&fixture, Some("allowed"), 1).await).await)
            .expect("environment response");
    assert_eq!(
        environment
            .variables
            .get("DATABASE_PASSWORD")
            .map(|value| value.as_str()),
        Some("rotated")
    );
}

#[tokio::test]
async fn a_store_is_refused_whole_before_anything_is_written() {
    let fixture = fixture(Some(definition()), ProviderKind::Gitlab).await;
    fixture.state.roles.lock().expect("role lock").insert(1, 50);
    let listed = r#"{"variables":{"DATABASE_PASSWORD":"rotated"}}"#;
    for token in [None, Some("invalid")] {
        assert_eq!(
            store_request(&fixture, token, 1, listed).await.status(),
            StatusCode::UNAUTHORIZED,
            "token case {token:?}"
        );
    }
    assert_eq!(
        store_request(&fixture, Some("allowed"), 99, listed)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    for body in [
        r#"{"variables":{"DATABASE_PASSWORD":"rotated","UNLISTED":"value"}}"#,
        r#"{"variables":{}}"#,
        r#"{"variables":{"DATABASE_PASSWORD":"nul\u0000"}}"#,
        r#"{"variables":{"DATABASE_PASSWORD":"rotated"},"extra":true}"#,
    ] {
        let response = store_request(&fixture, Some("allowed"), 1, body).await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "body {body}"
        );
    }
    assert!(fixture.state.stored.lock().expect("stored lock").is_empty());
    assert!(fixture.state.grants.lock().expect("grant lock").is_empty());
}

#[tokio::test]
async fn a_failed_write_is_unavailable_and_echoes_no_value() {
    let mut definition = definition();
    definition.projects[0].sets[0].variables.push(Variable {
        name: "UNWRITABLE".to_owned(),
        object_id: "project-1/UNWRITABLE".to_owned(),
    });
    let fixture = fixture(Some(definition), ProviderKind::Gitlab).await;
    fixture.state.roles.lock().expect("role lock").insert(1, 50);
    let response = store_request(
        &fixture,
        Some("allowed"),
        1,
        r#"{"variables":{"DATABASE_PASSWORD":"first-secret","UNWRITABLE":"second-secret"}}"#,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = body_text(response).await;
    assert!(!body.contains("first-secret") && !body.contains("second-secret"));
    assert_eq!(
        fixture
            .state
            .stored
            .lock()
            .expect("stored lock")
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        ["project-1/DATABASE_PASSWORD"],
        "the values before the failure stay stored"
    );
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

#[tokio::test]
async fn a_value_the_set_stops_listing_during_a_store_is_destroyed() {
    let fixture = fixture(Some(definition()), ProviderKind::Gitlab).await;
    fixture.state.roles.lock().expect("role lock").insert(1, 50);
    let mut edited = definition();
    edited.projects[0].sets[0]
        .variables
        .retain(|variable| variable.name != "DATABASE_PASSWORD");
    *fixture.state.policy_after_import.lock().expect("edit lock") =
        Some(serde_json::to_string(&edited).expect("encode edited policy"));
    let response = store_request(
        &fixture,
        Some("allowed"),
        1,
        r#"{"variables":{"DATABASE_PASSWORD":"late-secret"}}"#,
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(!body_text(response).await.contains("late-secret"));
    assert_eq!(
        *fixture.state.destroyed.lock().expect("destroyed lock"),
        ["project-1/DATABASE_PASSWORD"]
    );
    assert!(fixture.state.stored.lock().expect("stored lock").is_empty());
}

#[tokio::test]
async fn a_variable_renamed_during_a_store_keeps_its_value() {
    let fixture = fixture(Some(definition()), ProviderKind::Gitlab).await;
    fixture.state.roles.lock().expect("role lock").insert(1, 50);
    let mut edited = definition();
    for variable in &mut edited.projects[0].sets[0].variables {
        if variable.name == "DATABASE_PASSWORD" {
            variable.name = "DB_PASSWORD".to_owned();
        }
    }
    *fixture.state.policy_after_import.lock().expect("edit lock") =
        Some(serde_json::to_string(&edited).expect("encode edited policy"));
    let response = store_request(
        &fixture,
        Some("allowed"),
        1,
        r#"{"variables":{"DATABASE_PASSWORD":"renamed-secret"}}"#,
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(
        fixture
            .state
            .destroyed
            .lock()
            .expect("destroyed lock")
            .is_empty(),
        "a value the policy still references is never destroyed"
    );
    assert_eq!(
        fixture
            .state
            .stored
            .lock()
            .expect("stored lock")
            .get("project-1/DATABASE_PASSWORD")
            .map(String::as_str),
        Some("renamed-secret")
    );
}

#[tokio::test]
async fn a_read_returns_only_the_variables_it_names() {
    let mut definition = definition();
    definition.projects[0].sets[0].variables.push(Variable {
        name: "UNREAD".to_owned(),
        object_id: "project-1/UNREAD".to_owned(),
    });
    let fixture = fixture(Some(definition), ProviderKind::Gitlab).await;
    let response = read_request(
        &fixture,
        Some("allowed"),
        1,
        "development",
        r#"{"variables":["DATABASE_PASSWORD","NOT_LISTED"]}"#,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let environment: Environment = serde_json::from_slice(
        &to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("response bytes"),
    )
    .expect("environment response");
    assert_eq!(
        environment.variables.keys().collect::<Vec<_>>(),
        ["DATABASE_PASSWORD"]
    );
    assert_eq!(
        fixture.state.value_gets.load(Ordering::SeqCst),
        1,
        "the unread variable's value is never fetched"
    );
}

#[tokio::test]
async fn a_read_naming_no_valid_variables_is_refused_before_any_value_is_read() {
    let fixture = fixture(Some(definition()), ProviderKind::Gitlab).await;
    for body in [
        r#"{"variables":[]}"#,
        r#"{"variables":["NOT-A-NAME"]}"#,
        r#"{"variables":["DATABASE_PASSWORD"],"extra":true}"#,
    ] {
        let status = read_request(&fixture, Some("allowed"), 1, "development", body)
            .await
            .status();
        assert_eq!(status.as_u16() / 100, 4, "{body} answers {status}");
    }
    assert_eq!(fixture.state.value_gets.load(Ordering::SeqCst), 0);
}
