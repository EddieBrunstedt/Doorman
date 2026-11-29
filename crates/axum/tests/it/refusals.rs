use std::sync::Arc;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{Method, Request, StatusCode};
use axum::routing::post;
use doorman_axum::dto::{PasskeyDto, Reauthentication};
use doorman_axum::{AuthService, PurgeSchedule};
use doorman_core::assembly::AuthCoreRequired;
use doorman_core::memory::InMemoryStorage;
use doorman_core::reauth::{ReauthAction, ReauthPolicy};
use doorman_test_support::CapturingEmailSender;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::common::{ResidentAuthenticator, TestApp, core_builder, harness_core, rp_origin};

#[tokio::test]
async fn every_session_route_refuses_a_request_without_a_session() {
    let app = TestApp::new();
    let some_id = "00000000-0000-4000-8000-000000000000";
    let routes = [
        (Method::POST, "/auth/logout".to_owned()),
        (Method::POST, "/auth/logout-all".to_owned()),
        (Method::GET, "/auth/sessions".to_owned()),
        (Method::DELETE, "/auth/sessions".to_owned()),
        (Method::DELETE, format!("/auth/sessions/{some_id}")),
        (Method::POST, "/auth/passkey/register/start".to_owned()),
        (Method::POST, "/auth/passkey/register/finish".to_owned()),
        (Method::GET, "/auth/passkey".to_owned()),
        (Method::DELETE, "/auth/passkey/some-passkey".to_owned()),
        (Method::PATCH, "/auth/passkey/some-passkey".to_owned()),
        (Method::POST, "/auth/reauth/start".to_owned()),
        (Method::POST, "/auth/user/email".to_owned()),
        (Method::DELETE, "/auth/user".to_owned()),
    ];

    for (method, path) in routes {
        let reply = app
            .call(method.clone(), &path)
            .json(&json!({}))
            .send()
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method} {path}");
        assert_eq!(reply.error_code(), "session_not_found", "{method} {path}");
    }
}

#[tokio::test]
async fn a_session_id_that_is_malformed_or_another_users_is_not_found() {
    let app = TestApp::new();
    let alice = app.session_for("alice@example.com").await;
    let bob = app.session_for("bob@example.com").await;

    for id in ["not-a-uuid".to_owned(), bob.session.id.to_string()] {
        let reply = app
            .delete(&format!("/auth/sessions/{id}"))
            .session(&alice)
            .send()
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{id}");
        assert_eq!(reply.error_code(), "session_not_found", "{id}");
    }
    assert!(app.is_authenticated(&bob).await);
}

#[tokio::test]
async fn destructive_routes_refuse_a_session_in_recovery_cool_down() {
    let app = TestApp::new();
    let (signed_up, _) = app.signup("alice@example.com").await;
    let mut authenticator = ResidentAuthenticator::new(&rp_origin());
    let recovered = app.recover("alice@example.com", &mut authenticator).await;
    let passkeys: Vec<PasskeyDto> = app
        .get("/auth/passkey")
        .session(&recovered)
        .send()
        .await
        .json();

    let routes = [
        (
            Method::DELETE,
            format!("/auth/passkey/{}", passkeys[0].credential_id),
            json!({}),
        ),
        (
            Method::DELETE,
            format!("/auth/sessions/{}", signed_up.session.id),
            json!({}),
        ),
        (Method::DELETE, "/auth/sessions".to_owned(), json!({})),
        (Method::POST, "/auth/logout-all".to_owned(), json!({})),
        (
            Method::POST,
            "/auth/user/email".to_owned(),
            json!({ "new_email": "new@example.com" }),
        ),
        (Method::DELETE, "/auth/user".to_owned(), json!({})),
    ];

    for (method, path, body) in routes {
        let reply = app
            .call(method.clone(), &path)
            .session(&recovered)
            .json(&body)
            .send()
            .await;
        assert_eq!(reply.status, StatusCode::CONFLICT, "{method} {path}");
        assert_eq!(
            reply.error_code(),
            "recovery_cool_down_active",
            "{method} {path}"
        );
    }
    assert!(app.is_authenticated(&signed_up).await);
}

#[tokio::test]
async fn deleting_the_acting_session_logs_out_without_a_gate() {
    for in_cool_down in [false, true] {
        let app = TestApp::with(
            |r| {
                harness_core(AuthCoreRequired {
                    reauthentication: ReauthPolicy::required_for([
                        ReauthAction::RevokeAnotherSession,
                    ]),
                    ..r
                })
            },
            |b| b,
        );
        let (signed_up, _) = app.signup("alice@example.com").await;
        let acting = if in_cool_down {
            let mut authenticator = ResidentAuthenticator::new(&rp_origin());
            app.recover("alice@example.com", &mut authenticator).await
        } else {
            signed_up.clone()
        };

        let reply = app
            .delete(&format!("/auth/sessions/{}", acting.session.id))
            .session(&acting)
            .send()
            .await;

        assert_eq!(
            reply.status,
            StatusCode::NO_CONTENT,
            "in cool-down: {in_cool_down}"
        );
        assert!(
            !app.is_authenticated(&acting).await,
            "in cool-down: {in_cool_down}"
        );
    }
}

#[derive(Debug, Clone, Copy)]
enum Gated {
    AddPasskey,
    DeleteUser,
    RemovePasskey,
    RevokeAnotherSession,
    RevokeOtherSessions,
    LogOutEverywhere,
    RequestEmailChange,
}

#[tokio::test]
async fn gated_routes_require_and_accept_a_reauthentication() {
    for gated in [
        Gated::AddPasskey,
        Gated::DeleteUser,
        Gated::RemovePasskey,
        Gated::RevokeAnotherSession,
        Gated::RevokeOtherSessions,
        Gated::LogOutEverywhere,
        Gated::RequestEmailChange,
    ] {
        let app = TestApp::with(
            |r| {
                harness_core(AuthCoreRequired {
                    reauthentication: ReauthPolicy::required_for([
                        ReauthAction::DeleteUser,
                        ReauthAction::RemovePasskey,
                        ReauthAction::RevokeAnotherSession,
                        ReauthAction::RevokeOtherSessions,
                        ReauthAction::RequestEmailChange,
                    ]),
                    ..r
                })
            },
            |b| b,
        );
        let (auth, mut authenticator) = app.signup("owner@example.com").await;
        let other = app.log_in_again(&mut authenticator).await;
        let (method, path) = match gated {
            Gated::AddPasskey => (Method::POST, "/auth/passkey/register/start".to_owned()),
            Gated::DeleteUser => (Method::DELETE, "/auth/user".to_owned()),
            Gated::RemovePasskey => {
                let mut backup = ResidentAuthenticator::new(&rp_origin());
                let proof = app.reauth(&mut authenticator, &auth).await;
                let extra = app.register_passkey(&mut backup, &auth, Some(proof)).await;
                (
                    Method::DELETE,
                    format!("/auth/passkey/{}", extra.credential_id),
                )
            }
            Gated::RevokeAnotherSession => (
                Method::DELETE,
                format!("/auth/sessions/{}", other.session.id),
            ),
            Gated::RevokeOtherSessions => (Method::DELETE, "/auth/sessions".to_owned()),
            Gated::LogOutEverywhere => (Method::POST, "/auth/logout-all".to_owned()),
            Gated::RequestEmailChange => (Method::POST, "/auth/user/email".to_owned()),
        };
        let body = |proof: Option<Reauthentication>| {
            let mut body = json!({ "reauthentication": proof });
            if let Gated::RequestEmailChange = gated {
                body["new_email"] = Value::from("new@example.com");
            }
            body
        };

        let refused = app
            .call(method.clone(), &path)
            .session(&auth)
            .json(&body(None))
            .send()
            .await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{gated:?}");
        assert_eq!(refused.error_code(), "reauth_required", "{gated:?}");

        let proof = app.reauth(&mut authenticator, &auth).await;
        let accepted = app
            .call(method, &path)
            .session(&auth)
            .json(&body(Some(proof)))
            .send()
            .await;
        let succeeded = match gated {
            Gated::AddPasskey => StatusCode::OK,
            _ => StatusCode::NO_CONTENT,
        };
        assert_eq!(accepted.status, succeeded, "{gated:?}");
    }
}

#[tokio::test]
async fn auth_routes_refuse_bodies_over_64_kib_without_capping_host_routes() {
    let app = TestApp::new();
    let oversized = json!({
        "challenge_id": "some-challenge",
        "response": { "rawId": "A".repeat(70 * 1024) },
    });
    let reply = app
        .post("/auth/passkey/authenticate/finish")
        .json(&oversized)
        .send()
        .await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);

    let core = core_builder(
        InMemoryStorage::new().all_stores(),
        Arc::new(CapturingEmailSender::new()),
    )
    .build();
    let auth = AuthService::builder(core, PurgeSchedule::external())
        .build()
        .expect("auth built");
    let router = Router::new().merge(auth.router()).route(
        "/host-upload",
        post(|body: Bytes| async move { body.len().to_string() }),
    );
    let payload = vec![b'x'; 70 * 1024];
    let response = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/host-upload")
                .body(Body::from(payload))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
}
