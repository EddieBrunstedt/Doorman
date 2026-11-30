use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::http::{Method, StatusCode};
use doorman_core::clock::Clock;
use doorman_core::error::{StorageError, StorageResult};
use doorman_core::lifetime::Lifetime;
use doorman_core::memory::InMemoryStorage;
use doorman_core::session::{IdleTimeout, SessionConfig, SessionExpiry};
use doorman_core::storage::{Session, SessionId, SessionStore, TokenHash, UserId, UserStatus};
use doorman_test_support::{MockClock, lifetime};
use jiff::{SignedDuration, Timestamp};
use serde_json::json;

use crate::common::{
    Client, ResidentAuthenticator, TestApp, TestSession, harness_core, insecure_cookie, rp_origin,
    session_config,
};

#[tokio::test]
async fn a_login_sets_a_session_cookie_that_authenticates() {
    let app = TestApp::new();
    let (_, mut authenticator) = app.signup_as(Client::Browser, "alice@example.com").await;
    let credential_id = authenticator.credential_ids()[0].clone();

    let login = app
        .log_in_as(Client::Browser, &mut authenticator, &credential_id)
        .await;
    assert_eq!(login.status, StatusCode::OK);
    let auth = login.session(Client::Browser);
    let set_cookie = login.set_cookie().expect("login sets the session cookie");
    assert!(set_cookie.contains("HttpOnly"));
    assert!(
        set_cookie.contains(&format!(
            "Max-Age={}",
            SessionExpiry::DEFAULT_LIFETIME.get().as_secs()
        )),
        "the cookie lives as long as the session it carries: {set_cookie}",
    );

    let me = app.get("/me").cookie(&auth.token).send().await;
    assert_eq!(me.status, StatusCode::OK);
}

// Every request slides the session it carries, so a cookie written for a slide would show up on
// each route below.
fn always_sliding_app() -> TestApp {
    TestApp::with(
        |r| {
            harness_core(r).session(SessionConfig {
                expiry: sliding(SessionExpiry::DEFAULT_LIFETIME, Duration::ZERO),
                ..session_config()
            })
        },
        |b| b,
    )
}

#[tokio::test]
async fn ending_a_session_clears_its_cookie() {
    for (method, path) in [
        (Method::POST, "/auth/logout"),
        (Method::DELETE, "/auth/user"),
        (Method::DELETE, "/auth/sessions/{current}"),
        (Method::DELETE, "/auth/passkey/{passkey}"),
    ] {
        let app = always_sliding_app();
        let session = app.session_as(Client::Browser, "alice@example.com").await;
        let target = path
            .replace("{current}", &session.session.id.0.to_string())
            .replace("{passkey}", &session.session.credential_id);

        let reply = app
            .call(method.clone(), &target)
            .cookie(&session.token)
            .json(&json!({ "reauthentication": app.proof(&session).await }))
            .send()
            .await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{method} {path}");
        let set_cookie = reply.set_cookie().expect("the cookie is cleared");
        assert!(set_cookie.contains("doorman_session=;"), "{method} {path}");
        assert!(set_cookie.contains("Max-Age=0"), "{method} {path}");
        assert!(!app.is_authenticated(&session).await, "{method} {path}");
    }
}

#[derive(Debug, Clone, Copy)]
enum SessionStart {
    Login,
    Signup,
    Recovery,
}

#[tokio::test]
async fn starting_a_session_replaces_the_cookie_the_request_carried() {
    for (start, carried_live) in [
        SessionStart::Login,
        SessionStart::Signup,
        SessionStart::Recovery,
    ]
    .into_iter()
    .flat_map(|start| [(start, true), (start, false)])
    {
        let app = always_sliding_app();
        let (_, mut bob) = app.signup_as(Client::Browser, "bob@example.com").await;
        let alice = app.session_as(Client::Browser, "alice@example.com").await;
        if !carried_live {
            log_out(&app, &alice).await;
        }
        let app = app.default_header("cookie", &format!("doorman_session={}", alice.token));

        let reply = match start {
            SessionStart::Login => {
                let credential_id = bob.credential_ids()[0].clone();
                app.log_in_as(Client::Browser, &mut bob, &credential_id)
                    .await
            }
            SessionStart::Signup => {
                let mut carol = ResidentAuthenticator::new(&rp_origin());
                app.finish_signup(Client::Browser, "carol@example.com", &mut carol)
                    .await
            }
            SessionStart::Recovery => {
                app.finish_recovery(Client::Browser, "bob@example.com", &mut bob)
                    .await
            }
        };

        assert_eq!(reply.status, StatusCode::OK, "{start:?} {carried_live}");
        let started = reply.session(Client::Browser);
        assert_ne!(started.token, alice.token, "{start:?} {carried_live}");
    }
}

#[tokio::test]
async fn a_refused_login_sets_no_cookie() {
    let app = TestApp::new();
    let (auth, mut authenticator) = app.signup("alice@example.com").await;
    app.set_user_status(
        auth.user.id,
        UserStatus::Disabled {
            at: Timestamp::now(),
        },
    )
    .await;
    let credential_id = authenticator.credential_ids()[0].clone();

    let login = app
        .log_in_as(Client::Browser, &mut authenticator, &credential_id)
        .await;

    assert_eq!(login.status, StatusCode::FORBIDDEN);
    assert_eq!(login.error_code(), "user_disabled");
    assert!(login.set_cookie().is_none());
}

const IDLE: Duration = Duration::from_secs(60 * 60);
const ABSOLUTE: Duration = Duration::from_secs(60 * 60 * 24);

fn sliding(session_lifetime: Lifetime, slide_interval: Duration) -> SessionExpiry {
    let idle_timeout = IdleTimeout::new(lifetime(IDLE), slide_interval).expect("idle timeout");
    SessionExpiry::sliding(session_lifetime, idle_timeout).expect("session expiry")
}

fn sliding_app(clock: Arc<MockClock>) -> TestApp {
    let core_clock = clock.clone();
    TestApp::with(
        move |r| {
            harness_core(r)
                .clock(core_clock as Arc<dyn Clock>)
                .session(SessionConfig {
                    expiry: sliding(lifetime(ABSOLUTE), IdleTimeout::DEFAULT_SLIDE_INTERVAL),
                    ..session_config()
                })
        },
        |b| b.cookie(insecure_cookie()),
    )
    .proofs_signed_by(clock)
}

#[tokio::test]
async fn a_session_cookie_lives_until_the_absolute_deadline_despite_an_idle_timeout() {
    let app = sliding_app(Arc::new(MockClock::new(Timestamp::now())));
    let (_, mut authenticator) = app.signup("alice@example.com").await;
    let credential_id = authenticator.credential_ids()[0].clone();

    let login = app
        .log_in_as(Client::Browser, &mut authenticator, &credential_id)
        .await;

    assert_eq!(login.status, StatusCode::OK);
    let set_cookie = login.set_cookie().expect("login sets the session cookie");
    assert!(
        set_cookie.contains(&format!("Max-Age={}", ABSOLUTE.as_secs())),
        "{set_cookie}"
    );
}

#[tokio::test]
async fn a_slid_session_sets_no_cookie() {
    for client in [Client::Browser, Client::Dpop] {
        let clock = Arc::new(MockClock::new(Timestamp::now()));
        let app = sliding_app(clock.clone());
        let session = app.session_as(client, "alice@example.com").await;

        clock.advance(SignedDuration::from_mins(2));
        let slid = app.get("/me").session(&session).send().await;

        assert_eq!(slid.status, StatusCode::OK, "{client:?}");
        assert!(slid.set_cookie().is_none(), "{client:?}");
    }
}

async fn log_out(app: &TestApp, session: &TestSession) {
    let reply = app.post("/auth/logout").session(session).send().await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_token_without_a_live_session_is_refused_and_sets_no_cookie() {
    for client in [Client::Browser, Client::Dpop] {
        let clock = Arc::new(MockClock::new(Timestamp::now()));
        let app = sliding_app(clock.clone());
        let revoked = app.session_as(client, "alice@example.com").await;
        log_out(&app, &revoked).await;
        let idled_out = app.session_as(client, "bob@example.com").await;
        clock.advance(SignedDuration::try_from(IDLE).expect("idle") + SignedDuration::from_secs(1));

        for (name, session) in [("revoked", &revoked), ("idled out", &idled_out)] {
            let reply = app.get("/me").session(session).send().await;
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{name} {client:?}");
            assert_eq!(reply.error_code(), "session_not_found", "{name} {client:?}");
            assert!(reply.set_cookie().is_none(), "{name} {client:?}");
        }
    }
}

#[tokio::test]
async fn a_session_store_failure_refuses_the_request() {
    let memory = InMemoryStorage::new();
    let mut storage = memory.all_stores();
    storage.expiring.sessions = Arc::new(UnavailableSessionStore);
    let app = TestApp::with_storage(storage, harness_core, |b| b);

    let reply = app.get("/me").cookie("a-session-token").send().await;

    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(reply.error_code(), "storage_error");
}

struct UnavailableSessionStore;

fn unavailable<T>() -> StorageResult<T> {
    Err(StorageError::msg("session store unavailable"))
}

#[async_trait]
impl SessionStore for UnavailableSessionStore {
    async fn create_session(&self, _: Session) -> StorageResult<()> {
        unavailable()
    }

    async fn touch_session(&self, _: SessionId, _: Timestamp, _: Timestamp) -> StorageResult<()> {
        unavailable()
    }

    async fn find_session_by_token_hash(&self, _: &TokenHash) -> StorageResult<Option<Session>> {
        unavailable()
    }

    async fn find_session_by_id(&self, _: SessionId) -> StorageResult<Option<Session>> {
        unavailable()
    }

    async fn list_for_user(&self, _: UserId) -> StorageResult<Vec<Session>> {
        unavailable()
    }

    async fn delete_session(&self, _: SessionId) -> StorageResult<()> {
        unavailable()
    }

    async fn delete_sessions_for_user(
        &self,
        _: UserId,
        _: Option<SessionId>,
    ) -> StorageResult<u64> {
        unavailable()
    }

    async fn delete_sessions_for_passkey(&self, _: UserId, _: &[u8]) -> StorageResult<u64> {
        unavailable()
    }

    async fn purge_expired(&self, _: Timestamp) -> StorageResult<u64> {
        unavailable()
    }
}
