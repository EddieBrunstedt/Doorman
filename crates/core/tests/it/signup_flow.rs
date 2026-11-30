use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use doorman_core::audit::{
    AuditEventKind, RedemptionFailureReason, SecretKind, SignupFailureReason,
};
use doorman_core::clock::Clock;
use doorman_core::destructive::DestructiveAction;
use doorman_core::email::{EmailAddress, EmailContent, EmailTemplates};
use doorman_core::error::{Error, Result, StorageError};
use doorman_core::memory::InMemoryRateLimiter;
use doorman_core::rate_limit::{RateLimitPolicy, RateLimiter, RateLimiting, RateLimits};
use doorman_core::session::{RequestTransport, SessionContext};
use doorman_core::signup::{SignupConfig, SignupDecision, SignupPolicy};
use doorman_core::storage::{PasskeyStore, StoredPasskey, UserId, UserStore};
use doorman_test_support::{MockClock, request_context};
use jiff::SignedDuration;

use crate::common::{
    Harness, NeverDelivers, SIGNUP_URL, USER_URL, authenticator, kinds, make_user, provision_user,
    session_for, token_from_email, ts, within_deadline,
};

#[tokio::test]
async fn request_sends_signup_link_without_creating_a_user() {
    let h = Harness::fresh();
    h.signup
        .request_signup("Alice@Example.com", None, request_context())
        .await
        .expect("request");
    h.drain().await;

    assert!(
        h.users
            .find_user_by_email("alice@example.com")
            .await
            .expect("find user")
            .is_none(),
        "no user row exists before signup finishes",
    );
    assert_eq!(h.email.sent().len(), 1, "signup email queued");
    assert_eq!(h.email.sent()[0].to, "alice@example.com");
    assert_eq!(h.email.sent()[0].subject, "Finish signing up");
    assert_eq!(
        kinds(&h.audit.events()).last(),
        Some(&AuditEventKind::SignupRequested),
    );

    let token = token_from_email(&h.email.sent()[0].body_text, SIGNUP_URL);
    h.signup
        .redeem_signup_link(&token, request_context())
        .await
        .expect("token persisted: the emailed link redeems");
    assert!(
        h.users
            .find_user_by_email("alice@example.com")
            .await
            .expect("find user")
            .is_none(),
        "no user row exists after redeem either",
    );
}

#[tokio::test]
async fn concurrent_requests_for_one_new_email_both_succeed() {
    let h = Harness::fresh();

    let (first, second) = tokio::join!(
        async {
            let res = h
                .signup
                .request_signup("race@example.com", None, request_context())
                .await;
            h.drain().await;
            res
        },
        async {
            let res = h
                .signup
                .request_signup("race@example.com", None, request_context())
                .await;
            h.drain().await;
            res
        },
    );
    first.expect("first request");
    second.expect("second request");

    let sent = h.email.sent();
    assert_eq!(sent.len(), 2, "one link per request");
    let token = token_from_email(&sent[1].body_text, SIGNUP_URL);
    h.signup
        .redeem_signup_link(&token, request_context())
        .await
        .expect("a link redeems");
}

#[tokio::test]
async fn request_for_email_with_passkeys_is_silent_and_audited() {
    let h = Harness::fresh();
    let user = provision_user(&h, "alice@example.com").await;
    let emails_before = h.email.sent().len();

    h.signup
        .request_signup("alice@example.com", None, request_context())
        .await
        .expect("silent ok");
    h.drain().await;
    assert_eq!(h.email.sent().len(), emails_before, "no extra link sent");

    assert_eq!(
        kinds(&h.audit.events()).last(),
        Some(&AuditEventKind::SignupFailed {
            user_id: user.id,
            reason: SignupFailureReason::SignupFinished,
        }),
        "silent request still audited",
    );
}

#[tokio::test]
async fn request_before_signup_finished_keeps_prior_link_alive_until_signup_finishes() {
    let h = Harness::fresh();
    h.signup
        .request_signup("alice@example.com", None, request_context())
        .await
        .expect("first request");
    h.drain().await;
    assert_eq!(h.email.sent().len(), 1, "first link sent");
    let first_token = token_from_email(&h.email.sent()[0].body_text, SIGNUP_URL);

    h.signup
        .request_signup("alice@example.com", None, request_context())
        .await
        .expect("reissue");
    h.drain().await;
    assert_eq!(h.email.sent().len(), 2, "fresh link re-sent");

    let second_token = token_from_email(&h.email.sent()[1].body_text, SIGNUP_URL);
    assert_ne!(first_token, second_token, "a fresh token was minted");

    // The earlier link still redeems if it arrives after a second request.
    let started = h
        .signup
        .redeem_signup_link(&first_token, request_context())
        .await
        .expect("prior token still redeems before signup finishes");
    h.signup
        .finish_signup(
            &started.challenge_id,
            &authenticator().do_registration(started.options),
            None,
            RequestTransport::Cookie,
            request_context(),
        )
        .await
        .expect("finish signup");

    // Once signup has finished, any remaining signup link for the address is refused.
    let err = h
        .signup
        .redeem_signup_link(&second_token, request_context())
        .await
        .expect_err("second token refused once signup finished");
    assert!(matches!(err, Error::InvalidEmailLink));
    assert_last_refused_as_signup_finished(&h, SecretKind::SignupLink);

    let signup_requested = kinds(&h.audit.events())
        .into_iter()
        .filter(|k| matches!(k, AuditEventKind::SignupRequested))
        .count();
    assert_eq!(signup_requested, 2, "both requests audited");
}

#[tokio::test]
async fn request_after_signup_finished_sends_no_link_even_without_passkeys() {
    let h = Harness::fresh();
    let user = provision_user(&h, "alice@example.com").await;
    h.passkeys
        .delete_passkeys_for_user(user.id)
        .await
        .expect("drop every passkey");
    let mail_before = h.email.sent().len();

    h.signup
        .request_signup("alice@example.com", None, request_context())
        .await
        .expect("silent ok");
    h.drain().await;

    assert_eq!(h.email.sent().len(), mail_before, "no signup link sent");
    assert_eq!(
        kinds(&h.audit.events()).last(),
        Some(&AuditEventKind::SignupFailed {
            user_id: user.id,
            reason: SignupFailureReason::SignupFinished,
        }),
    );
}

fn last_signup_token(h: &Harness) -> String {
    let mail = h
        .email
        .sent()
        .into_iter()
        .rev()
        .find(|e| e.subject == "Finish signing up")
        .expect("signup link queued");
    token_from_email(&mail.body_text, SIGNUP_URL)
}

fn assert_last_refused_as_signup_finished(h: &Harness, secret: SecretKind) {
    let last = h.audit.events().last().map(|e| e.kind.clone());
    assert!(
        matches!(
            last,
            Some(AuditEventKind::RedemptionFailed {
                user_id: None,
                secret: s,
                reason: RedemptionFailureReason::SignupFinished,
            }) if s == secret
        ),
        "expected {secret:?} refused as signup finished, got {last:?}",
    );
}

#[tokio::test]
async fn signup_link_issued_before_signup_finished_is_refused_after() {
    let h = Harness::fresh();
    h.signup
        .request_signup("alice@example.com", None, request_context())
        .await
        .expect("first request");
    h.drain().await;
    let started = h
        .signup
        .redeem_signup_link(&last_signup_token(&h), request_context())
        .await
        .expect("redeem first link");
    h.signup
        .request_signup("alice@example.com", None, request_context())
        .await
        .expect("second request");
    h.drain().await;
    let spare = last_signup_token(&h);
    let outcome = h
        .signup
        .finish_signup(
            &started.challenge_id,
            &authenticator().do_registration(started.options),
            None,
            RequestTransport::Cookie,
            request_context(),
        )
        .await
        .expect("finish signup");

    let err = h
        .signup
        .redeem_signup_link(&spare, request_context())
        .await
        .expect_err("the spare link no longer reaches the user");
    assert!(matches!(err, Error::InvalidEmailLink), "{err:?}");
    assert_last_refused_as_signup_finished(&h, SecretKind::SignupLink);
    assert_eq!(
        h.passkeys
            .list_passkeys_for_user(outcome.user.id)
            .await
            .expect("list passkeys")
            .len(),
        1,
    );
}

#[tokio::test]
async fn signup_registration_cannot_finish_once_signup_finished_elsewhere() {
    let h = Harness::fresh();
    h.signup
        .request_signup("alice@example.com", None, request_context())
        .await
        .expect("request");
    h.drain().await;
    let started = h
        .signup
        .redeem_signup_link(&last_signup_token(&h), request_context())
        .await
        .expect("redeem");
    // Stands in for a racing signup that created the user first.
    let user = make_user(&h, "alice@example.com").await;

    let err = h
        .signup
        .finish_signup(
            &started.challenge_id,
            &authenticator().do_registration(started.options),
            None,
            RequestTransport::Cookie,
            request_context(),
        )
        .await
        .expect_err("a signup registration never reaches a user who finished signup");
    assert!(matches!(err, Error::InvalidPasskeyChallenge), "{err:?}");
    assert_last_refused_as_signup_finished(&h, SecretKind::RegistrationChallenge);
    assert!(
        h.passkeys
            .list_passkeys_for_user(user.id)
            .await
            .expect("list passkeys")
            .is_empty(),
    );
}

#[tokio::test]
async fn redeem_starts_passkey_registration() {
    let h = Harness::fresh();
    h.signup
        .request_signup("user@example.com", None, request_context())
        .await
        .expect("request");
    h.drain().await;
    let token = token_from_email(&h.email.sent()[0].body_text, SIGNUP_URL);

    let outcome = h
        .signup
        .redeem_signup_link(&token, request_context())
        .await
        .expect("redeem");
    let _ = outcome.challenge_id;
    let _ = outcome.options;

    let err = h
        .signup
        .redeem_signup_link(&token, request_context())
        .await
        .expect_err("token redeemed: the link cannot be replayed");
    assert!(matches!(err, Error::InvalidEmailLink));
    assert!(
        h.users
            .find_user_by_email("user@example.com")
            .await
            .expect("find user")
            .is_none(),
        "no user row exists until the passkey ceremony finishes",
    );
    assert!(
        kinds(&h.audit.events())
            .iter()
            .any(|k| matches!(k, AuditEventKind::SignupLinkRedeemed)),
    );
}

#[tokio::test]
async fn finish_sends_no_security_notice() {
    let h = Harness::fresh();
    h.signup
        .request_signup("alice@example.com", None, request_context())
        .await
        .expect("request");
    h.drain().await;
    let token = token_from_email(&h.email.sent()[0].body_text, SIGNUP_URL);
    let started = h
        .signup
        .redeem_signup_link(&token, request_context())
        .await
        .expect("redeem");

    let mail_before_finish = h.email.sent().len();
    let outcome = h
        .signup
        .finish_signup(
            &started.challenge_id,
            &authenticator().do_registration(started.options),
            Some("alice device".into()),
            RequestTransport::Cookie,
            request_context(),
        )
        .await
        .expect("finish");

    assert_eq!(
        h.users
            .find_user_by_email("alice@example.com")
            .await
            .expect("find user"),
        Some(outcome.user),
        "user row created once signup finished",
    );
    assert_eq!(h.email.sent().len(), mail_before_finish);
}

#[tokio::test]
async fn request_rejects_invalid_email() {
    let h = Harness::fresh();
    let err = h
        .signup
        .request_signup("not-an-email", None, request_context())
        .await
        .expect_err("invalid");
    assert!(matches!(err, Error::InvalidEmail));
}

#[tokio::test]
async fn request_response_shape_is_identical_known_unknown_and_on_send_failure() {
    let h = Harness::fresh();

    h.signup
        .request_signup("fresh@example.com", None, request_context())
        .await
        .expect("unknown address Ok");
    h.drain().await;
    h.signup
        .request_signup("fresh@example.com", None, request_context())
        .await
        .expect("known address Ok");
    h.drain().await;

    h.email.fail_after_successful_sends(h.email.sent().len());
    h.signup
        .request_signup("another@example.com", None, request_context())
        .await
        .expect("unknown address Ok despite send failure");
    h.signup
        .request_signup("fresh@example.com", None, request_context())
        .await
        .expect("known address Ok despite send failure");
    h.drain().await;

    assert!(
        h.users
            .find_user_by_email("another@example.com")
            .await
            .expect("find user")
            .is_none(),
        "no user row created when signup was never finished",
    );
}

struct BrandedEmails;

impl EmailTemplates for BrandedEmails {
    fn signup_email(&self, _email: &EmailAddress, url: &str) -> EmailContent {
        EmailContent {
            subject: "Acme signup".to_string(),
            body_text: format!("Open {url}"),
            body_html: Some(format!("<a href=\"{url}\">Open</a>")),
        }
    }
}

#[tokio::test]
async fn custom_emails_override_signup_subject_and_html() {
    let h = Harness::builder()
        .email_templates(Arc::new(BrandedEmails))
        .build();

    h.signup
        .request_signup("user@example.com", None, request_context())
        .await
        .expect("request");
    h.drain().await;

    let sent = h.email.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].subject, "Acme signup");
    assert!(sent[0].body_text.starts_with("Open "));
    assert!(sent[0].body_html.is_some());
}

enum StubOutcome {
    Allow,
    DenySilently,
    Deny(Option<String>),
    Error,
}

#[derive(Clone)]
struct StubCall {
    email: String,
    invite_token: Option<String>,
}

struct StubPolicy {
    outcome: StubOutcome,
    calls: Mutex<Vec<StubCall>>,
}

impl StubPolicy {
    fn new(outcome: StubOutcome) -> Arc<Self> {
        Arc::new(Self {
            outcome,
            calls: Mutex::new(Vec::new()),
        })
    }

    fn calls(&self) -> Vec<StubCall> {
        self.calls.lock().expect("policy calls lock").clone()
    }
}

#[async_trait]
impl SignupPolicy for StubPolicy {
    async fn evaluate(
        &self,
        email: &EmailAddress,
        invite_token: Option<&str>,
        _context: &SessionContext,
    ) -> Result<SignupDecision> {
        self.calls
            .lock()
            .expect("policy calls lock")
            .push(StubCall {
                email: email.as_str().to_owned(),
                invite_token: invite_token.map(ToOwned::to_owned),
            });
        match &self.outcome {
            StubOutcome::Allow => Ok(SignupDecision::Allow),
            StubOutcome::DenySilently => Ok(SignupDecision::DenySilently),
            StubOutcome::Deny(reason) => Ok(SignupDecision::Deny {
                reason: reason.clone(),
            }),
            StubOutcome::Error => Err(Error::Storage(StorageError::msg("invite store down"))),
        }
    }
}

fn harness_with_policy(policy: Arc<dyn SignupPolicy>) -> Harness {
    Harness::builder()
        .signup_config(SignupConfig {
            policy,
            ..SignupConfig::default()
        })
        .build()
}

#[tokio::test]
async fn default_open_policy_completes_signup() {
    let h = Harness::fresh();
    h.signup
        .request_signup("open@example.com", None, request_context())
        .await
        .expect("default-open request succeeds");
    h.drain().await;

    assert_eq!(h.email.sent().len(), 1, "signup link sent");
    let started = h
        .signup
        .redeem_signup_link(&last_signup_token(&h), request_context())
        .await
        .expect("redeem");
    h.signup
        .finish_signup(
            &started.challenge_id,
            &authenticator().do_registration(started.options),
            None,
            RequestTransport::Cookie,
            request_context(),
        )
        .await
        .expect("finish");
    assert!(
        h.users
            .find_user_by_email("open@example.com")
            .await
            .expect("find user")
            .is_some(),
        "user created once signup finishes under the open policy"
    );
}

#[tokio::test]
async fn deny_silently_returns_ok_without_email_or_user() {
    let policy = StubPolicy::new(StubOutcome::DenySilently);
    let h = harness_with_policy(policy.clone());

    h.signup
        .request_signup("blocked@example.com", None, request_context())
        .await
        .expect("silent denial returns Ok");
    h.drain().await;

    assert_eq!(h.email.sent().len(), 0, "no link sent on silent denial");
    assert!(
        h.users
            .find_user_by_email("blocked@example.com")
            .await
            .expect("find user")
            .is_none(),
        "no user provisioned on silent denial"
    );
    assert!(
        matches!(
            kinds(&h.audit.events()).last(),
            Some(AuditEventKind::SignupDenied)
        ),
        "silent denial is audited"
    );
}

#[tokio::test]
async fn deny_returns_typed_error_without_email_or_user() {
    let policy = StubPolicy::new(StubOutcome::Deny(Some("not on the allowlist".into())));
    let h = harness_with_policy(policy.clone());

    let err = h
        .signup
        .request_signup("blocked@example.com", None, request_context())
        .await
        .expect_err("deny surfaces a typed error");
    assert!(matches!(err, Error::SignupNotAllowed));

    assert_eq!(h.email.sent().len(), 0, "no link sent on denial");
    assert!(
        h.users
            .find_user_by_email("blocked@example.com")
            .await
            .expect("find user")
            .is_none(),
        "no user provisioned on denial"
    );
    assert!(matches!(
        kinds(&h.audit.events()).last(),
        Some(AuditEventKind::SignupDenied)
    ));
}

#[tokio::test]
async fn invite_token_is_passed_through_verbatim() {
    let policy = StubPolicy::new(StubOutcome::Allow);
    let h = harness_with_policy(policy.clone());

    h.signup
        .request_signup(
            "invited@example.com",
            Some("opaque-invite-blob-123"),
            request_context(),
        )
        .await
        .expect("request");
    h.signup
        .request_signup("walkin@example.com", None, request_context())
        .await
        .expect("request");

    let calls = policy.calls();
    assert_eq!(calls.len(), 2, "policy evaluated on every request");
    assert_eq!(calls[0].email, "invited@example.com");
    assert_eq!(
        calls[0].invite_token.as_deref(),
        Some("opaque-invite-blob-123"),
        "token handed to the policy byte-for-byte",
    );
    assert_eq!(calls[1].invite_token, None, "absent token arrives as None");
}

#[tokio::test]
async fn policy_error_propagates_and_provisions_nothing() {
    let policy = StubPolicy::new(StubOutcome::Error);
    let h = harness_with_policy(policy.clone());

    let err = h
        .signup
        .request_signup("err@example.com", None, request_context())
        .await
        .expect_err("policy store failure propagates");
    assert!(matches!(err, Error::Storage(_)));

    assert_eq!(
        h.email.sent().len(),
        0,
        "no link sent when the policy errors"
    );
    assert!(
        h.users
            .find_user_by_email("err@example.com")
            .await
            .expect("find user")
            .is_none(),
        "no user provisioned when the policy errors"
    );
}

#[tokio::test]
async fn denied_attempt_still_spends_rate_limit_budget() {
    let clock_for_limiter = Arc::new(MockClock::new(ts(2026, 1, 1)));
    let limiter = Arc::new(InMemoryRateLimiter::new(
        clock_for_limiter as Arc<dyn Clock>,
    )) as Arc<dyn RateLimiter>;
    let policy = StubPolicy::new(StubOutcome::Deny(None));
    let h = Harness::builder()
        .rate_limiting(RateLimiting::Enforced {
            limiter,
            limits: RateLimits {
                signup_request_per_ip: Some(RateLimitPolicy::new(1, Duration::from_secs(60 * 60))),
                ..RateLimits::disabled()
            },
        })
        .signup_config(SignupConfig {
            policy: policy.clone(),
            ..SignupConfig::default()
        })
        .build();

    let ctx = SessionContext::new("7.7.7.7".parse().expect("ip"), None);

    let first = h
        .signup
        .request_signup("a@example.com", None, ctx.clone())
        .await
        .expect_err("first attempt denied by policy");
    assert!(matches!(first, Error::SignupNotAllowed));

    let second = h
        .signup
        .request_signup("b@example.com", None, ctx)
        .await
        .expect_err("second attempt rejected by the spent budget");
    assert!(matches!(second, Error::RateLimited { .. }));

    assert_eq!(
        policy.calls().len(),
        1,
        "policy not reached once budget spent"
    );
}

#[tokio::test]
async fn a_signup_request_answers_as_fast_for_a_new_address_as_for_a_user() {
    let h = Harness::builder()
        .email_sender(Arc::new(NeverDelivers))
        .build();
    make_user(&h, "alice@example.com").await;

    let answered = |email: &'static str| {
        let signup = h.signup.clone();
        async move {
            tokio::time::timeout(
                Duration::from_millis(500),
                signup.request_signup(email, None, request_context()),
            )
            .await
            .is_ok()
        }
    };

    assert!(answered("alice@example.com").await);
    assert!(
        answered("new@example.com").await,
        "the answer for an address nobody holds waits on the email sender, and the answer for a user's doesn't",
    );
}

#[tokio::test]
async fn a_signup_nobody_finishes_leaves_no_user_behind() {
    let h = Harness::fresh();

    // Case 1: signup link never opened.
    h.signup
        .request_signup("squatted-unopened@example.com", None, request_context())
        .await
        .expect("request unopened");
    h.drain().await;

    // Case 2: signup link redeemed, WebAuthn ceremony abandoned.
    h.signup
        .request_signup("squatted-abandoned@example.com", None, request_context())
        .await
        .expect("request abandoned");
    h.drain().await;
    let abandoned_token = last_signup_token(&h);
    let _started = h
        .signup
        .redeem_signup_link(&abandoned_token, request_context())
        .await
        .expect("redeem abandoned");

    // Both expiring rows expire and are purged cleanly.
    h.clock.advance(SignedDuration::from_hours(24 * 30));
    let summary = h.storage.expiring.purge_all_expired(h.clock.now()).await;
    assert_eq!(summary.email_links.expect("purge links"), 1);
    assert_eq!(summary.passkey_challenges.expect("purge challenges"), 1);
    assert!(h.email_links.is_empty(), "no signup link left behind");

    // Neither address has a user row, and an existing user can change their email to each one.
    let alice = provision_user(&h, "alice@example.com").await;
    let session = session_for(&h, &alice).await;
    for target in [
        "squatted-unopened@example.com",
        "squatted-abandoned@example.com",
    ] {
        assert!(
            h.users
                .find_user_by_email(target)
                .await
                .expect("find")
                .is_none(),
            "{target} has no user row",
        );
        let mail_before = h.email.sent().len();
        h.session_manager
            .perform(
                &session,
                DestructiveAction::RequestEmailChange {
                    new_email: target.into(),
                },
                None,
                request_context(),
            )
            .await
            .expect("request email change");
        h.drain().await;
        let confirmation = h.email.sent()[mail_before..]
            .iter()
            .find(|e| e.to == target)
            .cloned()
            .expect("confirmation email sent to previously squatted address");
        let token = token_from_email(&confirmation.body_text, USER_URL);
        let outcome = h
            .user
            .confirm_email_change(&token, request_context())
            .await
            .expect("email change completes");
        assert_eq!(outcome.user.email.as_deref(), Some(target));
    }
}

#[tokio::test]
async fn concurrent_signup_finishes_for_one_email_create_exactly_one_user() {
    let h = Harness::fresh();
    for _ in 0..2 {
        h.signup
            .request_signup("race@example.com", None, request_context())
            .await
            .expect("request");
        h.drain().await;
    }
    let sent = h.email.sent();
    let first_started = h
        .signup
        .redeem_signup_link(
            &token_from_email(&sent[0].body_text, SIGNUP_URL),
            request_context(),
        )
        .await
        .expect("redeem first");
    let second_started = h
        .signup
        .redeem_signup_link(
            &token_from_email(&sent[1].body_text, SIGNUP_URL),
            request_context(),
        )
        .await
        .expect("redeem second");
    let first_response = authenticator().do_registration(first_started.options);
    let second_response = authenticator().do_registration(second_started.options);

    let release = h.user_store.hold_user_creates(2);
    let (first, second, _) = within_deadline(async {
        tokio::join!(
            h.signup.finish_signup(
                &first_started.challenge_id,
                &first_response,
                None,
                RequestTransport::Cookie,
                request_context(),
            ),
            h.signup.finish_signup(
                &second_started.challenge_id,
                &second_response,
                None,
                RequestTransport::Cookie,
                request_context(),
            ),
            release.wait(),
        )
    })
    .await;

    let (winner, loser) = match (first, second) {
        (Ok(winner), Err(loser)) | (Err(loser), Ok(winner)) => (winner, loser),
        other => panic!("expected one winner and one refusal, got {other:?}"),
    };
    assert!(matches!(loser, Error::InvalidPasskeyChallenge), "{loser:?}");
    assert_eq!(
        h.users
            .find_user_by_email("race@example.com")
            .await
            .expect("find"),
        Some(winner.user.clone()),
    );
    assert_eq!(
        h.passkeys
            .list_passkeys_for_user(winner.user.id)
            .await
            .expect("list passkeys")
            .len(),
        1,
    );
    assert!(
        kinds(&h.audit.events()).contains(&AuditEventKind::RedemptionFailed {
            user_id: None,
            secret: SecretKind::RegistrationChallenge,
            reason: RedemptionFailureReason::SignupFinished,
        })
    );
}

#[tokio::test]
async fn signup_link_and_challenge_are_refused_once_another_user_claims_the_address() {
    let h = Harness::fresh();
    for _ in 0..2 {
        h.signup
            .request_signup("claimed@example.com", None, request_context())
            .await
            .expect("request");
        h.drain().await;
    }
    let sent = h.email.sent();
    let unopened_link = token_from_email(&sent[0].body_text, SIGNUP_URL);
    let redeemed_link = token_from_email(&sent[1].body_text, SIGNUP_URL);
    let pending = h
        .signup
        .redeem_signup_link(&redeemed_link, request_context())
        .await
        .expect("redeem before address is claimed");

    // Another user changes their email to the address meanwhile.
    let alice = provision_user(&h, "alice@example.com").await;
    let session = session_for(&h, &alice).await;
    let mail_before = h.email.sent().len();
    h.session_manager
        .perform(
            &session,
            DestructiveAction::RequestEmailChange {
                new_email: "claimed@example.com".into(),
            },
            None,
            request_context(),
        )
        .await
        .expect("request email change");
    h.drain().await;
    let confirm_mail = h.email.sent()[mail_before..]
        .iter()
        .find(|e| e.to == "claimed@example.com")
        .cloned()
        .expect("confirmation sent");
    h.user
        .confirm_email_change(
            &token_from_email(&confirm_mail.body_text, USER_URL),
            request_context(),
        )
        .await
        .expect("confirm email change");

    let err = h
        .signup
        .redeem_signup_link(&unopened_link, request_context())
        .await
        .expect_err("unopened signup link refused once address is claimed");
    assert!(matches!(err, Error::InvalidEmailLink), "{err:?}");
    assert_last_refused_as_signup_finished(&h, SecretKind::SignupLink);

    let err = h
        .signup
        .finish_signup(
            &pending.challenge_id,
            &authenticator().do_registration(pending.options),
            None,
            RequestTransport::Cookie,
            request_context(),
        )
        .await
        .expect_err("pending signup challenge refused once address is claimed");
    assert!(matches!(err, Error::InvalidPasskeyChallenge), "{err:?}");
    assert_last_refused_as_signup_finished(&h, SecretKind::RegistrationChallenge);
}

#[tokio::test]
async fn finish_signup_discards_fresh_user_when_passkey_write_fails() {
    let h = Harness::fresh();
    h.signup
        .request_signup("cleanup@example.com", None, request_context())
        .await
        .expect("request");
    h.drain().await;
    let started = h
        .signup
        .redeem_signup_link(&last_signup_token(&h), request_context())
        .await
        .expect("redeem");
    let response = authenticator().do_registration(started.options);

    // Pre-register the same credential ID on another user so `PasskeyStore::add_passkey` fails
    // with a conflict after `UserStore::create_user` succeeds.
    h.passkeys
        .add_passkey(StoredPasskey {
            credential_id: response.raw_id.to_vec(),
            user_id: UserId::new(),
            passkey: b"existing".to_vec(),
            name: None,
            created_at: h.clock.now(),
            last_used_at: None,
            aaguid: None,
            transports: Vec::new(),
            backup_eligible: false,
            backup_state: false,
            recovery_cool_down_until: None,
        })
        .await
        .expect("seed colliding passkey");

    let err = h
        .signup
        .finish_signup(
            &started.challenge_id,
            &response,
            None,
            RequestTransport::Cookie,
            request_context(),
        )
        .await
        .expect_err("duplicate credential ID fails finish");
    assert!(matches!(err, Error::Storage(_)), "{err:?}");
    assert!(
        h.users
            .find_user_by_email("cleanup@example.com")
            .await
            .expect("find")
            .is_none(),
        "fresh user row is discarded when storing its first passkey fails",
    );
}
