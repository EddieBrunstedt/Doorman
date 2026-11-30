use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use doorman_core::audit::{
    AuditEventKind, RecoveryFailureReason, RedemptionFailureReason, SecretKind,
};
use doorman_core::destructive::DestructiveAction;
use doorman_core::email::{EmailContent, EmailTemplates};
use doorman_core::error::Error;
use doorman_core::passkey::PasskeyConfig;
use doorman_core::session::RequestTransport;
use doorman_core::storage::{PasskeyStore, SessionStore, User, UserStore};
use doorman_test_support::request_context;

use crate::common::{
    Harness, NeverDelivers, RECOVERY_URL, authenticator, kinds, last_email_change_token, make_user,
    passkey_config, passkey_count, provision_user, register_passkey, session_count, session_for,
    token_from_email,
};

#[tokio::test]
async fn request_for_registered_email_sends_link_and_notice() {
    let h = Harness::fresh();
    let user = provision_user(&h, "alice@example.com").await;
    let mail_before = h.email.sent().len();

    h.recovery
        .request_recovery("Alice@Example.com", request_context())
        .await
        .expect("recovery request");
    h.drain().await;

    let new = &h.email.sent()[mail_before..];
    assert_eq!(new.len(), 2, "link + notice queued");
    let subjects: Vec<&str> = new.iter().map(|e| e.subject.as_str()).collect();
    let Some(link_email) = new
        .iter()
        .find(|e| e.subject == "Recover access with a new passkey")
    else {
        panic!("recovery link sent ({subjects:?})");
    };
    let Some(requested_notice) = new
        .iter()
        .find(|e| e.subject == "Security notice: recovery requested")
    else {
        panic!("requested notice sent ({subjects:?})");
    };
    assert_ne!(
        link_email.subject.as_str(),
        requested_notice.subject.as_str()
    );
    assert_ne!(
        link_email.body_text.as_str(),
        requested_notice.body_text.as_str(),
    );
    assert!(requested_notice.body_text.contains("request to recover"));
    assert!(requested_notice.body_text.contains("If this was not you"));

    let audit_kinds = kinds(&h.audit.events());
    assert!(audit_kinds.iter().any(|k| matches!(
        k,
        AuditEventKind::RecoveryRequested { user_id: Some(id) } if *id == user.id,
    )));
    h.recovery
        .redeem_recovery_link(
            &token_from_email(&link_email.body_text, RECOVERY_URL),
            request_context(),
        )
        .await
        .expect("recovery token persisted: the emailed link redeems");
}

#[tokio::test]
async fn request_for_unknown_email_sends_nothing_but_audits() {
    let h = Harness::fresh();
    h.recovery
        .request_recovery("ghost@example.com", request_context())
        .await
        .expect("silent ok");
    h.drain().await;

    assert!(h.email.sent().is_empty(), "no link sent for unknown email");
    let events = kinds(&h.audit.events());
    assert!(
        events
            .iter()
            .any(|k| matches!(k, AuditEventKind::RecoveryRequested { user_id: None }))
    );
    assert!(events.iter().any(|k| matches!(
        k,
        AuditEventKind::RecoveryFailed {
            reason: RecoveryFailureReason::UnknownEmail,
            ..
        }
    )));
}

#[tokio::test]
async fn request_before_signup_finished_sends_nothing_but_audits() {
    let h = Harness::fresh();
    h.signup
        .request_signup("alice@example.com", None, request_context())
        .await
        .expect("signup request");
    h.drain().await;
    assert!(
        h.users
            .find_user_by_email("alice@example.com")
            .await
            .expect("find user")
            .is_none(),
        "no user exists before signup finishes",
    );
    let mail_before = h.email.sent().len();

    h.recovery
        .request_recovery("alice@example.com", request_context())
        .await
        .expect("silent ok before signup finished");
    h.drain().await;

    assert_eq!(
        h.email.sent().len(),
        mail_before,
        "no link sent to an address that never finished signup",
    );
    assert!(kinds(&h.audit.events()).iter().any(|k| matches!(
        k,
        AuditEventKind::RecoveryFailed {
            reason: RecoveryFailureReason::UnknownEmail,
            user_id: None,
        },
    )));
}

#[tokio::test]
async fn recovery_started_before_an_email_change_cannot_finish() {
    let h = Harness::fresh();
    let user = provision_user(&h, "old@example.com").await;
    h.recovery
        .request_recovery("old@example.com", request_context())
        .await
        .expect("request recovery");
    h.drain().await;
    let link = h
        .email
        .sent()
        .into_iter()
        .rev()
        .find(|e| e.subject == "Recover access with a new passkey")
        .expect("link queued");
    let started = h
        .recovery
        .redeem_recovery_link(
            &token_from_email(&link.body_text, RECOVERY_URL),
            request_context(),
        )
        .await
        .expect("redeem");

    let session = session_for(&h, &user).await;
    h.session_manager
        .perform(
            &session,
            DestructiveAction::RequestEmailChange {
                new_email: "new@example.com".into(),
            },
            Some(h.proof(&session).await),
            request_context(),
        )
        .await
        .expect("request email change");
    h.drain().await;
    h.user
        .confirm_email_change(&last_email_change_token(&h), request_context())
        .await
        .expect("confirm email change");

    let attestation = authenticator().do_registration(started.options);
    let err = h
        .recovery
        .finish_recovery(
            &started.challenge_id,
            &attestation,
            None,
            RequestTransport::Cookie,
            request_context(),
        )
        .await
        .expect_err("the recovery's address is no longer the user's");
    assert!(matches!(err, Error::InvalidPasskeyChallenge), "got {err:?}");
    assert_eq!(passkey_count(&h, user.id).await, 1);
    assert!(kinds(&h.audit.events()).iter().any(|k| matches!(
        k,
        AuditEventKind::RedemptionFailed {
            user_id: Some(id),
            secret: SecretKind::RegistrationChallenge,
            reason: RedemptionFailureReason::EmailChanged,
        } if *id == user.id,
    )));
}

#[tokio::test]
async fn finish_sends_only_the_recovery_completed_notice() {
    let h = Harness::fresh();
    provision_user(&h, "alice@example.com").await;
    h.recovery
        .request_recovery("alice@example.com", request_context())
        .await
        .expect("request");
    h.drain().await;
    let link = h
        .email
        .sent()
        .into_iter()
        .rev()
        .find(|e| e.subject == "Recover access with a new passkey")
        .expect("link queued");
    let token = token_from_email(&link.body_text, RECOVERY_URL);
    let started = h
        .recovery
        .redeem_recovery_link(&token, request_context())
        .await
        .expect("redeem");

    let mail_before_finish = h.email.sent().len();
    h.recovery
        .finish_recovery(
            &started.challenge_id,
            &authenticator().do_registration(started.options),
            Some("backup device".into()),
            RequestTransport::Cookie,
            request_context(),
        )
        .await
        .expect("finish");

    let sent = h.email.sent();
    let subjects: Vec<&str> = sent[mail_before_finish..]
        .iter()
        .map(|e| e.subject.as_str())
        .collect();
    assert_eq!(subjects, vec!["Security notice: recovery completed"]);
    let completed = &sent[mail_before_finish].body_text;
    assert!(completed.contains("A recovery just completed"));
    assert!(completed.contains("If this was not you"));
}

#[tokio::test]
async fn notice_send_failure_does_not_undo_successful_finish() {
    let h = Harness::fresh();
    let user = provision_user(&h, "alice@example.com").await;
    h.recovery
        .request_recovery("alice@example.com", request_context())
        .await
        .expect("request");
    h.drain().await;
    let link = h
        .email
        .sent()
        .into_iter()
        .rev()
        .find(|e| e.subject == "Recover access with a new passkey")
        .expect("link queued");
    let token = token_from_email(&link.body_text, RECOVERY_URL);
    let started = h
        .recovery
        .redeem_recovery_link(&token, request_context())
        .await
        .expect("redeem");
    let passkeys_before = passkey_count(&h, user.id).await;
    let sessions_before = session_count(&h, user.id).await;

    let mail_before_finish = h.email.sent().len();
    h.email.fail_after_successful_sends(mail_before_finish);

    h.recovery
        .finish_recovery(
            &started.challenge_id,
            &authenticator().do_registration(started.options),
            Some("failing notices device".into()),
            RequestTransport::Cookie,
            request_context(),
        )
        .await
        .expect("finish still succeeds");

    assert_eq!(
        passkey_count(&h, user.id).await,
        passkeys_before + 1,
        "passkey still stored"
    );
    assert_eq!(
        session_count(&h, user.id).await,
        sessions_before + 1,
        "session still issued"
    );
    assert_eq!(
        h.email.sent().len(),
        mail_before_finish,
        "failed notice was not captured",
    );
}

#[tokio::test]
async fn request_rejects_invalid_email() {
    let h = Harness::fresh();
    let err = h
        .recovery
        .request_recovery("not-an-email", request_context())
        .await
        .expect_err("invalid email");
    assert!(matches!(err, Error::InvalidEmail));
}

#[tokio::test]
async fn a_later_recovery_request_keeps_an_earlier_unopened_link_alive() {
    let h = Harness::fresh();
    let _ = provision_user(&h, "alice@example.com").await;

    h.recovery
        .request_recovery("alice@example.com", request_context())
        .await
        .expect("first");
    h.drain().await;
    let first_link = h
        .email
        .sent()
        .into_iter()
        .rev()
        .find(|e| e.subject == "Recover access with a new passkey")
        .expect("first link");
    let first_token = token_from_email(&first_link.body_text, RECOVERY_URL);

    h.recovery
        .request_recovery("alice@example.com", request_context())
        .await
        .expect("second");
    h.drain().await;

    h.recovery
        .redeem_recovery_link(&first_token, request_context())
        .await
        .expect("a later recovery request does not invalidate an earlier unopened link");
}

#[tokio::test]
async fn finishing_recovery_invalidates_remaining_recovery_links_without_touching_email_change() {
    let h = Harness::fresh();
    let user = provision_user(&h, "alice@example.com").await;
    let session = session_for(&h, &user).await;

    h.session_manager
        .perform(
            &session,
            DestructiveAction::RequestEmailChange {
                new_email: "alice-new@example.com".into(),
            },
            Some(h.proof(&session).await),
            request_context(),
        )
        .await
        .expect("request email change");
    h.drain().await;
    let email_change_token = last_email_change_token(&h);

    for _ in 0..2 {
        h.recovery
            .request_recovery("alice@example.com", request_context())
            .await
            .expect("request recovery");
    }
    h.drain().await;
    let recovery_tokens: Vec<String> = h
        .email
        .sent()
        .into_iter()
        .filter(|e| e.subject == "Recover access with a new passkey")
        .map(|e| token_from_email(&e.body_text, RECOVERY_URL))
        .collect();
    assert_eq!(recovery_tokens.len(), 2);

    let started = h
        .recovery
        .redeem_recovery_link(&recovery_tokens[0], request_context())
        .await
        .expect("redeem first recovery link");
    let attestation = authenticator().do_registration(started.options);
    h.recovery
        .finish_recovery(
            &started.challenge_id,
            &attestation,
            None,
            RequestTransport::Cookie,
            request_context(),
        )
        .await
        .expect("finish recovery");

    let err = h
        .recovery
        .redeem_recovery_link(&recovery_tokens[1], request_context())
        .await
        .expect_err("remaining recovery link is invalidated when recovery finishes");
    assert!(matches!(err, Error::InvalidEmailLink), "got {err:?}");

    h.user
        .confirm_email_change(&email_change_token, request_context())
        .await
        .expect("finishing recovery leaves another session's email-change link intact");
}

#[tokio::test]
async fn request_response_shape_is_identical_known_unknown_and_on_send_failure() {
    let h = Harness::fresh();
    let _ = provision_user(&h, "known@example.com").await;

    h.recovery
        .request_recovery("ghost@example.com", request_context())
        .await
        .expect("unknown Ok");
    h.recovery
        .request_recovery("known@example.com", request_context())
        .await
        .expect("known Ok");
    h.drain().await;

    let first_link = h
        .email
        .sent()
        .into_iter()
        .rev()
        .find(|e| e.subject == "Recover access with a new passkey")
        .expect("first link sent");
    let first_token = token_from_email(&first_link.body_text, RECOVERY_URL);

    h.email.fail_after_successful_sends(h.email.sent().len());
    h.recovery
        .request_recovery("known@example.com", request_context())
        .await
        .expect("known Ok despite send failures");
    h.recovery
        .request_recovery("ghost@example.com", request_context())
        .await
        .expect("unknown Ok despite send failures");
    h.drain().await;

    let bounced_link = h
        .email
        .bounced()
        .into_iter()
        .find(|e| e.subject == "Recover access with a new passkey")
        .expect("the second link was attempted");
    h.recovery
        .redeem_recovery_link(&first_token, request_context())
        .await
        .expect("the earlier link stays live alongside the later one");
    h.recovery
        .redeem_recovery_link(
            &token_from_email(&bounced_link.body_text, RECOVERY_URL),
            request_context(),
        )
        .await
        .expect("recovery token issued despite send failure");
}

struct BrandedEmails;

impl EmailTemplates for BrandedEmails {
    fn recovery_email(&self, _user: &User, url: &str) -> EmailContent {
        EmailContent {
            subject: "Acme recovery".to_string(),
            body_text: format!("Open {url}"),
            body_html: Some(format!("<a href=\"{url}\">Open</a>")),
        }
    }

    fn recovery_requested_notice_email(&self, _user: &User) -> EmailContent {
        EmailContent {
            subject: "Acme recovery requested".to_string(),
            body_text: "Recovery requested".to_string(),
            body_html: None,
        }
    }

    fn recovery_completed_notice_email(&self, _user: &User) -> EmailContent {
        EmailContent {
            subject: "Acme recovery completed".to_string(),
            body_text: "Recovery completed".to_string(),
            body_html: None,
        }
    }
}

#[tokio::test]
async fn a_recovery_leaves_the_users_other_passkeys_and_sessions_alone() {
    let h = Harness::fresh();
    let user = make_user(&h, "alice@example.com").await;
    let mut existing_wa = authenticator();
    let existing = register_passkey(&h, user.id, &mut existing_wa, Some("primary")).await;
    let existing_session = session_for(&h, &user).await;

    h.recovery
        .request_recovery("alice@example.com", request_context())
        .await
        .expect("request");
    h.drain().await;
    let link = h
        .email
        .sent()
        .into_iter()
        .rev()
        .find(|e| e.subject == "Recover access with a new passkey")
        .expect("link queued");
    let token = token_from_email(&link.body_text, RECOVERY_URL);
    let started = h
        .recovery
        .redeem_recovery_link(&token, request_context())
        .await
        .expect("redeem");
    let mut recovery_wa = authenticator();
    let attestation = recovery_wa.do_registration(started.options);
    let outcome = h
        .recovery
        .finish_recovery(
            &started.challenge_id,
            &attestation,
            Some("recovery device".into()),
            RequestTransport::Cookie,
            request_context(),
        )
        .await
        .expect("finish");
    assert_ne!(outcome.passkey.credential_id, existing.credential_id);
    assert!(
        h.sessions
            .find_session_by_id(existing_session.id)
            .await
            .expect("find session")
            .is_some(),
        "the session from before the recovery stays live",
    );

    let (auth_id, options) = h
        .passkey
        .start_authentication(request_context())
        .await
        .expect("start auth");
    let assertion = existing_wa.do_authentication(options, &existing.credential_id);
    let issued = h
        .passkey
        .finish_authentication(
            &auth_id,
            &assertion,
            RequestTransport::Cookie,
            request_context(),
        )
        .await
        .expect("finish auth")
        .session;
    assert_eq!(issued.session.user_id, user.id);
}

#[tokio::test]
async fn custom_emails_override_recovery_subjects_and_html() {
    let h = Harness::builder()
        .email_templates(Arc::new(BrandedEmails))
        .build();
    let _ = provision_user(&h, "user@example.com").await;
    let mail_before = h.email.sent().len();

    h.recovery
        .request_recovery("user@example.com", request_context())
        .await
        .expect("request");
    h.drain().await;

    let new = &h.email.sent()[mail_before..];
    assert_eq!(new.len(), 2);
    let subjects: Vec<&str> = new.iter().map(|e| e.subject.as_str()).collect();
    assert!(subjects.contains(&"Acme recovery"));
    assert!(subjects.contains(&"Acme recovery requested"));
    assert!(!subjects.contains(&"Acme recovery completed"));
}

fn capped_passkey_config(cap: u32) -> PasskeyConfig {
    PasskeyConfig {
        max_passkeys_per_user: NonZeroU32::new(cap),
        ..passkey_config()
    }
}

#[tokio::test]
async fn recovery_succeeds_when_at_passkey_cap() {
    const CAP: u32 = 2;
    let h = Harness::builder()
        .passkey_config(capped_passkey_config(CAP))
        .build();

    let user = provision_user(&h, "alice@example.com").await;
    let mut filler = authenticator();
    register_passkey(&h, user.id, &mut filler, Some("second device")).await;
    let at_cap = h
        .passkeys
        .list_passkeys_for_user(user.id)
        .await
        .expect("list passkeys")
        .len();
    assert_eq!(at_cap, CAP as usize, "user starts exactly at the cap");

    h.recovery
        .request_recovery("alice@example.com", request_context())
        .await
        .expect("request");
    h.drain().await;
    let link = h
        .email
        .sent()
        .into_iter()
        .rev()
        .find(|e| e.subject == "Recover access with a new passkey")
        .expect("link queued");
    let token = token_from_email(&link.body_text, RECOVERY_URL);

    let started = h
        .recovery
        .redeem_recovery_link(&token, request_context())
        .await
        .expect("redeem");
    let mut recovery_wa = authenticator();
    let attestation = recovery_wa.do_registration(started.options);
    let outcome = h
        .recovery
        .finish_recovery(
            &started.challenge_id,
            &attestation,
            Some("recovery device".into()),
            RequestTransport::Cookie,
            request_context(),
        )
        .await
        .expect("recovery finishes despite the passkey cap");

    assert!(!outcome.session.token.is_empty(), "recovery session issued");
    assert_eq!(outcome.session.session.user_id, user.id);

    let after = h
        .passkeys
        .list_passkeys_for_user(user.id)
        .await
        .expect("list passkeys")
        .len();
    assert_eq!(
        after,
        CAP as usize + 1,
        "recovery added a passkey past the cap"
    );

    let stored = h
        .passkeys
        .find_passkey_by_credential_id(&outcome.passkey.credential_id)
        .await
        .expect("find passkey")
        .expect("recovery passkey stored");
    assert_eq!(stored.user_id, user.id);
}

#[tokio::test]
async fn ordinary_registration_still_rejected_at_cap() {
    const CAP: u32 = 2;
    let h = Harness::builder()
        .passkey_config(capped_passkey_config(CAP))
        .build();

    let user = provision_user(&h, "alice@example.com").await;
    let mut filler = authenticator();
    register_passkey(&h, user.id, &mut filler, Some("second device")).await;
    assert_eq!(
        passkey_count(&h, user.id).await,
        u64::from(CAP),
        "user starts exactly at the cap",
    );

    let session = session_for(&h, &user).await;
    let (challenge_id, ccr) = h
        .session_manager
        .start_passkey_registration(&session, Some(h.proof(&session).await), request_context())
        .await
        .expect("start allowed at the cap");
    let response = filler.do_registration(ccr);
    let err = h
        .session_manager
        .finish_passkey_registration(
            &session,
            &challenge_id,
            &response,
            Some("third device".into()),
            request_context(),
        )
        .await
        .expect_err("ordinary registration rejected at the cap");
    assert!(matches!(
        err,
        Error::ResourceLimitExceeded {
            resource: "passkeys",
            limit: 2,
        }
    ));
    assert_eq!(
        passkey_count(&h, user.id).await,
        u64::from(CAP),
        "no passkey added past the cap",
    );
}

#[tokio::test]
async fn a_recovery_request_answers_as_fast_for_a_user_as_for_nobody() {
    let h = Harness::builder()
        .email_sender(Arc::new(NeverDelivers))
        .build();
    make_user(&h, "alice@example.com").await;

    let answered = |email: &'static str| {
        let recovery = h.recovery.clone();
        async move {
            tokio::time::timeout(
                Duration::from_millis(500),
                recovery.request_recovery(email, request_context()),
            )
            .await
            .is_ok()
        }
    };

    assert!(answered("nobody@example.com").await);
    assert!(
        answered("alice@example.com").await,
        "the answer for an existing user waits on the email sender, and the answer for nobody doesn't",
    );
}
