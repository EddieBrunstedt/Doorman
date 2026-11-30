use std::sync::Arc;
use std::time::Duration;

use doorman_core::Error;
use doorman_core::audit::{AuditEventKind, RedemptionFailureReason, SecretKind};
use doorman_core::clock::Clock;
use doorman_core::destructive::{CurrentSession, DestructiveAction};
use doorman_core::session::{RequestTransport, SessionConfig, SessionExpiry, hash_token};
use doorman_core::storage::{PasskeyChallengeStore, UserStatus, UserStore};
use doorman_test_support::{lifetime, request_context};

use crate::common::{
    Harness, NeverDelivers, SIGNUP_URL, USER_URL, assert_last_redemption_unknown, authenticator,
    kinds, last_email_change_token, logged_in_user, make_user, operator, passkey_count,
    provision_user, session_count, session_for, session_in_cool_down_for, token_from_email,
    within_deadline,
};

#[tokio::test]
async fn email_change_happy_path() {
    let h = Harness::fresh();
    let user = provision_user(&h, "old@example.com").await;
    let session = session_for(&h, &user).await;
    let mail_before = h.email.sent().len();

    h.session_manager
        .perform(
            &session,
            DestructiveAction::RequestEmailChange {
                new_email: "New@Example.com".into(),
            },
            None,
            request_context(),
        )
        .await
        .expect("request email change");
    h.drain().await;

    let sent = h.email.sent();
    let new_mail = &sent[mail_before..];
    assert_eq!(new_mail.len(), 2, "confirmation + old-address notice");

    let confirmation = new_mail
        .iter()
        .find(|e| e.subject == "Confirm your new email address")
        .expect("confirmation email queued");
    assert_eq!(
        confirmation.to, "new@example.com",
        "confirmation goes to the normalized new address",
    );
    let notice = new_mail
        .iter()
        .find(|e| e.subject == "Security notice: email change requested")
        .expect("old-address notice queued");
    assert_eq!(
        notice.to, "old@example.com",
        "notice goes to the old address"
    );

    let pre = h
        .users
        .find_user_by_id(user.id)
        .await
        .expect("find user")
        .expect("user present");
    assert_eq!(pre.email.as_deref(), Some("old@example.com"));

    let token = token_from_email(&confirmation.body_text, USER_URL);
    let mail_before_confirm = h.email.sent().len();
    let updated = h
        .user
        .confirm_email_change(&token, request_context())
        .await
        .expect("confirm email change");
    assert_eq!(updated.user.email.as_deref(), Some("new@example.com"));

    let sent_after_confirm = h.email.sent();
    let completion_mail = &sent_after_confirm[mail_before_confirm..];
    assert_eq!(
        completion_mail.len(),
        1,
        "only the old-address completion notice is sent on confirm",
    );
    assert_eq!(
        completion_mail[0].to, "old@example.com",
        "completion notice goes to the old address",
    );
    assert_eq!(
        completion_mail[0].subject,
        "Security notice: email change completed",
    );
    assert!(
        completion_mail[0].body_text.contains("new@example.com"),
        "completion notice names the new address",
    );

    let stored = h
        .users
        .find_user_by_id(user.id)
        .await
        .expect("find user")
        .expect("user present");
    assert_eq!(stored.email.as_deref(), Some("new@example.com"));

    assert!(matches!(
        h.user.confirm_email_change(&token, request_context()).await,
        Err(Error::InvalidEmailLink),
    ));

    let audit = kinds(&h.audit.events());
    assert!(
        audit
            .iter()
            .any(|k| matches!(k, AuditEventKind::EmailChangeRequested { .. })),
        "request emits an audit event",
    );
    assert!(
        audit
            .iter()
            .any(|k| matches!(k, AuditEventKind::EmailChangeCompleted { .. })),
        "confirm emits an audit event",
    );
}

#[tokio::test]
async fn the_old_address_hears_of_an_email_change_even_when_its_link_fails_to_send() {
    let h = Harness::fresh();
    let user = provision_user(&h, "old@example.com").await;
    let session = session_for(&h, &user).await;
    let mail_before = h.email.sent().len();
    h.email.fail_after_successful_sends(mail_before + 1);

    h.session_manager
        .perform(
            &session,
            DestructiveAction::RequestEmailChange {
                new_email: "new@example.com".into(),
            },
            None,
            request_context(),
        )
        .await
        .expect("email change answers before delivery runs");
    h.drain().await;

    let sent = h.email.sent();
    let delivered: Vec<_> = sent[mail_before..]
        .iter()
        .map(|e| (e.to.as_str(), e.subject.as_str()))
        .collect();
    assert_eq!(
        delivered,
        [("old@example.com", "Security notice: email change requested")],
    );
    let bounced = h.email.bounced();
    assert_eq!(bounced.len(), 1);
    assert_eq!(bounced[0].to, "new@example.com");
    assert_eq!(bounced[0].subject, "Confirm your new email address");

    assert!(
        kinds(&h.audit.events())
            .iter()
            .any(|k| matches!(k, AuditEventKind::EmailChangeRequested { .. })),
        "the request is audited before the link is sent",
    );
}

#[tokio::test]
async fn email_change_confirm_refuses_address_claimed_since_request() {
    let h = Harness::fresh();
    let user = provision_user(&h, "owner@example.com").await;
    let session = session_for(&h, &user).await;
    h.session_manager
        .perform(
            &session,
            DestructiveAction::RequestEmailChange {
                new_email: "wanted@example.com".into(),
            },
            None,
            request_context(),
        )
        .await
        .expect("request email change");
    h.drain().await;
    let token = last_email_change_token(&h);
    let holder = make_user(&h, "wanted@example.com").await;

    let err = h
        .user
        .confirm_email_change(&token, request_context())
        .await
        .expect_err("an address claimed since the request is refused");
    assert!(matches!(err, Error::EmailAlreadyInUse), "got {err:?}");
    let owner = h
        .users
        .find_user_by_email("wanted@example.com")
        .await
        .expect("find holder")
        .expect("holder keeps the address");
    assert_eq!(owner.id, holder.id);
}

#[tokio::test]
async fn signup_finish_losing_the_race_to_an_email_change_is_refused() {
    let h = Harness::fresh();
    let user = provision_user(&h, "owner@example.com").await;
    let session = session_for(&h, &user).await;
    h.session_manager
        .perform(
            &session,
            DestructiveAction::RequestEmailChange {
                new_email: "wanted@example.com".into(),
            },
            None,
            request_context(),
        )
        .await
        .expect("request email change");
    h.drain().await;
    let change_token = last_email_change_token(&h);

    h.signup
        .request_signup("wanted@example.com", None, request_context())
        .await
        .expect("request signup");
    h.drain().await;
    let signup_mail = h
        .email
        .sent()
        .into_iter()
        .rev()
        .find(|e| e.subject == "Finish signing up")
        .expect("signup link queued");
    let started = h
        .signup
        .redeem_signup_link(
            &token_from_email(&signup_mail.body_text, SIGNUP_URL),
            request_context(),
        )
        .await
        .expect("redeem signup link");
    let attestation = authenticator().do_registration(started.options);

    let held = h.user_store.hold_next_user_create();
    let (finished, confirmed) = within_deadline(async {
        tokio::join!(
            h.signup.finish_signup(
                &started.challenge_id,
                &attestation,
                None,
                RequestTransport::Cookie,
                request_context(),
            ),
            async {
                // Wait until `finish_signup` has verified the attestation and is about to create
                // the user row, then claim the address via email change before letting it proceed.
                held.wait().await;
                let confirmed = h
                    .user
                    .confirm_email_change(&change_token, request_context())
                    .await;
                held.wait().await;
                confirmed
            },
        )
    })
    .await;

    let updated = confirmed.expect("the confirm lands first");
    assert_eq!(updated.user.email.as_deref(), Some("wanted@example.com"));
    let err = finished.expect_err("the signup that lost the race is refused");
    assert!(matches!(err, Error::InvalidPasskeyChallenge), "{err:?}");
    let owner = h
        .users
        .find_user_by_email("wanted@example.com")
        .await
        .expect("find holder")
        .expect("the confirmed user holds the address");
    assert_eq!(owner.id, user.id);
    assert_eq!(passkey_count(&h, user.id).await, 1);
}

#[tokio::test]
async fn an_email_change_request_does_not_say_whether_an_address_has_a_user() {
    let h = Harness::fresh();
    let attacker = logged_in_user(&h, "mallory@example.com").await;
    make_user(&h, "alice@example.com").await;

    // Seed an earlier pending link so the test also checks that requesting a taken address
    // invalidates it just as requesting a free address does.
    h.session_manager
        .perform(
            &attacker.session.session,
            DestructiveAction::RequestEmailChange {
                new_email: "mallory-alt@example.com".into(),
            },
            None,
            request_context(),
        )
        .await
        .expect("initial email change");
    h.drain().await;
    let prior_link = last_email_change_token(&h);

    let ask = |new_email: &str| {
        h.session_manager.perform(
            &attacker.session.session,
            DestructiveAction::RequestEmailChange {
                new_email: new_email.to_owned(),
            },
            None,
            request_context(),
        )
    };

    let mail_before_taken = h.email.sent().len();
    let taken = ask("alice@example.com").await.expect("taken answers ok");
    h.drain().await;
    let taken_mail: Vec<_> = h.email.sent()[mail_before_taken..]
        .iter()
        .map(|e| (e.to.as_str().to_owned(), e.subject.clone()))
        .collect();

    assert_eq!(taken, CurrentSession::Kept);
    assert_eq!(
        taken_mail,
        [(
            "mallory@example.com".to_owned(),
            "Security notice: email change requested".to_owned(),
        )],
        "the taken address receives nothing and the caller's own inbox receives the same notice",
    );
    assert!(
        h.email_links.is_empty(),
        "no link row is left behind for a taken address",
    );
    let prior_redeem = h
        .user
        .confirm_email_change(&prior_link, request_context())
        .await;
    assert!(
        matches!(prior_redeem, Err(Error::InvalidEmailLink)),
        "a taken target still invalidates a prior pending link, got {prior_redeem:?}",
    );

    let mail_before_free = h.email.sent().len();
    let free = ask("nobody@example.com").await.expect("free answers ok");
    h.drain().await;
    assert_eq!(taken, free);

    let free_mail: Vec<_> = h.email.sent()[mail_before_free..]
        .iter()
        .map(|e| (e.to.as_str().to_owned(), e.subject.clone()))
        .collect();
    assert_eq!(
        free_mail,
        [
            (
                "mallory@example.com".to_owned(),
                "Security notice: email change requested".to_owned(),
            ),
            (
                "nobody@example.com".to_owned(),
                "Confirm your new email address".to_owned(),
            ),
        ],
    );
}

#[tokio::test]
async fn an_email_change_request_answers_as_fast_for_a_free_address_as_for_a_taken_one() {
    let h = Harness::builder()
        .email_sender(Arc::new(NeverDelivers))
        .build();
    let user = make_user(&h, "mallory@example.com").await;
    let session = session_for(&h, &user).await;
    make_user(&h, "alice@example.com").await;

    let answered = |email: &'static str| {
        let sessions = h.session_manager.clone();
        let session = session.clone();
        async move {
            tokio::time::timeout(
                Duration::from_millis(500),
                sessions.perform(
                    &session,
                    DestructiveAction::RequestEmailChange {
                        new_email: email.to_owned(),
                    },
                    None,
                    request_context(),
                ),
            )
            .await
            .is_ok()
        }
    };

    assert!(answered("alice@example.com").await);
    assert!(
        answered("nobody@example.com").await,
        "an email change request must not wait on the email sender",
    );
}

#[tokio::test]
async fn request_email_change_refused_during_recovery_cool_down() {
    let h = Harness::fresh();
    let user = provision_user(&h, "owner@example.com").await;
    let cool_down_until = h.clock.now() + jiff::SignedDuration::from_hours(24);
    let in_cool_down = session_in_cool_down_for(&h, &user, cool_down_until).await;
    let mail_before = h.email.sent().len();

    let err = h
        .session_manager
        .perform(
            &in_cool_down,
            DestructiveAction::RequestEmailChange {
                new_email: "new@example.com".into(),
            },
            None,
            request_context(),
        )
        .await
        .expect_err("email change must be refused during the cool-down");
    assert!(matches!(err, Error::RecoveryCoolDownActive));
    assert_eq!(
        h.email.sent().len(),
        mail_before,
        "no confirmation link or notice is sent when the gate trips",
    );
}

#[tokio::test]
async fn delete_user_refused_during_recovery_cool_down() {
    let h = Harness::fresh();
    let user = provision_user(&h, "doomed@example.com").await;
    let cool_down_until = h.clock.now() + jiff::SignedDuration::from_hours(24);
    let in_cool_down = session_in_cool_down_for(&h, &user, cool_down_until).await;

    let err = h
        .session_manager
        .perform(
            &in_cool_down,
            DestructiveAction::DeleteUser,
            None,
            request_context(),
        )
        .await
        .expect_err("deletion must be refused during the cool-down");
    assert!(matches!(err, Error::RecoveryCoolDownActive));
    assert!(
        h.users
            .find_user_by_id(user.id)
            .await
            .expect("find user")
            .is_some(),
        "the user is untouched when the gate trips",
    );
    assert_eq!(
        session_count(&h, user.id).await,
        2,
        "the signup session and the one in cool-down are left intact"
    );
}

#[tokio::test]
async fn request_email_change_allowed_once_recovery_cool_down_lapses() {
    let h = Harness::fresh();
    let user = provision_user(&h, "owner@example.com").await;
    let cool_down_until = h.clock.now() + jiff::SignedDuration::from_hours(24);
    let in_cool_down = session_in_cool_down_for(&h, &user, cool_down_until).await;

    let err = h
        .session_manager
        .perform(
            &in_cool_down,
            DestructiveAction::RequestEmailChange {
                new_email: "new@example.com".into(),
            },
            None,
            request_context(),
        )
        .await
        .expect_err("blocked during the cool-down");
    assert!(matches!(err, Error::RecoveryCoolDownActive));

    h.clock.advance(jiff::SignedDuration::from_hours(25));
    let mail_before = h.email.sent().len();
    h.session_manager
        .perform(
            &in_cool_down,
            DestructiveAction::RequestEmailChange {
                new_email: "new@example.com".into(),
            },
            None,
            request_context(),
        )
        .await
        .expect("email change allowed once the cool-down lapses");
    h.drain().await;
    assert!(
        h.email.sent().len() > mail_before,
        "the confirmation email is sent after the cool-down lapses",
    );
    h.user
        .confirm_email_change(&last_email_change_token(&h), request_context())
        .await
        .expect("the confirmation link issued after the cool-down lapses redeems");
}

#[tokio::test]
async fn delete_user_allowed_once_recovery_cool_down_lapses() {
    let h = Harness::fresh();
    let user = provision_user(&h, "doomed@example.com").await;
    let cool_down_until = h.clock.now() + jiff::SignedDuration::from_hours(24);
    let in_cool_down = session_in_cool_down_for(&h, &user, cool_down_until).await;

    let err = h
        .session_manager
        .perform(
            &in_cool_down,
            DestructiveAction::DeleteUser,
            None,
            request_context(),
        )
        .await
        .expect_err("blocked during the cool-down");
    assert!(matches!(err, Error::RecoveryCoolDownActive));

    h.clock.advance(jiff::SignedDuration::from_hours(25));
    h.session_manager
        .perform(
            &in_cool_down,
            DestructiveAction::DeleteUser,
            None,
            request_context(),
        )
        .await
        .expect("deletion allowed once the cool-down lapses");
    assert!(
        h.users
            .find_user_by_id(user.id)
            .await
            .expect("find user")
            .is_none(),
        "the user is deleted after the cool-down lapses",
    );
}

#[tokio::test]
async fn confirm_refused_for_disabled_user() {
    let h = Harness::fresh();
    let user = provision_user(&h, "old@example.com").await;
    let session = session_for(&h, &user).await;
    h.session_manager
        .perform(
            &session,
            DestructiveAction::RequestEmailChange {
                new_email: "new@example.com".into(),
            },
            None,
            request_context(),
        )
        .await
        .expect("request email change");
    h.drain().await;
    let confirmation = h
        .email
        .sent()
        .into_iter()
        .rev()
        .find(|e| e.subject == "Confirm your new email address")
        .expect("confirmation email queued");
    let token = token_from_email(&confirmation.body_text, USER_URL);

    let now = h.clock.now();
    h.users
        .set_user_status(user.id, UserStatus::Disabled { at: now }, now)
        .await
        .expect("disable user");

    let err = h
        .user
        .confirm_email_change(&token, request_context())
        .await
        .expect_err("disabled user must be refused");
    assert!(matches!(err, Error::UserDisabled));

    let stored = h
        .users
        .find_user_by_id(user.id)
        .await
        .expect("find user")
        .expect("user present");
    assert_eq!(stored.email.as_deref(), Some("old@example.com"));
    assert!(
        !kinds(&h.audit.events())
            .iter()
            .any(|k| matches!(k, AuditEventKind::EmailChangeCompleted { .. })),
        "no completion is audited",
    );
}

#[tokio::test]
async fn delete_user_cascades_all_stores() {
    let h = Harness::fresh();
    let user = provision_user(&h, "doomed@example.com").await;
    let session = session_for(&h, &user).await;

    h.session_manager
        .perform(
            &session,
            DestructiveAction::RequestEmailChange {
                new_email: "elsewhere@example.com".into(),
            },
            None,
            request_context(),
        )
        .await
        .expect("request email change");
    h.drain().await;
    let email_change_token = last_email_change_token(&h);
    let (challenge_id, _) = h
        .session_manager
        .start_passkey_registration(&session, None, request_context())
        .await
        .expect("start a pending registration");

    assert_eq!(
        session_count(&h, user.id).await,
        2,
        "signup and the test's own session are active"
    );
    assert_eq!(passkey_count(&h, user.id).await, 1, "signup left a passkey");

    h.session_manager
        .perform(
            &session,
            DestructiveAction::DeleteUser,
            None,
            request_context(),
        )
        .await
        .expect("delete user");

    assert!(
        h.users
            .find_user_by_id(user.id)
            .await
            .expect("find user")
            .is_none(),
        "the user row is gone",
    );
    assert_eq!(session_count(&h, user.id).await, 0, "sessions cascaded");
    assert_eq!(passkey_count(&h, user.id).await, 0, "passkeys cascaded");

    let audit = kinds(&h.audit.events());
    assert!(
        audit
            .iter()
            .any(|k| matches!(k, AuditEventKind::UserDeleted { .. })),
        "deletion emits an audit event",
    );

    let err = h
        .user
        .confirm_email_change(&email_change_token, request_context())
        .await
        .expect_err("the email-change link is gone");
    assert!(matches!(err, Error::InvalidEmailLink));
    assert_last_redemption_unknown(&h, SecretKind::EmailChangeLink);

    assert!(
        h.challenges
            .take_registration(&hash_token(&challenge_id))
            .await
            .expect("take registration")
            .is_none(),
        "the pending ceremony is gone",
    );
}

#[tokio::test]
async fn registration_challenge_outliving_its_user_is_refused() {
    let h = Harness::fresh();
    let user = provision_user(&h, "racing@example.com").await;
    let session = session_for(&h, &user).await;
    let (challenge_id, options) = h
        .session_manager
        .start_passkey_registration(&session, None, request_context())
        .await
        .expect("start a pending registration");
    // Leaves the challenge behind, as a registration started while the delete runs can.
    h.users.delete_user(user.id).await.expect("delete user row");
    let attestation = authenticator().do_registration(options);
    let passkeys_before = passkey_count(&h, user.id).await;
    let audited_before = h.audit.events().len();

    let err = h
        .session_manager
        .finish_passkey_registration(
            &session,
            &challenge_id,
            &attestation,
            None,
            request_context(),
        )
        .await
        .expect_err("a challenge whose user is gone is refused");

    assert!(matches!(err, Error::InvalidPasskeyChallenge), "got {err:?}");
    assert_eq!(
        passkey_count(&h, user.id).await,
        passkeys_before,
        "no passkey stored"
    );
    assert_eq!(
        kinds(&h.audit.events()[audited_before..]),
        vec![AuditEventKind::RedemptionFailed {
            user_id: Some(user.id),
            secret: SecretKind::RegistrationChallenge,
            reason: RedemptionFailureReason::UserNotFound,
        }],
    );
}

#[derive(Debug, Clone, Copy)]
enum SessionEnd {
    RevokeAnotherSession,
    RevokeOtherSessions,
    LogOutEverywhere,
    LogOut,
    RemovePasskey,
    OperatorRevokeSession,
    OperatorRevokeAllSessions,
    Expired,
}

#[tokio::test]
async fn ending_a_session_cancels_the_email_change_it_asked_for() {
    let cases = [
        SessionEnd::RevokeAnotherSession,
        SessionEnd::RevokeOtherSessions,
        SessionEnd::LogOutEverywhere,
        SessionEnd::LogOut,
        SessionEnd::RemovePasskey,
        SessionEnd::OperatorRevokeSession,
        SessionEnd::OperatorRevokeAllSessions,
        SessionEnd::Expired,
    ];

    for end in cases {
        let h = Harness::builder()
            .session_config(SessionConfig {
                expiry: SessionExpiry::absolute(lifetime(Duration::from_secs(60 * 5))),
                ..SessionConfig::default()
            })
            .build();
        let mut victim = logged_in_user(&h, "alice@example.com").await;
        let stolen = victim.session.session.clone();
        let own = victim.log_in_again(&h).await.session;

        h.session_manager
            .perform(
                &stolen,
                DestructiveAction::RequestEmailChange {
                    new_email: "elsewhere@example.net".into(),
                },
                None,
                request_context(),
            )
            .await
            .expect("request email change");
        h.drain().await;
        let link = last_email_change_token(&h);

        match end {
            SessionEnd::RevokeAnotherSession => {
                h.session_manager
                    .perform(
                        &own,
                        DestructiveAction::RevokeAnotherSession { id: stolen.id },
                        None,
                        request_context(),
                    )
                    .await
                    .expect("revoke another session");
            }
            SessionEnd::RevokeOtherSessions => {
                h.session_manager
                    .perform(
                        &own,
                        DestructiveAction::RevokeOtherSessions,
                        None,
                        request_context(),
                    )
                    .await
                    .expect("revoke other sessions");
            }
            SessionEnd::LogOutEverywhere => {
                h.session_manager
                    .perform(
                        &own,
                        DestructiveAction::LogOutEverywhere,
                        None,
                        request_context(),
                    )
                    .await
                    .expect("log out everywhere");
            }
            SessionEnd::LogOut => {
                h.session_manager
                    .log_out(&stolen, request_context())
                    .await
                    .expect("log out");
            }
            SessionEnd::RemovePasskey => {
                h.session_manager
                    .perform(
                        &own,
                        DestructiveAction::RemovePasskey {
                            credential_id: victim.credential_id.clone(),
                        },
                        None,
                        request_context(),
                    )
                    .await
                    .expect("remove passkey");
            }
            SessionEnd::OperatorRevokeSession => {
                h.operator
                    .revoke_session(victim.user.id, stolen.id, operator())
                    .await
                    .expect("operator revoke session");
            }
            SessionEnd::OperatorRevokeAllSessions => {
                h.operator
                    .revoke_all_sessions(victim.user.id, operator())
                    .await
                    .expect("operator revoke all sessions");
            }
            SessionEnd::Expired => {
                // Past the 5-minute session lifetime, still inside the 15-minute link lifetime.
                h.clock.advance(jiff::SignedDuration::from_mins(6));
            }
        }

        let mail_before = h.email.sent().len();
        let audited_before = h.audit.events().len();

        let err = h
            .user
            .confirm_email_change(&link, request_context())
            .await
            .expect_err("an email change must not outlive its requesting session");
        assert!(matches!(err, Error::InvalidEmailLink), "{end:?}: {err:?}");

        let stored = h
            .users
            .find_user_by_id(victim.user.id)
            .await
            .expect("find user")
            .expect("user present");
        assert_eq!(
            stored.email.as_deref(),
            Some("alice@example.com"),
            "{end:?}: email is unchanged",
        );
        assert_eq!(
            h.email.sent().len(),
            mail_before,
            "{end:?}: no email is sent when confirmation is refused",
        );
        assert_eq!(
            kinds(&h.audit.events()[audited_before..]),
            vec![AuditEventKind::RedemptionFailed {
                user_id: Some(victim.user.id),
                secret: SecretKind::EmailChangeLink,
                reason: RedemptionFailureReason::SessionEnded,
            }],
            "{end:?}: refusal is audited as session ended",
        );
    }
}

#[tokio::test]
async fn revoking_another_session_leaves_the_requesting_sessions_email_change_live() {
    let h = Harness::fresh();
    let mut alice = logged_in_user(&h, "alice@example.com").await;
    let own = alice.session.session.clone();
    let stale = alice.log_in_again(&h).await.session;

    h.session_manager
        .perform(
            &own,
            DestructiveAction::RequestEmailChange {
                new_email: "alice-new@example.com".into(),
            },
            None,
            request_context(),
        )
        .await
        .expect("request email change");
    h.drain().await;
    let link = last_email_change_token(&h);

    h.session_manager
        .perform(
            &own,
            DestructiveAction::RevokeAnotherSession { id: stale.id },
            None,
            request_context(),
        )
        .await
        .expect("revoke unrelated session");

    let mail_before = h.email.sent().len();
    let outcome = h
        .user
        .confirm_email_change(&link, request_context())
        .await
        .expect("requesting session is still live");
    assert_eq!(outcome.user.email.as_deref(), Some("alice-new@example.com"));
    let notice = &h.email.sent()[mail_before..];
    assert_eq!(notice.len(), 1);
    assert_eq!(notice[0].to, "alice@example.com");
    assert_eq!(notice[0].subject, "Security notice: email change completed");
}

#[tokio::test]
async fn an_email_change_requested_while_its_session_is_revoked_cannot_confirm() {
    let h = Harness::fresh();
    let mut alice = logged_in_user(&h, "alice@example.com").await;
    let stolen = alice.session.session.clone();
    let own = alice.log_in_again(&h).await.session;

    let held = h.email_link_store.hold_next_link_write();
    let other = h.another_process();
    let (requested, revoked) = within_deadline(async {
        let requested = h
            .session_manager
            .perform(
                &stolen,
                DestructiveAction::RequestEmailChange {
                    new_email: "elsewhere@example.net".into(),
                },
                None,
                request_context(),
            )
            .await;
        held.wait().await;
        let revoked = other
            .sessions
            .perform(
                &own,
                DestructiveAction::RevokeAnotherSession { id: stolen.id },
                None,
                request_context(),
            )
            .await;
        held.wait().await;
        h.drain().await;
        (requested, revoked)
    })
    .await;
    requested.expect("request finished writing its link");
    revoked.expect("session revoked concurrently");

    let link = last_email_change_token(&h);
    let err = h
        .user
        .confirm_email_change(&link, request_context())
        .await
        .expect_err("revoked session's link cannot confirm");
    assert!(matches!(err, Error::InvalidEmailLink), "got {err:?}");
    let stored = h
        .users
        .find_user_by_id(alice.user.id)
        .await
        .expect("find user")
        .expect("user present");
    assert_eq!(stored.email.as_deref(), Some("alice@example.com"));
}

#[tokio::test]
async fn a_later_email_change_request_invalidates_the_prior_link() {
    let h = Harness::fresh();
    let alice = logged_in_user(&h, "alice@example.com").await;

    h.session_manager
        .perform(
            &alice.session.session,
            DestructiveAction::RequestEmailChange {
                new_email: "typo@example.com".into(),
            },
            None,
            request_context(),
        )
        .await
        .expect("first email change");
    h.drain().await;
    let first_token = last_email_change_token(&h);

    h.session_manager
        .perform(
            &alice.session.session,
            DestructiveAction::RequestEmailChange {
                new_email: "correct@example.com".into(),
            },
            None,
            request_context(),
        )
        .await
        .expect("second email change");
    h.drain().await;
    let second_token = last_email_change_token(&h);

    let err = h
        .user
        .confirm_email_change(&first_token, request_context())
        .await
        .expect_err("the earlier email-change link is invalidated");
    assert!(matches!(err, Error::InvalidEmailLink), "got {err:?}");

    let outcome = h
        .user
        .confirm_email_change(&second_token, request_context())
        .await
        .expect("the newer email-change link confirms");
    assert_eq!(outcome.user.email.as_deref(), Some("correct@example.com"));
}
