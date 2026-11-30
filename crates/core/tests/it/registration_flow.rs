use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use doorman_core::audit::{AuditEventKind, RedemptionFailureReason, SecretKind};
use doorman_core::clock::Clock;
use doorman_core::encoding::hex;
use doorman_core::error::Error;
use doorman_core::passkey::{RegistrationOutcome, StartedRegistration};
use doorman_core::session::{RequestTransport, ResolvedSession};
use doorman_core::storage::{
    PasskeyChallengeStore, PasskeyStore, SessionTransport, User, UserId, UserStatus, UserStore,
};
use doorman_test_support::request_context;
use uuid::Uuid;
use webauthn_rs::prelude::{CreationChallengeResponse, RegisterPublicKeyCredential};

use crate::common::{
    Harness, LOCK_OUTS, LockOut, RECOVERY_URL, SIGNUP_URL, authenticator, kinds, locked_out_during,
    operator, passkey_count, provision_user, session_count, session_for, token_from_email,
};

#[derive(Debug, Clone, Copy)]
enum Link {
    Signup,
    Recovery,
}

const LINKS: [Link; 2] = [Link::Signup, Link::Recovery];

impl Link {
    fn secret(self) -> SecretKind {
        match self {
            Link::Signup => SecretKind::SignupLink,
            Link::Recovery => SecretKind::RecoveryLink,
        }
    }

    async fn issue(self, h: &Harness) -> (Option<User>, String) {
        match self {
            Link::Signup => {
                h.signup
                    .request_signup("new@example.com", None, request_context())
                    .await
                    .expect("signup request");
                h.drain().await;
                let email = h.email.sent().pop().expect("signup link queued");
                (None, token_from_email(&email.body_text, SIGNUP_URL))
            }
            Link::Recovery => {
                let user = provision_user(h, "alice@example.com").await;
                h.recovery
                    .request_recovery("alice@example.com", request_context())
                    .await
                    .expect("recovery request");
                h.drain().await;
                let email = h
                    .email
                    .sent()
                    .into_iter()
                    .rev()
                    .find(|e| e.subject == "Recover access with a new passkey")
                    .expect("recovery link queued");
                (Some(user), token_from_email(&email.body_text, RECOVERY_URL))
            }
        }
    }

    async fn redeem(self, h: &Harness, token: &str) -> Result<StartedRegistration, Error> {
        let context = request_context();
        match self {
            Link::Signup => h.signup.redeem_signup_link(token, context).await,
            Link::Recovery => h.recovery.redeem_recovery_link(token, context).await,
        }
    }

    async fn finish(
        self,
        h: &Harness,
        started: StartedRegistration,
    ) -> Result<RegistrationOutcome, Error> {
        let response = authenticator().do_registration(started.options);
        let name = Some("new device".to_owned());
        let context = request_context();
        match self {
            Link::Signup => {
                h.signup
                    .finish_signup(
                        &started.challenge_id,
                        &response,
                        name,
                        RequestTransport::Cookie,
                        context,
                    )
                    .await
            }
            Link::Recovery => {
                h.recovery
                    .finish_recovery(
                        &started.challenge_id,
                        &response,
                        name,
                        RequestTransport::Cookie,
                        context,
                    )
                    .await
            }
        }
    }

    fn redeemed(self, user: Option<&User>) -> AuditEventKind {
        match self {
            Link::Signup => AuditEventKind::SignupLinkRedeemed,
            Link::Recovery => AuditEventKind::RecoveryLinkRedeemed {
                user_id: user.expect("recovery link has a user").id,
            },
        }
    }
}

#[tokio::test]
async fn an_email_link_registration_stores_the_passkey_and_starts_a_session() {
    for link in LINKS {
        let h = Harness::fresh();
        let (existing, token) = link.issue(&h).await;
        let passkeys_before = match &existing {
            Some(user) => passkey_count(&h, user.id).await,
            None => 0,
        };
        let sessions_before = match &existing {
            Some(user) => session_count(&h, user.id).await,
            None => 0,
        };

        let audited_before = h.audit.events().len();
        let started = link.redeem(&h, &token).await.expect("redeem");
        assert_eq!(
            kinds(&h.audit.events()[audited_before..]),
            vec![link.redeemed(existing.as_ref())],
            "{link:?}",
        );

        let audited_before = h.audit.events().len();
        let outcome = link.finish(&h, started).await.expect("finish");
        let user_id = outcome.user.id;
        if let Some(existing) = &existing {
            assert_eq!(user_id, existing.id, "{link:?}");
        }
        assert_eq!(outcome.session.session.user_id, user_id, "{link:?}");
        assert_eq!(
            outcome.passkey.name.as_deref(),
            Some("new device"),
            "{link:?}"
        );
        assert_eq!(
            passkey_count(&h, user_id).await,
            passkeys_before + 1,
            "{link:?}"
        );
        assert_eq!(
            session_count(&h, user_id).await,
            sessions_before + 1,
            "{link:?}"
        );
        assert_eq!(
            kinds(&h.audit.events()[audited_before..]),
            vec![
                AuditEventKind::PasskeyAdded { user_id },
                AuditEventKind::SessionCreated {
                    user_id,
                    session_id: outcome.session.session.id,
                    transport: SessionTransport::Cookie,
                },
                AuditEventKind::LoginSucceeded { user_id },
            ],
            "{link:?}",
        );
    }
}

#[tokio::test]
async fn redeeming_a_recovery_link_replaces_unfinished_registrations() {
    let h = Harness::fresh();
    let (user, token) = Link::Recovery.issue(&h).await;
    let user = user.expect("recovery has a user");
    let session = session_for(&h, &user).await;
    let (stale_id, stale_options) = h
        .session_manager
        .start_passkey_registration(&session, Some(h.proof(&session).await), request_context())
        .await
        .expect("start a registration before the redeem");

    let started = Link::Recovery.redeem(&h, &token).await.expect("redeem");

    let err = h
        .session_manager
        .finish_passkey_registration(
            &session,
            &stale_id,
            &authenticator().do_registration(stale_options),
            None,
            request_context(),
        )
        .await
        .expect_err("the unfinished registration was replaced");
    assert!(matches!(err, Error::InvalidPasskeyChallenge), "{err:?}");
    Link::Recovery
        .finish(&h, started)
        .await
        .expect("the link's registration finishes");
}

#[tokio::test]
async fn adding_a_passkey_replaces_the_users_unfinished_addition() {
    let h = Harness::fresh();
    let user = provision_user(&h, "alice@example.com").await;
    let bystander = provision_user(&h, "bob@example.com").await;
    let session = session_for(&h, &user).await;
    let bystander_session = session_for(&h, &bystander).await;
    let (bystander_id, bystander_options) = h
        .session_manager
        .start_passkey_registration(
            &bystander_session,
            Some(h.proof(&bystander_session).await),
            request_context(),
        )
        .await
        .expect("bystander starts");
    let (abandoned_id, abandoned_options) = h
        .session_manager
        .start_passkey_registration(&session, Some(h.proof(&session).await), request_context())
        .await
        .expect("first start");
    let (retry_id, retry_options) = h
        .session_manager
        .start_passkey_registration(&session, Some(h.proof(&session).await), request_context())
        .await
        .expect("a retry is never refused");

    let err = h
        .session_manager
        .finish_passkey_registration(
            &session,
            &abandoned_id,
            &authenticator().do_registration(abandoned_options),
            None,
            request_context(),
        )
        .await
        .expect_err("the retry replaced the abandoned registration");
    assert!(matches!(err, Error::InvalidPasskeyChallenge), "{err:?}");
    h.session_manager
        .finish_passkey_registration(
            &session,
            &retry_id,
            &authenticator().do_registration(retry_options),
            None,
            request_context(),
        )
        .await
        .expect("the retry finishes");
    h.session_manager
        .finish_passkey_registration(
            &bystander_session,
            &bystander_id,
            &authenticator().do_registration(bystander_options),
            None,
            request_context(),
        )
        .await
        .expect("another user's registration is untouched");
}

#[tokio::test]
async fn adding_a_passkey_leaves_a_recovery_registration_alone() {
    let h = Harness::fresh();
    let (user, token) = Link::Recovery.issue(&h).await;
    let user = user.expect("recovery has a user");
    let started = Link::Recovery.redeem(&h, &token).await.expect("redeem");
    let stolen = session_for(&h, &user).await;

    h.session_manager
        .start_passkey_registration(&stolen, Some(h.proof(&stolen).await), request_context())
        .await
        .expect("a session starts an addition");

    Link::Recovery
        .finish(&h, started)
        .await
        .expect("the recovery registration still finishes");
}

#[tokio::test]
async fn finishing_a_recovery_registration_drops_registrations_started_since_the_redeem() {
    let h = Harness::fresh();
    let (user, token) = Link::Recovery.issue(&h).await;
    let user = user.expect("recovery has a user");
    let started = Link::Recovery.redeem(&h, &token).await.expect("redeem");
    let session = session_for(&h, &user).await;
    let (meanwhile_id, meanwhile_options) = h
        .session_manager
        .start_passkey_registration(&session, Some(h.proof(&session).await), request_context())
        .await
        .expect("start a registration after the redeem");

    Link::Recovery.finish(&h, started).await.expect("finish");

    let err = h
        .session_manager
        .finish_passkey_registration(
            &session,
            &meanwhile_id,
            &authenticator().do_registration(meanwhile_options),
            None,
            request_context(),
        )
        .await
        .expect_err("the registration started meanwhile was dropped");
    assert!(matches!(err, Error::InvalidPasskeyChallenge), "{err:?}");
}

#[tokio::test]
async fn a_recovery_registration_cannot_finish_for_a_disabled_user() {
    let h = Harness::fresh();
    let (user, token) = Link::Recovery.issue(&h).await;
    let user = user.expect("recovery has a user");
    let started = Link::Recovery
        .redeem(&h, &token)
        .await
        .expect("redeem while active");
    let passkeys_before = passkey_count(&h, user.id).await;
    let sessions_before = session_count(&h, user.id).await;
    let now = h.clock.now();
    h.users
        .set_user_status(user.id, UserStatus::Disabled { at: now }, now)
        .await
        .expect("disable user");

    let err = Link::Recovery
        .finish(&h, started)
        .await
        .expect_err("finish refused for a disabled user");

    assert!(matches!(err, Error::UserDisabled), "{err:?}");
    assert_eq!(passkey_count(&h, user.id).await, passkeys_before);
    assert_eq!(session_count(&h, user.id).await, sessions_before);
}

#[tokio::test]
async fn a_recovery_registration_from_before_a_disable_cannot_finish_after_an_enable() {
    let h = Harness::fresh();
    let (user, token) = Link::Recovery.issue(&h).await;
    let user = user.expect("recovery has a user");
    let started = Link::Recovery
        .redeem(&h, &token)
        .await
        .expect("redeem while active");
    h.operator
        .disable(user.id, operator())
        .await
        .expect("disable");
    h.operator
        .enable(user.id, operator())
        .await
        .expect("enable");
    let passkeys_before = passkey_count(&h, user.id).await;

    let err = Link::Recovery
        .finish(&h, started)
        .await
        .expect_err("registration deleted");

    assert!(matches!(err, Error::InvalidPasskeyChallenge), "{err:?}");
    assert_eq!(passkey_count(&h, user.id).await, passkeys_before);
}

#[derive(Debug, Clone, Copy)]
enum Started {
    Signup,
    Recovery,
    AddPasskey,
}

impl Started {
    const fn finish(self) -> Finish {
        match self {
            Started::Signup => Finish::Signup,
            Started::Recovery => Finish::Recovery,
            Started::AddPasskey => Finish::AddPasskey,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Finish {
    Signup,
    Recovery,
    AddPasskey,
}

// A session is returned alongside so a finish as an added passkey always has one to present.
async fn start(
    h: &Harness,
    started: Started,
) -> (
    Option<User>,
    ResolvedSession,
    String,
    CreationChallengeResponse,
) {
    let link = match started {
        Started::Signup => Link::Signup,
        Started::Recovery => Link::Recovery,
        Started::AddPasskey => {
            let user = provision_user(h, "alice@example.com").await;
            let session = session_for(h, &user).await;
            let (challenge_id, options) = h
                .session_manager
                .start_passkey_registration(
                    &session,
                    Some(h.proof(&session).await),
                    request_context(),
                )
                .await
                .expect("start_registration");
            return (Some(user), session, challenge_id, options);
        }
    };
    let (user, token) = link.issue(h).await;
    let started = link.redeem(h, &token).await.expect("redeem");
    let session = match &user {
        Some(user) => session_for(h, user).await,
        None => {
            let bystander = provision_user(h, "bystander@example.com").await;
            session_for(h, &bystander).await
        }
    };
    (user, session, started.challenge_id, started.options)
}

async fn finish(
    h: &Harness,
    finish: Finish,
    session: &ResolvedSession,
    challenge_id: &str,
    response: &RegisterPublicKeyCredential,
) -> Result<(), Error> {
    let context = request_context;
    match finish {
        Finish::Signup => h
            .signup
            .finish_signup(
                challenge_id,
                response,
                None,
                RequestTransport::Cookie,
                context(),
            )
            .await
            .map(drop),
        Finish::Recovery => h
            .recovery
            .finish_recovery(
                challenge_id,
                response,
                None,
                RequestTransport::Cookie,
                context(),
            )
            .await
            .map(drop),
        Finish::AddPasskey => h
            .session_manager
            .finish_passkey_registration(session, challenge_id, response, None, context())
            .await
            .map(drop),
    }
}

// Ready to make the call that starts a registration.
enum Starter {
    Link(Link, String),
    Session(Box<ResolvedSession>),
}

impl Starter {
    async fn ready(h: &Harness, started: Started) -> (User, Starter) {
        match started {
            Started::Recovery => {
                let (user, token) = Link::Recovery.issue(h).await;
                (
                    user.expect("recovery has a user"),
                    Starter::Link(Link::Recovery, token),
                )
            }
            Started::AddPasskey => {
                let user = provision_user(h, "alice@example.com").await;
                let session = session_for(h, &user).await;
                (user, Starter::Session(Box::new(session)))
            }
            Started::Signup => panic!("signup has no user to lock out"),
        }
    }

    async fn start(&self, h: &Harness) -> Result<(), Error> {
        match self {
            Starter::Link(link, token) => link.redeem(h, token).await.map(drop),
            Starter::Session(session) => h
                .session_manager
                .start_passkey_registration(
                    session,
                    Some(h.proof(session).await),
                    request_context(),
                )
                .await
                .map(drop),
        }
    }
}

#[tokio::test]
async fn a_registration_started_while_its_owner_is_locked_out_does_not_survive() {
    for started in [Started::Recovery, Started::AddPasskey] {
        for lock_out in LOCK_OUTS {
            let h = Harness::fresh();
            let (user, starter) = Starter::ready(&h, started).await;
            let audited_before = h.audit.events().len();

            // The lock-out lands once the owner has been checked, while the registration is
            // being written.
            let held = h.challenge_store.hold_next_registration_write();
            let result = locked_out_during(&h, held, lock_out, user.id, starter.start(&h)).await;

            let case = format!("{started:?} racing {lock_out:?}");
            let audited = kinds(&h.audit.events()[audited_before..]);
            match (&starter, lock_out) {
                // The owner was active when the registration was confirmed, so it was written
                // before the user was deleted.
                (_, LockOut::DeleteEnabledMidway) => {
                    assert!(result.is_ok(), "{case}: got {result:?}");
                }
                // A link is refused as if the lock-out had come before it was redeemed.
                (Starter::Link(link, _), LockOut::Disable | LockOut::Delete) => {
                    let (refused, reason) = if matches!(lock_out, LockOut::Disable) {
                        (
                            matches!(result, Err(Error::UserDisabled)),
                            RedemptionFailureReason::UserDisabled,
                        )
                    } else {
                        (
                            matches!(result, Err(Error::InvalidEmailLink)),
                            RedemptionFailureReason::UserNotFound,
                        )
                    };
                    assert!(refused, "{case}: got {result:?}");
                    assert!(
                        audited.contains(&AuditEventKind::RedemptionFailed {
                            user_id: Some(user.id),
                            secret: link.secret(),
                            reason,
                        }),
                        "{case}: {audited:?}"
                    );
                    assert!(!audited.contains(&link.redeemed(Some(&user))), "{case}");
                }
                (Starter::Session(_), LockOut::Disable) => assert!(
                    matches!(result, Err(Error::UserDisabled)),
                    "{case}: got {result:?}"
                ),
                (Starter::Session(_), LockOut::Delete) => assert!(
                    matches!(result, Err(Error::UserNotFound)),
                    "{case}: got {result:?}"
                ),
            }
            let left = h
                .challenges
                .list_registrations_for_user(user.id)
                .await
                .expect("list registrations");
            assert!(left.is_empty(), "{case}: the registration does not survive");
        }
    }
}

#[tokio::test]
async fn a_passkey_registered_while_its_owner_is_locked_out_does_not_survive() {
    for started in [Started::Recovery, Started::AddPasskey] {
        for lock_out in LOCK_OUTS {
            let h = Harness::fresh();
            let (user, session, challenge_id, options) = start(&h, started).await;
            let user = user.expect("owned registration has a user");
            let response = authenticator().do_registration(options);
            let audited_before = h.audit.events().len();

            let held = h.passkey_store.hold_next_passkey_write();
            let result = locked_out_during(
                &h,
                held,
                lock_out,
                user.id,
                finish(&h, started.finish(), &session, &challenge_id, &response),
            )
            .await;

            let case = format!("{started:?} racing {lock_out:?}");
            // Refused as if the lock-out had come before the redemption checked the owner.
            let refusal = match lock_out {
                LockOut::Disable => Some((
                    matches!(result, Err(Error::UserDisabled)),
                    RedemptionFailureReason::UserDisabled,
                )),
                LockOut::Delete => Some((
                    matches!(result, Err(Error::InvalidPasskeyChallenge)),
                    RedemptionFailureReason::UserNotFound,
                )),
                // The owner was active when the passkey was confirmed, so it was written before
                // the user was deleted.
                LockOut::DeleteEnabledMidway => None,
            };
            let audited = kinds(&h.audit.events()[audited_before..]);
            if let Some((refused, reason)) = refusal {
                assert!(refused, "{case}: got {result:?}");
                assert!(
                    audited.contains(&AuditEventKind::RedemptionFailed {
                        user_id: Some(user.id),
                        secret: SecretKind::RegistrationChallenge,
                        reason,
                    }),
                    "{case}: {audited:?}"
                );
                assert!(
                    !audited.iter().any(|kind| matches!(
                        kind,
                        AuditEventKind::PasskeyAdded { .. } | AuditEventKind::SessionCreated { .. }
                    )),
                    "{case}: {audited:?}"
                );
            } else {
                assert!(result.is_ok(), "{case}: got {result:?}");
            }
            let stored = h
                .passkeys
                .find_passkey_by_credential_id(response.raw_id.as_ref())
                .await
                .expect("find passkey");
            assert!(stored.is_none(), "{case}: the passkey does not survive");
            assert_eq!(session_count(&h, user.id).await, 0, "{case}");
        }
    }
}

async fn assert_refused_as_wrong_purpose(started: Started, finished_as: Finish) {
    let h = Harness::fresh();
    let (user, session, challenge_id, options) = start(&h, started).await;
    let subject_id = user.as_ref().map(|u| u.id);
    let passkeys_before = passkey_count(&h, session.user_id).await;
    let sessions_before = session_count(&h, session.user_id).await;
    let emails_before = h.email.sent().len();
    let audited_before = h.audit.events().len();

    let response = authenticator().do_registration(options);
    let err = finish(&h, finished_as, &session, &challenge_id, &response)
        .await
        .expect_err("a registration challenge started for another purpose is refused");

    assert!(
        matches!(err, Error::InvalidPasskeyChallenge),
        "{started:?} finished as {finished_as:?}: got {err:?}",
    );
    assert_eq!(
        passkey_count(&h, session.user_id).await,
        passkeys_before,
        "{started:?} finished as {finished_as:?}: no passkey stored",
    );
    assert_eq!(
        session_count(&h, session.user_id).await,
        sessions_before,
        "{started:?} finished as {finished_as:?}: no session issued",
    );
    assert_eq!(
        h.email.sent().len(),
        emails_before,
        "{started:?} finished as {finished_as:?}: no email sent",
    );
    assert_eq!(
        kinds(&h.audit.events()[audited_before..]),
        vec![AuditEventKind::RedemptionFailed {
            user_id: subject_id,
            secret: SecretKind::RegistrationChallenge,
            reason: RedemptionFailureReason::WrongPurpose,
        }],
        "{started:?} finished as {finished_as:?}",
    );
}

#[tokio::test]
async fn signup_challenge_cannot_finish_as_recovery() {
    assert_refused_as_wrong_purpose(Started::Signup, Finish::Recovery).await;
}

#[tokio::test]
async fn signup_challenge_cannot_finish_as_added_passkey() {
    assert_refused_as_wrong_purpose(Started::Signup, Finish::AddPasskey).await;
}

#[tokio::test]
async fn recovery_challenge_cannot_finish_as_signup() {
    assert_refused_as_wrong_purpose(Started::Recovery, Finish::Signup).await;
}

#[tokio::test]
async fn recovery_challenge_cannot_finish_as_added_passkey() {
    assert_refused_as_wrong_purpose(Started::Recovery, Finish::AddPasskey).await;
}

#[tokio::test]
async fn added_passkey_challenge_cannot_finish_as_signup() {
    assert_refused_as_wrong_purpose(Started::AddPasskey, Finish::Signup).await;
}

#[tokio::test]
async fn added_passkey_challenge_cannot_finish_as_recovery() {
    assert_refused_as_wrong_purpose(Started::AddPasskey, Finish::Recovery).await;
}

#[tokio::test]
async fn wrong_purpose_finish_burns_the_challenge() {
    let h = Harness::fresh();
    let (_, session, challenge_id, options) = start(&h, Started::AddPasskey).await;
    let response = authenticator().do_registration(options);
    finish(&h, Finish::Signup, &session, &challenge_id, &response)
        .await
        .expect_err("a registration challenge started for another purpose is refused");

    let err = finish(&h, Finish::AddPasskey, &session, &challenge_id, &response)
        .await
        .expect_err("a burnt challenge is refused");
    assert!(matches!(err, Error::InvalidPasskeyChallenge), "got {err:?}");
}

#[tokio::test]
async fn a_pending_email_link_registration_cannot_be_finished_from_what_the_store_holds() {
    for link in LINKS {
        let h = Harness::fresh();
        let (existing, token) = link.issue(&h).await;
        let started = link.redeem(&h, &token).await.expect("redeem");
        let expected_user_id = existing.as_ref().map(|u| u.id).unwrap_or_else(|| {
            UserId(
                Uuid::from_slice(started.options.public_key.user.id.as_ref())
                    .expect("signup user handle is a UUID"),
            )
        });

        // Someone who can only read the expiring store takes the row and builds registration
        // options from it: its user, its challenge, and every encoding of its stored key.
        let row = h
            .challenges
            .list_registrations_for_user(expected_user_id)
            .await
            .expect("read the store")
            .remove(0);
        let state: serde_json::Value = serde_json::from_slice(&row.state).expect("stored state");
        let user_handle = URL_SAFE_NO_PAD.encode(row.user_id.0.as_bytes());
        let options: CreationChallengeResponse = serde_json::from_value(serde_json::json!({
            "publicKey": {
                "rp": { "name": "x", "id": "localhost" },
                "user": { "id": user_handle, "name": "x", "displayName": "x" },
                "challenge": state["state"]["rs"]["challenge"],
                "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
                "authenticatorSelection": {
                    "residentKey": "required",
                    "requireResidentKey": true,
                    "userVerification": "required",
                },
            }
        }))
        .expect("options built from the stored row");
        let attestation = authenticator().do_registration(options);

        for guessed in [
            hex(&row.token_hash.0),
            URL_SAFE_NO_PAD.encode(row.token_hash.0),
        ] {
            let err = match link {
                Link::Signup => h
                    .signup
                    .finish_signup(
                        &guessed,
                        &attestation,
                        None,
                        RequestTransport::Cookie,
                        request_context(),
                    )
                    .await
                    .expect_err("a stored hash cannot finish signup"),
                Link::Recovery => h
                    .recovery
                    .finish_recovery(
                        &guessed,
                        &attestation,
                        None,
                        RequestTransport::Cookie,
                        request_context(),
                    )
                    .await
                    .expect_err("a stored hash cannot finish recovery"),
            };
            assert!(
                matches!(err, Error::InvalidPasskeyChallenge),
                "{link:?}: got {err:?}",
            );
        }

        // The user's own ceremony is untouched and still finishes.
        let outcome = link.finish(&h, started).await.expect("user finishes");
        assert_eq!(outcome.user.id, expected_user_id, "{link:?}");
    }
}
