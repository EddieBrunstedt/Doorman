use std::num::NonZeroU32;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use doorman_core::audit::{AuditEventKind, RedemptionFailureReason, SecretKind};
use doorman_core::clock::Clock;
use doorman_core::encoding::hex;
use doorman_core::error::Error;
use doorman_core::passkey::{PasskeyConfig, RegistrationOutcome, StartedRegistration};
use doorman_core::session::{RequestTransport, ResolvedSession};
use doorman_core::storage::{
    PasskeyChallengeStore, PasskeyStore, SessionTransport, User, UserStatus, UserStore,
};
use doorman_test_support::request_context;
use webauthn_rs::prelude::{CreationChallengeResponse, RegisterPublicKeyCredential};

use crate::common::{
    Harness, LOCK_OUTS, LockOut, RECOVERY_URL, SIGNUP_URL, authenticator, kinds, locked_out_during,
    operator, passkey_config, passkey_count, provision_user, session_count, session_for,
    token_from_email,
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

    async fn issue(self, h: &Harness) -> (User, String) {
        match self {
            Link::Signup => {
                h.signup
                    .request_signup("new@example.com", None, request_context())
                    .await
                    .expect("signup request");
                h.drain().await;
                let email = h.email.sent().pop().expect("signup link queued");
                let user = h
                    .users
                    .find_user_by_email("new@example.com")
                    .await
                    .expect("find user")
                    .expect("signup provisioned the user");
                (user, token_from_email(&email.body_text, SIGNUP_URL))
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
                (user, token_from_email(&email.body_text, RECOVERY_URL))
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

    fn redeemed(self, user: &User) -> AuditEventKind {
        match self {
            Link::Signup => AuditEventKind::SignupLinkRedeemed { user_id: user.id },
            Link::Recovery => AuditEventKind::RecoveryLinkRedeemed { user_id: user.id },
        }
    }
}

#[tokio::test]
async fn an_email_link_registration_stores_the_passkey_and_starts_a_session() {
    for link in LINKS {
        let h = Harness::fresh();
        let (user, token) = link.issue(&h).await;
        let passkeys_before = passkey_count(&h, user.id).await;
        let sessions_before = session_count(&h, user.id).await;

        let audited_before = h.audit.events().len();
        let started = link.redeem(&h, &token).await.expect("redeem");
        assert_eq!(
            kinds(&h.audit.events()[audited_before..]),
            vec![link.redeemed(&user)],
            "{link:?}",
        );

        let audited_before = h.audit.events().len();
        let outcome = link.finish(&h, started).await.expect("finish");

        assert_eq!(outcome.user.id, user.id, "{link:?}");
        assert_eq!(outcome.session.session.user_id, user.id, "{link:?}");
        assert_eq!(
            outcome.passkey.name.as_deref(),
            Some("new device"),
            "{link:?}"
        );
        assert_eq!(
            passkey_count(&h, user.id).await,
            passkeys_before + 1,
            "{link:?}"
        );
        assert_eq!(
            session_count(&h, user.id).await,
            sessions_before + 1,
            "{link:?}"
        );
        assert_eq!(
            kinds(&h.audit.events()[audited_before..]),
            vec![
                AuditEventKind::PasskeyAdded { user_id: user.id },
                AuditEventKind::SessionCreated {
                    user_id: user.id,
                    session_id: outcome.session.session.id,
                    transport: SessionTransport::Cookie,
                },
                AuditEventKind::LoginSucceeded { user_id: user.id },
            ],
            "{link:?}",
        );
    }
}

#[tokio::test]
async fn redeeming_an_email_link_replaces_unfinished_registrations_rather_than_hitting_the_pending_cap()
 {
    for link in LINKS {
        let h = Harness::builder()
            .passkey_config(PasskeyConfig {
                max_pending_registrations_per_user: NonZeroU32::new(1),
                ..passkey_config()
            })
            .build();
        let (user, token) = link.issue(&h).await;
        let session = session_for(&h, &user).await;
        let (stale_id, stale_options) = h
            .session_manager
            .start_passkey_registration(&session, None, request_context())
            .await
            .expect("fill the cap");
        let err = h
            .session_manager
            .start_passkey_registration(&session, None, request_context())
            .await
            .expect_err("the cap is full");
        assert!(
            matches!(err, Error::ResourceLimitExceeded { .. }),
            "{link:?}: {err:?}"
        );

        let started = link
            .redeem(&h, &token)
            .await
            .expect("redeem starts a registration despite the full cap");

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
        assert!(
            matches!(err, Error::InvalidPasskeyChallenge),
            "{link:?}: {err:?}"
        );
        link.finish(&h, started)
            .await
            .expect("the link's registration finishes");
    }
}

#[tokio::test]
async fn finishing_an_email_link_registration_drops_registrations_started_since_the_redeem() {
    for link in LINKS {
        let h = Harness::fresh();
        let (user, token) = link.issue(&h).await;
        let started = link.redeem(&h, &token).await.expect("redeem");
        let session = session_for(&h, &user).await;
        let (meanwhile_id, meanwhile_options) = h
            .session_manager
            .start_passkey_registration(&session, None, request_context())
            .await
            .expect("start a registration after the redeem");

        link.finish(&h, started).await.expect("finish");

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
        assert!(
            matches!(err, Error::InvalidPasskeyChallenge),
            "{link:?}: {err:?}"
        );
    }
}

#[tokio::test]
async fn an_email_link_registration_cannot_finish_for_a_disabled_user() {
    for link in LINKS {
        let h = Harness::fresh();
        let (user, token) = link.issue(&h).await;
        let started = link.redeem(&h, &token).await.expect("redeem while active");
        let passkeys_before = passkey_count(&h, user.id).await;
        let sessions_before = session_count(&h, user.id).await;
        let now = h.clock.now();
        h.users
            .set_user_status(user.id, UserStatus::Disabled { at: now }, now)
            .await
            .expect("disable user");

        let err = link
            .finish(&h, started)
            .await
            .expect_err("finish refused for a disabled user");

        assert!(matches!(err, Error::UserDisabled), "{link:?}: {err:?}");
        assert_eq!(
            passkey_count(&h, user.id).await,
            passkeys_before,
            "{link:?}"
        );
        assert_eq!(
            session_count(&h, user.id).await,
            sessions_before,
            "{link:?}"
        );
    }
}

#[tokio::test]
async fn an_email_link_registration_from_before_a_disable_cannot_finish_after_an_enable() {
    for link in LINKS {
        let h = Harness::fresh();
        let (user, token) = link.issue(&h).await;
        let started = link.redeem(&h, &token).await.expect("redeem while active");
        h.operator
            .disable(user.id, operator())
            .await
            .expect("disable");
        h.operator
            .enable(user.id, operator())
            .await
            .expect("enable");
        let passkeys_before = passkey_count(&h, user.id).await;

        let err = link
            .finish(&h, started)
            .await
            .expect_err("registration deleted");

        assert!(
            matches!(err, Error::InvalidPasskeyChallenge),
            "{link:?}: {err:?}"
        );
        assert_eq!(
            passkey_count(&h, user.id).await,
            passkeys_before,
            "{link:?}"
        );
    }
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

// The session is the user's, so a finish as an added passkey has one to present.
async fn start(
    h: &Harness,
    started: Started,
) -> (User, ResolvedSession, String, CreationChallengeResponse) {
    let link = match started {
        Started::Signup => Link::Signup,
        Started::Recovery => Link::Recovery,
        Started::AddPasskey => {
            let user = provision_user(h, "alice@example.com").await;
            let session = session_for(h, &user).await;
            let (challenge_id, options) = h
                .session_manager
                .start_passkey_registration(&session, None, request_context())
                .await
                .expect("start_registration");
            return (user, session, challenge_id, options);
        }
    };
    let (user, token) = link.issue(h).await;
    let started = link.redeem(h, &token).await.expect("redeem");
    let session = session_for(h, &user).await;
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
        let link = match started {
            Started::Signup => Link::Signup,
            Started::Recovery => Link::Recovery,
            Started::AddPasskey => {
                let user = provision_user(h, "alice@example.com").await;
                let session = session_for(h, &user).await;
                return (user, Starter::Session(Box::new(session)));
            }
        };
        let (user, token) = link.issue(h).await;
        (user, Starter::Link(link, token))
    }

    async fn start(&self, h: &Harness) -> Result<(), Error> {
        match self {
            Starter::Link(link, token) => link.redeem(h, token).await.map(drop),
            Starter::Session(session) => h
                .session_manager
                .start_passkey_registration(session, None, request_context())
                .await
                .map(drop),
        }
    }
}

#[tokio::test]
async fn a_registration_started_while_its_owner_is_locked_out_does_not_survive() {
    for started in [Started::Signup, Started::Recovery, Started::AddPasskey] {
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
                    assert!(!audited.contains(&link.redeemed(&user)), "{case}");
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

// The write a lock-out lands during, once the redemption has checked the owner.
#[derive(Debug, Clone, Copy)]
enum HeldWrite {
    SignupMark,
    Passkey,
}

#[tokio::test]
async fn a_passkey_registered_while_its_owner_is_locked_out_does_not_survive() {
    let cases = [
        (Started::Signup, HeldWrite::SignupMark),
        (Started::Signup, HeldWrite::Passkey),
        (Started::Recovery, HeldWrite::Passkey),
        (Started::AddPasskey, HeldWrite::Passkey),
    ];
    for (started, write) in cases {
        for lock_out in LOCK_OUTS {
            let h = Harness::fresh();
            let (user, session, challenge_id, options) = start(&h, started).await;
            let response = authenticator().do_registration(options);
            let audited_before = h.audit.events().len();

            let held = match write {
                HeldWrite::SignupMark => h.user_store.hold_next_signup_mark(),
                HeldWrite::Passkey => h.passkey_store.hold_next_passkey_write(),
            };
            let result = locked_out_during(
                &h,
                held,
                lock_out,
                user.id,
                finish(&h, started.finish(), &session, &challenge_id, &response),
            )
            .await;

            let case = format!("{started:?} racing {lock_out:?} at {write:?}");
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
    let passkeys_before = passkey_count(&h, user.id).await;
    let sessions_before = session_count(&h, user.id).await;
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
        passkey_count(&h, user.id).await,
        passkeys_before,
        "{started:?} finished as {finished_as:?}: no passkey stored",
    );
    assert_eq!(
        session_count(&h, user.id).await,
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
            user_id: Some(user.id),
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
        let (user, token) = link.issue(&h).await;
        let started = link.redeem(&h, &token).await.expect("redeem");

        // Someone who can only read the expiring store takes the row and builds registration
        // options from it: its user, its challenge, and every encoding of its stored key.
        let row = h
            .challenges
            .list_registrations_for_user(user.id)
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
        assert_eq!(outcome.user.id, user.id, "{link:?}");
    }
}
