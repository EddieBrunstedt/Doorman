use crate::common;

use doorman_core::Error;
use doorman_core::audit::{AuditEventKind, AuthFailureReason, RedemptionFailureReason, SecretKind};
use doorman_core::clock::Clock;
use doorman_core::destructive::{CurrentSession, DestructiveAction};
use doorman_core::reauth::{ReauthAction, ReauthPolicy, ReauthProof};
use doorman_core::session::ResolvedSession;
use doorman_core::storage::{
    PasskeyStore, SessionId, SessionStore, StoredPasskey, UserStatus, UserStore,
};
use doorman_test_support::request_context;

use crate::common::{
    Harness, authenticator, kinds, logged_in_user, make_user, register_passkey, session_for,
};

fn every_action(other_session: SessionId, spare_passkey: &[u8]) -> [DestructiveAction; 6] {
    let listed = |action: DestructiveAction| match action {
        DestructiveAction::DeleteUser
        | DestructiveAction::RequestEmailChange { .. }
        | DestructiveAction::RemovePasskey { .. }
        | DestructiveAction::RevokeAnotherSession { .. }
        | DestructiveAction::RevokeOtherSessions
        | DestructiveAction::LogOutEverywhere => action,
    };
    [
        DestructiveAction::DeleteUser,
        DestructiveAction::RequestEmailChange {
            new_email: "new@example.com".into(),
        },
        DestructiveAction::RemovePasskey {
            credential_id: spare_passkey.to_vec(),
        },
        DestructiveAction::RevokeAnotherSession { id: other_session },
        DestructiveAction::RevokeOtherSessions,
        DestructiveAction::LogOutEverywhere,
    ]
    .map(listed)
}

fn gated_harness() -> Harness {
    Harness::builder()
        .reauth_policy(ReauthPolicy::required_for([
            ReauthAction::DeleteUser,
            ReauthAction::RequestEmailChange,
            ReauthAction::RemovePasskey,
            ReauthAction::RevokeOtherSessions,
            ReauthAction::RevokeAnotherSession,
        ]))
        .build()
}

async fn perform(
    h: &Harness,
    session: &ResolvedSession,
    action: DestructiveAction,
    proof: Option<ReauthProof>,
) -> Result<CurrentSession, Error> {
    h.session_manager
        .perform(session, action, proof, request_context())
        .await
}

async fn fresh_proof(
    h: &Harness,
    session: &ResolvedSession,
    wa: &mut common::ResidentAuthenticator,
) -> ReauthProof {
    let (challenge_id, options) = h
        .session_manager
        .start_reauth(session, request_context())
        .await
        .expect("reauth start");
    let assertion = wa.do_scoped_authentication(options);
    ReauthProof {
        challenge_id,
        assertion,
    }
}

#[tokio::test]
async fn every_destructive_action_needs_a_proof_only_when_the_policy_asks() {
    for gated in [false, true] {
        for index in 0..6 {
            let h = if gated {
                gated_harness()
            } else {
                Harness::fresh()
            };
            let mut alice = logged_in_user(&h, "owner@example.com").await;
            let other = alice.log_in_again(&h).await;
            let spare =
                register_passkey(&h, alice.user.id, &mut alice.authenticator, Some("spare")).await;
            let action = every_action(other.session.id, &spare.credential_id)[index].clone();
            let current = alice.session.session.clone();
            let policy = if gated { "gated" } else { "disabled" };

            let proof = if gated {
                let refused = perform(&h, &current, action.clone(), None).await;
                assert!(
                    matches!(refused, Err(Error::ReauthRequired)),
                    "{action:?} without a proof under {policy} policy: got {refused:?}",
                );
                Some(fresh_proof(&h, &current, &mut alice.authenticator).await)
            } else {
                None
            };
            perform(&h, &current, action.clone(), proof)
                .await
                .unwrap_or_else(|err| panic!("{action:?} under {policy} policy: {err:?}"));
        }
    }
}

#[tokio::test]
async fn adding_a_passkey_needs_a_proof_whenever_any_action_does() {
    let listed = |action: ReauthAction| match action {
        ReauthAction::DeleteUser
        | ReauthAction::RequestEmailChange
        | ReauthAction::RemovePasskey
        | ReauthAction::RevokeOtherSessions
        | ReauthAction::RevokeAnotherSession => action,
    };
    let every_reauth_action = [
        ReauthAction::DeleteUser,
        ReauthAction::RequestEmailChange,
        ReauthAction::RemovePasskey,
        ReauthAction::RevokeOtherSessions,
        ReauthAction::RevokeAnotherSession,
    ]
    .map(listed);
    for action in every_reauth_action {
        let h = Harness::builder()
            .reauth_policy(ReauthPolicy::required_for([action]))
            .build();
        let mut alice = logged_in_user(&h, "alice@example.com").await;
        let current = alice.session.session.clone();

        // Without this gate, a stolen session could add a passkey of its own and re-authenticate
        // with it for the action the policy lists.
        let refused = h
            .session_manager
            .start_passkey_registration(&current, None, request_context())
            .await;
        assert!(
            matches!(refused, Err(Error::ReauthRequired)),
            "adding a passkey without a proof while {action:?} needs one: got {refused:?}",
        );

        let proof = fresh_proof(&h, &current, &mut alice.authenticator).await;
        h.session_manager
            .start_passkey_registration(&current, Some(proof), request_context())
            .await
            .unwrap_or_else(|err| {
                panic!("adding a passkey with a proof under {action:?}: {err:?}")
            });
    }
}

#[tokio::test]
async fn a_gated_step_names_why_reauth_is_impossible_when_the_user_holds_no_passkey() {
    let h = gated_harness();

    // A user who holds no passkeys at all cannot re-authenticate for any gated step.
    let no_passkeys = make_user(&h, "no-passkeys@example.com").await;
    let session = session_for(&h, &no_passkeys).await;
    let refused = perform(&h, &session, DestructiveAction::DeleteUser, None).await;
    assert!(
        matches!(refused, Err(Error::PasskeyNotFound)),
        "destructive action with no passkeys: got {refused:?}",
    );
    let refused = h
        .session_manager
        .start_passkey_registration(&session, None, request_context())
        .await;
    assert!(
        matches!(refused, Err(Error::PasskeyNotFound)),
        "adding a passkey with no passkeys: got {refused:?}",
    );
}

#[tokio::test]
async fn gated_action_with_fresh_proof_succeeds_and_audits() {
    let h = gated_harness();
    let user = make_user(&h, "owner@example.com").await;
    let mut wa = authenticator();
    register_passkey(&h, user.id, &mut wa, Some("device")).await;
    let session = session_for(&h, &user).await;

    let proof = fresh_proof(&h, &session, &mut wa).await;
    let debug = format!("{proof:?}");
    assert!(
        !debug.contains(&proof.challenge_id),
        "Debug output leaked the reauth challenge token: {debug}"
    );
    h.session_manager
        .perform(
            &session,
            DestructiveAction::DeleteUser,
            Some(proof),
            request_context(),
        )
        .await
        .expect("delete succeeds with a fresh proof");
    assert!(
        h.users
            .find_user_by_id(user.id)
            .await
            .expect("lookup")
            .is_none(),
        "the user is deleted"
    );
    assert!(
        kinds(&h.audit.events()).iter().any(
            |k| matches!(k, AuditEventKind::ReauthSucceeded { user_id } if *user_id == user.id)
        ),
        "a ReauthSucceeded row is emitted"
    );
}

#[tokio::test]
async fn successful_reauth_records_the_passkey_use() {
    let h = gated_harness();
    let user = make_user(&h, "owner@example.com").await;
    let mut wa = authenticator();
    let registered = register_passkey(&h, user.id, &mut wa, Some("device")).await;
    let session = session_for(&h, &user).await;
    h.clock.advance(jiff::SignedDuration::from_mins(1));

    let proof = fresh_proof(&h, &session, &mut wa).await;
    perform(
        &h,
        &session,
        DestructiveAction::RevokeOtherSessions,
        Some(proof),
    )
    .await
    .expect("a fresh proof passes");

    let stored = h
        .passkeys
        .find_passkey_by_credential_id(&registered.credential_id)
        .await
        .expect("find passkey")
        .expect("passkey persisted");
    assert_eq!(
        stored.last_used_at,
        Some(h.clock.now()),
        "last_used_at advanced"
    );
    assert!(
        signature_counter(&stored) > signature_counter(&registered),
        "the stored signature counter advanced"
    );
}

#[tokio::test]
async fn reauth_refuses_a_disabled_users_passkey() {
    let h = gated_harness();
    let user = make_user(&h, "disabled@example.com").await;
    let mut wa = authenticator();
    let registered = register_passkey(&h, user.id, &mut wa, Some("device")).await;
    let session = session_for(&h, &user).await;
    let proof = fresh_proof(&h, &session, &mut wa).await;

    let now = h.clock.now();
    h.users
        .set_user_status(user.id, UserStatus::Disabled { at: now }, now)
        .await
        .expect("disable user");

    let err = perform(
        &h,
        &session,
        DestructiveAction::RevokeOtherSessions,
        Some(proof),
    )
    .await
    .expect_err("a disabled user cannot re-authenticate");
    assert!(matches!(err, Error::UserDisabled), "got: {err:?}");

    let stored = h
        .passkeys
        .find_passkey_by_credential_id(&registered.credential_id)
        .await
        .expect("find passkey")
        .expect("passkey persisted");
    assert_eq!(stored.last_used_at, None, "a refused proof records no use");
    assert!(kinds(&h.audit.events()).iter().any(|k| matches!(
        k,
        AuditEventKind::ReauthFailed {
            user_id,
            reason: AuthFailureReason::UserDisabled,
        } if *user_id == user.id
    )));
}

fn signature_counter(passkey: &StoredPasskey) -> u64 {
    let blob: serde_json::Value = serde_json::from_slice(&passkey.passkey).expect("blob is json");
    blob["counter"]
        .as_u64()
        .expect("the stored passkey carries a counter")
}

#[tokio::test]
async fn challenge_is_single_use() {
    let h = gated_harness();
    let user = make_user(&h, "owner@example.com").await;
    let mut wa = authenticator();
    register_passkey(&h, user.id, &mut wa, Some("device")).await;
    let session = session_for(&h, &user).await;

    let proof = fresh_proof(&h, &session, &mut wa).await;
    register_passkey(&h, user.id, &mut wa, Some("second")).await;
    let passkeys = h
        .session_manager
        .list_passkeys(&session)
        .await
        .expect("list");
    let target = passkeys[0].credential_id.clone();

    h.session_manager
        .perform(
            &session,
            DestructiveAction::RemovePasskey {
                credential_id: target,
            },
            Some(proof.clone()),
            request_context(),
        )
        .await
        .expect("first use succeeds");

    let other = passkeys[1].credential_id.clone();
    let err = h
        .session_manager
        .perform(
            &session,
            DestructiveAction::RemovePasskey {
                credential_id: other,
            },
            Some(proof),
            request_context(),
        )
        .await
        .expect_err("replayed challenge must be rejected");
    assert!(matches!(err, Error::ReauthRequired), "got: {err:?}");
}

#[tokio::test]
async fn login_challenge_is_not_a_reauth_proof() {
    let h = gated_harness();
    let user = make_user(&h, "owner@example.com").await;
    let mut wa = authenticator();
    let passkey = register_passkey(&h, user.id, &mut wa, Some("device")).await;
    let session = session_for(&h, &user).await;

    let (challenge_id, options) = h
        .passkey
        .start_authentication(request_context())
        .await
        .expect("start login");
    let assertion = wa.do_authentication(options, &passkey.credential_id);

    let err = h
        .session_manager
        .perform(
            &session,
            DestructiveAction::DeleteUser,
            Some(ReauthProof {
                challenge_id,
                assertion,
            }),
            request_context(),
        )
        .await
        .expect_err("a login challenge cannot re-authenticate");
    assert!(matches!(err, Error::ReauthRequired), "got: {err:?}");
    assert!(
        h.users
            .find_user_by_id(user.id)
            .await
            .expect("lookup")
            .is_some(),
        "the user survives"
    );
    assert!(kinds(&h.audit.events()).iter().any(|k| matches!(
        k,
        AuditEventKind::RedemptionFailed {
            user_id: Some(id),
            secret: SecretKind::ReauthChallenge,
            reason: RedemptionFailureReason::WrongPurpose,
        } if *id == user.id
    )));
}

#[tokio::test]
async fn a_proof_started_in_another_session_is_refused() {
    let h = gated_harness();
    let mut alice = logged_in_user(&h, "owner@example.com").await;
    let other = alice.log_in_again(&h).await;
    let current = alice.session.session.clone();

    let proof = fresh_proof(&h, &other.session, &mut alice.authenticator).await;
    let err = perform(
        &h,
        &current,
        DestructiveAction::DeleteUser,
        Some(proof.clone()),
    )
    .await;
    assert!(matches!(err, Err(Error::ReauthRequired)), "got: {err:?}");
    assert!(kinds(&h.audit.events()).iter().any(|k| matches!(
        k,
        AuditEventKind::RedemptionFailed {
            user_id: Some(id),
            secret: SecretKind::ReauthChallenge,
            reason: RedemptionFailureReason::WrongSession,
        } if *id == alice.user.id
    )));

    let err = perform(
        &h,
        &other.session,
        DestructiveAction::DeleteUser,
        Some(proof),
    )
    .await;
    assert!(
        matches!(err, Err(Error::ReauthRequired)),
        "the refused attempt redeemed the challenge: got {err:?}"
    );
    assert!(
        h.users
            .find_user_by_id(alice.user.id)
            .await
            .expect("lookup")
            .is_some(),
        "the user survives"
    );
}

#[tokio::test]
async fn expired_challenge_is_rejected() {
    let h = gated_harness();
    let user = make_user(&h, "owner@example.com").await;
    let mut wa = authenticator();
    register_passkey(&h, user.id, &mut wa, Some("device")).await;
    let session = session_for(&h, &user).await;

    let (challenge_id, options) = h
        .session_manager
        .start_reauth(&session, request_context())
        .await
        .expect("reauth start");
    let assertion = wa.do_scoped_authentication(options);
    h.clock.advance(jiff::SignedDuration::from_mins(6));

    let err = h
        .session_manager
        .perform(
            &session,
            DestructiveAction::DeleteUser,
            Some(ReauthProof {
                challenge_id,
                assertion,
            }),
            request_context(),
        )
        .await
        .expect_err("expired challenge must be rejected");
    assert!(matches!(err, Error::ReauthRequired), "got: {err:?}");
    assert!(
        kinds(&h.audit.events()).iter().any(|k| matches!(
            k,
            AuditEventKind::RedemptionFailed {
                user_id: Some(id),
                secret: SecretKind::ReauthChallenge,
                reason: RedemptionFailureReason::Expired,
            } if *id == user.id
        )),
        "an expired-challenge RedemptionFailed row is emitted"
    );
}

#[tokio::test]
async fn assertion_from_another_users_passkey_is_rejected() {
    let h = gated_harness();
    let owner = make_user(&h, "owner@example.com").await;
    let attacker = make_user(&h, "attacker@example.com").await;
    let mut owner_wa = authenticator();
    register_passkey(&h, owner.id, &mut owner_wa, Some("owner device")).await;
    let mut attacker_wa = authenticator();
    register_passkey(&h, attacker.id, &mut attacker_wa, Some("attacker device")).await;
    let owner_session = session_for(&h, &owner).await;

    let attacker_passkey = h
        .passkeys
        .list_passkeys_for_user(attacker.id)
        .await
        .expect("list")[0]
        .credential_id
        .clone();
    let (challenge_id, options) = h
        .session_manager
        .start_reauth(&owner_session, request_context())
        .await
        .expect("reauth start");
    let assertion = attacker_wa.do_scoped_authentication(scoped_to(options, &attacker_passkey));

    let err = h
        .session_manager
        .perform(
            &owner_session,
            DestructiveAction::DeleteUser,
            Some(ReauthProof {
                challenge_id,
                assertion,
            }),
            request_context(),
        )
        .await
        .expect_err("an assertion from another user's passkey must be rejected");
    assert!(matches!(err, Error::AuthenticationFailed), "got: {err:?}");
    assert!(
        h.users
            .find_user_by_id(owner.id)
            .await
            .expect("lookup")
            .is_some(),
        "the owner is untouched"
    );
    assert!(
        kinds(&h.audit.events())
            .iter()
            .any(|k| matches!(k, AuditEventKind::ReauthFailed { .. })),
        "a ReauthFailed row is emitted"
    );
}

fn scoped_to(
    mut options: webauthn_rs::prelude::RequestChallengeResponse,
    credential_id: &[u8],
) -> webauthn_rs::prelude::RequestChallengeResponse {
    use webauthn_rs_proto::AllowCredentials;
    options.public_key.allow_credentials = vec![AllowCredentials {
        type_: "public-key".to_string(),
        id: credential_id.to_vec(),
        transports: None,
    }];
    options
}

#[tokio::test]
async fn logging_out_passes_no_gate() {
    let h = gated_harness();
    let alice = logged_in_user(&h, "owner@example.com").await;
    let current = alice.session.session.clone();
    let mail_before = h.email.sent().len();

    h.session_manager
        .log_out(&current, request_context())
        .await
        .expect("log out without a proof");

    assert!(
        h.sessions
            .find_session_by_id(current.id)
            .await
            .expect("find session")
            .is_none(),
        "the acting session is gone"
    );
    assert_eq!(h.email.sent().len(), mail_before, "no other-session notice");
}

#[tokio::test]
async fn revoking_the_acting_session_as_another_is_refused_before_the_gate() {
    for with_proof in [false, true] {
        let h = gated_harness();
        let mut alice = logged_in_user(&h, "owner@example.com").await;
        let current = alice.session.session.clone();
        let proof = if with_proof {
            Some(fresh_proof(&h, &current, &mut alice.authenticator).await)
        } else {
            None
        };
        let audited_before = h.audit.len();
        let case = format!("with a proof: {with_proof}");

        let action = DestructiveAction::RevokeAnotherSession { id: current.id };
        let refused = perform(&h, &current, action, proof.clone()).await;

        assert!(
            matches!(refused, Err(Error::ActingSessionNotRevocable)),
            "{case}: {refused:?}"
        );
        assert!(
            h.sessions
                .find_session_by_id(current.id)
                .await
                .expect("find session")
                .is_some(),
            "{case}: the acting session stays"
        );
        assert_eq!(h.audit.len(), audited_before, "{case}: nothing is audited");
        if let Some(proof) = proof {
            perform(
                &h,
                &current,
                DestructiveAction::RevokeOtherSessions,
                Some(proof),
            )
            .await
            .unwrap_or_else(|err| panic!("{case}: the proof is still unused: {err:?}"));
        }
    }
}
