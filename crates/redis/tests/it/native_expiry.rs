use crate::common;

use crate::common::Backend;
use doorman_core::encoding::hex;
use doorman_core::session::hash_token;
use doorman_core::storage::{
    AuthenticationPurpose, DpopProofId, EmailLink, EmailLinkKind, RegistrationPurpose, Session,
    SessionId, SessionTransport, StoredPasskeyAuthentication, StoredPasskeyRegistration,
    UsedDpopProof, UserId,
};
use jiff::{SignedDuration, Timestamp};
use redis::aio::MultiplexedConnection;

fn session(token: &str, now: Timestamp, expires_at: Timestamp) -> Session {
    Session {
        id: SessionId::new(),
        user_id: UserId::new(),
        credential_id: b"cred".to_vec(),
        token_hash: hash_token(token),
        transport: SessionTransport::Cookie,
        created_at: now,
        last_used_at: now,
        expires_at,
        ip: "192.0.2.1".parse().expect("client IP"),
        user_agent: None,
        recovery_cool_down_until: None,
    }
}

async fn expire_time(conn: &mut MultiplexedConnection, key: String) -> i64 {
    redis::cmd("PEXPIRETIME")
        .arg(&key)
        .query_async(conn)
        .await
        .expect("PEXPIRETIME")
}

async fn run_every_row_expires_at_its_deadline(backend: Backend) {
    let (_node, stores, mut raw, namespace) = common::stores_with_raw(backend).await;
    let now = Timestamp::now();

    let created = session(
        "native-expiry-session",
        now,
        now + SignedDuration::from_hours(1),
    );
    let session_key = common::key(&namespace, &format!("session:{}", created.id.0));
    let hash_key = common::key(
        &namespace,
        &format!("session:hash:{}", hex(&created.token_hash.0)),
    );
    stores
        .sessions
        .create_session(created.clone())
        .await
        .expect("create session");
    for key in [&session_key, &hash_key] {
        assert_eq!(
            expire_time(&mut raw, key.clone()).await,
            created.expires_at.as_millisecond(),
            "{key} expires at the session's deadline",
        );
    }

    let slid = now + SignedDuration::from_hours(2);
    stores
        .sessions
        .touch_session(created.id, now, slid)
        .await
        .expect("touch session");
    for key in [&session_key, &hash_key] {
        assert_eq!(
            expire_time(&mut raw, key.clone()).await,
            slid.as_millisecond(),
            "{key} expires at the slid deadline",
        );
    }

    let link_user_id = UserId::new();
    let link = EmailLink {
        token_hash: hash_token("native-expiry-link"),
        kind: EmailLinkKind::Recovery {
            user_id: link_user_id,
            owner_email: None,
        },
        created_at: now,
        expires_at: now + SignedDuration::from_mins(30),
    };
    stores
        .email_links
        .replace_link(link.clone())
        .await
        .expect("replace link");
    assert_eq!(
        expire_time(
            &mut raw,
            common::key(
                &namespace,
                &format!("email_link:{}", hex(&link.token_hash.0))
            )
        )
        .await,
        link.expires_at.as_millisecond(),
        "the email link expires at its deadline",
    );
    let shorter = EmailLink {
        token_hash: hash_token("native-expiry-shorter-link"),
        kind: EmailLinkKind::EmailChange {
            user_id: link_user_id,
            owner_email: None,
            new_email: "new@example.com".to_owned(),
            session_id: SessionId::new(),
        },
        expires_at: now + SignedDuration::from_mins(10),
        ..link.clone()
    };
    stores
        .email_links
        .replace_link(shorter)
        .await
        .expect("replace shorter link");
    assert_eq!(
        expire_time(
            &mut raw,
            common::key(&namespace, &format!("user:{}:email_links", link_user_id.0))
        )
        .await,
        link.expires_at.as_millisecond(),
        "the owner's links expire with its longest-lived link",
    );

    let registration = StoredPasskeyRegistration {
        token_hash: hash_token("native-expiry-registration"),
        purpose: RegistrationPurpose::Signup,
        user_id: UserId::new(),
        state: b"registration-state".to_vec(),
        owner_email: None,
        created_at: now,
        expires_at: now + SignedDuration::from_mins(5),
        recovery_cool_down_until: None,
    };
    stores
        .passkey_challenges
        .put_registration(registration.clone())
        .await
        .expect("put registration");
    assert_eq!(
        expire_time(
            &mut raw,
            common::key(
                &namespace,
                &format!("pkreg:{}", hex(&registration.token_hash.0))
            )
        )
        .await,
        registration.expires_at.as_millisecond(),
        "the passkey registration expires at its deadline",
    );

    let authentication = StoredPasskeyAuthentication {
        token_hash: hash_token("native-expiry-authentication"),
        purpose: AuthenticationPurpose::Login,
        state: b"authentication-state".to_vec(),
        created_at: now,
        expires_at: now + SignedDuration::from_mins(4),
    };
    stores
        .passkey_challenges
        .put_authentication(authentication.clone())
        .await
        .expect("put authentication");
    assert_eq!(
        expire_time(
            &mut raw,
            common::key(
                &namespace,
                &format!("pkauth:{}", hex(&authentication.token_hash.0))
            )
        )
        .await,
        authentication.expires_at.as_millisecond(),
        "the passkey authentication expires at its deadline",
    );

    let proof = UsedDpopProof {
        id: DpopProofId(hash_token("native-expiry-proof").0),
        expires_at: now + SignedDuration::from_mins(1),
    };
    assert!(
        stores
            .dpop_proofs
            .use_proof(proof.clone())
            .await
            .expect("use proof")
    );
    assert_eq!(
        expire_time(
            &mut raw,
            common::key(&namespace, &format!("dpop_proof:{}", hex(&proof.id.0)))
        )
        .await,
        proof.expires_at.as_millisecond(),
        "the used DPoP proof expires at its deadline",
    );
}

async fn run_a_session_written_past_its_deadline_is_gone_at_once(backend: Backend) {
    let (_node, stores, _raw, _namespace) = common::stores_with_raw(backend).await;
    let now = Timestamp::now();

    let expired = session(
        "native-expiry-past",
        now - SignedDuration::from_hours(2),
        now - SignedDuration::from_hours(1),
    );
    stores
        .sessions
        .create_session(expired.clone())
        .await
        .expect("create session");
    assert!(
        stores
            .sessions
            .find_session_by_id(expired.id)
            .await
            .expect("find by id")
            .is_none(),
        "the backend dropped the row its own clock says has expired",
    );
    assert!(
        stores
            .sessions
            .find_session_by_token_hash(&expired.token_hash)
            .await
            .expect("find by hash")
            .is_none(),
        "the backend dropped the hash index with the row",
    );
}

#[tokio::test]
async fn redis_every_row_expires_at_its_deadline() {
    run_every_row_expires_at_its_deadline(Backend::Redis).await;
}

#[tokio::test]
async fn valkey_every_row_expires_at_its_deadline() {
    run_every_row_expires_at_its_deadline(Backend::Valkey).await;
}

#[tokio::test]
async fn redis_a_session_written_past_its_deadline_is_gone_at_once() {
    run_a_session_written_past_its_deadline_is_gone_at_once(Backend::Redis).await;
}

#[tokio::test]
async fn valkey_a_session_written_past_its_deadline_is_gone_at_once() {
    run_a_session_written_past_its_deadline_is_gone_at_once(Backend::Valkey).await;
}
