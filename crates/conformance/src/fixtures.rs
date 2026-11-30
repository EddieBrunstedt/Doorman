use doorman_core::error::{StorageErrorKind, StorageResult};
use doorman_core::session::hash_token;
use doorman_core::storage::{
    EmailLink, EmailLinkKind, JwkThumbprint, SessionId, SessionTransport, StoredPasskey, User,
    UserId, UserStatus,
};
use jiff::{SignedDuration, Timestamp};

// After any real date a run happens on: a backend that expires rows by its own
// clock must not drop a fixture before the check reaches it.
pub(crate) fn present() -> Timestamp {
    "2100-01-01T00:00:00Z".parse().expect("valid timestamp")
}

pub(crate) fn days(n: i64) -> Timestamp {
    present() + SignedDuration::from_hours(n * 24)
}

#[track_caller]
pub(crate) fn assert_refused<T: std::fmt::Debug>(
    result: StorageResult<T>,
    kind: StorageErrorKind,
    what: &str,
) {
    match result {
        Err(err) => assert_eq!(err.kind(), kind, "{what}: wrong error kind ({err})"),
        Ok(value) => panic!("{what}: expected {kind:?}, got Ok({value:?})"),
    }
}

// A distinct key per tag, so a check can tell which session's thumbprint came back.
pub(crate) fn dpop(tag: u8) -> SessionTransport {
    SessionTransport::Dpop {
        jkt: JwkThumbprint([tag; 32]),
    }
}

pub(crate) fn user(id: UserId, email: &str) -> User {
    User {
        id,
        email: Some(email.to_string()),
        status: UserStatus::Active,
        created_at: present(),
        updated_at: present(),
    }
}

pub(crate) const RACERS: usize = 64;

pub(crate) const REVOKE_ROUNDS: usize = 8;

pub(crate) fn signup_link(raw: &str, email: &str) -> EmailLink {
    EmailLink {
        token_hash: hash_token(raw),
        kind: EmailLinkKind::Signup {
            email: email.to_owned(),
        },
        created_at: present(),
        expires_at: days(365),
    }
}

pub(crate) fn recovery_link(raw: &str, user_id: UserId) -> EmailLink {
    EmailLink {
        token_hash: hash_token(raw),
        kind: EmailLinkKind::Recovery {
            user_id,
            owner_email: Some(format!("{raw}@example.com")),
        },
        created_at: present(),
        expires_at: days(365),
    }
}

pub(crate) fn email_change_link(raw: &str, user_id: UserId) -> EmailLink {
    EmailLink {
        token_hash: hash_token(raw),
        kind: EmailLinkKind::EmailChange {
            user_id,
            owner_email: Some(format!("{raw}@example.com")),
            new_email: format!("new-{raw}@example.com"),
            session_id: SessionId::new(),
        },
        created_at: present(),
        expires_at: days(365),
    }
}

pub(crate) fn passkey(
    user_id: UserId,
    credential_id: &[u8],
    created_at: Timestamp,
) -> StoredPasskey {
    StoredPasskey {
        credential_id: credential_id.to_vec(),
        user_id,
        passkey: b"opaque-serialised-passkey-blob".to_vec(),
        name: None,
        created_at,
        last_used_at: None,
        aaguid: None,
        transports: vec!["usb".into()],
        backup_eligible: false,
        backup_state: false,
        recovery_cool_down_until: None,
    }
}
