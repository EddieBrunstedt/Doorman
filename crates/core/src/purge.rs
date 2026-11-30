use jiff::Timestamp;

use crate::error::{StorageError, StorageResult};
use crate::storage::ExpiringStores;

#[derive(Debug)]
pub struct PurgeSummary {
    pub sessions: StorageResult<u64>,
    pub email_links: StorageResult<u64>,
    pub passkey_challenges: StorageResult<u64>,
    pub dpop_proofs: StorageResult<u64>,
}

impl PurgeSummary {
    pub fn total(&self) -> u64 {
        self.outcomes()
            .filter_map(|(_, outcome)| outcome.as_ref().ok())
            .sum()
    }

    pub fn failures(&self) -> impl Iterator<Item = (&'static str, &StorageError)> {
        self.outcomes()
            .filter_map(|(store, outcome)| outcome.as_ref().err().map(|error| (store, error)))
    }

    pub fn outcomes(&self) -> impl Iterator<Item = (&'static str, &StorageResult<u64>)> {
        [
            ("sessions", &self.sessions),
            ("email_links", &self.email_links),
            ("passkey_challenges", &self.passkey_challenges),
            ("dpop_proofs", &self.dpop_proofs),
        ]
        .into_iter()
    }
}

impl ExpiringStores {
    pub async fn purge_all_expired(&self, now: Timestamp) -> PurgeSummary {
        // In sequence: SQLite and redb admit one writer at a time.
        PurgeSummary {
            sessions: self.sessions.purge_expired(now).await,
            email_links: self.email_links.purge_expired(now).await,
            passkey_challenges: self.passkey_challenges.purge_expired(now).await,
            dpop_proofs: self.dpop_proofs.purge_expired(now).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;

    use super::*;
    use crate::memory::InMemoryStorage;
    use crate::storage::{
        AuthenticationPurpose, DpopProofId, EmailLink, EmailLinkKind, RegistrationPurpose, Session,
        SessionId, SessionStore, SessionTransport, StoredPasskeyAuthentication,
        StoredPasskeyRegistration, TokenHash, UsedDpopProof, UserId,
    };

    struct UnavailableSessionStore;

    fn unavailable<T>() -> StorageResult<T> {
        Err(StorageError::msg("session store unavailable"))
    }

    #[async_trait]
    impl SessionStore for UnavailableSessionStore {
        async fn create_session(&self, _: Session) -> StorageResult<()> {
            unavailable()
        }

        async fn touch_session(
            &self,
            _: SessionId,
            _: Timestamp,
            _: Timestamp,
        ) -> StorageResult<()> {
            unavailable()
        }

        async fn find_session_by_token_hash(
            &self,
            _: &TokenHash,
        ) -> StorageResult<Option<Session>> {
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

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_second(secs).expect("valid timestamp")
    }

    async fn seed(stores: &ExpiringStores, user_id: UserId, now: Timestamp) {
        let expired = now - jiff::SignedDuration::from_hours(1);
        let live = now + jiff::SignedDuration::from_hours(1);

        let mk_session = |tag: u8, expires_at: Timestamp| Session {
            id: SessionId::new(),
            user_id,
            credential_id: vec![tag; 16],
            token_hash: TokenHash([tag; 32]),
            transport: SessionTransport::Cookie,
            created_at: now - jiff::SignedDuration::from_hours(2),
            last_used_at: now - jiff::SignedDuration::from_hours(2),
            expires_at,
            ip: "192.0.2.1".parse().expect("ip"),
            user_agent: None,
            recovery_cool_down_until: None,
        };
        stores
            .sessions
            .create_session(mk_session(1, expired))
            .await
            .expect("expired session");
        stores
            .sessions
            .create_session(mk_session(2, live))
            .await
            .expect("live session");

        stores
            .email_links
            .put_link(EmailLink {
                token_hash: TokenHash([3; 32]),
                kind: EmailLinkKind::Signup {
                    email: "expired@example.com".to_owned(),
                },
                created_at: now - jiff::SignedDuration::from_hours(2),
                expires_at: expired,
            })
            .await
            .expect("expired token");
        stores
            .email_links
            .replace_link(EmailLink {
                token_hash: TokenHash([4; 32]),
                kind: EmailLinkKind::Recovery {
                    user_id,
                    owner_email: None,
                },
                created_at: now - jiff::SignedDuration::from_hours(2),
                expires_at: live,
            })
            .await
            .expect("live token");

        let mk_reg = |tag: u8, expires_at: Timestamp| StoredPasskeyRegistration {
            token_hash: TokenHash([tag; 32]),
            purpose: RegistrationPurpose::AddPasskey,
            user_id,
            state: vec![1, 2, 3],
            owner_email: None,
            created_at: now - jiff::SignedDuration::from_hours(2),
            expires_at,
            recovery_cool_down_until: None,
        };
        stores
            .passkey_challenges
            .put_registration(mk_reg(7, expired))
            .await
            .expect("expired registration");
        stores
            .passkey_challenges
            .put_registration(mk_reg(8, live))
            .await
            .expect("live registration");

        let expired_auth = StoredPasskeyAuthentication {
            token_hash: TokenHash([9; 32]),
            purpose: AuthenticationPurpose::Login,
            state: vec![4, 5, 6],
            created_at: now - jiff::SignedDuration::from_hours(2),
            expires_at: expired,
        };
        stores
            .passkey_challenges
            .put_authentication(expired_auth)
            .await
            .expect("expired authentication");

        for (tag, expires_at) in [(5, expired), (6, live)] {
            stores
                .dpop_proofs
                .use_proof(UsedDpopProof {
                    id: DpopProofId([tag; 32]),
                    expires_at,
                })
                .await
                .expect("used DPoP proof");
        }
    }

    #[tokio::test]
    async fn purge_all_expired_sweeps_every_store_and_reports_counts() {
        let now = ts(1_000_000);
        let stores = InMemoryStorage::new().expiring();
        seed(&stores, UserId::new(), now).await;

        let summary = stores.purge_all_expired(now).await;

        assert_eq!(summary.sessions.expect("sessions"), 1);
        assert_eq!(summary.email_links.expect("email links"), 1);
        assert_eq!(summary.passkey_challenges.expect("passkey challenges"), 2);
        assert_eq!(summary.dpop_proofs.expect("DPoP proofs"), 1);

        let second = stores.purge_all_expired(now).await;
        assert_eq!(second.failures().count(), 0);
        assert_eq!(second.total(), 0);
    }

    #[tokio::test]
    async fn purge_all_expired_sweeps_the_other_stores_when_one_fails() {
        let now = ts(1_000_000);
        let healthy = InMemoryStorage::new().expiring();
        seed(&healthy, UserId::new(), now).await;
        let stores = ExpiringStores {
            sessions: Arc::new(UnavailableSessionStore),
            ..healthy
        };

        let summary = stores.purge_all_expired(now).await;

        assert!(summary.sessions.is_err());
        assert_eq!(summary.email_links.as_ref().expect("email links"), &1);
        assert_eq!(
            summary
                .passkey_challenges
                .as_ref()
                .expect("passkey challenges"),
            &2
        );
        assert_eq!(summary.dpop_proofs.as_ref().expect("DPoP proofs"), &1);
        assert_eq!(summary.total(), 4);
        let failed: Vec<_> = summary.failures().map(|(store, _)| store).collect();
        assert_eq!(failed, ["sessions"]);
    }
}
