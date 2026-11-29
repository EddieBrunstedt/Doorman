#![cfg(feature = "sqlite")]

use std::sync::Arc;

use async_trait::async_trait;
use doorman_core::encoding::session_transport_to_str;
use doorman_core::error::StorageResult;
use doorman_core::session::hash_token;
use doorman_core::storage::{
    Session, SessionId, SessionStore, SessionTransport, TokenHash, UserId,
};
use doorman_sqlx::SqliteStorage;
use jiff::{SignedDuration, Timestamp};
use sqlx::SqlitePool;

struct AuditedSessions {
    inner: Arc<dyn SessionStore>,
    pool: SqlitePool,
}

#[async_trait]
impl SessionStore for AuditedSessions {
    async fn create_session(&self, session: Session) -> StorageResult<()> {
        let mut tx = self.pool.begin().await.map_err(storage)?;
        sqlx::query(
            "INSERT INTO sessions (id, user_id, credential_id, token_hash, transport, dpop_jkt, created_at, last_used_at, expires_at, ip, user_agent, recovery_cool_down_until)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(session.id.0.as_bytes().to_vec())
        .bind(session.user_id.0.as_bytes().to_vec())
        .bind(&session.credential_id)
        .bind(session.token_hash.0.to_vec())
        .bind(session_transport_to_str(&session.transport))
        .bind(session.transport.dpop_jkt().map(|jkt| jkt.0.to_vec()))
        .bind(session.created_at.to_string())
        .bind(session.last_used_at.to_string())
        .bind(session.expires_at.to_string())
        .bind(session.ip.to_string())
        .bind(&session.user_agent)
        .bind(session.recovery_cool_down_until.map(|t| t.to_string()))
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
        sqlx::query("INSERT INTO audit_outbox (session_id, event) VALUES (?, ?)")
            .bind(session.id.0.as_bytes().to_vec())
            .bind("session.created")
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        tx.commit().await.map_err(storage)?;
        Ok(())
    }

    async fn touch_session(
        &self,
        id: SessionId,
        last_used_at: Timestamp,
        expires_at: Timestamp,
    ) -> StorageResult<()> {
        self.inner.touch_session(id, last_used_at, expires_at).await
    }

    async fn find_session_by_token_hash(&self, hash: &TokenHash) -> StorageResult<Option<Session>> {
        self.inner.find_session_by_token_hash(hash).await
    }

    async fn find_session_by_id(&self, id: SessionId) -> StorageResult<Option<Session>> {
        self.inner.find_session_by_id(id).await
    }

    async fn list_for_user(&self, user_id: UserId) -> StorageResult<Vec<Session>> {
        self.inner.list_for_user(user_id).await
    }

    async fn delete_session(&self, id: SessionId) -> StorageResult<()> {
        self.inner.delete_session(id).await
    }

    async fn delete_sessions_for_user(
        &self,
        user_id: UserId,
        except: Option<SessionId>,
    ) -> StorageResult<u64> {
        self.inner.delete_sessions_for_user(user_id, except).await
    }

    async fn delete_sessions_for_passkey(
        &self,
        user_id: UserId,
        credential_id: &[u8],
    ) -> StorageResult<u64> {
        self.inner
            .delete_sessions_for_passkey(user_id, credential_id)
            .await
    }

    async fn purge_expired(&self, now: Timestamp) -> StorageResult<u64> {
        self.inner.purge_expired(now).await
    }
}

fn storage(e: sqlx::Error) -> doorman_core::error::StorageError {
    doorman_core::error::StorageError::msg(e.to_string())
}

#[tokio::test]
async fn override_create_session_reuses_bundled_reads() {
    let storage = SqliteStorage::connect("sqlite::memory:")
        .await
        .expect("connect");
    storage.migrate().await.expect("migrate");

    sqlx::query("CREATE TABLE audit_outbox (session_id BLOB NOT NULL, event TEXT NOT NULL)")
        .execute(storage.pool())
        .await
        .expect("create audit table");

    let mut composite = storage.all_stores();
    composite.expiring.sessions = Arc::new(AuditedSessions {
        inner: composite.expiring.sessions.clone(),
        pool: storage.pool().clone(),
    });

    let user_id = UserId::new();

    let now = Timestamp::now();
    let session = Session {
        id: SessionId::new(),
        user_id,
        credential_id: b"composability-cred".to_vec(),
        token_hash: hash_token("composability-token"),
        transport: SessionTransport::Cookie,
        created_at: now,
        last_used_at: now,
        expires_at: now + SignedDuration::from_hours(1),
        ip: "192.0.2.1".parse().expect("client IP"),
        user_agent: None,
        recovery_cool_down_until: None,
    };

    composite
        .expiring
        .sessions
        .create_session(session.clone())
        .await
        .expect("transactional create_session");

    let found = composite
        .expiring
        .sessions
        .find_session_by_token_hash(&session.token_hash)
        .await
        .expect("delegated read")
        .expect("session present");
    assert_eq!(found.id, session.id);
    assert_eq!(found.user_id, user_id);

    let audit_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_outbox WHERE session_id = ?")
            .bind(session.id.0.as_bytes().to_vec())
            .fetch_one(storage.pool())
            .await
            .expect("count audit rows");
    assert_eq!(audit_count, 1);
}
