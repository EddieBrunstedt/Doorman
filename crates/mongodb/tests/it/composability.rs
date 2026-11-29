use std::sync::Arc;

use async_trait::async_trait;
use doorman_core::error::StorageResult;
use doorman_core::session::hash_token;
use doorman_core::storage::{
    Session, SessionId, SessionStore, SessionTransport, TokenHash, UserId,
};
use doorman_mongodb::{MongoDbStorage, session_to_document};
use jiff::{SignedDuration, Timestamp};
use mongodb::Collection;
use mongodb::bson::{Document, doc};
use testcontainers_modules::mongo::Mongo;
use testcontainers_modules::testcontainers::runners::AsyncRunner;

struct AuditedSessions {
    inner: Arc<dyn SessionStore>,
    sessions: Collection<Document>,
    audit: Collection<Document>,
}

#[async_trait]
impl SessionStore for AuditedSessions {
    async fn create_session(&self, session: Session) -> StorageResult<()> {
        self.sessions
            .insert_one(session_to_document(&session))
            .await
            .map_err(|e| doorman_core::error::StorageError::msg(e.to_string()))?;
        self.audit
            .insert_one(doc! {
                "_id": session.id.0.to_string(),
                "event": "session.created",
            })
            .await
            .map_err(|e| doorman_core::error::StorageError::msg(e.to_string()))?;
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

#[tokio::test]
async fn override_create_session_reuses_bundled_reads() {
    let node = Mongo::default()
        .start()
        .await
        .expect("start mongodb container");
    let host = node.get_host().await.expect("container host");
    let port = node
        .get_host_port_ipv4(27017)
        .await
        .expect("container port");

    let client = mongodb::Client::with_uri_str(format!("mongodb://{host}:{port}/"))
        .await
        .expect("connect to mongodb");
    let database = client.database("doorman_composability");
    let storage = MongoDbStorage::new(database.clone())
        .await
        .expect("open storage");

    let mut composite = storage.all_stores();
    composite.expiring.sessions = Arc::new(AuditedSessions {
        inner: composite.expiring.sessions.clone(),
        sessions: storage.sessions_collection(),
        audit: database.collection::<Document>("audit_outbox"),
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
        .expect("custom create_session");

    let found = composite
        .expiring
        .sessions
        .find_session_by_token_hash(&session.token_hash)
        .await
        .expect("delegated read")
        .expect("session present");
    assert_eq!(found.id, session.id);
    assert_eq!(found.user_id, user_id);

    let audit_count = database
        .collection::<Document>("audit_outbox")
        .count_documents(doc! { "_id": session.id.0.to_string() })
        .await
        .expect("count audit docs");
    assert_eq!(audit_count, 1);
}
