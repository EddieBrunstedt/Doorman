use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use crate::client_ip::ClientIp;
pub use crate::dpop::JwkThumbprint;
#[cfg(doc)]
use crate::error::StorageErrorKind;
use crate::error::StorageResult;
pub use crate::token::TokenHash;

#[derive(Clone)]
pub struct Storage {
    pub records: RecordStores,
    pub expiring: ExpiringStores,
}

#[derive(Clone)]
pub struct RecordStores {
    pub users: Arc<dyn UserStore>,
    pub passkeys: Arc<dyn PasskeyStore>,
}

#[derive(Clone)]
pub struct ExpiringStores {
    pub sessions: Arc<dyn SessionStore>,
    pub email_links: Arc<dyn EmailLinkStore>,
    pub passkey_challenges: Arc<dyn PasskeyChallengeStore>,
    pub dpop_proofs: Arc<dyn DpopProofStore>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UserId(pub Uuid);

impl UserId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for UserId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(pub Uuid);

impl SessionId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for SessionId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum UserStatus {
    #[default]
    Active,
    Disabled {
        at: Timestamp,
    },
}

impl UserStatus {
    pub fn is_active(&self) -> bool {
        matches!(self, UserStatus::Active)
    }

    pub fn disabled_at(&self) -> Option<Timestamp> {
        match self {
            UserStatus::Disabled { at } => Some(*at),
            UserStatus::Active => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub id: UserId,
    pub email: Option<String>,
    pub status: UserStatus,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionTransport {
    Cookie,
    Dpop { jkt: JwkThumbprint },
}

impl SessionTransport {
    pub fn dpop_jkt(&self) -> Option<JwkThumbprint> {
        match self {
            SessionTransport::Dpop { jkt } => Some(*jkt),
            SessionTransport::Cookie => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub id: SessionId,
    pub user_id: UserId,
    pub credential_id: Vec<u8>,
    pub token_hash: TokenHash,
    pub transport: SessionTransport,
    pub created_at: Timestamp,
    pub last_used_at: Timestamp,
    pub expires_at: Timestamp,
    pub ip: ClientIp,
    pub user_agent: Option<String>,
    pub recovery_cool_down_until: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSummary {
    pub id: SessionId,
    pub user_id: UserId,
    pub credential_id: Vec<u8>,
    pub transport: SessionTransport,
    pub created_at: Timestamp,
    pub last_used_at: Timestamp,
    pub expires_at: Timestamp,
    pub ip: ClientIp,
    pub user_agent: Option<String>,
    pub recovery_cool_down_until: Option<Timestamp>,
}

#[async_trait]
pub trait UserStore: Send + Sync {
    async fn create_user(&self, user: User) -> StorageResult<()>;

    async fn find_user_by_id(&self, id: UserId) -> StorageResult<Option<User>>;

    async fn find_user_by_email(&self, email: &str) -> StorageResult<Option<User>>;

    async fn set_user_status(
        &self,
        id: UserId,
        status: UserStatus,
        at: Timestamp,
    ) -> StorageResult<()>;

    async fn set_user_email(&self, id: UserId, email: &str, at: Timestamp) -> StorageResult<()>;

    async fn delete_user(&self, id: UserId) -> StorageResult<()>;
}

#[async_trait]
pub trait SessionStore: Send + Sync {
    async fn create_session(&self, session: Session) -> StorageResult<()>;

    async fn touch_session(
        &self,
        id: SessionId,
        last_used_at: Timestamp,
        expires_at: Timestamp,
    ) -> StorageResult<()>;

    async fn find_session_by_token_hash(&self, hash: &TokenHash) -> StorageResult<Option<Session>>;

    async fn find_session_by_id(&self, id: SessionId) -> StorageResult<Option<Session>>;

    async fn list_for_user(&self, user_id: UserId) -> StorageResult<Vec<Session>>;

    async fn delete_session(&self, id: SessionId) -> StorageResult<()>;

    async fn delete_sessions_for_user(
        &self,
        user_id: UserId,
        except: Option<SessionId>,
    ) -> StorageResult<u64>;

    async fn delete_sessions_for_passkey(
        &self,
        user_id: UserId,
        credential_id: &[u8],
    ) -> StorageResult<u64>;

    async fn purge_expired(&self, now: Timestamp) -> StorageResult<u64>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPasskey {
    pub credential_id: Vec<u8>,
    pub user_id: UserId,
    pub passkey: Vec<u8>,
    pub name: Option<String>,
    pub created_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
    pub aaguid: Option<Uuid>,
    pub transports: Vec<String>,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub recovery_cool_down_until: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeySummary {
    pub credential_id: Vec<u8>,
    pub user_id: UserId,
    pub name: Option<String>,
    pub created_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
    pub aaguid: Option<Uuid>,
    pub transports: Vec<String>,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub recovery_cool_down_until: Option<Timestamp>,
}

impl From<StoredPasskey> for PasskeySummary {
    fn from(value: StoredPasskey) -> Self {
        Self {
            credential_id: value.credential_id,
            user_id: value.user_id,
            name: value.name,
            created_at: value.created_at,
            last_used_at: value.last_used_at,
            aaguid: value.aaguid,
            transports: value.transports,
            backup_eligible: value.backup_eligible,
            backup_state: value.backup_state,
            recovery_cool_down_until: value.recovery_cool_down_until,
        }
    }
}

impl From<&StoredPasskey> for PasskeySummary {
    fn from(value: &StoredPasskey) -> Self {
        Self {
            credential_id: value.credential_id.clone(),
            user_id: value.user_id,
            name: value.name.clone(),
            created_at: value.created_at,
            last_used_at: value.last_used_at,
            aaguid: value.aaguid,
            transports: value.transports.clone(),
            backup_eligible: value.backup_eligible,
            backup_state: value.backup_state,
            recovery_cool_down_until: value.recovery_cool_down_until,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegistrationPurpose {
    Signup,
    Recovery,
    AddPasskey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPasskeyRegistration {
    pub token_hash: TokenHash,
    pub purpose: RegistrationPurpose,
    pub user_id: UserId,
    pub state: Vec<u8>,
    pub owner_email: Option<String>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub recovery_cool_down_until: Option<Timestamp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthenticationPurpose {
    Login,
    Reauth,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPasskeyAuthentication {
    pub token_hash: TokenHash,
    pub purpose: AuthenticationPurpose,
    pub state: Vec<u8>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyUse {
    pub passkey: Vec<u8>,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub used_at: Timestamp,
}

#[async_trait]
pub trait PasskeyStore: Send + Sync {
    async fn add_passkey(&self, passkey: StoredPasskey) -> StorageResult<()>;

    async fn record_passkey_use(&self, credential_id: &[u8], used: PasskeyUse)
    -> StorageResult<()>;

    async fn set_passkey_name(&self, credential_id: &[u8], name: Option<&str>)
    -> StorageResult<()>;

    async fn list_passkeys_for_user(&self, user_id: UserId) -> StorageResult<Vec<StoredPasskey>>;

    async fn find_passkey_by_credential_id(
        &self,
        credential_id: &[u8],
    ) -> StorageResult<Option<StoredPasskey>>;

    async fn delete_passkey(&self, credential_id: &[u8]) -> StorageResult<()>;

    async fn delete_passkeys_for_user(&self, user_id: UserId) -> StorageResult<u64>;
}

#[async_trait]
pub trait PasskeyChallengeStore: Send + Sync {
    async fn put_registration(&self, value: StoredPasskeyRegistration) -> StorageResult<()>;

    async fn take_registration(
        &self,
        hash: &TokenHash,
    ) -> StorageResult<Option<StoredPasskeyRegistration>>;

    async fn delete_registrations_for_user(&self, user_id: UserId) -> StorageResult<u64>;

    async fn list_registrations_for_user(
        &self,
        user_id: UserId,
    ) -> StorageResult<Vec<StoredPasskeyRegistration>>;

    async fn put_authentication(&self, value: StoredPasskeyAuthentication) -> StorageResult<()>;

    async fn take_authentication(
        &self,
        hash: &TokenHash,
    ) -> StorageResult<Option<StoredPasskeyAuthentication>>;

    async fn purge_expired(&self, now: Timestamp) -> StorageResult<u64>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmailLinkPurpose {
    Signup,
    Recovery,
    EmailChange,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmailLinkKind {
    Signup {
        email: String,
    },
    Recovery {
        user_id: UserId,
        owner_email: Option<String>,
    },
    EmailChange {
        user_id: UserId,
        owner_email: Option<String>,
        new_email: String,
        session_id: SessionId,
    },
}

impl EmailLinkKind {
    pub fn purpose(&self) -> EmailLinkPurpose {
        match self {
            Self::Signup { .. } => EmailLinkPurpose::Signup,
            Self::Recovery { .. } => EmailLinkPurpose::Recovery,
            Self::EmailChange { .. } => EmailLinkPurpose::EmailChange,
        }
    }

    pub fn user_id(&self) -> Option<UserId> {
        match self {
            Self::Signup { .. } => None,
            Self::Recovery { user_id, .. } | Self::EmailChange { user_id, .. } => Some(*user_id),
        }
    }

    pub fn owner_email(&self) -> Option<&str> {
        match self {
            Self::Signup { email } => Some(email.as_str()),
            Self::Recovery { owner_email, .. } | Self::EmailChange { owner_email, .. } => {
                owner_email.as_deref()
            }
        }
    }

    pub fn new_email(&self) -> Option<&str> {
        match self {
            Self::EmailChange { new_email, .. } => Some(new_email.as_str()),
            Self::Signup { .. } | Self::Recovery { .. } => None,
        }
    }

    pub fn session_id(&self) -> Option<SessionId> {
        match self {
            Self::EmailChange { session_id, .. } => Some(*session_id),
            Self::Signup { .. } | Self::Recovery { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailLink {
    pub token_hash: TokenHash,
    pub kind: EmailLinkKind,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

impl EmailLink {
    pub fn purpose(&self) -> EmailLinkPurpose {
        self.kind.purpose()
    }

    pub fn user_id(&self) -> Option<UserId> {
        self.kind.user_id()
    }
}

#[async_trait]
pub trait EmailLinkStore: Send + Sync {
    async fn put_link(&self, link: EmailLink) -> StorageResult<()>;

    async fn replace_link(&self, link: EmailLink) -> StorageResult<()>;

    async fn redeem_link(&self, hash: &TokenHash) -> StorageResult<Option<EmailLink>>;

    async fn delete_links_for_user(&self, user_id: UserId) -> StorageResult<u64>;

    async fn purge_expired(&self, now: Timestamp) -> StorageResult<u64>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DpopProofId(pub [u8; 32]);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsedDpopProof {
    pub id: DpopProofId,
    pub expires_at: Timestamp,
}

#[async_trait]
pub trait DpopProofStore: Send + Sync {
    // Core never offers a proof at or past its deadline, so a row that has expired may refuse it
    // or not.
    async fn use_proof(&self, proof: UsedDpopProof) -> StorageResult<bool>;

    async fn purge_expired(&self, now: Timestamp) -> StorageResult<u64>;
}
