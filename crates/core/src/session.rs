use std::fmt;
use std::num::NonZeroU32;
use std::ops::Deref;
use std::time::Duration;

use chrono::{DateTime, Utc};

use webauthn_rs::prelude::{
    CreationChallengeResponse, RegisterPublicKeyCredential, RequestChallengeResponse,
};

use crate::audit::Actor;
use crate::client_ip::ClientIp;
use crate::context::CoreDeps;
use crate::destructive::{CurrentSession, DestructiveAction, DestructiveActions};
use crate::dpop::{DpopOrigin, DpopProof, ProvenDpopKey};
use crate::error::Result;
use crate::lifetime::Lifetime;
use crate::passkey::PasskeyManager;
use crate::reauth::{Gated, ReauthGate, ReauthProof};
use crate::recovery_cool_down::RecoveryCoolDown;
use crate::session_records::SessionRecords;
use crate::storage::{PasskeySummary, Session, SessionSummary, TokenHash, User};
pub use crate::token::hash_token;
use crate::user_records::UserRecords;

#[derive(Clone)]
pub struct IssuedSession {
    pub session: ResolvedSession,
    pub token: String,
    // No slide moves the absolute deadline, so a client may keep the token this long without
    // ever refreshing it; the server alone decides whether it idled out sooner.
    pub absolute_lifetime: Duration,
}

impl fmt::Debug for IssuedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedSession")
            .field("session", &self.session)
            .field("token", &"<redacted>")
            .field("absolute_lifetime", &self.absolute_lifetime)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the slide interval ({slide_interval:?}) must be shorter than the idle timeout ({timeout:?}), so an active session slides before it idles out"
)]
pub struct IdleTimeoutError {
    pub timeout: Duration,
    pub slide_interval: Duration,
}

// The slide interval belongs to the idle timeout: only a session that can idle out has a deadline
// to slide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdleTimeout {
    timeout: Lifetime,
    slide_interval: Duration,
}

impl IdleTimeout {
    pub const DEFAULT_SLIDE_INTERVAL: Duration = Duration::from_secs(60);

    pub fn new(
        timeout: Lifetime,
        slide_interval: Duration,
    ) -> std::result::Result<Self, IdleTimeoutError> {
        if slide_interval >= timeout.get() {
            return Err(IdleTimeoutError {
                timeout: timeout.get(),
                slide_interval,
            });
        }
        Ok(Self {
            timeout,
            slide_interval,
        })
    }

    pub fn timeout(self) -> Lifetime {
        self.timeout
    }

    pub fn slide_interval(self) -> Duration {
        self.slide_interval
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the idle timeout ({idle_timeout:?}) must not be longer than the session lifetime ({lifetime:?})"
)]
pub struct SessionExpiryError {
    pub lifetime: Duration,
    pub idle_timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionExpiry {
    lifetime: Lifetime,
    idle_timeout: Option<IdleTimeout>,
}

impl SessionExpiry {
    pub const DEFAULT_LIFETIME: Lifetime = Lifetime::from_secs(60 * 60 * 24 * 30);

    pub const fn absolute(lifetime: Lifetime) -> Self {
        Self {
            lifetime,
            idle_timeout: None,
        }
    }

    pub fn sliding(
        lifetime: Lifetime,
        idle_timeout: IdleTimeout,
    ) -> std::result::Result<Self, SessionExpiryError> {
        if idle_timeout.timeout > lifetime {
            return Err(SessionExpiryError {
                lifetime: lifetime.get(),
                idle_timeout: idle_timeout.timeout.get(),
            });
        }
        Ok(Self {
            lifetime,
            idle_timeout: Some(idle_timeout),
        })
    }

    pub fn lifetime(self) -> Lifetime {
        self.lifetime
    }

    pub fn idle_timeout(self) -> Option<IdleTimeout> {
        self.idle_timeout
    }

    pub(crate) fn deadline(
        self,
        created_at: DateTime<Utc>,
        last_used: DateTime<Utc>,
    ) -> DateTime<Utc> {
        let absolute = self.lifetime.ends(created_at);
        match self.idle_timeout {
            Some(idle) => absolute.min(idle.timeout.ends(last_used)),
            None => absolute,
        }
    }

    pub(crate) fn slide_due(self, last_used: DateTime<Utc>, now: DateTime<Utc>) -> bool {
        self.idle_timeout.is_some_and(|idle| {
            (now - last_used)
                .to_std()
                .is_ok_and(|since_used| since_used >= idle.slide_interval)
        })
    }
}

impl Default for SessionExpiry {
    fn default() -> Self {
        Self::absolute(Self::DEFAULT_LIFETIME)
    }
}

#[derive(Debug, Clone, Default)]
pub struct SessionConfig {
    pub expiry: SessionExpiry,
    pub max_sessions_per_user: Option<NonZeroU32>,
    // The origin DPoP clients send their requests to; without one, doorman starts no DPoP session
    // and honours none it started before.
    pub dpop_origin: Option<DpopOrigin>,
}

// How a request carries its session token, or asks for the session it starts to carry one.
#[derive(Debug, Clone)]
pub enum RequestTransport {
    Cookie,
    Dpop(ProvenDpopKey),
}

#[derive(Debug, Clone)]
pub struct SessionContext {
    ip: ClientIp,
    user_agent: Option<String>,
}

impl SessionContext {
    pub const MAX_USER_AGENT_LEN: usize = 1024;

    pub fn new(ip: ClientIp, user_agent: Option<&str>) -> Self {
        Self {
            ip,
            user_agent: user_agent.and_then(bound_user_agent),
        }
    }

    pub fn ip(&self) -> ClientIp {
        self.ip
    }

    pub fn user_agent(&self) -> Option<&str> {
        self.user_agent.as_deref()
    }
}

// A user agent only describes a session, so one that would not fit is cut down rather than
// refusing the login.
fn bound_user_agent(raw: &str) -> Option<String> {
    let mut user_agent: String = raw.chars().filter(|c| !c.is_control()).collect();
    user_agent.truncate(user_agent.floor_char_boundary(SessionContext::MAX_USER_AGENT_LEN));
    (!user_agent.is_empty()).then_some(user_agent)
}

// Only core builds one, so a method that takes it acts on a session core resolved or issued, with
// its real recovery cool-down, never on a row the caller made up. Its cool-down holds as of that
// moment, so a request needs no clock of its own.
#[derive(Debug, Clone)]
pub struct ResolvedSession {
    summary: SessionSummary,
    token_hash: TokenHash,
    in_recovery_cool_down: bool,
}

impl ResolvedSession {
    pub(crate) fn new(session: Session, now: DateTime<Utc>) -> Self {
        let token_hash = session.token_hash;
        let summary = SessionSummary::from(session);
        Self {
            in_recovery_cool_down: RecoveryCoolDown::of_session(&summary, now)
                != RecoveryCoolDown::NONE,
            summary,
            token_hash,
        }
    }

    pub fn is_in_recovery_cool_down(&self) -> bool {
        self.in_recovery_cool_down
    }

    pub(crate) fn token_hash(&self) -> &TokenHash {
        &self.token_hash
    }
}

impl Deref for ResolvedSession {
    type Target = SessionSummary;

    fn deref(&self) -> &SessionSummary {
        &self.summary
    }
}

#[derive(Clone)]
pub struct SessionManager {
    records: SessionRecords,
    users: UserRecords,
    passkey: PasskeyManager,
    gate: ReauthGate,
    destructive: DestructiveActions,
}

impl SessionManager {
    pub(crate) fn new(
        deps: &CoreDeps,
        passkey: PasskeyManager,
        gate: ReauthGate,
        destructive: DestructiveActions,
    ) -> Self {
        Self {
            records: deps.sessions.clone(),
            users: UserRecords::new(deps),
            passkey,
            gate,
            destructive,
        }
    }

    pub async fn resolve(
        &self,
        token: &str,
        transport: &RequestTransport,
    ) -> Result<Option<ResolvedSession>> {
        self.records.resolve(token, transport).await
    }

    pub fn allows_dpop_sessions(&self) -> bool {
        self.records.allows_dpop()
    }

    // Uses the proof up, so a request's proof is proven once, whoever needs what it showed.
    pub async fn prove_dpop(
        &self,
        proof: &DpopProof,
        token: Option<&str>,
    ) -> Result<ProvenDpopKey> {
        self.records.prove_dpop(proof, token).await
    }

    #[tracing::instrument(skip_all, fields(user_id = %session.user_id))]
    pub async fn find_user(&self, session: &ResolvedSession) -> Result<User> {
        self.users.find(session.user_id).await
    }

    #[tracing::instrument(skip_all, fields(user_id = %session.user_id))]
    pub async fn list_sessions(&self, session: &ResolvedSession) -> Result<Vec<SessionSummary>> {
        self.records.list_summaries_for_user(session.user_id).await
    }

    #[tracing::instrument(skip_all, fields(user_id = %session.user_id, session_id = %session.id))]
    pub async fn log_out(&self, session: &ResolvedSession, context: SessionContext) -> Result<()> {
        self.records
            .log_out(session, Actor::session(session.id, &context))
            .await
    }

    #[tracing::instrument(skip_all, fields(user_id = %session.user_id, session_id = %session.id))]
    pub async fn start_passkey_registration(
        &self,
        session: &ResolvedSession,
        proof: Option<ReauthProof>,
        context: SessionContext,
    ) -> Result<(String, CreationChallengeResponse)> {
        let cleared = self
            .gate
            .clear(Gated::AddPasskey, session, proof.as_ref(), context)
            .await?;
        self.passkey.start_registration(cleared).await
    }

    pub async fn finish_passkey_registration(
        &self,
        session: &ResolvedSession,
        challenge_id: &str,
        response: &RegisterPublicKeyCredential,
        name: Option<String>,
        context: SessionContext,
    ) -> Result<PasskeySummary> {
        let session = self.records.reread(session, context).await?;
        self.passkey
            .finish_registration(&session, challenge_id, response, name)
            .await
    }

    pub async fn list_passkeys(&self, session: &ResolvedSession) -> Result<Vec<PasskeySummary>> {
        self.passkey.list_passkeys(session.user_id).await
    }

    pub async fn rename_passkey(
        &self,
        session: &ResolvedSession,
        credential_id: &[u8],
        name: Option<String>,
        context: SessionContext,
    ) -> Result<PasskeySummary> {
        let session = self.records.reread(session, context).await?;
        self.passkey
            .rename_passkey(&session, credential_id, name)
            .await
    }

    pub async fn start_reauth(
        &self,
        session: &ResolvedSession,
        context: SessionContext,
    ) -> Result<(String, RequestChallengeResponse)> {
        self.gate.start(session, context).await
    }

    pub async fn perform(
        &self,
        session: &ResolvedSession,
        action: DestructiveAction,
        proof: Option<ReauthProof>,
        context: SessionContext,
    ) -> Result<CurrentSession> {
        self.destructive
            .perform(session, action, proof, context)
            .await
    }
}

impl From<Session> for SessionSummary {
    fn from(value: Session) -> Self {
        Self {
            id: value.id,
            user_id: value.user_id,
            credential_id: value.credential_id,
            transport: value.transport,
            created_at: value.created_at,
            last_used_at: value.last_used_at,
            expires_at: value.expires_at,
            ip: value.ip,
            user_agent: value.user_agent,
            recovery_cool_down_until: value.recovery_cool_down_until,
        }
    }
}

impl From<&Session> for SessionSummary {
    fn from(value: &Session) -> Self {
        Self {
            id: value.id,
            user_id: value.user_id,
            credential_id: value.credential_id.clone(),
            transport: value.transport,
            created_at: value.created_at,
            last_used_at: value.last_used_at,
            expires_at: value.expires_at,
            ip: value.ip,
            user_agent: value.user_agent.clone(),
            recovery_cool_down_until: value.recovery_cool_down_until,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{JwkThumbprint, SessionId, SessionTransport, UserId};

    #[test]
    fn session_context_bounds_the_user_agent() {
        let ip: ClientIp = "192.0.2.1".parse().expect("ip");
        let fits = "u".repeat(SessionContext::MAX_USER_AGENT_LEN - 1);
        let context = SessionContext::new(ip, Some(&format!("{fits}\u{0}\u{e9}tail")));
        assert_eq!(context.user_agent(), Some(fits.as_str()));

        let blank = SessionContext::new(ip, Some("\r\n"));
        assert_eq!(blank.user_agent(), None);
    }

    #[test]
    fn session_summary_preserves_fields_and_drops_token_hash() {
        use crate::token::TokenHash;
        use chrono::{TimeZone, Utc};

        let created_at = Utc.timestamp_opt(1_000, 0).single().expect("ts");
        let last_used_at = Utc.timestamp_opt(1_200, 0).single().expect("ts");
        let expires_at = Utc.timestamp_opt(2_000, 0).single().expect("ts");
        let cool_down = Utc.timestamp_opt(1_500, 0).single().expect("ts");
        let session = Session {
            id: SessionId::new(),
            user_id: UserId::new(),
            credential_id: b"cred-1".to_vec(),
            token_hash: TokenHash([7u8; 32]),
            transport: SessionTransport::Dpop {
                jkt: JwkThumbprint([9u8; 32]),
            },
            created_at,
            last_used_at,
            expires_at,
            ip: "203.0.113.7".parse().expect("ip"),
            user_agent: Some("doorman-test/1.0".to_string()),
            recovery_cool_down_until: Some(cool_down),
        };

        let summary = SessionSummary::from(&session);
        assert_eq!(summary.id, session.id);
        assert_eq!(summary.user_id, session.user_id);
        assert_eq!(summary.credential_id, session.credential_id);
        assert_eq!(summary.transport, session.transport);
        assert_eq!(summary.created_at, created_at);
        assert_eq!(summary.last_used_at, last_used_at);
        assert_eq!(summary.expires_at, expires_at);
        assert_eq!(summary.ip, session.ip);
        assert_eq!(summary.user_agent, session.user_agent);
        assert_eq!(summary.recovery_cool_down_until, Some(cool_down));

        assert_eq!(SessionSummary::from(session.clone()), summary);
    }

    #[test]
    fn issued_session_debug_redacts_token() {
        use chrono::{TimeZone, Utc};

        let now = Utc.timestamp_opt(1_000, 0).single().expect("ts");
        let session = Session {
            id: SessionId::new(),
            user_id: UserId::new(),
            credential_id: b"cred-1".to_vec(),
            token_hash: hash_token("does-not-matter"),
            transport: SessionTransport::Cookie,
            created_at: now,
            last_used_at: now,
            expires_at: now,
            ip: "192.0.2.1".parse().expect("ip"),
            user_agent: None,
            recovery_cool_down_until: None,
        };
        let issued = IssuedSession {
            session: ResolvedSession::new(session, now),
            token: "super-secret-session-token".to_string(),
            absolute_lifetime: SessionExpiry::DEFAULT_LIFETIME.get(),
        };

        let rendered = format!("{issued:?}");
        assert!(
            !rendered.contains("super-secret-session-token"),
            "Debug output leaked the cleartext token: {rendered}"
        );
        assert!(rendered.contains("<redacted>"), "expected redaction marker");
        assert_eq!(issued.token, "super-secret-session-token");
    }
}
