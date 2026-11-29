use std::fmt;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Instant;

use uuid::Uuid;
use webauthn_rs::prelude::{
    AttestationMetadata, CreationChallengeResponse, Credential, Passkey, PublicKeyCredential,
    RegisterPublicKeyCredential, RequestChallengeResponse,
};

use crate::assertion::{AssertionVerifier, VerifiedAssertion};
use crate::audit::{Actor, AuditDispatch, AuditEventKind};
use crate::challenge::PasskeyChallenges;
use crate::context::CoreDeps;
use crate::error::{Error, Result};
use crate::lifetime::Lifetime;
use crate::metrics::{MetricEvent, MetricSink};
use crate::passkey_registration::{
    PasskeyRegistrations, RegisteredPasskey, RegistrationFinish, RegistrationSource,
};
use crate::rate_limit::{Attempt, RateLimitEnforcer};
use crate::reauth::Cleared;
use crate::relying_party::RelyingParty;
use crate::security_notice::{SecurityNotice, SecurityNotices};
use crate::session::{IssuedSession, RequestTransport, SessionContext};
use crate::session_records::{LiveSession, SessionRecords};
use crate::storage::{PasskeyStore, PasskeySummary, StoredPasskey, User, UserId};
use crate::user_records::{OwnerRefusal, UserRecords};

pub const MAX_PASSKEY_NAME_LEN: usize = 255;

// WebAuthn's own limit, which webauthn-rs leaves to the relying party to enforce.
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;

// Only `parse` builds one, so rate limiting and storage never see an unbounded ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CredentialId<'a>(&'a [u8]);

impl<'a> CredentialId<'a> {
    pub(crate) fn parse(raw: &'a [u8]) -> Option<Self> {
        if raw.is_empty() || raw.len() > MAX_CREDENTIAL_ID_LEN {
            return None;
        }
        Some(Self(raw))
    }

    pub(crate) fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

// Only `parse` builds one, so storage never sees a name that skipped it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PasskeyName(String);

impl PasskeyName {
    pub(crate) fn parse(input: Option<&str>) -> Result<Option<Self>> {
        let Some(name) = input.map(str::trim).filter(|name| !name.is_empty()) else {
            return Ok(None);
        };
        // Security notices quote the name, so a control character could forge lines in one.
        if name.len() > MAX_PASSKEY_NAME_LEN || name.chars().any(char::is_control) {
            return Err(Error::InvalidPasskeyName);
        }
        Ok(Some(Self(name.to_owned())))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn into_string(self) -> String {
        self.0
    }
}

#[derive(Clone, Debug)]
pub struct PasskeyConfig {
    pub relying_party: RelyingParty,
    pub challenge_lifetime: Lifetime,
    pub max_passkeys_per_user: Option<NonZeroU32>,
    pub max_pending_registrations_per_user: Option<NonZeroU32>,
}

impl PasskeyConfig {
    pub const DEFAULT_CHALLENGE_LIFETIME: Lifetime = Lifetime::from_secs(300);

    pub fn new(relying_party: RelyingParty) -> Self {
        Self {
            relying_party,
            challenge_lifetime: Self::DEFAULT_CHALLENGE_LIFETIME,
            max_passkeys_per_user: None,
            max_pending_registrations_per_user: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthenticationOutcome {
    pub user: User,
    pub passkey_count: u64,
    pub session: IssuedSession,
}

pub struct StartedRegistration {
    pub challenge_id: String,
    pub options: CreationChallengeResponse,
}

impl fmt::Debug for StartedRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartedRegistration")
            .field("challenge_id", &"<redacted>")
            .field("options", &self.options)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct RegistrationOutcome {
    pub user: User,
    pub passkey_count: u64,
    pub session: IssuedSession,
    pub passkey: PasskeySummary,
}

#[derive(Clone)]
pub struct PasskeyManager {
    passkeys: Arc<dyn PasskeyStore>,
    sessions: SessionRecords,
    registrations: PasskeyRegistrations,
    challenges: PasskeyChallenges,
    assertions: AssertionVerifier,
    records: UserRecords,
    audit: AuditDispatch,
    notices: SecurityNotices,
    rate_limits: RateLimitEnforcer,
    metrics: Arc<dyn MetricSink>,
    config: PasskeyConfig,
}

impl PasskeyManager {
    pub(crate) fn new(
        deps: &CoreDeps,
        registrations: PasskeyRegistrations,
        config: PasskeyConfig,
    ) -> Self {
        Self {
            passkeys: deps.passkeys.clone(),
            sessions: deps.sessions.clone(),
            registrations,
            challenges: PasskeyChallenges::from_deps(deps, &config),
            assertions: AssertionVerifier::from_deps(deps, config.relying_party.webauthn().clone()),
            records: UserRecords::new(deps),
            audit: deps.audit.clone(),
            notices: deps.notices.clone(),
            rate_limits: deps.rate_limits.clone(),
            metrics: deps.metrics.clone(),
            config,
        }
    }

    pub fn relying_party(&self) -> &RelyingParty {
        &self.config.relying_party
    }

    #[tracing::instrument(
        skip(self, cleared),
        fields(method = "passkey", user_id = %cleared.session().user_id),
    )]
    pub(crate) async fn start_registration(
        &self,
        cleared: Cleared,
    ) -> Result<(String, CreationChallengeResponse)> {
        let started = self
            .registrations
            .start(RegistrationSource::Session(cleared.session()))
            .await?
            .map_err(OwnerRefusal::into_error)?;
        Ok((started.challenge_id, started.options))
    }

    #[tracing::instrument(
        skip(self, session, challenge_id, response, name),
        fields(method = "passkey", user_id = tracing::field::Empty),
    )]
    pub(crate) async fn finish_registration(
        &self,
        session: &LiveSession,
        challenge_id: &str,
        response: &RegisterPublicKeyCredential,
        name: Option<String>,
    ) -> Result<PasskeySummary> {
        let RegisteredPasskey { user, passkey, .. } = self
            .registrations
            .finish(
                challenge_id,
                response,
                name,
                RegistrationFinish::Session(session),
            )
            .await?;
        self.notices
            .send(
                &user,
                SecurityNotice::PasskeyRegistered {
                    passkey_name: passkey.name.as_deref(),
                },
            )
            .await;
        Ok(PasskeySummary::from(passkey))
    }

    #[tracing::instrument(skip(self, context), fields(method = "passkey"))]
    pub async fn start_authentication(
        &self,
        context: SessionContext,
    ) -> Result<(String, RequestChallengeResponse)> {
        self.rate_limits
            .enforce(&context, Attempt::LoginStart)
            .await?;

        let (id, rcr) = self.challenges.issue_login().await?;
        tracing::info!(outcome = "started", "passkey authentication started");
        Ok((id, rcr))
    }

    #[tracing::instrument(
        skip(self, challenge_id, response, context),
        fields(method = "passkey", user_id = tracing::field::Empty),
    )]
    pub async fn finish_authentication(
        &self,
        challenge_id: &str,
        response: &PublicKeyCredential,
        transport: RequestTransport,
        context: SessionContext,
    ) -> Result<AuthenticationOutcome> {
        let _latency = AuthLatencyGuard::start(self.metrics.clone());
        let transport = self.records.check_transport(&transport)?;
        let Some(passkey) = CredentialId::parse(response.raw_id.as_ref()) else {
            return Err(Error::PasskeyNotFound);
        };

        self.rate_limits
            .enforce(&context, Attempt::LoginFinish { passkey })
            .await?;

        let pending = self.challenges.redeem_login(challenge_id, &context).await?;

        let VerifiedAssertion { user, passkey } =
            match self.assertions.verify(pending, response).await? {
                Ok(verified) => verified,
                Err(refusal) => {
                    self.metrics.record(MetricEvent::AuthFailed {
                        reason: refusal.reason,
                    });
                    self.audit
                        .emit(
                            &context,
                            AuditEventKind::AuthenticationFailed {
                                user_id: refusal.user_id,
                                reason: refusal.reason,
                            },
                        )
                        .await;
                    return Err(refusal.error);
                }
            };
        let user_id = user.id;
        tracing::Span::current().record("user_id", tracing::field::display(user_id));

        let session = self
            .records
            .issue_session(&passkey, transport, context.clone())
            .await?;
        let passkey_count = self.records.count_passkeys(user_id).await?;
        self.metrics.record(MetricEvent::LoginSucceeded);
        self.audit
            .emit(&context, AuditEventKind::LoginSucceeded { user_id })
            .await;
        Ok(AuthenticationOutcome {
            user,
            passkey_count,
            session,
        })
    }

    #[tracing::instrument(skip(self), fields(user_id = %user_id))]
    pub(crate) async fn list_passkeys(&self, user_id: UserId) -> Result<Vec<PasskeySummary>> {
        let passkeys = self.passkeys.list_passkeys_for_user(user_id).await?;
        Ok(passkeys.into_iter().map(PasskeySummary::from).collect())
    }

    pub(crate) async fn remove_passkey(
        &self,
        cleared: Cleared,
        credential_id: &[u8],
    ) -> Result<()> {
        self.remove_passkey_for(cleared.session().user_id, credential_id, cleared.actor())
            .await
    }

    #[tracing::instrument(skip(self, session, credential_id, name), fields(user_id = %session.user_id))]
    pub(crate) async fn rename_passkey(
        &self,
        session: &LiveSession,
        credential_id: &[u8],
        name: Option<String>,
    ) -> Result<PasskeySummary> {
        let name = PasskeyName::parse(name.as_deref())?;
        let user_id = session.user_id;
        let mut passkey =
            find_owned_passkey(self.passkeys.as_ref(), user_id, credential_id).await?;
        self.passkeys
            .set_passkey_name(credential_id, name.as_ref().map(PasskeyName::as_str))
            .await?;
        passkey.name = name.map(PasskeyName::into_string);
        self.audit
            .emit(session.actor(), AuditEventKind::PasskeyRenamed { user_id })
            .await;
        Ok(PasskeySummary::from(passkey))
    }

    pub(crate) async fn remove_passkey_for(
        &self,
        user_id: UserId,
        credential_id: &[u8],
        actor: Actor,
    ) -> Result<()> {
        let passkey = find_owned_passkey(self.passkeys.as_ref(), user_id, credential_id).await?;
        // The passkey goes before its sessions; `UserRecords::issue_session` relies on that order.
        self.passkeys.delete_passkey(credential_id).await?;
        let revoked_sessions = self
            .sessions
            .revoke_for_passkey(user_id, credential_id)
            .await?;
        let passkey_name = passkey.name.as_deref();
        let notice = match actor {
            Actor::Session { .. } | Actor::Subject { .. } => {
                SecurityNotice::PasskeyRemoved { passkey_name }
            }
            Actor::Operator(_) => SecurityNotice::OperatorRemovedPasskey { passkey_name },
        };
        self.audit
            .emit(
                actor,
                AuditEventKind::PasskeyRemoved {
                    user_id,
                    revoked_sessions,
                },
            )
            .await;
        self.notices.send_to(user_id, notice).await;
        Ok(())
    }
}

pub(crate) async fn find_owned_passkey(
    passkeys: &dyn PasskeyStore,
    user_id: UserId,
    credential_id: &[u8],
) -> Result<StoredPasskey> {
    let Some(credential_id) = CredentialId::parse(credential_id) else {
        return Err(Error::PasskeyNotFound);
    };
    let Some(passkey) = passkeys
        .find_passkey_by_credential_id(credential_id.as_bytes())
        .await?
    else {
        tracing::warn!(
            outcome = "passkey_not_found",
            "passkey ownership check failed"
        );
        return Err(Error::PasskeyNotFound);
    };
    if passkey.user_id != user_id {
        tracing::warn!(
            outcome = "ownership_mismatch",
            "passkey ownership check failed"
        );
        return Err(Error::PasskeyOwnershipMismatch);
    }
    Ok(passkey)
}

struct AuthLatencyGuard {
    metrics: Arc<dyn MetricSink>,
    started: Instant,
}

impl AuthLatencyGuard {
    fn start(metrics: Arc<dyn MetricSink>) -> Self {
        Self {
            metrics,
            started: Instant::now(),
        }
    }
}

impl Drop for AuthLatencyGuard {
    fn drop(&mut self) {
        self.metrics
            .record(MetricEvent::AuthLatency(self.started.elapsed()));
    }
}

pub(crate) struct PasskeyMetadata {
    pub(crate) aaguid: Option<Uuid>,
    pub(crate) transports: Vec<String>,
    pub(crate) backup_eligible: bool,
    pub(crate) backup_state: bool,
    pub(crate) user_verified: bool,
}

impl PasskeyMetadata {
    pub(crate) fn from_passkey(passkey: &Passkey) -> Self {
        let cred: Credential = passkey.clone().into();
        let aaguid = match cred.attestation.metadata {
            AttestationMetadata::Packed { aaguid } | AttestationMetadata::Tpm { aaguid, .. } => {
                Some(aaguid)
            }
            _ => None,
        };
        // The client reports transports unsigned, so a repeated one would grow the row unbounded.
        let mut transports: Vec<String> = Vec::new();
        for transport in cred.transports.unwrap_or_default() {
            let transport = transport.to_string();
            if !transports.contains(&transport) {
                transports.push(transport);
            }
        }
        Self {
            aaguid,
            transports,
            backup_eligible: cred.backup_eligible,
            backup_state: cred.backup_state,
            user_verified: cred.user_verified,
        }
    }
}

pub(crate) fn check_credential_id(credential_id: &[u8]) -> Result<()> {
    if CredentialId::parse(credential_id).is_none() {
        return Err(Error::Webauthn(format!(
            "credential ID must be 1..={MAX_CREDENTIAL_ID_LEN} bytes"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{StorageError, StorageResult};
    use crate::storage::PasskeyUse;
    use async_trait::async_trait;

    struct FailingPasskeyStore;

    #[async_trait]
    impl PasskeyStore for FailingPasskeyStore {
        async fn add_passkey(&self, _: StoredPasskey) -> StorageResult<()> {
            Err(StorageError::msg("passkey store should not be called"))
        }

        async fn record_passkey_use(&self, _: &[u8], _: PasskeyUse) -> StorageResult<()> {
            Err(StorageError::msg("passkey store should not be called"))
        }

        async fn set_passkey_name(&self, _: &[u8], _: Option<&str>) -> StorageResult<()> {
            Err(StorageError::msg("passkey store should not be called"))
        }

        async fn list_passkeys_for_user(&self, _: UserId) -> StorageResult<Vec<StoredPasskey>> {
            Err(StorageError::msg("passkey store should not be called"))
        }

        async fn find_passkey_by_credential_id(
            &self,
            _: &[u8],
        ) -> StorageResult<Option<StoredPasskey>> {
            Err(StorageError::msg("passkey store should not be called"))
        }

        async fn delete_passkey(&self, _: &[u8]) -> StorageResult<()> {
            Err(StorageError::msg("passkey store should not be called"))
        }

        async fn delete_passkeys_for_user(&self, _: UserId) -> StorageResult<u64> {
            Err(StorageError::msg("passkey store should not be called"))
        }
    }

    #[test]
    fn credential_id_is_refused_when_empty_or_past_the_webauthn_limit() {
        assert!(CredentialId::parse(&[]).is_none());
        assert!(CredentialId::parse(&[0]).is_some());
        assert!(CredentialId::parse(&[0; MAX_CREDENTIAL_ID_LEN]).is_some());
        assert!(CredentialId::parse(&[0; MAX_CREDENTIAL_ID_LEN + 1]).is_none());

        assert!(matches!(check_credential_id(&[]), Err(Error::Webauthn(_))));
        assert!(check_credential_id(&[0]).is_ok());
        assert!(check_credential_id(&[0; MAX_CREDENTIAL_ID_LEN]).is_ok());
        assert!(matches!(
            check_credential_id(&[0; MAX_CREDENTIAL_ID_LEN + 1]),
            Err(Error::Webauthn(_))
        ));
    }

    #[tokio::test]
    async fn find_owned_passkey_refuses_out_of_range_ids_without_querying_storage() {
        let store = FailingPasskeyStore;
        let user_id = UserId::new();

        for invalid in [Vec::new(), vec![7u8; MAX_CREDENTIAL_ID_LEN + 1]] {
            let err = find_owned_passkey(&store, user_id, &invalid).await;
            assert!(
                matches!(err, Err(Error::PasskeyNotFound)),
                "len {}: {err:?}",
                invalid.len()
            );
        }
    }

    #[test]
    fn started_registration_debug_redacts_challenge_id() {
        let origin = url::Url::parse("https://example.com").expect("valid url");
        let webauthn = webauthn_rs::prelude::WebauthnBuilder::new("example.com", &origin)
            .expect("valid relying party")
            .build()
            .expect("webauthn builds");
        let (options, _) = webauthn
            .start_passkey_registration(Uuid::new_v4(), "user", "user", None)
            .expect("registration starts");
        let started = StartedRegistration {
            challenge_id: "super-secret-challenge-token".to_owned(),
            options,
        };

        let rendered = format!("{started:?}");
        assert!(
            !rendered.contains("super-secret-challenge-token"),
            "Debug output leaked the challenge token: {rendered}"
        );
        assert!(rendered.contains("<redacted>"));
    }
}
