use std::time::Duration;

use webauthn_rs::prelude::RegisterPublicKeyCredential;

use crate::audit::{AuditDispatch, AuditEventKind, RecoveryFailureReason};
use crate::background::BackgroundTasks;
use crate::context::CoreDeps;
use crate::email::{EmailAddress, Mailer};
use crate::email_link::{EmailLinks, Issued, LinkTemplate};
use crate::error::Result;
use crate::lifetime::Lifetime;
use crate::passkey::{RegistrationOutcome, StartedRegistration};
use crate::passkey_registration::{
    PasskeyRegistrations, RegisteredPasskey, RegistrationFinish, RegistrationSource,
};
use crate::rate_limit::{Attempt, RateLimitEnforcer};
use crate::security_notice::{SecurityNotice, SecurityNotices};
use crate::session::{RequestTransport, SessionContext};
use crate::storage::{EmailLinkPurpose, PasskeySummary};
use crate::user_records::{OwnerRefusal, UserRecords};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a recovery cool-down ({0:?}) must last at least {min:?}", min = CoolDownLength::MIN)]
pub struct CoolDownTooShort(pub Duration);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoolDownLength(Lifetime);

impl CoolDownLength {
    pub const DEFAULT: Self = Self(Lifetime::from_secs(60 * 60 * 24));
    pub const MIN: Duration = Duration::from_secs(60 * 60);

    pub fn new(length: Lifetime) -> std::result::Result<Self, CoolDownTooShort> {
        if length.get() < Self::MIN {
            return Err(CoolDownTooShort(length.get()));
        }
        Ok(Self(length))
    }

    // A cool-down this short barely slows down whoever took over a user through recovery, so a host
    // has to name the danger to get one.
    pub const fn danger_below_floor(length: Lifetime) -> Self {
        Self(length)
    }

    pub fn get(self) -> Lifetime {
        self.0
    }
}

#[derive(Debug, Clone)]
pub struct RecoveryConfig {
    pub token_lifetime: Lifetime,
    pub cool_down: CoolDownLength,
}

impl RecoveryConfig {
    pub const DEFAULT_TOKEN_LIFETIME: Lifetime = Lifetime::from_secs(60 * 15);
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            token_lifetime: Self::DEFAULT_TOKEN_LIFETIME,
            cool_down: CoolDownLength::DEFAULT,
        }
    }
}

#[derive(Clone)]
pub struct RecoveryManager {
    records: UserRecords,
    links: EmailLinks,
    registrations: PasskeyRegistrations,
    background: BackgroundTasks,
    mailer: Mailer,
    notices: SecurityNotices,
    rate_limits: RateLimitEnforcer,
    audit: AuditDispatch,
}

impl RecoveryManager {
    pub(crate) fn new(
        deps: &CoreDeps,
        registrations: PasskeyRegistrations,
        template: LinkTemplate,
        config: &RecoveryConfig,
    ) -> Self {
        Self {
            records: UserRecords::new(deps),
            links: EmailLinks::new(
                deps,
                EmailLinkPurpose::Recovery,
                template,
                config.token_lifetime,
            ),
            registrations,
            background: deps.background.clone(),
            mailer: deps.mailer.clone(),
            notices: deps.notices.clone(),
            rate_limits: deps.rate_limits.clone(),
            audit: deps.audit.clone(),
        }
    }

    #[tracing::instrument(
        skip(self, email, context),
        fields(method = "recovery", user_id = tracing::field::Empty),
    )]
    pub async fn request_recovery(&self, email: &str, context: SessionContext) -> Result<()> {
        let address = EmailAddress::parse(email)?;

        self.rate_limits
            .enforce(&context, Attempt::RecoveryRequest { email: &address })
            .await?;

        // User lookup, link write and mail delivery all vary with whether the address has a user,
        // so they run off the request path.
        let manager = self.clone();
        self.background.dispatch("recovery_request", async move {
            manager.complete_request(address, context).await;
        })?;
        Ok(())
    }

    async fn complete_request(self, address: EmailAddress, context: SessionContext) {
        let user = match self.records.find_by_email(&address).await {
            Ok(Some(user)) => user,
            Ok(None) => {
                self.audit
                    .emit(
                        &context,
                        AuditEventKind::RecoveryRequested { user_id: None },
                    )
                    .await;
                self.audit
                    .emit(
                        &context,
                        AuditEventKind::RecoveryFailed {
                            user_id: None,
                            reason: RecoveryFailureReason::UnknownEmail,
                        },
                    )
                    .await;
                return;
            }
            Err(error) => {
                tracing::error!(%error, "recovery request failed");
                return;
            }
        };
        tracing::Span::current().record("user_id", tracing::field::display(user.id));

        let url = match self.links.issue_recovery(&user).await {
            Ok(Issued::Link(url)) => url,
            Ok(Issued::Refused(refusal)) => {
                let reason = match refusal {
                    // Delete disables a user before removing them, so one gone by now is
                    // refused as disabled.
                    OwnerRefusal::UserDisabled | OwnerRefusal::UserNotFound => {
                        RecoveryFailureReason::UserDisabled
                    }
                };
                self.audit
                    .emit(
                        &context,
                        AuditEventKind::RecoveryFailed {
                            user_id: Some(user.id),
                            reason,
                        },
                    )
                    .await;
                return;
            }
            Err(error) => {
                tracing::error!(%error, "recovery request failed");
                return;
            }
        };
        self.audit
            .emit(
                &context,
                AuditEventKind::RecoveryRequested {
                    user_id: Some(user.id),
                },
            )
            .await;
        self.mailer
            .send_best_effort(&user, "recovery link", |templates| {
                templates.recovery_email(&user, &url)
            })
            .await;
        self.notices
            .send(&user, SecurityNotice::RecoveryRequested)
            .await;
    }

    #[tracing::instrument(
        skip(self, token, context),
        fields(method = "recovery", user_id = tracing::field::Empty),
    )]
    pub async fn redeem_recovery_link(
        &self,
        token: &str,
        context: SessionContext,
    ) -> Result<StartedRegistration> {
        let user = self.links.redeem_recovery(token, &context).await?;
        self.registrations.invalidate_pending(user.id).await?;
        let started = match self
            .registrations
            .start(RegistrationSource::RecoveryLink(&user))
            .await?
        {
            Ok(started) => started,
            // The owner changed after the link was checked, so the link is refused as if the
            // change had come first.
            Err(refusal) => return Err(self.links.refuse_owner(user.id, refusal, &context).await),
        };

        self.audit
            .emit(
                &context,
                AuditEventKind::RecoveryLinkRedeemed { user_id: user.id },
            )
            .await;
        tracing::info!(outcome = "redeemed", "recovery email link redeemed");
        Ok(started)
    }

    #[tracing::instrument(
        skip(self, challenge_id, response, name, context),
        fields(method = "recovery", user_id = tracing::field::Empty),
    )]
    pub async fn finish_recovery(
        &self,
        challenge_id: &str,
        response: &RegisterPublicKeyCredential,
        name: Option<String>,
        transport: RequestTransport,
        context: SessionContext,
    ) -> Result<RegistrationOutcome> {
        let transport = self.records.check_transport(&transport)?;
        let RegisteredPasskey {
            user,
            passkey,
            passkey_count,
        } = self
            .registrations
            .finish(
                challenge_id,
                response,
                name,
                RegistrationFinish::RecoveryLink(&context),
            )
            .await?;
        // A registration started since the link was redeemed may belong to whoever holds a lost
        // passkey or a stolen session, so it must not outlive the one the link started. Drop any
        // remaining unopened recovery links for the same reason.
        self.registrations.invalidate_pending(user.id).await?;
        self.links.delete_for_user(user.id).await?;
        let session = self
            .records
            .issue_session(&passkey, transport, context.clone())
            .await?;
        self.audit
            .emit(
                &context,
                AuditEventKind::LoginSucceeded { user_id: user.id },
            )
            .await;
        // The recovery-completed notice already says a new passkey was registered.
        self.notices
            .send(&user, SecurityNotice::RecoveryCompleted)
            .await;

        tracing::info!(outcome = "succeeded", "recovery registration finished");
        Ok(RegistrationOutcome {
            user,
            passkey_count,
            session,
            passkey: PasskeySummary::from(passkey),
        })
    }
}
