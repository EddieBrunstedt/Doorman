use std::sync::Arc;

use async_trait::async_trait;
use webauthn_rs::prelude::RegisterPublicKeyCredential;

use crate::audit::{AuditDispatch, AuditEventKind, SignupFailureReason};
use crate::background::BackgroundTasks;
use crate::context::CoreDeps;
use crate::email::{EmailAddress, Mailer};
use crate::email_link::{EmailLinks, LinkTemplate};
use crate::error::{Error, Result};
use crate::lifetime::Lifetime;
use crate::passkey::{RegistrationOutcome, StartedRegistration};
use crate::passkey_registration::{PasskeyRegistrations, RegisteredPasskey};
use crate::rate_limit::{Attempt, RateLimitEnforcer};
use crate::session::{RequestTransport, SessionContext};
use crate::storage::{EmailLinkPurpose, PasskeySummary};
use crate::user_records::UserRecords;

#[derive(Debug, Clone)]
pub enum SignupDecision {
    Allow,
    DenySilently,
    Deny { reason: Option<String> },
}

#[async_trait]
pub trait SignupPolicy: Send + Sync {
    async fn evaluate(
        &self,
        email: &str,
        invite_token: Option<&str>,
        context: &SessionContext,
    ) -> Result<SignupDecision>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct OpenSignupPolicy;

#[async_trait]
impl SignupPolicy for OpenSignupPolicy {
    async fn evaluate(
        &self,
        _email: &str,
        _invite_token: Option<&str>,
        _context: &SessionContext,
    ) -> Result<SignupDecision> {
        Ok(SignupDecision::Allow)
    }
}

#[derive(Clone)]
pub struct SignupConfig {
    pub token_lifetime: Lifetime,
    pub policy: Arc<dyn SignupPolicy>,
}

impl SignupConfig {
    pub const DEFAULT_TOKEN_LIFETIME: Lifetime = Lifetime::from_secs(60 * 15);
}

impl Default for SignupConfig {
    fn default() -> Self {
        Self {
            token_lifetime: Self::DEFAULT_TOKEN_LIFETIME,
            policy: Arc::new(OpenSignupPolicy),
        }
    }
}

#[derive(Clone)]
pub struct SignupManager {
    records: UserRecords,
    links: EmailLinks,
    registrations: PasskeyRegistrations,
    background: BackgroundTasks,
    mailer: Mailer,
    rate_limits: RateLimitEnforcer,
    audit: AuditDispatch,
    config: SignupConfig,
}

impl SignupManager {
    pub(crate) fn new(
        deps: &CoreDeps,
        registrations: PasskeyRegistrations,
        template: LinkTemplate,
        config: SignupConfig,
    ) -> Self {
        Self {
            records: UserRecords::new(deps),
            links: EmailLinks::new(
                deps,
                EmailLinkPurpose::Signup,
                template,
                config.token_lifetime,
            ),
            registrations,
            background: deps.background.clone(),
            mailer: deps.mailer.clone(),
            rate_limits: deps.rate_limits.clone(),
            audit: deps.audit.clone(),
            config,
        }
    }

    #[tracing::instrument(
        skip(self, email, invite_token, context),
        fields(method = "signup", user_id = tracing::field::Empty),
    )]
    pub async fn request_signup(
        &self,
        email: &str,
        invite_token: Option<&str>,
        context: SessionContext,
    ) -> Result<()> {
        let address = EmailAddress::parse(email)?;

        self.rate_limits
            .enforce(&context, Attempt::SignupRequest { email: &address })
            .await?;

        match self
            .config
            .policy
            .evaluate(address.as_str(), invite_token, &context)
            .await?
        {
            SignupDecision::Allow => {}
            SignupDecision::DenySilently => {
                let audit = self.audit.clone();
                self.background.dispatch("signup_denied", async move {
                    audit.emit(&context, AuditEventKind::SignupDenied).await;
                    tracing::info!(outcome = "denied_silent", "signup request denied");
                })?;
                return Ok(());
            }
            SignupDecision::Deny { reason } => {
                self.audit
                    .emit(&context, AuditEventKind::SignupDenied)
                    .await;
                tracing::info!(outcome = "denied", reason = ?reason, "signup request denied");
                return Err(Error::SignupNotAllowed);
            }
        }

        // User lookup, link write and mail delivery all vary with whether the address already has
        // a user, so they run off the request path.
        let manager = self.clone();
        self.background.dispatch("signup_request", async move {
            manager.complete_request(address, context).await;
        })?;
        Ok(())
    }

    async fn complete_request(self, address: EmailAddress, context: SessionContext) {
        match self.records.find_by_email(&address).await {
            Ok(Some(existing)) => {
                tracing::Span::current().record("user_id", tracing::field::display(existing.id));
                let reason = if existing.status.is_active() {
                    SignupFailureReason::SignupFinished
                } else {
                    SignupFailureReason::UserDisabled
                };
                self.audit
                    .emit(
                        &context,
                        AuditEventKind::SignupFailed {
                            user_id: existing.id,
                            reason,
                        },
                    )
                    .await;
                tracing::info!(outcome = "refused", reason = ?reason, "signup request (silent)");
                return;
            }
            Ok(None) => {}
            Err(error) => {
                tracing::error!(%error, "signup request failed");
                return;
            }
        }

        let url = match self.links.issue_signup(&address).await {
            Ok(url) => url,
            Err(error) => {
                tracing::error!(%error, "signup request failed");
                return;
            }
        };
        self.audit
            .emit(&context, AuditEventKind::SignupRequested)
            .await;
        self.mailer
            .send_unowned_best_effort(address.as_str(), "signup link", |templates| {
                templates.signup_email(address.as_str(), &url)
            })
            .await;
        tracing::info!(outcome = "sent", "signup email sent");
    }

    #[tracing::instrument(skip(self, token, context), fields(method = "signup"))]
    pub async fn redeem_signup_link(
        &self,
        token: &str,
        context: SessionContext,
    ) -> Result<StartedRegistration> {
        let email = self.links.redeem_signup(token, &context).await?;
        if self.records.find_by_email(&email).await?.is_some() {
            return Err(self.links.refuse_signup_finished(&context).await);
        }
        let started = self.registrations.start_signup(&email).await?;
        self.audit
            .emit(&context, AuditEventKind::SignupLinkRedeemed)
            .await;
        tracing::info!(outcome = "redeemed", "signup email link redeemed");
        Ok(started)
    }

    #[tracing::instrument(
        skip(self, challenge_id, response, name, context),
        fields(method = "signup", user_id = tracing::field::Empty),
    )]
    pub async fn finish_signup(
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
            .finish_signup(challenge_id, response, name, &context)
            .await?;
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
        // The new user registered their first passkey a moment ago, so a security notice would
        // only repeat what they just did.
        tracing::info!(outcome = "succeeded", "signup registration finished");
        Ok(RegistrationOutcome {
            user,
            passkey_count,
            session,
            passkey: PasskeySummary::from(passkey),
        })
    }
}
