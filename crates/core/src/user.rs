use crate::audit::{Actor, AuditDispatch, AuditEventKind};
use crate::background::BackgroundTasks;
use crate::context::CoreDeps;
use crate::email::{EmailAddress, Mailer};
use crate::email_link::{EmailLinks, Issued, LinkTemplate};
use crate::error::{Error, Result};
use crate::lifetime::Lifetime;
use crate::rate_limit::{Attempt, RateLimitEnforcer};
use crate::reauth::Cleared;
use crate::security_notice::{SecurityNotice, SecurityNotices};
use crate::session::SessionContext;
use crate::storage::{EmailLinkPurpose, SessionId, User, UserId};
use crate::user_records::UserRecords;

#[derive(Clone)]
pub struct UserConfig {
    pub token_lifetime: Lifetime,
}

impl UserConfig {
    pub const DEFAULT_TOKEN_LIFETIME: Lifetime = Lifetime::from_secs(60 * 15);
}

impl Default for UserConfig {
    fn default() -> Self {
        Self {
            token_lifetime: Self::DEFAULT_TOKEN_LIFETIME,
        }
    }
}

#[derive(Debug, Clone)]
pub struct EmailChangeOutcome {
    pub user: User,
    pub passkey_count: u64,
}

#[derive(Clone)]
pub struct UserManager {
    records: UserRecords,
    link: EmailLinks,
    background: BackgroundTasks,
    rate_limits: RateLimitEnforcer,
    audit: AuditDispatch,
    mailer: Mailer,
    notices: SecurityNotices,
}

impl UserManager {
    pub(crate) fn new(deps: &CoreDeps, template: LinkTemplate, config: UserConfig) -> Self {
        let link = EmailLinks::new(
            deps,
            EmailLinkPurpose::EmailChange,
            template,
            config.token_lifetime,
        );
        Self {
            records: UserRecords::new(deps),
            link,
            background: deps.background.clone(),
            rate_limits: deps.rate_limits.clone(),
            audit: deps.audit.clone(),
            mailer: deps.mailer.clone(),
            notices: deps.notices.clone(),
        }
    }

    pub(crate) async fn request_email_change(
        &self,
        cleared: Cleared,
        new_email: &str,
    ) -> Result<()> {
        let session = cleared.session();
        let address = EmailAddress::parse(new_email)?;
        let actor = cleared.actor();

        self.rate_limits
            .enforce_for(
                actor.clone(),
                session.context(),
                Attempt::EmailChangeRequest {
                    user_id: session.user_id,
                },
            )
            .await?;

        let user_id = session.user_id;
        let session_id = session.id;
        // Target address lookup, link write and mail delivery all vary with whether another user
        // holds the address, so they run off the request path.
        let manager = self.clone();
        self.background
            .dispatch("email_change_request", async move {
                manager
                    .complete_email_change_request(user_id, session_id, actor, address)
                    .await;
            })?;
        Ok(())
    }

    async fn complete_email_change_request(
        self,
        user_id: UserId,
        session_id: SessionId,
        actor: Actor,
        address: EmailAddress,
    ) {
        let user = match self.records.find(user_id).await {
            Ok(user) => user,
            Err(Error::UserNotFound) => {
                tracing::warn!(outcome = "user_not_found", "email change request skipped");
                return;
            }
            Err(error) => {
                tracing::error!(%error, "email change request failed");
                return;
            }
        };

        let in_use = match self.records.find_by_email(&address).await {
            Ok(existing) => existing.is_some(),
            Err(error) => {
                tracing::error!(%error, "email change request failed");
                return;
            }
        };

        let confirmation_url = if in_use {
            match self.link.clear(&user).await {
                Ok(None) => None,
                Ok(Some(refusal)) => {
                    tracing::warn!(outcome = ?refusal, "email change request refused");
                    return;
                }
                Err(error) => {
                    tracing::error!(%error, "email change request failed");
                    return;
                }
            }
        } else {
            match self
                .link
                .issue(&user, Some(&address), Some(session_id))
                .await
            {
                Ok(Issued::Link(url)) => Some(url),
                Ok(Issued::Refused(refusal)) => {
                    tracing::warn!(outcome = ?refusal, "email change request refused");
                    return;
                }
                Err(error) => {
                    tracing::error!(%error, "email change request failed");
                    return;
                }
            }
        };

        // Whoever holds the session may own the new address, and its mail server
        // can take the link yet fail the send. So the audit records the request and
        // the old address hears of it before the link leaves — and both run even
        // when the target address is already in use, so the caller's own inbox
        // cannot distinguish taken addresses from free ones.
        self.audit
            .emit(actor, AuditEventKind::EmailChangeRequested { user_id })
            .await;

        self.notices
            .send(
                &user,
                SecurityNotice::EmailChangeRequested {
                    new_email: address.as_str(),
                },
            )
            .await;

        let Some(url) = confirmation_url else {
            tracing::info!(
                outcome = "email_in_use",
                "email change confirmation suppressed"
            );
            return;
        };

        self.mailer
            .send_to_best_effort(
                user.id,
                address.as_str(),
                "email change confirmation",
                |templates| {
                    templates.email_change_confirmation_email(&user, address.as_str(), &url)
                },
            )
            .await;
    }

    #[tracing::instrument(skip(self, token, context), fields(user_id = tracing::field::Empty))]
    pub async fn confirm_email_change(
        &self,
        token: &str,
        context: SessionContext,
    ) -> Result<EmailChangeOutcome> {
        let (previous_user, new_email) = self.link.redeem(token, &context).await?;
        let new_email = new_email
            .ok_or_else(|| Error::Internal("email-change link carries no new email".to_string()))?;
        let user_id = previous_user.id;

        let user = match self.records.change_email(user_id, &new_email).await {
            Ok(user) => user,
            Err(error) => {
                tracing::warn!(%error, "email change confirm failed");
                return Err(error);
            }
        };

        let passkey_count = self.records.count_passkeys(user_id).await?;
        self.audit
            .emit(&context, AuditEventKind::EmailChangeCompleted { user_id })
            .await;
        // Sent to the old address so the user learns that recovery and future notices now go
        // elsewhere.
        self.notices
            .send(
                &previous_user,
                SecurityNotice::EmailChangeCompleted {
                    new_email: new_email.as_str(),
                },
            )
            .await;
        Ok(EmailChangeOutcome {
            user,
            passkey_count,
        })
    }

    pub(crate) async fn delete_user(&self, cleared: Cleared) -> Result<()> {
        self.records
            .delete(cleared.session().user_id, cleared.actor())
            .await
    }
}
