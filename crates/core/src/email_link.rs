use std::sync::Arc;

use crate::audit::{Actor, RedemptionFailureReason, SecretKind};
use crate::clock::Clock;
use crate::context::CoreDeps;
use crate::email::EmailAddress;
use crate::error::{Error, Result};
use crate::lifetime::Lifetime;
use crate::redeem::{Redeemer, SingleUseSecret};
use crate::session::SessionContext;
use crate::session_records::SessionRecords;
use crate::storage::{
    EmailLink, EmailLinkKind, EmailLinkPurpose, EmailLinkStore, SessionId, TokenHash, User, UserId,
};
use crate::token::{generate_token, hash_token};
use crate::user_records::{OwnerRefusal, UserRecords, owner_refusal};

pub const TOKEN_PLACEHOLDER: &str = "{token}";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinkTemplateError {
    #[error(
        "a link template must contain the `{{token}}` placeholder, so the link carries the token"
    )]
    MissingToken,
    #[error("a link template must make an absolute URL: {0}")]
    NotAUrl(url::ParseError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkTemplate(String);

impl LinkTemplate {
    pub fn parse(template: impl Into<String>) -> std::result::Result<Self, LinkTemplateError> {
        let template = template.into();
        if !template.contains(TOKEN_PLACEHOLDER) {
            return Err(LinkTemplateError::MissingToken);
        }
        // A token is URL-safe base64, so a link is a URL whenever one made with a stand-in is.
        url::Url::parse(&template.replace(TOKEN_PLACEHOLDER, "token"))
            .map_err(LinkTemplateError::NotAUrl)?;
        Ok(Self(template))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn link(&self, token: &str) -> String {
        self.0.replace(TOKEN_PLACEHOLDER, token)
    }
}

#[derive(Debug, Clone)]
pub struct LinkTemplates {
    pub signup: LinkTemplate,
    pub recovery: LinkTemplate,
    pub email_change: LinkTemplate,
}

#[must_use]
#[derive(Debug)]
pub(crate) enum Issued {
    Link(String),
    Refused(OwnerRefusal),
}

#[derive(Clone)]
pub(crate) struct EmailLinks {
    purpose: EmailLinkPurpose,
    template: LinkTemplate,
    lifetime: Lifetime,
    links: Arc<dyn EmailLinkStore>,
    sessions: SessionRecords,
    records: UserRecords,
    redeemer: Redeemer,
    clock: Arc<dyn Clock>,
}

impl EmailLinks {
    pub(crate) fn new(
        deps: &CoreDeps,
        purpose: EmailLinkPurpose,
        template: LinkTemplate,
        lifetime: Lifetime,
    ) -> Self {
        Self {
            purpose,
            template,
            lifetime,
            links: deps.email_links.clone(),
            sessions: deps.sessions.clone(),
            records: UserRecords::new(deps),
            redeemer: Redeemer::from_deps(deps),
            clock: deps.clock.clone(),
        }
    }

    pub(crate) async fn issue_signup(&self, email: &EmailAddress) -> Result<String> {
        let now = self.clock.now();
        let expires_at = self.lifetime.ends(now);
        let (token, token_hash) = generate_token()?;
        self.links
            .put_link(EmailLink {
                token_hash,
                kind: EmailLinkKind::Signup {
                    email: email.as_str().to_owned(),
                },
                created_at: now,
                expires_at,
            })
            .await?;
        Ok(self.template.link(&token))
    }

    pub(crate) async fn issue_recovery(&self, owner: &User) -> Result<Issued> {
        self.issue_owned(
            owner,
            EmailLinkKind::Recovery {
                user_id: owner.id,
                owner_email: owner.email.clone(),
            },
        )
        .await
    }

    pub(crate) async fn issue_email_change(
        &self,
        owner: &User,
        new_email: &EmailAddress,
        session_id: SessionId,
    ) -> Result<Issued> {
        if let Some(refusal) = owner_refusal(owner) {
            return Ok(Issued::Refused(refusal));
        }
        // Only the user's latest email-change request stays live, so correcting a mistyped
        // address cancels the stray link sent to the first address.
        self.links
            .delete_links_for_user(owner.id, Some(EmailLinkPurpose::EmailChange))
            .await?;
        self.issue_owned(
            owner,
            EmailLinkKind::EmailChange {
                user_id: owner.id,
                owner_email: owner.email.clone(),
                new_email: new_email.as_str().to_owned(),
                session_id,
            },
        )
        .await
    }

    async fn issue_owned(&self, owner: &User, kind: EmailLinkKind) -> Result<Issued> {
        // Redemption checks the owner again, since they can change once the link is out; this
        // check only keeps a link that could never redeem from being written.
        if let Some(refusal) = owner_refusal(owner) {
            return Ok(Issued::Refused(refusal));
        }
        let now = self.clock.now();
        let expires_at = self.lifetime.ends(now);
        let (token, token_hash) = generate_token()?;
        self.links
            .put_link(EmailLink {
                token_hash,
                kind,
                created_at: now,
                expires_at,
            })
            .await?;
        match self
            .records
            .confirm_written(owner.id, self.discard(&token_hash))
            .await?
        {
            Ok(_) => Ok(Issued::Link(self.template.link(&token))),
            Err(refusal) => Ok(Issued::Refused(refusal)),
        }
    }

    // Deletes any prior email-change link for this user when a request is suppressed silently, so
    // a caller cannot probe whether the target address is taken by testing whether an earlier link
    // still redeems.
    pub(crate) async fn clear_email_change(&self, owner: &User) -> Result<Option<OwnerRefusal>> {
        if let Some(refusal) = owner_refusal(owner) {
            return Ok(Some(refusal));
        }
        self.links
            .delete_links_for_user(owner.id, Some(EmailLinkPurpose::EmailChange))
            .await?;
        match self.records.confirm_written(owner.id, async {}).await? {
            Ok(_) => Ok(None),
            Err(refusal) => Ok(Some(refusal)),
        }
    }

    pub(crate) async fn delete_for_user(&self, user_id: UserId) -> Result<()> {
        self.links
            .delete_links_for_user(user_id, Some(self.purpose))
            .await?;
        Ok(())
    }

    async fn discard(&self, token_hash: &TokenHash) {
        if let Err(error) = self.links.redeem_link(token_hash).await {
            tracing::warn!(%error, "refused email link left behind; it was never sent");
        }
    }

    pub(crate) async fn redeem_signup(
        &self,
        token: &str,
        context: &SessionContext,
    ) -> Result<EmailAddress> {
        let taken = self.links.redeem_link(&hash_token(token)).await?;
        let actor = Actor::from(context);
        self.redeemer
            .check(taken, EmailLinkPurpose::Signup, None, signup_email, &actor)
            .await
    }

    pub(crate) async fn redeem_recovery(
        &self,
        token: &str,
        context: &SessionContext,
    ) -> Result<User> {
        let taken = self.links.redeem_link(&hash_token(token)).await?;
        let actor = Actor::from(context);
        let (user, ()) = self
            .redeemer
            .check_owned(taken, EmailLinkPurpose::Recovery, |_| Ok(()), &actor)
            .await?;
        tracing::Span::current().record("user_id", tracing::field::display(user.id));
        Ok(user)
    }

    pub(crate) async fn redeem_email_change(
        &self,
        token: &str,
        context: &SessionContext,
    ) -> Result<(User, EmailAddress)> {
        let taken = self.links.redeem_link(&hash_token(token)).await?;
        let actor = Actor::from(context);
        let (user, (new_email, session_id)) = self
            .redeemer
            .check_owned(
                taken,
                EmailLinkPurpose::EmailChange,
                email_change_payload,
                &actor,
            )
            .await?;
        tracing::Span::current().record("user_id", tracing::field::display(user.id));
        // An email-change link outlives neither the revocation nor the expiry of the session
        // that requested it.
        if !self.sessions.is_live(user.id, session_id).await? {
            return Err(self
                .redeemer
                .refuse(
                    EmailLink::secret(EmailLinkPurpose::EmailChange),
                    Some(user.id),
                    RedemptionFailureReason::SessionEnded,
                    &actor,
                )
                .await);
        }
        Ok((user, new_email))
    }

    pub(crate) async fn refuse_signup_finished(&self, context: &SessionContext) -> Error {
        self.redeemer
            .refuse(
                SecretKind::SignupLink,
                None,
                RedemptionFailureReason::SignupFinished,
                &Actor::from(context),
            )
            .await
    }

    // For a refusal that comes once the link is redeemed, so it is audited as the redemption's.
    pub(crate) async fn refuse_owner(
        &self,
        owner: UserId,
        refusal: OwnerRefusal,
        context: &SessionContext,
    ) -> Error {
        self.redeemer
            .refuse_owner::<EmailLink>(self.purpose, owner, refusal, &Actor::from(context))
            .await
    }
}

fn signup_email(link: EmailLink) -> Result<EmailAddress> {
    match link.kind {
        EmailLinkKind::Signup { email } => Ok(EmailAddress::parse(&email)?),
        _ => Err(Error::Internal(
            "signup link carries non-signup payload".to_string(),
        )),
    }
}

fn email_change_payload(link: EmailLink) -> Result<(EmailAddress, SessionId)> {
    match link.kind {
        EmailLinkKind::EmailChange {
            new_email,
            session_id,
            ..
        } => Ok((EmailAddress::parse(&new_email)?, session_id)),
        _ => Err(Error::Internal(
            "email-change link carries non-email-change payload".to_string(),
        )),
    }
}
