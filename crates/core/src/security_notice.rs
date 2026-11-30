use std::sync::Arc;

use crate::email::{EmailAddress, EmailContent, EmailTemplates, Mailer};
use crate::storage::{User, UserId, UserStore};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecurityNotice<'a> {
    RecoveryRequested,
    RecoveryCompleted,
    EmailChangeRequested { new_email: &'a EmailAddress },
    EmailChangeCompleted { new_email: &'a EmailAddress },
    PasskeyRegistered { passkey_name: Option<&'a str> },
    PasskeyRemoved { passkey_name: Option<&'a str> },
    OtherSessionRevoked,
    OtherSessionsRevoked,
}

impl SecurityNotice<'_> {
    fn label(self) -> &'static str {
        match self {
            Self::RecoveryRequested => "recovery requested notice",
            Self::RecoveryCompleted => "recovery completed notice",
            Self::EmailChangeRequested { .. } => "email change requested notice",
            Self::EmailChangeCompleted { .. } => "email change completed notice",
            Self::PasskeyRegistered { .. } => "passkey registered notice",
            Self::PasskeyRemoved { .. } => "passkey removed notice",
            Self::OtherSessionRevoked => "other-session revoked notice",
            Self::OtherSessionsRevoked => "other-sessions revoked notice",
        }
    }

    fn render(self, templates: &dyn EmailTemplates, user: &User) -> EmailContent {
        match self {
            Self::RecoveryRequested => templates.recovery_requested_notice_email(user),
            Self::RecoveryCompleted => templates.recovery_completed_notice_email(user),
            Self::EmailChangeRequested { new_email } => {
                templates.email_change_requested_notice_email(user, new_email)
            }
            Self::EmailChangeCompleted { new_email } => {
                templates.email_change_completed_notice_email(user, new_email)
            }
            Self::PasskeyRegistered { passkey_name } => {
                templates.passkey_registered_notice_email(user, passkey_name)
            }
            Self::PasskeyRemoved { passkey_name } => {
                templates.passkey_removed_notice_email(user, passkey_name)
            }
            Self::OtherSessionRevoked => templates.other_session_revoked_notice_email(user),
            Self::OtherSessionsRevoked => templates.other_sessions_revoked_notice_email(user),
        }
    }
}

#[derive(Clone)]
pub(crate) struct SecurityNotices {
    mailer: Mailer,
    users: Arc<dyn UserStore>,
}

impl SecurityNotices {
    pub(crate) fn new(mailer: Mailer, users: Arc<dyn UserStore>) -> Self {
        Self { mailer, users }
    }

    pub(crate) async fn send(&self, user: &User, notice: SecurityNotice<'_>) {
        self.deliver(user, notice).await;
    }

    pub(crate) async fn send_to(&self, user_id: UserId, notice: SecurityNotice<'_>) {
        match self.users.find_user_by_id(user_id).await {
            Ok(Some(user)) => self.deliver(&user, notice).await,
            Ok(None) => tracing::warn!(
                %user_id,
                "{} skipped because user was not found",
                notice.label()
            ),
            Err(err) => tracing::warn!(
                error = %err,
                %user_id,
                "{} skipped because user lookup failed",
                notice.label()
            ),
        }
    }

    async fn deliver(&self, user: &User, notice: SecurityNotice<'_>) {
        self.mailer
            .send_best_effort(user, notice.label(), |templates| {
                notice.render(templates, user)
            })
            .await;
    }
}
