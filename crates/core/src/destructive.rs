use crate::context::CoreDeps;
use crate::error::{Error, Result};
use crate::passkey::PasskeyManager;
use crate::reauth::{Cleared, Gated, ReauthAction, ReauthGate, ReauthProof};
use crate::security_notice::{SecurityNotice, SecurityNotices};
use crate::session::{ResolvedSession, SessionContext};
use crate::session_records::SessionRecords;
use crate::storage::SessionId;
use crate::user::UserManager;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestructiveAction {
    DeleteUser,
    RequestEmailChange { new_email: String },
    RemovePasskey { credential_id: Vec<u8> },
    RevokeAnotherSession { id: SessionId },
    RevokeOtherSessions,
    LogOutEverywhere,
}

impl DestructiveAction {
    pub fn reauth_action(&self) -> ReauthAction {
        match self {
            Self::DeleteUser => ReauthAction::DeleteUser,
            Self::RequestEmailChange { .. } => ReauthAction::RequestEmailChange,
            Self::RemovePasskey { .. } => ReauthAction::RemovePasskey,
            Self::RevokeAnotherSession { .. } => ReauthAction::RevokeAnotherSession,
            Self::RevokeOtherSessions | Self::LogOutEverywhere => ReauthAction::RevokeOtherSessions,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CurrentSession {
    Kept,
    Ended,
}

#[derive(Clone)]
pub(crate) struct DestructiveActions {
    records: SessionRecords,
    gate: ReauthGate,
    notices: SecurityNotices,
    passkey: PasskeyManager,
    user: UserManager,
}

impl DestructiveActions {
    pub(crate) fn new(
        deps: &CoreDeps,
        gate: ReauthGate,
        passkey: PasskeyManager,
        user: UserManager,
    ) -> Self {
        Self {
            records: deps.sessions.clone(),
            gate,
            notices: deps.notices.clone(),
            passkey,
            user,
        }
    }

    #[tracing::instrument(
        skip_all,
        fields(user_id = %session.user_id, session_id = %session.id, action = ?action.reauth_action()),
    )]
    pub(crate) async fn perform(
        &self,
        session: &ResolvedSession,
        action: DestructiveAction,
        proof: Option<ReauthProof>,
        context: SessionContext,
    ) -> Result<CurrentSession> {
        // Ending the acting session is logging out, which passes no gate, so it can't be asked for
        // as a destructive action. Refused before the gate, so no proof is used up.
        if action == (DestructiveAction::RevokeAnotherSession { id: session.id }) {
            tracing::info!(outcome = "acting_session", "session revoke refused");
            return Err(Error::ActingSessionNotRevocable);
        }
        let gated = Gated::DestructiveAction(action.reauth_action());
        let cleared = self
            .gate
            .clear(gated, session, proof.as_ref(), context)
            .await?;
        match action {
            DestructiveAction::DeleteUser => {
                self.user.delete_user(cleared).await?;
                Ok(CurrentSession::Ended)
            }
            DestructiveAction::RequestEmailChange { new_email } => {
                self.user.request_email_change(cleared, &new_email).await?;
                Ok(CurrentSession::Kept)
            }
            DestructiveAction::RemovePasskey { credential_id } => {
                let ended = cleared.session().credential_id == credential_id;
                self.passkey.remove_passkey(cleared, &credential_id).await?;
                Ok(if ended {
                    CurrentSession::Ended
                } else {
                    CurrentSession::Kept
                })
            }
            DestructiveAction::RevokeAnotherSession { id } => {
                self.revoke_another(cleared, id).await?;
                Ok(CurrentSession::Kept)
            }
            DestructiveAction::RevokeOtherSessions => {
                self.revoke_others(&cleared).await?;
                Ok(CurrentSession::Kept)
            }
            DestructiveAction::LogOutEverywhere => {
                self.log_out_everywhere(cleared).await?;
                Ok(CurrentSession::Ended)
            }
        }
    }

    async fn log_out_everywhere(&self, cleared: Cleared) -> Result<()> {
        self.revoke_others(&cleared).await?;
        self.records
            .log_out(cleared.session(), cleared.actor())
            .await
    }

    async fn revoke_another(&self, cleared: Cleared, target: SessionId) -> Result<()> {
        let session = cleared.session();
        self.records
            .revoke_owned(session.user_id, target, cleared.actor())
            .await?;
        self.notices
            .send_to(session.user_id, SecurityNotice::OtherSessionRevoked)
            .await;
        Ok(())
    }

    async fn revoke_others(&self, cleared: &Cleared) -> Result<()> {
        let session = cleared.session();
        let count = self.records.revoke_others(session, cleared.actor()).await?;
        if count > 0 {
            self.notices
                .send_to(session.user_id, SecurityNotice::OtherSessionsRevoked)
                .await;
        }
        Ok(())
    }
}
