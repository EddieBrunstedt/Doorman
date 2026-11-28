use std::collections::BTreeSet;
use std::fmt;

use webauthn_rs::prelude::{PublicKeyCredential, RequestChallengeResponse};

use crate::assertion::AssertionVerifier;
use crate::audit::{Actor, AuditDispatch, AuditEventKind};
use crate::challenge::PasskeyChallenges;
use crate::context::CoreDeps;
use crate::error::{Error, Result};
use crate::passkey::PasskeyConfig;
use crate::recovery_cool_down::RecoveryCoolDown;
use crate::session::{ResolvedSession, SessionContext};
use crate::session_records::{LiveSession, SessionRecords};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ReauthAction {
    DeleteUser,
    RequestEmailChange,
    RemovePasskey,
    RevokeOtherSessions,
    RevokeAnotherSession,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReauthPolicy {
    required: BTreeSet<ReauthAction>,
}

impl ReauthPolicy {
    pub fn required_for(actions: impl IntoIterator<Item = ReauthAction>) -> Self {
        Self {
            required: actions.into_iter().collect(),
        }
    }

    pub fn disabled() -> Self {
        Self::default()
    }

    pub fn requires(&self, action: ReauthAction) -> bool {
        self.required.contains(&action)
    }

    // A passkey added without a proof could re-authenticate for every action listed, so adding one
    // is gated whenever any action is.
    pub fn requires_for_adding_passkey(&self) -> bool {
        !self.required.is_empty()
    }
}

#[derive(Clone)]
pub struct ReauthProof {
    pub challenge_id: String,
    pub assertion: PublicKeyCredential,
}

impl fmt::Debug for ReauthProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReauthProof")
            .field("challenge_id", &"<redacted>")
            .field("assertion", &self.assertion)
            .finish()
    }
}

// What a session asks the gate to clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gated {
    DestructiveAction(ReauthAction),
    AddPasskey,
}

// Only the gate builds one, and every gated step's implementation takes one, so none of them can
// run without passing it.
pub(crate) struct Cleared {
    session: LiveSession,
}

impl Cleared {
    pub(crate) fn session(&self) -> &LiveSession {
        &self.session
    }

    pub(crate) fn actor(&self) -> Actor {
        self.session.actor()
    }
}

#[derive(Clone)]
pub(crate) struct ReauthGate {
    records: SessionRecords,
    policy: ReauthPolicy,
    challenges: PasskeyChallenges,
    assertions: AssertionVerifier,
    audit: AuditDispatch,
}

impl ReauthGate {
    pub(crate) fn new(deps: &CoreDeps, config: &PasskeyConfig, policy: ReauthPolicy) -> Self {
        Self {
            records: deps.sessions.clone(),
            policy,
            challenges: PasskeyChallenges::from_deps(deps, config),
            assertions: AssertionVerifier::from_deps(deps, config.relying_party.webauthn().clone()),
            audit: deps.audit.clone(),
        }
    }

    #[tracing::instrument(skip_all, fields(user_id = %session.user_id))]
    pub(crate) async fn start(
        &self,
        session: &ResolvedSession,
        context: SessionContext,
    ) -> Result<(String, RequestChallengeResponse)> {
        let session = self.records.reread(session, context).await?;
        let (id, rcr) = self.challenges.issue_reauth(&session).await?;
        tracing::info!(outcome = "started", "reauth started");
        Ok((id, rcr))
    }

    #[tracing::instrument(skip_all, fields(gated = ?gated))]
    pub(crate) async fn clear(
        &self,
        gated: Gated,
        session: &ResolvedSession,
        proof: Option<&ReauthProof>,
        context: SessionContext,
    ) -> Result<Cleared> {
        let session = self.records.reread(session, context).await?;
        let needs_proof = match gated {
            Gated::DestructiveAction(action) => {
                RecoveryCoolDown::refuse_destructive_action(&session)?;
                self.policy.requires(action)
            }
            // A passkey added in cool-down leaves it when this session does, so cool-down alone
            // doesn't contain it.
            Gated::AddPasskey => self.policy.requires_for_adding_passkey(),
        };
        if needs_proof {
            let Some(proof) = proof else {
                // Tell the client why it can't re-authenticate before asking for a proof that
                // /reauth/start would refuse.
                self.challenges
                    .passkeys_that_can_reauthenticate(session.user_id)
                    .await?;
                tracing::info!(outcome = "proof_required", "reauth required");
                return Err(Error::ReauthRequired);
            };
            self.verify(&session, proof).await?;
        }
        Ok(Cleared { session })
    }

    async fn verify(&self, session: &LiveSession, proof: &ReauthProof) -> Result<()> {
        let user_id = session.user_id;
        let pending = self
            .challenges
            .redeem_reauth(&proof.challenge_id, session)
            .await?;
        if let Err(refusal) = self.assertions.verify(pending, &proof.assertion).await? {
            self.audit
                .emit(
                    session.actor(),
                    AuditEventKind::ReauthFailed {
                        user_id,
                        reason: refusal.reason,
                    },
                )
                .await;
            return Err(refusal.error);
        }

        self.audit
            .emit(session.actor(), AuditEventKind::ReauthSucceeded { user_id })
            .await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_for_gates_only_listed_actions() {
        let policy =
            ReauthPolicy::required_for([ReauthAction::DeleteUser, ReauthAction::RemovePasskey]);
        assert!(policy.requires(ReauthAction::DeleteUser));
        assert!(policy.requires(ReauthAction::RemovePasskey));
        assert!(!policy.requires(ReauthAction::RequestEmailChange));
    }

    #[test]
    fn disabled_gates_nothing() {
        let policy = ReauthPolicy::disabled();
        assert!(!policy.requires(ReauthAction::DeleteUser));
        assert!(!policy.requires(ReauthAction::RequestEmailChange));
        assert!(!policy.requires(ReauthAction::RemovePasskey));
        assert!(!policy.requires_for_adding_passkey());
    }

    #[test]
    fn any_listed_action_gates_adding_a_passkey() {
        let policy = ReauthPolicy::required_for([ReauthAction::DeleteUser]);
        assert!(policy.requires_for_adding_passkey());
    }
}
