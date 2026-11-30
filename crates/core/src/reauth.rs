use std::fmt;

use webauthn_rs::prelude::{PublicKeyCredential, RequestChallengeResponse};

use crate::assertion::AssertionVerifier;
use crate::audit::{Actor, AuditDispatch, AuditEventKind};
use crate::challenge::PasskeyChallenges;
use crate::context::CoreDeps;
use crate::error::{Error, Result};
use crate::passkey::PasskeyConfig;
use crate::session::{ResolvedSession, SessionContext};
use crate::session_records::{LiveSession, SessionRecords};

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
    challenges: PasskeyChallenges,
    assertions: AssertionVerifier,
    audit: AuditDispatch,
}

impl ReauthGate {
    pub(crate) fn new(deps: &CoreDeps, config: &PasskeyConfig) -> Self {
        Self {
            records: deps.sessions.clone(),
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

    #[tracing::instrument(skip_all)]
    pub(crate) async fn clear(
        &self,
        session: &ResolvedSession,
        proof: Option<&ReauthProof>,
        context: SessionContext,
    ) -> Result<Cleared> {
        let session = self.records.reread(session, context).await?;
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
