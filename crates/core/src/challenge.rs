use std::num::NonZeroU32;
use std::sync::Arc;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{
    CreationChallengeResponse, CredentialID, DiscoverableAuthentication, Passkey,
    PasskeyAuthentication, PasskeyRegistration, RequestChallengeResponse, Webauthn,
};
use webauthn_rs_proto::ResidentKeyRequirement;

use crate::assertion::PendingAssertion;
use crate::audit::RedemptionFailureReason::{SignupFinished, WrongSession};
use crate::audit::{Actor, SecretKind};
use crate::clock::Clock;
use crate::context::CoreDeps;
use crate::email::EmailAddress;
use crate::error::{Error, Result};
use crate::lifetime::Lifetime;
use crate::passkey::PasskeyConfig;
use crate::passkey_format;
use crate::recovery_cool_down::RecoveryCoolDown;
use crate::redeem::Redeemer;
use crate::session::{ResolvedSession, SessionContext};
use crate::session_records::LiveSession;
use crate::storage::{
    AuthenticationPurpose, PasskeyChallengeStore, PasskeyStore, RegistrationPurpose, SessionId,
    StoredPasskey, StoredPasskeyAuthentication, StoredPasskeyRegistration, TokenHash, User, UserId,
};
use crate::token::{generate_token, hash_token};
use crate::user_records::{OwnerRefusal, UserRecords};

pub(crate) struct RedeemedRegistration {
    pub user: User,
    pub state: PasskeyRegistration,
    pub cool_down: RecoveryCoolDown,
}

pub(crate) struct RedeemedSignupRegistration {
    pub user_id: UserId,
    pub email: EmailAddress,
    pub state: PasskeyRegistration,
}

#[derive(Clone)]
pub(crate) struct PasskeyChallenges {
    webauthn: Arc<Webauthn>,
    challenges: Arc<dyn PasskeyChallengeStore>,
    passkeys: Arc<dyn PasskeyStore>,
    records: UserRecords,
    redeemer: Redeemer,
    clock: Arc<dyn Clock>,
    lifetime: Lifetime,
    max_pending_registrations: Option<NonZeroU32>,
}

// Every type stored as a passkey challenge's state. The tests pin each one's format, webauthn-rs's
// state inside it included, so an upgrade that changes one fails them instead of the ceremonies in
// flight when it deploys.
trait ChallengeState: Serialize + DeserializeOwned {}

// An authentication's state names the purpose it is stored under, so the two can't disagree.
trait AuthenticationChallengeState: ChallengeState {
    const PURPOSE: AuthenticationPurpose;
}

impl ChallengeState for RegistrationChallengeState {}

impl ChallengeState for DiscoverableAuthentication {}

impl AuthenticationChallengeState for DiscoverableAuthentication {
    const PURPOSE: AuthenticationPurpose = AuthenticationPurpose::Login;
}

impl ChallengeState for ReauthChallengeState {}

impl AuthenticationChallengeState for ReauthChallengeState {
    const PURPOSE: AuthenticationPurpose = AuthenticationPurpose::Reauth;
}

// A passkey added from a session can be finished only by that session, so revoking a stolen
// session also kills the registrations it started.
#[derive(Serialize, Deserialize)]
struct RegistrationChallengeState {
    session_id: Option<SessionId>,
    state: PasskeyRegistration,
}

impl PasskeyChallenges {
    pub(crate) fn from_deps(deps: &CoreDeps, config: &PasskeyConfig) -> Self {
        Self {
            webauthn: config.relying_party.webauthn().clone(),
            challenges: deps.passkey_challenges.clone(),
            passkeys: deps.passkeys.clone(),
            records: UserRecords::new(deps),
            redeemer: Redeemer::from_deps(deps),
            clock: deps.clock.clone(),
            lifetime: config.challenge_lifetime,
            max_pending_registrations: config.max_pending_registrations_per_user,
        }
    }

    async fn put_authentication<S: AuthenticationChallengeState>(
        &self,
        state: &S,
    ) -> Result<String> {
        let now = self.clock.now();
        let (token, token_hash) = generate_token()?;
        self.challenges
            .put_authentication(StoredPasskeyAuthentication {
                token_hash,
                purpose: S::PURPOSE,
                state: encode_state(state)?,
                created_at: now,
                expires_at: self.lifetime.ends(now),
            })
            .await?;
        Ok(token)
    }

    async fn take_authentication<S: AuthenticationChallengeState>(
        &self,
        challenge_id: &str,
        owner: Option<UserId>,
        actor: &Actor,
    ) -> Result<S> {
        let taken = self
            .challenges
            .take_authentication(&hash_token(challenge_id))
            .await?;
        self.redeemer
            .check(
                taken,
                S::PURPOSE,
                owner,
                |stored| decode_state(&stored.state),
                actor,
            )
            .await
    }

    pub(crate) async fn issue_signup_registration(
        &self,
        email: &EmailAddress,
    ) -> Result<(String, CreationChallengeResponse)> {
        // The user row is created only once this ceremony finishes; the ID minted here becomes the
        // credential's user handle and that user's ID.
        let user_id = UserId::new();
        let display_name = email.as_str();
        let (mut ccr, state) = self
            .webauthn
            .start_passkey_registration(user_id.0, display_name, display_name, None)
            .map_err(|e| Error::Webauthn(e.to_string()))?;
        require_discoverable_credential(&mut ccr)?;
        let state = RegistrationChallengeState {
            session_id: None,
            state,
        };

        let now = self.clock.now();
        let (token, token_hash) = generate_token()?;
        self.challenges
            .put_registration(StoredPasskeyRegistration {
                token_hash,
                purpose: RegistrationPurpose::Signup,
                user_id,
                state: encode_state(&state)?,
                owner_email: Some(email.as_str().to_owned()),
                created_at: now,
                expires_at: self.lifetime.ends(now),
                recovery_cool_down_until: None,
            })
            .await?;
        Ok((token, ccr))
    }

    pub(crate) async fn issue_registration(
        &self,
        user: &User,
        purpose: RegistrationPurpose,
        session_id: Option<SessionId>,
        owner_email: Option<String>,
        cool_down: RecoveryCoolDown,
    ) -> Result<std::result::Result<(String, CreationChallengeResponse), OwnerRefusal>> {
        let user_id = user.id;
        if let Some(max) = self.max_pending_registrations {
            let now = self.clock.now();
            let pending = self
                .challenges
                .list_registrations_for_user(user_id)
                .await?
                .iter()
                .filter(|registration| registration.expires_at > now)
                .count();
            if pending >= max.get() as usize {
                tracing::warn!(%user_id, max = max.get(), "passkey registration rejected: too many pending challenges");
                return Err(Error::ResourceLimitExceeded {
                    resource: "pending registrations",
                    limit: max.get(),
                });
            }
        }

        let display_name = display_name_for(user);
        let existing = self.passkeys.list_passkeys_for_user(user_id).await?;
        let exclude = if existing.is_empty() {
            None
        } else {
            Some(
                existing
                    .iter()
                    .map(|c| CredentialID::from(c.credential_id.clone()))
                    .collect(),
            )
        };

        let (mut ccr, state) = self
            .webauthn
            .start_passkey_registration(user_id.0, &display_name, &display_name, exclude)
            .map_err(|e| Error::Webauthn(e.to_string()))?;
        require_discoverable_credential(&mut ccr)?;
        let state = RegistrationChallengeState { session_id, state };

        let now = self.clock.now();
        let (token, token_hash) = generate_token()?;
        self.challenges
            .put_registration(StoredPasskeyRegistration {
                token_hash,
                purpose,
                user_id,
                state: encode_state(&state)?,
                owner_email,
                created_at: now,
                expires_at: self.lifetime.ends(now),
                recovery_cool_down_until: cool_down.until(),
            })
            .await?;
        let confirmed = self
            .records
            .confirm_written(user_id, self.discard_registration(&token_hash))
            .await?;
        Ok(confirmed.map(|_| (token, ccr)))
    }

    async fn discard_registration(&self, token_hash: &TokenHash) {
        if let Err(error) = self.challenges.take_registration(token_hash).await {
            tracing::warn!(
                %error,
                "refused passkey registration left behind; its challenge was never handed out",
            );
        }
    }

    pub(crate) async fn redeem_signup_registration(
        &self,
        challenge_id: &str,
        actor: &Actor,
    ) -> Result<RedeemedSignupRegistration> {
        let taken = self
            .challenges
            .take_registration(&hash_token(challenge_id))
            .await?;
        let (user_id, email, started_by, state) = self
            .redeemer
            .check(
                taken,
                RegistrationPurpose::Signup,
                None,
                |stored| {
                    let RegistrationChallengeState { session_id, state } =
                        decode_state(&stored.state)?;
                    let raw_email = stored.owner_email.ok_or_else(|| {
                        Error::Internal("signup registration carries no email".to_string())
                    })?;
                    let email = EmailAddress::parse(&raw_email)?;
                    Ok((stored.user_id, email, session_id, state))
                },
                actor,
            )
            .await?;
        if started_by.is_some() {
            return Err(self
                .redeemer
                .refuse(SecretKind::RegistrationChallenge, None, WrongSession, actor)
                .await);
        }
        Ok(RedeemedSignupRegistration {
            user_id,
            email,
            state,
        })
    }

    pub(crate) async fn refuse_signup_finished(&self, actor: &Actor) -> Error {
        self.redeemer
            .refuse(
                SecretKind::RegistrationChallenge,
                None,
                SignupFinished,
                actor,
            )
            .await
    }

    pub(crate) async fn redeem_registration(
        &self,
        challenge_id: &str,
        purpose: RegistrationPurpose,
        session_id: Option<SessionId>,
        actor: &Actor,
    ) -> Result<RedeemedRegistration> {
        let taken = self
            .challenges
            .take_registration(&hash_token(challenge_id))
            .await?;
        let (user, (started_by, state, cool_down)) = self
            .redeemer
            .check_owned(
                taken,
                purpose,
                |stored| {
                    let RegistrationChallengeState { session_id, state } =
                        decode_state(&stored.state)?;
                    Ok((
                        session_id,
                        state,
                        RecoveryCoolDown::of_registration(&stored),
                    ))
                },
                actor,
            )
            .await?;
        if started_by != session_id {
            return Err(self
                .redeemer
                .refuse(
                    SecretKind::RegistrationChallenge,
                    Some(user.id),
                    WrongSession,
                    actor,
                )
                .await);
        }
        Ok(RedeemedRegistration {
            user,
            state,
            cool_down,
        })
    }

    // For a refusal that comes once the registration is redeemed, so it is audited as the
    // redemption's.
    pub(crate) async fn refuse_registration_owner(
        &self,
        purpose: RegistrationPurpose,
        owner: UserId,
        refusal: OwnerRefusal,
        actor: &Actor,
    ) -> Error {
        self.redeemer
            .refuse_owner::<StoredPasskeyRegistration>(purpose, owner, refusal, actor)
            .await
    }

    pub(crate) async fn invalidate_registrations(&self, user_id: UserId) -> Result<()> {
        let dropped = self
            .challenges
            .delete_registrations_for_user(user_id)
            .await?;
        if dropped > 0 {
            tracing::info!(%user_id, dropped, "pending passkey registrations invalidated");
        }
        Ok(())
    }

    pub(crate) async fn issue_login(&self) -> Result<(String, RequestChallengeResponse)> {
        let (rcr, state) = self
            .webauthn
            .start_discoverable_authentication()
            .map_err(|e| Error::Webauthn(e.to_string()))?;
        let id = self.put_authentication(&state).await?;
        Ok((id, rcr))
    }

    pub(crate) async fn redeem_login(
        &self,
        challenge_id: &str,
        context: &SessionContext,
    ) -> Result<PendingAssertion> {
        let actor = Actor::from(context);
        let state: DiscoverableAuthentication =
            self.take_authentication(challenge_id, None, &actor).await?;
        Ok(PendingAssertion::Login(state))
    }
}

// Re-authentication proves possession within one session, so a challenge records the session
// that started it and another session cannot spend it.
#[derive(Serialize, Deserialize)]
struct ReauthChallengeState {
    session_id: SessionId,
    state: PasskeyAuthentication,
}

impl PasskeyChallenges {
    pub(crate) async fn passkeys_that_can_reauthenticate(
        &self,
        user_id: UserId,
    ) -> Result<Vec<StoredPasskey>> {
        let stored = self.passkeys.list_passkeys_for_user(user_id).await?;
        if stored.is_empty() {
            tracing::warn!(outcome = "no_passkeys", "reauth refused");
            return Err(Error::PasskeyNotFound);
        }
        // webauthn-rs accepts a proof only from a passkey the challenge names, so leaving one out
        // refuses it. A passkey's cool-down is fixed when it is registered, so one left in can't
        // enter cool-down before the proof comes back.
        RecoveryCoolDown::refuse_reauthentication(stored, self.clock.now())
            .inspect_err(|_| tracing::info!(outcome = "recovery_cool_down", "reauth refused"))
    }

    pub(crate) async fn issue_reauth(
        &self,
        session: &ResolvedSession,
    ) -> Result<(String, RequestChallengeResponse)> {
        let stored = self
            .passkeys_that_can_reauthenticate(session.user_id)
            .await?;
        let passkeys = stored
            .iter()
            .map(|c| passkey_format::decode(&c.passkey))
            .collect::<Result<Vec<Passkey>>>()?;

        let (rcr, state) = self
            .webauthn
            .start_passkey_authentication(&passkeys)
            .map_err(|e| Error::Webauthn(e.to_string()))?;
        let state = ReauthChallengeState {
            session_id: session.id,
            state,
        };
        let id = self.put_authentication(&state).await?;
        Ok((id, rcr))
    }

    pub(crate) async fn redeem_reauth(
        &self,
        challenge_id: &str,
        session: &LiveSession,
    ) -> Result<PendingAssertion> {
        let user_id = session.user_id;
        let actor = session.actor();
        let ReauthChallengeState { session_id, state } = self
            .take_authentication(challenge_id, Some(user_id), &actor)
            .await?;
        if session_id != session.id {
            return Err(self
                .redeemer
                .refuse(
                    SecretKind::ReauthChallenge,
                    Some(user_id),
                    WrongSession,
                    &actor,
                )
                .await);
        }
        Ok(PendingAssertion::Reauth { user_id, state })
    }
}

fn display_name_for(user: &User) -> String {
    user.email.clone().unwrap_or_else(|| user.id.to_string())
}

fn require_discoverable_credential(ccr: &mut CreationChallengeResponse) -> Result<()> {
    let selection = ccr
        .public_key
        .authenticator_selection
        .as_mut()
        .ok_or_else(|| {
            Error::Internal("passkey registration is missing authenticator selection".to_string())
        })?;
    selection.require_resident_key = true;
    selection.resident_key = Some(ResidentKeyRequirement::Required);
    Ok(())
}

fn encode_state<S: ChallengeState>(state: &S) -> Result<Vec<u8>> {
    serde_json::to_vec(state)
        .map_err(|e| Error::Internal(format!("serialise passkey challenge state: {e}")))
}

fn decode_state<S: ChallengeState>(bytes: &[u8]) -> Result<S> {
    serde_json::from_slice(bytes)
        .map_err(|e| Error::Internal(format!("deserialise passkey challenge state: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use url::Url;
    use uuid::Uuid;
    use webauthn_rs::prelude::WebauthnBuilder;
    use webauthn_rs_proto::UserVerificationPolicy;

    fn webauthn() -> Webauthn {
        let origin = Url::parse("https://example.com").expect("valid url");
        WebauthnBuilder::new("example.com", &origin)
            .expect("valid relying party")
            .build()
            .expect("webauthn builds")
    }

    #[test]
    fn require_discoverable_forces_resident_key_when_selection_present() {
        let (mut ccr, _state) = webauthn()
            .start_passkey_registration(Uuid::new_v4(), "user", "user", None)
            .expect("registration starts");

        require_discoverable_credential(&mut ccr)
            .expect("authenticator selection present on fresh webauthn output");

        let selection = ccr
            .public_key
            .authenticator_selection
            .as_ref()
            .expect("authenticator selection present");
        assert!(selection.require_resident_key);
        assert_eq!(
            selection.resident_key,
            Some(ResidentKeyRequirement::Required)
        );
    }

    #[test]
    fn registration_requests_user_verification_required() {
        let (ccr, _state) = webauthn()
            .start_passkey_registration(Uuid::new_v4(), "user", "user", None)
            .expect("registration starts");
        let selection = ccr
            .public_key
            .authenticator_selection
            .as_ref()
            .expect("authenticator selection present");
        assert_eq!(
            selection.user_verification,
            UserVerificationPolicy::Required,
            "webauthn-rs changed its passkey registration UV default; doorman enforces \
             user verification at finish assuming Required — reconcile before bumping",
        );
    }

    #[test]
    fn discoverable_authentication_requests_user_verification_required() {
        let (rcr, _state) = webauthn()
            .start_discoverable_authentication()
            .expect("discoverable authentication starts");
        assert_eq!(
            rcr.public_key.user_verification,
            UserVerificationPolicy::Required,
            "webauthn-rs changed its discoverable-auth UV default; doorman enforces user \
             verification at finish assuming Required — reconcile before bumping",
        );
    }

    // Each fixture is a challenge state as doorman stores it today. One that stops reading fails
    // the ceremonies in flight when the change deploys; replace it only once that is accepted.
    fn assert_format<S: ChallengeState>(fixture: Value) -> S {
        let bytes = serde_json::to_vec(&fixture).expect("fixture bytes");
        let state: S = decode_state(&bytes).expect("the fixture reads");
        let written: Value =
            serde_json::from_slice(&encode_state(&state).expect("encode")).expect("written JSON");
        assert_eq!(
            written,
            fixture,
            "a {} is written in the fixture's format",
            std::any::type_name::<S>(),
        );
        state
    }

    const SESSION_ID: &str = "3a4b5c6d-7e8f-4a1b-9c2d-3e4f5a6b7c8d";

    #[test]
    fn every_stored_challenge_state_keeps_its_format() {
        let registration: RegistrationChallengeState = assert_format(json!({
            "session_id": SESSION_ID,
            "state": {"rs": {
                "policy": "required",
                "exclude_credentials": ["wP_u"],
                "challenge": "NEMP7NK0sXnXUs-sYRlQD8_We9XDJtHhIyvFvxp0-Ss",
                "credential_algorithms": ["ES256", "RS256"],
                "require_resident_key": false,
                "authenticator_attachment": null,
                "extensions": {
                    "credentialProtectionPolicy": "userVerificationRequired",
                    "enforceCredentialProtectionPolicy": false,
                    "uvm": true,
                    "credProps": true,
                },
                "allow_synchronised_authenticators": true,
            }},
        }));
        assert_eq!(
            registration.session_id,
            Some(SessionId(SESSION_ID.parse().expect("uuid")))
        );

        assert_format::<DiscoverableAuthentication>(json!({"ast": {
            "credentials": [],
            "policy": "required",
            "challenge": "IziYVKJXcZlBzXxEAwVWppix3o2gOUctzig5WZltFPE",
            "appid": null,
            "allow_backup_eligible_upgrade": false,
        }}));

        let reauth: ReauthChallengeState = assert_format(json!({
            "session_id": SESSION_ID,
            "state": {"ast": {
                "credentials": [{
                    "cred_id": "wP_u",
                    "cred": {"type_": "ES256", "key": {"EC_EC2": {
                        "curve": "SECP256R1",
                        "x": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                        "y": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
                    }}},
                    "counter": 7,
                    "transports": ["internal"],
                    "user_verified": true,
                    "backup_eligible": true,
                    "backup_state": true,
                    "registration_policy": "required",
                    "extensions": {
                        "cred_protect": "NotRequested",
                        "hmac_create_secret": "NotRequested",
                        "appid": "NotRequested",
                        "cred_props": "NotRequested",
                    },
                    "attestation": {"data": "None", "metadata": "None"},
                    "attestation_format": "none",
                }],
                "policy": "required",
                "challenge": "ZfinifuRI8AtqKYUh2iNrzUoQj_dgZeUP97GFecHCP4",
                "appid": null,
                "allow_backup_eligible_upgrade": true,
            }},
        }));
        assert_eq!(
            reauth.session_id,
            SessionId(SESSION_ID.parse().expect("uuid"))
        );
    }
}
