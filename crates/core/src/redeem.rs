use std::sync::Arc;

use jiff::Timestamp;

use crate::audit::RedemptionFailureReason::{
    EmailChanged, Expired, Malformed, Unknown, UserDisabled, UserNotFound, WrongPurpose,
};
use crate::audit::{Actor, AuditDispatch, AuditEventKind, RedemptionFailureReason, SecretKind};
use crate::clock::Clock;
use crate::context::CoreDeps;
use crate::error::{Error, Result};
use crate::storage::{
    AuthenticationPurpose, EmailLink, EmailLinkPurpose, RegistrationPurpose,
    StoredPasskeyAuthentication, StoredPasskeyRegistration, User, UserId,
};
use crate::user_records::{OwnerRefusal, UserRecords};

pub(crate) trait SingleUseSecret {
    type Purpose: PartialEq + Copy;
    fn secret(purpose: Self::Purpose) -> SecretKind;
    fn purpose(&self) -> Self::Purpose;
    fn expires_at(&self) -> Timestamp;
    fn owner(&self) -> Option<UserId> {
        None
    }
}

pub(crate) trait OwnedSecret: SingleUseSecret {
    fn owner_email(&self) -> Option<&str>;
}

impl SingleUseSecret for EmailLink {
    type Purpose = EmailLinkPurpose;

    fn secret(purpose: EmailLinkPurpose) -> SecretKind {
        match purpose {
            EmailLinkPurpose::Signup => SecretKind::SignupLink,
            EmailLinkPurpose::Recovery => SecretKind::RecoveryLink,
            EmailLinkPurpose::EmailChange => SecretKind::EmailChangeLink,
        }
    }

    fn purpose(&self) -> EmailLinkPurpose {
        self.purpose()
    }

    fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    fn owner(&self) -> Option<UserId> {
        self.user_id()
    }
}

impl OwnedSecret for EmailLink {
    fn owner_email(&self) -> Option<&str> {
        Some(self.kind.owner_email())
    }
}

impl SingleUseSecret for StoredPasskeyRegistration {
    type Purpose = RegistrationPurpose;

    fn secret(_: RegistrationPurpose) -> SecretKind {
        SecretKind::RegistrationChallenge
    }

    fn purpose(&self) -> RegistrationPurpose {
        self.purpose
    }

    fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    // A signup registration names a prospective user ID that is not in `UserStore` yet.
    fn owner(&self) -> Option<UserId> {
        match self.purpose {
            RegistrationPurpose::Signup => None,
            RegistrationPurpose::Recovery | RegistrationPurpose::AddPasskey => Some(self.user_id),
        }
    }
}

impl OwnedSecret for StoredPasskeyRegistration {
    fn owner_email(&self) -> Option<&str> {
        self.owner_email.as_deref()
    }
}

impl SingleUseSecret for StoredPasskeyAuthentication {
    type Purpose = AuthenticationPurpose;

    fn secret(purpose: AuthenticationPurpose) -> SecretKind {
        match purpose {
            AuthenticationPurpose::Login => SecretKind::LoginChallenge,
            AuthenticationPurpose::Reauth => SecretKind::ReauthChallenge,
        }
    }

    fn purpose(&self) -> AuthenticationPurpose {
        self.purpose
    }

    fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
}

#[derive(Clone)]
pub(crate) struct Redeemer {
    records: UserRecords,
    clock: Arc<dyn Clock>,
    audit: AuditDispatch,
}

impl Redeemer {
    pub(crate) fn from_deps(deps: &CoreDeps) -> Self {
        Self {
            records: UserRecords::new(deps),
            clock: deps.clock.clone(),
            audit: deps.audit.clone(),
        }
    }

    // `owner` is the user a refusal names when the secret itself names nobody.
    pub(crate) async fn check<S: SingleUseSecret, T>(
        &self,
        taken: Option<S>,
        expected: S::Purpose,
        owner: Option<UserId>,
        decode: impl FnOnce(S) -> Result<T>,
        actor: &Actor,
    ) -> Result<T> {
        let secret = S::secret(expected);
        let Some(taken) = taken else {
            return Err(self.refuse(secret, owner, Unknown, actor).await);
        };
        let owner = owner.or_else(|| taken.owner());
        let reason = if taken.purpose() != expected {
            WrongPurpose
        } else if taken.expires_at() <= self.clock.now() {
            Expired
        } else {
            match decode(taken) {
                Ok(value) => return Ok(value),
                Err(error) => {
                    tracing::warn!(%error, "single-use secret payload did not decode");
                    Malformed
                }
            }
        };
        Err(self.refuse(secret, owner, reason, actor).await)
    }

    // A secret issued against an email address is good only while that address is still its
    // owner's.
    pub(crate) async fn check_owned<S: OwnedSecret, T>(
        &self,
        taken: Option<S>,
        expected: S::Purpose,
        decode: impl FnOnce(S) -> Result<T>,
        actor: &Actor,
    ) -> Result<(User, T)> {
        let secret = S::secret(expected);
        let Some((owner, owner_email)) = taken
            .as_ref()
            .map(|taken| (taken.owner(), taken.owner_email().map(str::to_owned)))
        else {
            return Err(self.refuse(secret, None, Unknown, actor).await);
        };
        let value = self.check(taken, expected, owner, decode, actor).await?;
        let Some(owner) = owner else {
            return Err(self.refuse(secret, None, Malformed, actor).await);
        };
        let refusal = match self.records.check_owner(owner).await? {
            Ok(user)
                if owner_email
                    .as_ref()
                    .is_none_or(|email| *email == user.email) =>
            {
                return Ok((user, value));
            }
            Ok(_) => {
                return Err(self.refuse(secret, Some(owner), EmailChanged, actor).await);
            }
            Err(refusal) => refusal,
        };
        Err(self
            .refuse_owner::<S>(expected, owner, refusal, actor)
            .await)
    }

    pub(crate) async fn refuse_owner<S: OwnedSecret>(
        &self,
        expected: S::Purpose,
        owner: UserId,
        refusal: OwnerRefusal,
        actor: &Actor,
    ) -> Error {
        let reason = match refusal {
            OwnerRefusal::UserNotFound => UserNotFound,
            OwnerRefusal::UserDisabled => UserDisabled,
        };
        self.refuse(S::secret(expected), Some(owner), reason, actor)
            .await
    }

    pub(crate) async fn refuse(
        &self,
        secret: SecretKind,
        user_id: Option<UserId>,
        reason: RedemptionFailureReason,
        actor: &Actor,
    ) -> Error {
        self.audit
            .emit(
                actor.clone(),
                AuditEventKind::RedemptionFailed {
                    user_id,
                    secret,
                    reason,
                },
            )
            .await;
        refusal_error(secret, reason)
    }
}

fn refusal_error(secret: SecretKind, reason: RedemptionFailureReason) -> Error {
    if reason == UserDisabled {
        return Error::UserDisabled;
    }
    match secret {
        SecretKind::RegistrationChallenge | SecretKind::LoginChallenge => {
            Error::InvalidPasskeyChallenge
        }
        SecretKind::ReauthChallenge => Error::ReauthRequired,
        SecretKind::SignupLink | SecretKind::RecoveryLink | SecretKind::EmailChangeLink => {
            Error::InvalidEmailLink
        }
    }
}
