use doorman_core::audit::{
    AuditEventKind, RecoveryFailureReason, RedemptionFailureReason, SecretKind, SignupFailureReason,
};
use doorman_core::clock::Clock;
use doorman_core::destructive::DestructiveAction;
use doorman_core::error::Error;
use doorman_core::storage::{User, UserId, UserStatus, UserStore};
use doorman_test_support::request_context;
use jiff::SignedDuration;

use crate::common::{
    Harness, LOCK_OUTS, LockOut, RECOVERY_URL, SIGNUP_URL, USER_URL, kinds, locked_out_during,
    operator, provision_user, session_for, token_from_email,
};

#[derive(Debug, Clone, Copy, PartialEq)]
enum Link {
    Signup,
    Recovery,
    EmailChange,
}

const LINKS: [Link; 3] = [Link::Signup, Link::Recovery, Link::EmailChange];
const OWNED_LINKS: [Link; 2] = [Link::Recovery, Link::EmailChange];

impl Link {
    fn secret(self) -> SecretKind {
        match self {
            Link::Signup => SecretKind::SignupLink,
            Link::Recovery => SecretKind::RecoveryLink,
            Link::EmailChange => SecretKind::EmailChangeLink,
        }
    }

    fn template(self) -> &'static str {
        match self {
            Link::Signup => SIGNUP_URL,
            Link::Recovery => RECOVERY_URL,
            Link::EmailChange => USER_URL,
        }
    }

    fn mail_prefix(self) -> &'static str {
        self.template().split('{').next().expect("template prefix")
    }

    async fn owner(self, h: &Harness) -> User {
        match self {
            Link::Signup => provision_user(h, "new@example.com").await,
            Link::Recovery | Link::EmailChange => provision_user(h, "alice@example.com").await,
        }
    }

    async fn request(self, h: &Harness, owner: Option<&User>) -> Result<(), Error> {
        let context = request_context();
        match self {
            Link::Signup => {
                h.signup
                    .request_signup("new@example.com", None, context)
                    .await?;
                h.drain().await;
                Ok(())
            }
            Link::Recovery => {
                h.recovery
                    .request_recovery("alice@example.com", context)
                    .await?;
                h.drain().await;
                Ok(())
            }
            Link::EmailChange => {
                let owner = owner.expect("email change requires an existing owner");
                let session = session_for(h, owner).await;
                h.session_manager
                    .perform(
                        &session,
                        DestructiveAction::RequestEmailChange {
                            new_email: "new@example.com".into(),
                        },
                        Some(h.proof(&session).await),
                        context,
                    )
                    .await?;
                h.drain().await;
                Ok(())
            }
        }
    }

    async fn issue(self, h: &Harness) -> (Option<UserId>, String) {
        let owner = match self {
            Link::Signup => None,
            Link::Recovery | Link::EmailChange => Some(self.owner(h).await),
        };
        self.request(h, owner.as_ref()).await.expect("request link");
        let email = h
            .email
            .sent()
            .into_iter()
            .rev()
            .find(|e| e.body_text.contains(self.mail_prefix()))
            .expect("link sent");
        (
            owner.map(|u| u.id),
            token_from_email(&email.body_text, self.template()),
        )
    }

    async fn redeem(self, h: &Harness, token: &str) -> Result<(), Error> {
        let context = request_context();
        match self {
            Link::Signup => h.signup.redeem_signup_link(token, context).await.map(drop),
            Link::Recovery => h
                .recovery
                .redeem_recovery_link(token, context)
                .await
                .map(drop),
            Link::EmailChange => h.user.confirm_email_change(token, context).await.map(drop),
        }
    }
}

fn refused_issue(link: Link, owner: UserId) -> Option<AuditEventKind> {
    match link {
        Link::Signup => Some(AuditEventKind::SignupFailed {
            user_id: owner,
            reason: SignupFailureReason::UserDisabled,
        }),
        Link::Recovery => Some(AuditEventKind::RecoveryFailed {
            user_id: Some(owner),
            reason: RecoveryFailureReason::UserDisabled,
        }),
        Link::EmailChange => None,
    }
}

// Through the store, so only the status changes: the owner keeps their sessions and links.
async fn disable(h: &Harness, owner: UserId) {
    let now = h.clock.now();
    h.users
        .set_user_status(owner, UserStatus::Disabled { at: now }, now)
        .await
        .expect("disable owner");
}

fn audited_failure(
    h: &Harness,
    link: Link,
    owner: Option<UserId>,
    reason: RedemptionFailureReason,
) -> bool {
    kinds(&h.audit.events()).iter().any(|k| {
        *k == AuditEventKind::RedemptionFailed {
            user_id: owner,
            secret: link.secret(),
            reason,
        }
    })
}

#[tokio::test]
async fn a_link_presented_for_another_purpose_is_refused_and_redeemed() {
    for issued in LINKS {
        for other in LINKS.into_iter().filter(|l| *l != issued) {
            let h = Harness::fresh();
            let (owner, token) = issued.issue(&h).await;

            let err = other.redeem(&h, &token).await.expect_err("wrong purpose");
            assert!(
                matches!(err, Error::InvalidEmailLink),
                "{issued:?} link at {other:?}"
            );
            assert!(
                audited_failure(&h, other, owner, RedemptionFailureReason::WrongPurpose),
                "{issued:?} link at {other:?}"
            );

            let err = issued
                .redeem(&h, &token)
                .await
                .expect_err("the link was redeemed");
            assert!(
                matches!(err, Error::InvalidEmailLink),
                "{issued:?} link after {other:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_redeemed_link_cannot_be_replayed() {
    for link in LINKS {
        let h = Harness::fresh();
        let (_, token) = link.issue(&h).await;
        link.redeem(&h, &token).await.expect("first redeem");

        let err = link.redeem(&h, &token).await.expect_err("replay");

        assert!(matches!(err, Error::InvalidEmailLink), "{link:?}");
        assert!(
            audited_failure(&h, link, None, RedemptionFailureReason::Unknown),
            "{link:?}"
        );
    }
}

#[tokio::test]
async fn an_expired_link_is_refused_without_an_email() {
    for link in LINKS {
        let h = Harness::fresh();
        let (owner, token) = link.issue(&h).await;
        let mail_before = h.email.sent().len();
        h.clock.advance(SignedDuration::from_mins(16));

        let err = link.redeem(&h, &token).await.expect_err("expired");

        assert!(matches!(err, Error::InvalidEmailLink), "{link:?}");
        assert_eq!(h.email.sent().len(), mail_before, "{link:?}");
        assert!(
            audited_failure(&h, link, owner, RedemptionFailureReason::Expired),
            "{link:?}"
        );
    }
}

#[tokio::test]
async fn a_tampered_link_is_refused_and_the_real_one_still_redeems() {
    for link in LINKS {
        let h = Harness::fresh();
        let (_, token) = link.issue(&h).await;
        let mut tampered: Vec<char> = token.chars().collect();
        tampered[0] = if tampered[0] == 'a' { 'b' } else { 'a' };
        let tampered: String = tampered.into_iter().collect();

        let err = link.redeem(&h, &tampered).await.expect_err("tampered");

        assert!(matches!(err, Error::InvalidEmailLink), "{link:?}");
        assert!(
            audited_failure(&h, link, None, RedemptionFailureReason::Unknown),
            "{link:?}"
        );
        link.redeem(&h, &token)
            .await
            .expect("the real link redeems");
    }
}

#[tokio::test]
async fn a_link_is_refused_once_its_owners_email_address_has_changed() {
    for link in OWNED_LINKS {
        let h = Harness::fresh();
        let (owner, token) = link.issue(&h).await;
        let owner = owner.expect("owned link has a user");
        h.users
            .set_user_email(owner, "moved@example.com", h.clock.now())
            .await
            .expect("change address");

        let err = link.redeem(&h, &token).await.expect_err("address changed");

        assert!(matches!(err, Error::InvalidEmailLink), "{link:?}");
        assert!(
            audited_failure(&h, link, Some(owner), RedemptionFailureReason::EmailChanged),
            "{link:?}"
        );
    }
}

#[tokio::test]
async fn no_link_is_issued_to_a_disabled_user() {
    for link in LINKS {
        let h = Harness::fresh();
        let owner = link.owner(&h).await;
        disable(&h, owner.id).await;
        let mail_before = h.email.sent().len();

        let result = link.request(&h, Some(&owner)).await;

        assert_eq!(h.email.sent().len(), mail_before, "{link:?}");
        match link {
            // Re-authentication refuses a disabled user's passkey before any link is considered.
            Link::EmailChange => assert!(matches!(result, Err(Error::UserDisabled)), "{result:?}"),
            Link::Signup | Link::Recovery => result.expect("silent ok"),
        }
        if let Some(refusal) = refused_issue(link, owner.id) {
            assert!(kinds(&h.audit.events()).contains(&refusal), "{link:?}");
        }
    }
}

#[tokio::test]
async fn a_link_is_refused_while_its_owner_is_disabled() {
    for link in OWNED_LINKS {
        let h = Harness::fresh();
        let (owner, token) = link.issue(&h).await;
        let owner = owner.expect("owned link has a user");
        disable(&h, owner).await;

        let err = link.redeem(&h, &token).await.expect_err("owner disabled");

        assert!(matches!(err, Error::UserDisabled), "{link:?}");
        assert!(
            audited_failure(&h, link, Some(owner), RedemptionFailureReason::UserDisabled),
            "{link:?}"
        );
    }
}

#[tokio::test]
async fn a_link_issued_while_its_owner_is_locked_out_does_not_survive() {
    for link in OWNED_LINKS {
        for lock_out in LOCK_OUTS {
            let h = Harness::fresh();
            let owner = link.owner(&h).await;
            let mail_before = h.email.sent().len();
            let audited_before = h.audit.events().len();

            // The lock-out lands while the new link is being written.
            let held = h.email_link_store.hold_next_link_write();
            let result =
                locked_out_during(&h, held, lock_out, owner.id, link.request(&h, Some(&owner)))
                    .await;

            let case = format!("{link:?} racing {lock_out:?}");
            assert!(result.is_ok(), "{case}: got {result:?}");
            match lock_out {
                // The owner was active when the link was confirmed, so it was written, and sent,
                // before the user was deleted.
                LockOut::DeleteEnabledMidway => {
                    assert!(
                        h.email.sent()[mail_before..]
                            .iter()
                            .any(|e| e.body_text.contains(link.mail_prefix())),
                        "{case}: the link is sent"
                    );
                }
                // Delete disables the user first, so a deleted user is refused as a disabled one.
                LockOut::Disable | LockOut::Delete => {
                    if let Some(refusal) = refused_issue(link, owner.id) {
                        assert!(
                            kinds(&h.audit.events()[audited_before..]).contains(&refusal),
                            "{case}"
                        );
                    }
                    assert_eq!(h.email.sent().len(), mail_before, "{case}: nothing is sent");
                }
            }
            assert!(
                h.email_links.is_empty(),
                "{case}: the link does not survive"
            );
        }
    }
}

#[tokio::test]
async fn a_link_from_before_a_disable_is_refused_after_an_enable() {
    for link in OWNED_LINKS {
        let h = Harness::fresh();
        let (owner, token) = link.issue(&h).await;
        let owner = owner.expect("owned link has a user");
        h.operator
            .disable(owner, operator())
            .await
            .expect("disable");
        h.operator.enable(owner, operator()).await.expect("enable");

        let err = link.redeem(&h, &token).await.expect_err("link deleted");

        assert!(matches!(err, Error::InvalidEmailLink), "{link:?}");
        assert!(
            audited_failure(&h, link, None, RedemptionFailureReason::Unknown),
            "{link:?}"
        );
    }
}

#[tokio::test]
async fn every_email_link_request_refuses_multi_recipient_addresses() {
    let multi_recipient = [
        "a@example.com, b@example.net, c@example.org",
        "a@example.com; b@example.net",
        "x@example.com> <y@example.net",
        "Alice <alice@example.com>",
    ];

    for link in LINKS {
        let h = Harness::fresh();
        let owner = match link {
            Link::Signup | Link::Recovery => None,
            Link::EmailChange => Some(provision_user(&h, "alice@example.com").await),
        };
        let session = match owner.as_ref() {
            Some(user) => Some(session_for(&h, user).await),
            None => None,
        };

        for raw in multi_recipient {
            let mail_before = h.email.sent().len();
            let result = match link {
                Link::Signup => h.signup.request_signup(raw, None, request_context()).await,
                Link::Recovery => h.recovery.request_recovery(raw, request_context()).await,
                Link::EmailChange => h
                    .session_manager
                    .perform(
                        session.as_ref().expect("session"),
                        DestructiveAction::RequestEmailChange {
                            new_email: raw.into(),
                        },
                        Some(h.proof(session.as_ref().expect("session")).await),
                        request_context(),
                    )
                    .await
                    .map(|_| ()),
            };
            h.drain().await;

            assert!(
                matches!(result, Err(Error::InvalidEmail)),
                "{link:?} accepted `{raw}`: {result:?}"
            );
            assert_eq!(
                h.email.sent().len(),
                mail_before,
                "{link:?} sent mail for `{raw}`"
            );
        }
    }
}
