use doorman_core::session::hash_token;
use doorman_core::storage::{
    EmailLink, EmailLinkKind, EmailLinkPurpose, ExpiringStores, SessionId, UserId,
};

use crate::fixtures::{RACERS, days, email_change_link, present, recovery_link, signup_link};

pub(crate) async fn email_link_single_use(stores: &ExpiringStores) {
    let user_id = UserId::new();

    let tokens = &stores.email_links;
    let recovery = recovery_link("single-use-recovery", user_id);
    tokens
        .replace_link(recovery.clone())
        .await
        .expect("create owned link");

    assert_eq!(
        tokens
            .redeem_link(&recovery.token_hash)
            .await
            .expect("first redeem"),
        Some(recovery.clone()),
        "first redeem returns the owned link",
    );
    assert!(
        tokens
            .redeem_link(&recovery.token_hash)
            .await
            .expect("second redeem")
            .is_none(),
        "second redeem returns nothing",
    );

    let signup = signup_link("single-use-signup", "new@example.com");
    tokens
        .put_link(signup.clone())
        .await
        .expect("create signup link");
    let redeemed = tokens
        .redeem_link(&signup.token_hash)
        .await
        .expect("redeem signup by hash")
        .expect("the signup link redeems by its hash alone");
    assert_eq!(
        redeemed, signup,
        "the signup link round-trips through storage"
    );
    assert_eq!(redeemed.purpose(), EmailLinkPurpose::Signup);
    assert!(
        tokens
            .redeem_link(&signup.token_hash)
            .await
            .expect("second signup redeem")
            .is_none(),
        "second signup redeem returns nothing",
    );
}

pub(crate) async fn email_link_signup_coexists(stores: &ExpiringStores) {
    let tokens = &stores.email_links;
    let first = signup_link("coexist-signup-1", "same@example.com");
    let second = signup_link("coexist-signup-2", "same@example.com");
    let other = signup_link("coexist-signup-3", "other@example.com");
    for l in [&first, &second, &other] {
        tokens.put_link(l.clone()).await.expect("put signup link");
    }

    for l in [&first, &second, &other] {
        assert_eq!(
            tokens
                .redeem_link(&l.token_hash)
                .await
                .expect("redeem coexisting signup link"),
            Some(l.clone()),
            "every signup link survives alongside others",
        );
    }
}

pub(crate) async fn email_link_email_change_payload(stores: &ExpiringStores) {
    let user_id = UserId::new();
    let session_id = SessionId::new();

    let tokens = &stores.email_links;
    let hash = hash_token("email-change-token");
    let expected = EmailLink {
        token_hash: hash,
        kind: EmailLinkKind::EmailChange {
            user_id,
            owner_email: Some("old-address@example.com".to_string()),
            new_email: "new-address@example.com".to_string(),
            session_id,
        },
        created_at: present(),
        expires_at: days(365),
    };
    tokens
        .replace_link(expected.clone())
        .await
        .expect("create email-change token");

    let redeemed = tokens
        .redeem_link(&hash)
        .await
        .expect("redeem")
        .expect("token present");
    assert_eq!(redeemed, expected);
}

pub(crate) async fn email_link_replaces_its_owners_link(stores: &ExpiringStores) {
    let owner = UserId::new();
    let bystander = UserId::new();

    let links = &stores.email_links;
    let first = recovery_link("replace-first", owner);
    let other_purpose = email_change_link("replace-other-purpose", owner);
    let other_owner = recovery_link("replace-other-owner", bystander);
    let second = recovery_link("replace-second", owner);
    for l in [&first, &other_purpose, &other_owner, &second] {
        links.replace_link(l.clone()).await.expect("replace link");
    }

    assert!(
        links
            .redeem_link(&first.token_hash)
            .await
            .expect("redeem replaced")
            .is_none(),
        "a link replaced by its owner's next link of the same purpose no longer redeems",
    );
    assert_eq!(
        links
            .redeem_link(&second.token_hash)
            .await
            .expect("redeem replacement"),
        Some(second),
        "the replacing link redeems",
    );
    assert_eq!(
        links
            .redeem_link(&other_purpose.token_hash)
            .await
            .expect("redeem other purpose"),
        Some(other_purpose),
        "the owner's link of another purpose survives",
    );
    assert_eq!(
        links
            .redeem_link(&other_owner.token_hash)
            .await
            .expect("redeem other owner"),
        Some(other_owner),
        "another user's link of the same purpose survives",
    );
}

pub(crate) async fn email_link_racing_replaces_leave_one_link(stores: &ExpiringStores) {
    let owner = UserId::new();
    let raced: Vec<EmailLink> = (0..RACERS)
        .map(|i| recovery_link(&format!("replace-race-{i}"), owner))
        .collect();

    let tasks: Vec<_> = raced
        .iter()
        .cloned()
        .map(|l| {
            let links = stores.email_links.clone();
            tokio::spawn(async move { links.replace_link(l).await })
        })
        .collect();
    for task in tasks {
        task.await
            .expect("racer task")
            .expect("every racing replace is accepted");
    }

    let mut live = 0;
    for l in &raced {
        if stores
            .email_links
            .redeem_link(&l.token_hash)
            .await
            .expect("redeem raced link")
            .is_some()
        {
            live += 1;
        }
    }
    assert_eq!(
        live, 1,
        "racing replaces of one owner's link of one purpose leave exactly one link"
    );
}

pub(crate) async fn email_link_replaces_racing_across_owners_keep_every_link(
    stores: &ExpiringStores,
) {
    let raced: Vec<EmailLink> = (0..RACERS)
        .map(|i| recovery_link(&format!("replace-across-owners-{i}"), UserId::new()))
        .collect();

    let tasks: Vec<_> = raced
        .iter()
        .cloned()
        .map(|l| {
            let links = stores.email_links.clone();
            tokio::spawn(async move { links.replace_link(l).await })
        })
        .collect();
    for task in tasks {
        task.await
            .expect("racer task")
            .expect("every racing replace is accepted");
    }

    for l in &raced {
        assert_eq!(
            stores
                .email_links
                .redeem_link(&l.token_hash)
                .await
                .expect("redeem raced link"),
            Some(l.clone()),
            "racing replaces by different users keep every user's link",
        );
    }
}

pub(crate) async fn email_link_purge_and_delete(stores: &ExpiringStores) {
    let user_id = UserId::new();
    let bystander = UserId::new();

    let tokens = &stores.email_links;
    let recovery = recovery_link("delete-recovery", user_id);
    let email_change = email_change_link("delete-email-change", user_id);
    let survivor = recovery_link("delete-bystander", bystander);
    let signup_survivor = signup_link("delete-signup-survivor", "signup@example.com");
    for l in [&recovery, &email_change, &survivor] {
        tokens.replace_link(l.clone()).await.expect("create link");
    }
    tokens
        .put_link(signup_survivor.clone())
        .await
        .expect("create signup link");

    let removed = tokens
        .delete_links_for_user(user_id)
        .await
        .expect("delete the user's links");
    assert_eq!(removed, 2, "every owned purpose's link was deleted");
    for deleted in [&recovery, &email_change] {
        assert!(
            tokens
                .redeem_link(&deleted.token_hash)
                .await
                .expect("redeem deleted")
                .is_none(),
            "a deleted link no longer redeems",
        );
    }
    assert!(
        tokens
            .redeem_link(&survivor.token_hash)
            .await
            .expect("redeem surviving")
            .is_some(),
        "another user's link survived the delete",
    );
    assert!(
        tokens
            .redeem_link(&signup_survivor.token_hash)
            .await
            .expect("redeem surviving signup")
            .is_some(),
        "an unowned signup link survived another user's delete",
    );

    let expired_owned = EmailLink {
        created_at: days(-2),
        expires_at: days(-1),
        ..recovery_link("expired-owned-token", user_id)
    };
    let expired_signup = EmailLink {
        created_at: days(-2),
        expires_at: days(-1),
        ..signup_link("expired-signup-token", "expired@example.com")
    };
    tokens
        .replace_link(expired_owned.clone())
        .await
        .expect("create expired owned");
    tokens
        .put_link(expired_signup.clone())
        .await
        .expect("create expired signup");
    let purged = tokens.purge_expired(present()).await.expect("purge");
    assert!(purged >= 2, "both expired links were purged");
    for expired in [&expired_owned, &expired_signup] {
        assert!(
            tokens
                .redeem_link(&expired.token_hash)
                .await
                .expect("redeem purged")
                .is_none(),
            "the expired token was removed by purge_expired",
        );
    }
}
