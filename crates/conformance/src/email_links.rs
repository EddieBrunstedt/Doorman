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
        .put_link(recovery.clone())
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

pub(crate) async fn email_link_multiple_links_coexist(stores: &ExpiringStores) {
    let tokens = &stores.email_links;
    let owner = UserId::new();
    let bystander = UserId::new();

    let unowned = [
        signup_link("coexist-signup-1", "same@example.com"),
        signup_link("coexist-signup-2", "same@example.com"),
        signup_link("coexist-signup-3", "other@example.com"),
    ];
    for l in &unowned {
        tokens.put_link(l.clone()).await.expect("put signup link");
    }

    let owned: Vec<EmailLink> = (0..RACERS)
        .map(|i| recovery_link(&format!("coexist-recovery-{i}"), owner))
        .chain([
            email_change_link("coexist-email-change", owner),
            recovery_link("coexist-bystander", bystander),
        ])
        .collect();
    let tasks: Vec<_> = owned
        .iter()
        .cloned()
        .map(|l| {
            let links = stores.email_links.clone();
            tokio::spawn(async move { links.put_link(l).await })
        })
        .collect();
    for task in tasks {
        task.await
            .expect("put task")
            .expect("every concurrent put_link succeeds");
    }

    for l in unowned.iter().chain(&owned) {
        assert_eq!(
            tokens
                .redeem_link(&l.token_hash)
                .await
                .expect("redeem coexisting link"),
            Some(l.clone()),
            "every link survives alongside others of the same or different purpose",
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
        .put_link(expected.clone())
        .await
        .expect("create email-change token");

    let redeemed = tokens
        .redeem_link(&hash)
        .await
        .expect("redeem")
        .expect("token present");
    assert_eq!(redeemed, expected);
}

pub(crate) async fn email_link_purge_and_delete(stores: &ExpiringStores) {
    let user_id = UserId::new();
    let bystander = UserId::new();

    let tokens = &stores.email_links;
    let recovery_a = recovery_link("delete-recovery-a", user_id);
    let recovery_b = recovery_link("delete-recovery-b", user_id);
    let email_change = email_change_link("delete-email-change", user_id);
    let survivor = recovery_link("delete-bystander", bystander);
    let signup_survivor = signup_link("delete-signup-survivor", "signup@example.com");
    for l in [
        &recovery_a,
        &recovery_b,
        &email_change,
        &survivor,
        &signup_survivor,
    ] {
        tokens.put_link(l.clone()).await.expect("create link");
    }

    let removed_recovery = tokens
        .delete_links_for_user(user_id, Some(EmailLinkPurpose::Recovery))
        .await
        .expect("delete recovery links");
    assert_eq!(
        removed_recovery, 2,
        "every recovery link for the user was deleted"
    );
    for deleted in [&recovery_a, &recovery_b] {
        assert!(
            tokens
                .redeem_link(&deleted.token_hash)
                .await
                .expect("redeem deleted recovery")
                .is_none(),
            "a purpose-deleted link no longer redeems",
        );
    }

    let extra_recovery = recovery_link("delete-recovery-all", user_id);
    tokens
        .put_link(extra_recovery.clone())
        .await
        .expect("create extra recovery link");
    let removed_all = tokens
        .delete_links_for_user(user_id, None)
        .await
        .expect("delete all links for the user");
    assert_eq!(
        removed_all, 2,
        "every remaining owned purpose's link was deleted"
    );
    for deleted in [&email_change, &extra_recovery] {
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
        .put_link(expired_owned.clone())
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
