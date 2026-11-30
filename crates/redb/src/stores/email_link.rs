use async_trait::async_trait;
use doorman_core::error::{StorageError, StorageResult};
use doorman_core::storage::{EmailLink, EmailLinkStore, TokenHash, UserId};
use jiff::Timestamp;

use crate::db::{self, RedbHandle};
use crate::expiring::{Expiring, Family, Writer};

impl Expiring for EmailLink {
    const FAMILY: Family = db::EMAIL_LINKS;

    fn key(&self) -> String {
        db::token_hash_hex(&self.token_hash)
    }

    fn deadline(&self) -> Timestamp {
        self.expires_at
    }

    fn owner(&self) -> Option<UserId> {
        self.user_id()
    }
}

pub(crate) struct RedbEmailLinkStore {
    handle: RedbHandle,
}

impl RedbEmailLinkStore {
    pub(crate) fn new(handle: RedbHandle) -> Self {
        Self { handle }
    }
}

#[async_trait]
impl EmailLinkStore for RedbEmailLinkStore {
    async fn put_link(&self, link: EmailLink) -> StorageResult<()> {
        if link.user_id().is_some() {
            return Err(StorageError::msg(
                "put_link is for unowned links; use replace_link for user-owned links",
            ));
        }
        self.handle
            .write(move |wtxn| {
                let mut links = Writer::<EmailLink>::open(wtxn)?;
                if !links.insert(&link)? {
                    return Err(StorageError::conflict(
                        "email link token hash already exists",
                    ));
                }
                Ok(())
            })
            .await
    }

    async fn replace_link(&self, link: EmailLink) -> StorageResult<()> {
        let Some(owner) = link.user_id() else {
            return Err(StorageError::msg(
                "replace_link requires a user-owned link; use put_link for unowned links",
            ));
        };
        self.handle
            .write(move |wtxn| {
                let mut links = Writer::<EmailLink>::open(wtxn)?;
                if !links.insert(&link)? {
                    return Err(StorageError::conflict(
                        "email link token hash already exists",
                    ));
                }
                let key = link.key();
                let purpose = link.purpose();
                for other in links.owned_keys(owner)? {
                    if other != key
                        && links
                            .get(&other)?
                            .is_some_and(|other| other.purpose() == purpose)
                    {
                        links.remove(&other)?;
                    }
                }
                Ok(())
            })
            .await
    }

    async fn redeem_link(&self, hash: &TokenHash) -> StorageResult<Option<EmailLink>> {
        let key = db::token_hash_hex(hash);
        self.handle
            .write(move |wtxn| Writer::<EmailLink>::open(wtxn)?.take(&key))
            .await
    }

    async fn delete_links_for_user(&self, user_id: UserId) -> StorageResult<u64> {
        self.handle
            .write(move |wtxn| Writer::<EmailLink>::open(wtxn)?.remove_owned(user_id, None))
            .await
    }

    async fn purge_expired(&self, now: Timestamp) -> StorageResult<u64> {
        self.handle
            .write(move |wtxn| Writer::<EmailLink>::open(wtxn)?.purge(now))
            .await
    }
}
