use async_trait::async_trait;
use doorman_core::error::{StorageError, StorageResult};
use doorman_core::storage::{EmailLink, EmailLinkPurpose, EmailLinkStore, TokenHash, UserId};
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

    async fn redeem_link(&self, hash: &TokenHash) -> StorageResult<Option<EmailLink>> {
        let key = db::token_hash_hex(hash);
        self.handle
            .write(move |wtxn| Writer::<EmailLink>::open(wtxn)?.take(&key))
            .await
    }

    async fn delete_links_for_user(
        &self,
        user_id: UserId,
        purpose: Option<EmailLinkPurpose>,
    ) -> StorageResult<u64> {
        self.handle
            .write(move |wtxn| {
                let mut links = Writer::<EmailLink>::open(wtxn)?;
                match purpose {
                    None => links.remove_owned(user_id, None),
                    Some(purpose) => {
                        let mut removed = 0;
                        for key in links.owned_keys(user_id)? {
                            if links
                                .get(&key)?
                                .is_some_and(|link| link.purpose() == purpose)
                                && links.remove(&key)?
                            {
                                removed += 1;
                            }
                        }
                        Ok(removed)
                    }
                }
            })
            .await
    }

    async fn purge_expired(&self, now: Timestamp) -> StorageResult<u64> {
        self.handle
            .write(move |wtxn| Writer::<EmailLink>::open(wtxn)?.purge(now))
            .await
    }
}
