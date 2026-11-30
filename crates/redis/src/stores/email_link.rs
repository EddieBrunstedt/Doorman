use async_trait::async_trait;
use doorman_core::error::{StorageError, StorageResult};
use doorman_core::storage::{EmailLink, EmailLinkPurpose, EmailLinkStore, TokenHash, UserId};
use jiff::Timestamp;

use crate::client::RedisClient;
use crate::keys::{self, Family, Ownership};
use crate::table::{Expiring, Insert, Table};

impl Expiring for EmailLink {
    const FAMILY: Family = Family {
        row: "email_link",
        rows: "email_links",
        ownership: Ownership::Set,
    };

    fn id(&self) -> String {
        keys::token_hash_hex(&self.token_hash)
    }

    fn deadline(&self) -> Timestamp {
        self.expires_at
    }

    fn owner(&self) -> Option<UserId> {
        self.user_id()
    }
}

pub(crate) struct RedisEmailLinkStore {
    table: Table<EmailLink>,
}

impl RedisEmailLinkStore {
    pub(crate) fn new(client: RedisClient) -> Self {
        Self {
            table: Table::new(client),
        }
    }
}

#[async_trait]
impl EmailLinkStore for RedisEmailLinkStore {
    async fn put_link(&self, link: EmailLink) -> StorageResult<()> {
        match self.table.insert(&link).await? {
            Insert::Done => Ok(()),
            Insert::Conflict => Err(StorageError::conflict(
                "email link token hash already exists",
            )),
        }
    }

    async fn redeem_link(&self, hash: &TokenHash) -> StorageResult<Option<EmailLink>> {
        self.table.take(&keys::token_hash_hex(hash)).await
    }

    async fn delete_links_for_user(
        &self,
        user_id: UserId,
        purpose: Option<EmailLinkPurpose>,
    ) -> StorageResult<u64> {
        match purpose {
            Some(purpose) => {
                self.table
                    .delete_owned_where(user_id, |link| link.purpose() == purpose)
                    .await
            }
            None => self.table.delete_owned(user_id, None).await,
        }
    }

    async fn purge_expired(&self, now: Timestamp) -> StorageResult<u64> {
        self.table.purge(now).await
    }
}
