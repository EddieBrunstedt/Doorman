use async_trait::async_trait;
use doorman_core::error::StorageResult;
use doorman_core::storage::{DpopProofStore, UsedDpopProof};
use jiff::Timestamp;

use crate::client::RedisClient;
use crate::keys::{Family, Ownership};
use crate::table::{Expiring, Insert, Table};

impl Expiring for UsedDpopProof {
    const FAMILY: Family = Family {
        row: "dpop_proof",
        rows: "dpop_proofs",
        ownership: Ownership::None,
    };

    fn id(&self) -> String {
        doorman_core::encoding::hex(&self.id.0)
    }

    fn deadline(&self) -> Timestamp {
        self.expires_at
    }
}

pub(crate) struct RedisDpopProofStore {
    table: Table<UsedDpopProof>,
}

impl RedisDpopProofStore {
    pub(crate) fn new(client: RedisClient) -> Self {
        Self {
            table: Table::new(client),
        }
    }
}

#[async_trait]
impl DpopProofStore for RedisDpopProofStore {
    async fn use_proof(&self, proof: UsedDpopProof) -> StorageResult<bool> {
        Ok(matches!(self.table.insert(&proof).await?, Insert::Done))
    }

    async fn purge_expired(&self, now: Timestamp) -> StorageResult<u64> {
        self.table.purge(now).await
    }
}
