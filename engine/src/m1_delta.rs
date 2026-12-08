//! Validate a canonical follower journal against the separately fetched block header.
use alloy_primitives::{Address, B256};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

// Go encodes an empty slice as null. A missing field is a protocol error.
pub(crate) fn nullable_vec<'de, D, T>(de: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(de)?.unwrap_or_default())
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CapturedBlock {
    height: u64,
    parent: B256,
    hash: B256,
    root: B256,
    #[serde(deserialize_with = "nullable_vec")]
    transactions: Vec<Transaction>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Transaction {
    tx_hash: B256,
    tx_index: usize,
    #[serde(deserialize_with = "nullable_vec")]
    slots: Vec<StorageWrite>,
    #[serde(deserialize_with = "nullable_vec")]
    balances: Vec<BalanceWrite>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct StorageWrite {
    pub(crate) account: Address,
    pub(crate) key: B256,
    pub(crate) value: B256,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct BalanceWrite {
    pub(crate) account: Address,
    pub(crate) value: B256,
}

impl CapturedBlock {
    pub fn into_writes(
        self,
        n: u64,
        header: &Value,
        receipts: &[Value],
    ) -> Option<Vec<Vec<crate::graph::Slot>>> {
        use crate::graph::{BAL, system};
        let hash = |key: &str| header.get(key)?.as_str()?.parse::<B256>().ok();
        if self.height != n
            || hash("hash")? != self.hash
            || hash("parentHash")? != self.parent
            || hash("stateRoot")? != self.root
            || !crate::receipt_batch(n, header, receipts)
        {
            return None;
        }
        let txs = header.get("transactions")?.as_array()?;
        if txs.len() != self.transactions.len() {
            return None;
        }
        self.transactions
            .into_iter()
            .zip(txs)
            .enumerate()
            .map(|(i, (tx, expected))| {
                if tx.tx_index != i || tx.tx_hash != expected.as_str()?.parse::<B256>().ok()? {
                    return None;
                }
                let mut words: Vec<_> = tx
                    .slots
                    .into_iter()
                    .filter(|s| !system(&s.account))
                    .map(|s| (s.account, s.key, s.value))
                    .collect();
                words.sort_unstable_by_key(|s| (s.0, s.1));
                words.extend(
                    tx.balances
                        .into_iter()
                        .filter(|b| !system(&b.account))
                        .map(|b| (b.account, BAL, b.value)),
                );
                Some(words)
            })
            .collect()
    }
}
