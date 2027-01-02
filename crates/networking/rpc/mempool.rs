use std::collections::HashMap;

use ethrex_common::{Address, types::TxKind};
use ethrex_crypto::NativeCrypto;
use serde::{Deserialize, Serialize};
use serde_json::{Value, value::RawValue};

use crate::{rpc::RpcApiContext, types::transaction::RpcTransaction, utils::RpcErr};

fn format_eip55_address(addr: Address) -> String {
    let lower = hex::encode(addr.as_bytes());
    let hash = ethrex_crypto::keccak::keccak_hash(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, ch) in lower.chars().enumerate() {
        let nibble = if i % 2 == 0 {
            hash[i / 2] >> 4
        } else {
            hash[i / 2] & 0x0f
        };
        if ch.is_ascii_alphabetic() && nibble >= 8 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Maps account sender (EIP-55 checksummed hex) to its transactions indexed by nonce
type MempoolContentEntry = HashMap<String, HashMap<u64, RpcTransaction>>;

/// Full content of the mempool
/// Transactions are grouped by sender and indexed by nonce
#[derive(Serialize, Deserialize)]
pub struct MempoolContent {
    pub pending: MempoolContentEntry,
    pub queued: MempoolContentEntry,
}

#[derive(Serialize, Deserialize)]
struct MempoolStatus {
    pending: String,
    queued: String,
}

type MempoolContentByNonce = HashMap<u64, RpcTransaction>;

#[derive(Serialize, Deserialize)]
pub struct MempoolContentFrom {
    pub pending: MempoolContentByNonce,
    pub queued: MempoolContentByNonce,
}

type MempoolInspectEntry = HashMap<String, HashMap<u64, String>>;

#[derive(Serialize, Deserialize)]
pub struct MempoolInspect {
    pub pending: MempoolInspectEntry,
    pub queued: MempoolInspectEntry,
}

/// Handling of rpc endpoint `mempool_content`
pub fn content(context: RpcApiContext) -> Result<Value, RpcErr> {
    let transactions = context.blockchain.mempool.content()?;
    // Group transactions by sender and nonce and map them to rpc transactions
    let mut mempool_content = MempoolContentEntry::new();
    for tx in transactions {
        let sender_entry = mempool_content
            .entry(format_eip55_address(tx.sender(&NativeCrypto)?))
            .or_default();
        sender_entry.insert(tx.nonce(), RpcTransaction::build(tx, None, None, None)?);
    }
    let response = MempoolContent {
        pending: mempool_content,
        // We have no concept of "queued" transactions yet so we will leave this empty
        queued: MempoolContentEntry::new(),
    };
    serde_json::to_value(response).map_err(|error| RpcErr::Internal(error.to_string()))
}

pub fn status(context: RpcApiContext) -> Result<Value, RpcErr> {
    let pending = context.blockchain.mempool.status()?;
    // We have no concept of "queued" transactions yet so we will leave this as 0
    let queued = 0;

    let response = MempoolStatus {
        pending: format!("{pending:#x}"),
        queued: format!("{queued:#x}"),
    };

    serde_json::to_value(response).map_err(|error| RpcErr::Internal(error.to_string()))
}

/// Handling of rpc endpoint `txpool_contentFrom`
pub fn content_from(
    params: &Option<Vec<Box<RawValue>>>,
    context: RpcApiContext,
) -> Result<Value, RpcErr> {
    let params = params
        .as_ref()
        .ok_or(RpcErr::BadParams("No params provided".to_owned()))?;
    if params.len() != 1 {
        return Err(RpcErr::BadParams(format!(
            "Expected one param and {} were provided",
            params.len()
        )));
    }
    let address: Address = serde_json::from_str(params[0].get())?;
    let transactions = context.blockchain.mempool.content()?;
    let mut by_nonce: MempoolContentByNonce = HashMap::new();
    for tx in transactions {
        if tx.sender(&NativeCrypto)? == address {
            by_nonce.insert(tx.nonce(), RpcTransaction::build(tx, None, None, None)?);
        }
    }
    let response = MempoolContentFrom {
        pending: by_nonce,
        // We have no concept of "queued" transactions yet so we will leave this empty
        queued: HashMap::new(),
    };
    serde_json::to_value(response).map_err(|error| RpcErr::Internal(error.to_string()))
}

/// Handling of rpc endpoint `txpool_inspect`
pub fn inspect(context: RpcApiContext) -> Result<Value, RpcErr> {
    let transactions = context.blockchain.mempool.content()?;
    let mut pending: MempoolInspectEntry = HashMap::new();
    for tx in transactions {
        let sender = tx.sender(&NativeCrypto)?;
        let gas_price = tx.gas_price();
        let summary = match tx.to() {
            TxKind::Call(to) => format!(
                "{to:#x}: {} wei + {} gas × {} wei",
                tx.value(),
                tx.gas_limit(),
                gas_price
            ),
            TxKind::Create => format!(
                "contract creation: {} wei + {} gas × {} wei",
                tx.value(),
                tx.gas_limit(),
                gas_price
            ),
        };
        pending
            .entry(format_eip55_address(sender))
            .or_default()
            .insert(tx.nonce(), summary);
    }
    let response = MempoolInspect {
        pending,
        // We have no concept of "queued" transactions yet so we will leave this empty
        queued: HashMap::new(),
    };
    serde_json::to_value(response).map_err(|error| RpcErr::Internal(error.to_string()))
}
