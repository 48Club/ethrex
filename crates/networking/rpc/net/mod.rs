use serde_json::{Value, json};

use crate::{
    rpc::RpcApiContext,
    utils::{RpcErr, RpcRequest},
};

fn expect_no_params(req: &RpcRequest) -> Result<(), RpcErr> {
    let params = req.params.as_deref().unwrap_or_default();
    if !params.is_empty() {
        return Err(RpcErr::InvalidParams(format!(
            "too many arguments, want at most 0"
        )));
    }
    Ok(())
}

pub fn version(req: &RpcRequest, context: RpcApiContext) -> Result<Value, RpcErr> {
    expect_no_params(req)?;
    let chain_spec = context.storage.get_chain_config();

    let value = serde_json::to_value(format!("{}", chain_spec.chain_id))
        .map_err(|error| RpcErr::Internal(error.to_string()))?;
    Ok(value)
}

pub fn listening(req: &RpcRequest, context: RpcApiContext) -> Result<Value, RpcErr> {
    expect_no_params(req)?;
    Ok(json!(context.peer_handler.is_some()))
}

pub async fn peer_count(req: &RpcRequest, mut context: RpcApiContext) -> Result<Value, RpcErr> {
    expect_no_params(req)?;
    let Some(peer_handler) = &mut context.peer_handler else {
        return Ok(json!("0x0"));
    };
    let total_peers = peer_handler
        .count_total_peers()
        .await
        .map_err(|e| RpcErr::Internal(format!("Could not retrieve peer count: {e}")))?;

    Ok(json!(format!("{:#x}", total_peers)))
}
