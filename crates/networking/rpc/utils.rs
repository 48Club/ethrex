//! Utility types and error handling for JSON-RPC.
//!
//! This module provides common types used across all RPC handlers:
//! - [`RpcErr`]: Error type for RPC failures with proper JSON-RPC error codes
//! - [`RpcRequest`]: Parsed JSON-RPC request
//! - [`RpcNamespace`]: RPC method namespace (eth, engine, debug, etc.)
//! - Response types for success and error cases

use ethrex_common::U256;
use ethrex_storage::error::StoreError;
use ethrex_vm::EvmError;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, IgnoredAny, SeqAccess, Visitor},
};
use serde_json::{Value, value::RawValue};
use std::{borrow::Cow, fmt, marker::PhantomData};

use crate::{authentication::AuthenticationError, clients::EthClientError};
use ethrex_blockchain::error::MempoolError;

/// Error type for JSON-RPC method failures.
///
/// Each variant maps to a specific JSON-RPC error code when serialized:
/// - `-32601`: Method not found
/// - `-32602`: Invalid params
/// - `-32603`: Internal error
/// - `-32000`: Generic server error
/// - `-32005`: Limit exceeded
/// - `-38001` to `-38006`: Engine API specific errors
/// - `3`: Execution reverted/halted
#[derive(Clone, Debug, thiserror::Error)]
pub enum RpcErr {
    #[error("Method not found: {0}")]
    MethodNotFound(String),
    /// Also `-32601`, but for a method this build *does* implement and this
    /// endpoint does not serve: its namespace is off the `--http.api` allowlist,
    /// or it belongs to the other RPC port. The reason travels in the message so
    /// callers stop reading a bare "Method not found" as "ethrex has not
    /// implemented this method".
    #[error("Method not found: {method} ({reason})")]
    MethodNotServedHere { method: String, reason: String },
    #[error("Wrong parameter: {0}")]
    WrongParam(String),
    /// `-32602: Invalid params`: the parameters are missing, malformed, or fail
    /// to decode. Use [`RpcErr::ServerError`] when the parameters are fine but
    /// the request cannot be served.
    #[error("Invalid params: {0}")]
    BadParams(String),
    /// Also `-32602`, but the message is used verbatim, with no
    /// "Invalid params: " prefix, so error strings can match other clients
    /// exactly.
    #[error("{0}")]
    InvalidParams(String),
    #[error("Missing parameter: {0}")]
    MissingParam(String),
    /// `-32000: Server error`: a well-formed request the node cannot serve,
    /// e.g. a transaction the mempool rejects or a block this node does not
    /// have. The message is used verbatim.
    #[error("{0}")]
    ServerError(String),
    #[error("Too large request")]
    TooLargeRequest,
    #[error("Bad hex format: {0}")]
    BadHexFormat(u64),
    #[error("Unsupported fork: {0}")]
    UnsupportedFork(String),
    #[error("Internal Error: {0}")]
    Internal(String),
    #[error("Vm execution error: {0}")]
    Vm(String),
    #[error("execution reverted: data={data}")]
    Revert { data: String },
    #[error("execution halted: reason={reason}, gas_used={gas_used}")]
    Halt { reason: String, gas_used: u64 },
    #[error("Authentication error: {0:?}")]
    AuthenticationError(AuthenticationError),
    /// JSON-RPC 2.0 §5.1: the JSON sent is not a valid Request object. Used
    /// for malformed bodies on the auth port (e.g. empty batches) where we
    /// also drop the request id (per spec, id MUST be null when it cannot
    /// be detected).
    #[error("Invalid Request: {0}")]
    InvalidRequest(String),
    #[error("Invalid forkchoice state: {0}")]
    InvalidForkChoiceState(String),
    #[error("Invalid payload attributes: {0}")]
    InvalidPayloadAttributes(String),
    #[error("Too deep reorg: {0}")]
    TooDeepReorg(String),
    #[error("Unknown payload: {0}")]
    UnknownPayload(String),
    // EIP-8025 proof errors (-39001 .. -39004)
    #[error("Invalid proof format: {0}")]
    InvalidProofFormat(String),
    #[error("Invalid header format: {0}")]
    InvalidHeaderFormat(String),
    #[error("Invalid payload: {0}")]
    InvalidPayload(String),
    #[error("Proof generation unavailable: {0}")]
    ProofGenerationUnavailable(String),
    /// An error whose code and message the method defines (`eth_simulateV1`, `eth_callBundle`).
    #[error("{message}")]
    MethodError {
        code: i32,
        message: String,
        data: Option<String>,
    },
    /// `-32001: Resource not found`, e.g. a block-access-list getter asked
    /// about a block that predates the Amsterdam fork (execution-apis#851).
    #[error("Resource not found: {0}")]
    ResourceNotFound(String),
    /// `4444: Pruned history unavailable`: the block is known but the data to
    /// answer was pruned. The code was introduced across the eth/debug getters
    /// by execution-apis#636 (EIP-4444 history expiry left the RPC behaviour
    /// out of scope), and execution-apis#851 requires it for the
    /// block-access-list getters.
    #[error("Pruned history unavailable: {0}")]
    PrunedHistoryUnavailable(String),
    /// `-32005: Limit exceeded` (EIP-1474): the request is valid but costs more than the
    /// node allows, or the node is out of room for it right now. The message, used
    /// verbatim, says which limit and how to stay under it.
    #[error("{0}")]
    LimitExceeded(String),
}

impl From<RpcErr> for RpcErrorMetadata {
    fn from(value: RpcErr) -> Self {
        match value {
            RpcErr::MethodNotFound(bad_method) => RpcErrorMetadata {
                code: -32601,
                data: None,
                message: format!("Method not found: {bad_method}"),
            },
            RpcErr::MethodNotServedHere { method, reason } => RpcErrorMetadata {
                code: -32601,
                data: None,
                message: format!("Method not found: {method} ({reason})"),
            },
            RpcErr::WrongParam(field) => RpcErrorMetadata {
                code: -32602,
                data: None,
                message: format!("Field '{field}' is incorrect or has an unknown format"),
            },
            RpcErr::BadParams(context) => RpcErrorMetadata {
                code: -32602,
                data: None,
                message: format!("Invalid params: {context}"),
            },
            RpcErr::InvalidParams(context) => RpcErrorMetadata {
                code: -32602,
                data: None,
                message: context,
            },
            RpcErr::InvalidRequest(context) => RpcErrorMetadata {
                code: -32600,
                data: None,
                message: format!("Invalid Request: {context}"),
            },
            RpcErr::MissingParam(parameter_name) => RpcErrorMetadata {
                code: -32602,
                data: None,
                message: format!("Expected parameter: {parameter_name} is missing"),
            },
            RpcErr::ServerError(context) => RpcErrorMetadata {
                code: -32000,
                data: None,
                message: context,
            },
            RpcErr::TooLargeRequest => RpcErrorMetadata {
                code: -38004,
                data: None,
                message: "Too large request".to_string(),
            },
            RpcErr::UnsupportedFork(context) => RpcErrorMetadata {
                code: -38005,
                data: None,
                message: format!("Unsupported fork: {context}"),
            },
            RpcErr::BadHexFormat(arg_number) => RpcErrorMetadata {
                code: -32602,
                data: None,
                message: format!("invalid argument {arg_number} : hex string without 0x prefix"),
            },
            RpcErr::Internal(context) => RpcErrorMetadata {
                code: -32603,
                data: None,
                message: format!("Internal Error: {context}"),
            },
            RpcErr::Vm(context) => RpcErrorMetadata {
                code: -32000,
                data: None,
                message: format!("Vm execution error: {context}"),
            },
            RpcErr::Revert { data } => {
                let reason = get_message_from_revert_data(&data).unwrap_or_default();
                let message = if reason.is_empty() {
                    "execution reverted".to_owned()
                } else {
                    format!("execution reverted: {reason}")
                };
                RpcErrorMetadata {
                    code: 3,
                    data: Some(data),
                    message,
                }
            }
            RpcErr::Halt { reason, gas_used } => RpcErrorMetadata {
                code: -32000,
                data: None,
                message: format!("execution halted: reason={reason}, gas_used={gas_used}"),
            },
            RpcErr::AuthenticationError(auth_error) => match auth_error {
                AuthenticationError::InvalidIssuedAtClaim => RpcErrorMetadata {
                    code: -32000,
                    data: None,
                    message: "Auth failed: Invalid iat claim".to_string(),
                },
                AuthenticationError::TokenDecodingError => RpcErrorMetadata {
                    code: -32000,
                    data: None,
                    message: "Auth failed: Invalid or missing token".to_string(),
                },
                AuthenticationError::MissingAuthentication => RpcErrorMetadata {
                    code: -32000,
                    data: None,
                    message: "Auth failed: Missing authentication header".to_string(),
                },
            },
            RpcErr::MethodError {
                code,
                message,
                data,
            } => RpcErrorMetadata {
                code,
                data,
                message,
            },
            RpcErr::InvalidForkChoiceState(data) => RpcErrorMetadata {
                code: -38002,
                data: Some(data),
                message: "Invalid forkchoice state".to_string(),
            },
            RpcErr::InvalidPayloadAttributes(data) => RpcErrorMetadata {
                code: -38003,
                data: Some(data),
                message: "Invalid payload attributes".to_string(),
            },
            RpcErr::TooDeepReorg(data) => RpcErrorMetadata {
                code: -38006,
                data: Some(data),
                message: "Too deep reorg".to_string(),
            },
            RpcErr::UnknownPayload(context) => RpcErrorMetadata {
                code: -38001,
                data: None,
                message: format!("Unknown payload: {context}"),
            },
            // EIP-8025 proof error codes
            RpcErr::InvalidProofFormat(context) => RpcErrorMetadata {
                code: -39001,
                data: None,
                message: format!("Invalid proof format: {context}"),
            },
            RpcErr::InvalidHeaderFormat(context) => RpcErrorMetadata {
                code: -39002,
                data: None,
                message: format!("Invalid header format: {context}"),
            },
            RpcErr::InvalidPayload(context) => RpcErrorMetadata {
                code: -39003,
                data: None,
                message: format!("Invalid payload: {context}"),
            },
            RpcErr::ProofGenerationUnavailable(context) => RpcErrorMetadata {
                code: -39004,
                data: None,
                message: format!("Proof generation unavailable: {context}"),
            },
            RpcErr::ResourceNotFound(context) => RpcErrorMetadata {
                code: -32001,
                data: Some(context),
                message: "Resource not found".to_string(),
            },
            RpcErr::PrunedHistoryUnavailable(context) => RpcErrorMetadata {
                code: 4444,
                data: None,
                message: format!("Pruned history unavailable: {context}"),
            },
            RpcErr::LimitExceeded(context) => RpcErrorMetadata {
                code: -32005,
                data: None,
                message: context,
            },
        }
    }
}

impl From<serde_json::Error> for RpcErr {
    fn from(error: serde_json::Error) -> Self {
        Self::BadParams(error.to_string())
    }
}

// TODO: Actually return different errors for each case
// here we are returning a ServerError for every rejection
impl From<MempoolError> for RpcErr {
    fn from(err: MempoolError) -> Self {
        match err {
            MempoolError::StoreError(err) => Self::Internal(err.to_string()),
            other_err => Self::ServerError(other_err.to_string()),
        }
    }
}

impl From<ethrex_crypto::CryptoError> for RpcErr {
    fn from(err: ethrex_crypto::CryptoError) -> Self {
        Self::Internal(format!("Cryptography error: {err}"))
    }
}

/// JSON-RPC method namespace.
///
/// Methods are namespaced by prefix (e.g., `eth_getBalance` is in the `Eth` namespace).
/// Different namespaces may have different authentication requirements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcNamespace {
    /// Engine API methods for consensus client communication (requires JWT auth).
    Engine,
    /// Standard Ethereum methods for querying state and sending transactions.
    Eth,
    /// Node administration methods.
    Admin,
    /// Debugging and tracing methods.
    Debug,
    /// Web3 utility methods.
    Web3,
    /// Network information methods.
    Net,
    /// Transaction pool inspection methods (exposed as `txpool_*`).
    Mempool,
    /// Testing-only methods for fixture generation (exposed as `testing_*`).
    /// Disabled by default; must never be exposed on public-facing RPC APIs.
    Testing,
    /// Parlia consensus inspection methods (`parlia_*`).
    Parlia,
    /// Local block-production control methods (`miner_*`).
    Miner,
    /// Swap quotes from the node's own pool engine. Disabled by default.
    #[cfg(feature = "quote")]
    Quote,
}

impl RpcNamespace {
    /// Renders the namespace back to its CLI/method-prefix form, the inverse of
    /// [`RpcNamespace::from_prefix`]. Error messages use this so operators see
    /// the exact string they would pass to `--http.api` (`txpool`, not
    /// `Mempool`).
    pub fn as_prefix(self) -> &'static str {
        match self {
            RpcNamespace::Engine => "engine",
            RpcNamespace::Eth => "eth",
            RpcNamespace::Admin => "admin",
            RpcNamespace::Debug => "debug",
            RpcNamespace::Web3 => "web3",
            RpcNamespace::Net => "net",
            RpcNamespace::Mempool => "txpool",
            RpcNamespace::Testing => "testing",
            RpcNamespace::Parlia => "parlia",
            RpcNamespace::Miner => "miner",
            #[cfg(feature = "quote")]
            RpcNamespace::Quote => "quote",
        }
    }

    /// Parses a namespace name from its CLI/method-prefix form.
    pub fn from_prefix(s: &str) -> Option<Self> {
        match s {
            "engine" => Some(RpcNamespace::Engine),
            "eth" => Some(RpcNamespace::Eth),
            "admin" => Some(RpcNamespace::Admin),
            "debug" => Some(RpcNamespace::Debug),
            "web3" => Some(RpcNamespace::Web3),
            "net" => Some(RpcNamespace::Net),
            "txpool" => Some(RpcNamespace::Mempool),
            "testing" => Some(RpcNamespace::Testing),
            "parlia" => Some(RpcNamespace::Parlia),
            "miner" => Some(RpcNamespace::Miner),
            #[cfg(feature = "quote")]
            "quote" => Some(RpcNamespace::Quote),
            _ => None,
        }
    }
}

/// JSON-RPC request identifier.
///
/// Per the JSON-RPC 2.0 spec, request IDs can be either numbers or strings.
/// The same ID must be returned in the response.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum RpcRequestId {
    /// Numeric request ID.
    Number(u64),
    /// Negative integer request ID.
    Signed(i64),
    /// Floating-point numeric request ID.
    Float(serde_json::Number),
    /// String request ID.
    String(String),
    /// Null request ID (JSON-RPC 2.0 §5).
    Null,
}

impl RpcRequestId {
    pub(crate) const fn null() -> Self {
        Self::Null
    }
}

// Hand-written instead of derived: a derived untagged enum buffers the whole value into an
// intermediate tree before trying each variant, so an id sent as a huge array would be
// allocated in full before being rejected. This visitor rejects anything else on sight.
impl<'de> Deserialize<'de> for RpcRequestId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct IdVisitor;

        impl Visitor<'_> for IdVisitor {
            type Value = RpcRequestId;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a number, a string, or null")
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RpcRequestId::Null)
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RpcRequestId::Null)
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(RpcRequestId::Number(value))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(RpcRequestId::Signed(value))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(value)
                    .map(RpcRequestId::Float)
                    .ok_or_else(|| E::custom("non-finite floating-point request id"))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(RpcRequestId::String(value.to_owned()))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(RpcRequestId::String(value))
            }
        }

        deserializer.deserialize_any(IdVisitor)
    }
}

/// Number of positional params a request can carry before the rest are skipped unread.
/// No method takes more than a handful, so any request reaching this bound is rejected
/// by its handler's arity check; the bound only stops a params array of millions of tiny
/// elements from costing one heap allocation each first.
pub const MAX_PARAMS: usize = 16;

/// Deserializes a JSON array into a `Vec` holding at most `max + 1` elements. Elements
/// past that are skipped without being allocated, so an oversized array costs no more
/// memory than `max + 1` elements, and the one extra element left in the `Vec` lets the
/// caller see the array was too long and reject it with its usual error.
pub(crate) struct CappedSeqVisitor<T> {
    pub(crate) max: usize,
    pub(crate) marker: PhantomData<T>,
}

impl<'de, T: Deserialize<'de>> Visitor<'de> for CappedSeqVisitor<T> {
    type Value = Vec<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("an array")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(self.max + 1));
        while items.len() <= self.max {
            match seq.next_element()? {
                Some(item) => items.push(item),
                None => return Ok(items),
            }
        }
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(items)
    }
}

/// `params` is optional and may be `null`; when present it must be an array, read as raw
/// JSON text per element and capped at [`MAX_PARAMS`] + 1 elements.
fn deserialize_params<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<Box<RawValue>>>, D::Error> {
    struct ParamsVisitor;

    impl<'de> Visitor<'de> for ParamsVisitor {
        type Value = Option<Vec<Box<RawValue>>>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("null or an array of params")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            deserializer
                .deserialize_seq(CappedSeqVisitor {
                    max: MAX_PARAMS,
                    marker: PhantomData,
                })
                .map(Some)
        }
    }

    deserializer.deserialize_option(ParamsVisitor)
}

/// Borrowing counterpart of [`deserialize_params`] for Auth-RPC requests whose body is
/// still in scope, avoiding copying large parameter payloads (such as `engine_newPayload`)
/// into intermediate `Box<RawValue>` buffers.
pub(crate) fn deserialize_borrowed_params<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<&'de RawValue>>, D::Error> {
    struct BorrowedParamsVisitor;

    impl<'de> Visitor<'de> for BorrowedParamsVisitor {
        type Value = Option<Vec<&'de RawValue>>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("null or an array of params")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            deserializer
                .deserialize_seq(CappedSeqVisitor {
                    max: MAX_PARAMS,
                    marker: PhantomData,
                })
                .map(Some)
        }
    }

    deserializer.deserialize_option(BorrowedParamsVisitor)
}

/// Borrowing counterpart of [`RpcRequest`] that keeps `params` pointing directly into the
/// incoming HTTP body buffer until a handler either consumes them zero-copy or converts
/// the request to an owned [`RpcRequest`].
#[derive(Deserialize, Debug)]
pub(crate) struct BorrowedRpcRequest<'a> {
    pub id: RpcRequestId,
    #[serde(borrow)]
    pub jsonrpc: Cow<'a, str>,
    #[serde(borrow)]
    pub method: Cow<'a, str>,
    #[serde(default, borrow, deserialize_with = "deserialize_borrowed_params")]
    pub params: Option<Vec<&'a RawValue>>,
}

impl BorrowedRpcRequest<'_> {
    pub(crate) fn into_owned(self) -> RpcRequest {
        RpcRequest {
            id: self.id,
            jsonrpc: self.jsonrpc.into_owned(),
            method: self.method.into_owned(),
            params: self
                .params
                .map(|params| params.into_iter().map(ToOwned::to_owned).collect()),
        }
    }
}

/// A parsed JSON-RPC 2.0 request.
///
/// # Example
///
/// ```json
/// {
///     "jsonrpc": "2.0",
///     "id": 1,
///     "method": "eth_getBalance",
///     "params": ["0x...", "latest"]
/// }
/// ```
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RpcRequest {
    /// Request identifier, echoed back in the response (`Null` for omitted notification ids).
    #[serde(default = "RpcRequestId::null")]
    pub id: RpcRequestId,
    /// JSON-RPC version, must be "2.0".
    pub jsonrpc: String,
    /// Method name (e.g., "eth_getBalance").
    pub method: String,
    /// Optional array of method parameters, kept as raw JSON text. Each handler
    /// deserializes the params it expects straight into their types, so no request is
    /// turned into a generic `Value` tree before its method has validated it.
    #[serde(default, deserialize_with = "deserialize_params")]
    pub params: Option<Vec<Box<RawValue>>>,
}

impl RpcRequest {
    pub fn namespace(&self) -> Result<RpcNamespace, RpcErr> {
        // `split` yields at least one piece, the whole name when it has no `_`. The name
        // is only copied for the error.
        let prefix = self.method.split('_').next().unwrap_or_default();
        RpcNamespace::from_prefix(prefix).ok_or_else(|| RpcErr::MethodNotFound(self.method.clone()))
    }

    pub fn new(method: &str, params: Option<Vec<Value>>) -> Self {
        RpcRequest {
            id: RpcRequestId::Number(1),
            jsonrpc: "2.0".to_string(),
            method: method.to_string(),
            params: params.map(|params| params.iter().map(value_to_raw).collect()),
        }
    }
}

/// Converts a `Value` into raw JSON text for [`RpcRequest::params`].
pub fn value_to_raw(value: &Value) -> Box<RawValue> {
    // Serializing a `Value` cannot fail: its map keys are always strings and its numbers
    // always finite. `Value`'s own `Display` relies on the same invariant.
    serde_json::value::to_raw_value(value).expect("a serde_json::Value always serializes")
}

pub fn resolve_namespace(maybe_namespace: &str, method: String) -> Result<RpcNamespace, RpcErr> {
    RpcNamespace::from_prefix(maybe_namespace).ok_or(RpcErr::MethodNotFound(method))
}

impl Default for RpcRequest {
    fn default() -> Self {
        RpcRequest {
            id: RpcRequestId::Number(1),
            jsonrpc: "2.0".to_string(),
            method: "".to_string(),
            params: None,
        }
    }
}

/// Error metadata for JSON-RPC error responses.
///
/// Contains the error code, message, and optional additional data.
/// Error codes follow the JSON-RPC 2.0 and Ethereum conventions.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RpcErrorMetadata {
    /// Numeric error code (negative for standard errors).
    pub code: i32,
    /// Optional additional error data (e.g., revert reason).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    /// Human-readable error message.
    pub message: String,
}

/// A successful JSON-RPC 2.0 response.
#[derive(Serialize, Deserialize, Debug)]
pub struct RpcSuccessResponse {
    /// Request identifier from the original request.
    pub id: RpcRequestId,
    /// JSON-RPC version, always "2.0".
    pub jsonrpc: String,
    /// The result value returned by the method.
    pub result: Value,
}

/// An error JSON-RPC 2.0 response.
#[derive(Serialize, Deserialize, Debug)]
pub struct RpcErrorResponse {
    /// Request identifier from the original request.
    pub id: RpcRequestId,
    /// JSON-RPC version, always "2.0".
    pub jsonrpc: String,
    /// Error details including code and message.
    pub error: RpcErrorMetadata,
}

/// A JSON-RPC 2.0 response, either success or error.
#[derive(Deserialize, Debug)]
#[serde(untagged)]
pub enum RpcResponse {
    Success(RpcSuccessResponse),
    Error(RpcErrorResponse),
}

/// Failure to read from DB will always constitute an internal error
impl From<StoreError> for RpcErr {
    fn from(value: StoreError) -> Self {
        RpcErr::Internal(value.to_string())
    }
}

impl From<EvmError> for RpcErr {
    fn from(value: EvmError) -> Self {
        RpcErr::Vm(value.to_string())
    }
}

pub fn get_message_from_revert_data(data: &str) -> Result<String, EthClientError> {
    let hex_str = data
        .strip_prefix("0x")
        .or_else(|| data.strip_prefix("0X"))
        .ok_or_else(|| {
            EthClientError::Custom(
                "Failed to strip_prefix when getting message from revert data".to_owned(),
            )
        })?;
    if hex_str.is_empty() {
        return Ok(String::new());
    }
    let bytes = hex::decode(hex_str).map_err(|_| {
        EthClientError::Custom(
            "Failed to hex::decode when getting message from revert data".to_owned(),
        )
    })?;
    if bytes.len() < 4 {
        return Ok(String::new());
    }
    match &bytes[..4] {
        // Error(string): selector 0x08c379a0
        [0x08, 0xc3, 0x79, 0xa0] => {
            let Some(offset_bytes) = bytes.get(4..36) else {
                return Ok(String::new());
            };
            if U256::from_big_endian(offset_bytes) != U256::from(32u64) {
                return Ok(String::new());
            }
            let Some(len_bytes) = bytes.get(36..68) else {
                return Ok(String::new());
            };
            let Ok(string_len) = usize::try_from(U256::from_big_endian(len_bytes)) else {
                return Ok(String::new());
            };
            let Some(end) = 68usize.checked_add(string_len) else {
                return Ok(String::new());
            };
            let Some(string_data) = bytes.get(68..end) else {
                return Ok(String::new());
            };
            Ok(String::from_utf8(string_data.to_vec()).unwrap_or_default())
        }
        // Panic(uint256): selector 0x4e487b71 (matches go-bsc accounts/abi/abi.go)
        [0x4e, 0x48, 0x7b, 0x71] => {
            let Some(code_bytes) = bytes.get(4..36) else {
                return Ok(String::new());
            };
            let code = U256::from_big_endian(code_bytes);
            let reason = match u64::try_from(code) {
                Ok(0x00) => "generic compiler panic",
                Ok(0x01) => "assertion failed",
                Ok(0x11) => "arithmetic underflow or overflow",
                Ok(0x12) => "division or modulo by zero",
                Ok(0x21) => "enum conversion out of bounds",
                Ok(0x22) => "incorrectly encoded storage byte array",
                Ok(0x31) => "out-of-bounds array pop",
                Ok(0x32) => "out-of-bounds access of an array",
                Ok(0x41) => "out of memory",
                Ok(0x51) => "zero-initialized variable of internal function type",
                _ => return Ok(format!("panic code {code:#x}")),
            };
            Ok(reason.to_owned())
        }
        _ => Ok(String::new()),
    }
}

pub fn parse_json_hex(hex: &RawValue) -> Result<u64, String> {
    if let Ok(maybe_hex) = serde_json::from_str::<String>(hex.get()) {
        let digits = maybe_hex
            .strip_prefix("0x")
            .or_else(|| maybe_hex.strip_prefix("0X"))
            .ok_or_else(|| format!("Could not parse given hex {maybe_hex}"))?;
        if digits.is_empty() || digits.starts_with('+') {
            return Err(format!("Could not parse given hex {maybe_hex}"));
        }
        u64::from_str_radix(digits, 16)
            .map_err(|_| format!("Could not parse given hex {maybe_hex}"))
    } else {
        Err(format!("Could not parse given hex {hex}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `as_prefix` feeds `--http.api` advice in error messages, so it must stay
    /// the exact inverse of the parser operators' input goes through. Drift would
    /// tell someone to enable a namespace under a name the CLI rejects.
    #[test]
    fn namespace_prefix_round_trips() {
        for namespace in [
            RpcNamespace::Engine,
            RpcNamespace::Eth,
            RpcNamespace::Admin,
            RpcNamespace::Debug,
            RpcNamespace::Web3,
            RpcNamespace::Net,
            RpcNamespace::Mempool,
            RpcNamespace::Testing,
            RpcNamespace::Parlia,
            RpcNamespace::Miner,
            #[cfg(feature = "quote")]
            RpcNamespace::Quote,
        ] {
            let prefix = namespace.as_prefix();
            assert_eq!(
                RpcNamespace::from_prefix(prefix),
                Some(namespace),
                "{namespace:?} renders as {prefix:?}, which does not parse back"
            );
        }
    }

    /// The `txpool_*` methods live under the `Mempool` variant, so the CLI name
    /// and the variant name genuinely differ. Error messages must use the former.
    #[test]
    fn mempool_renders_as_its_cli_name() {
        assert_eq!(RpcNamespace::Mempool.as_prefix(), "txpool");
    }

    fn request_with(fields: &str) -> Result<RpcRequest, serde_json::Error> {
        serde_json::from_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"eth_call",{fields}}}"#
        ))
    }

    /// Params stay raw JSON text, exactly as sent, for each handler to deserialize.
    #[test]
    fn request_params_are_kept_as_raw_text() {
        let request = request_with(r#""id":1,"params":[{"to":"0x01","data":[1, 2]}, "latest"]"#)
            .expect("valid request");
        let params = request.params.expect("params present");
        assert_eq!(params.len(), 2);
        assert_eq!(params[0].get(), r#"{"to":"0x01","data":[1, 2]}"#);
        assert_eq!(params[1].get(), r#""latest""#);
    }

    #[test]
    fn request_params_may_be_absent_or_null() {
        assert!(request_with(r#""id":1"#).unwrap().params.is_none());
        assert!(
            request_with(r#""id":1,"params":null"#)
                .unwrap()
                .params
                .is_none()
        );
        assert!(request_with(r#""id":1,"params":{"a":1}"#).is_err());
    }

    /// An oversized params array is materialized only up to `MAX_PARAMS + 1` elements,
    /// enough for every handler's arity check to reject it.
    #[test]
    fn request_params_are_capped_while_parsing() {
        let params = vec!["0"; 100_000].join(",");
        let request = request_with(&format!(r#""id":1,"params":[{params}]"#))
            .expect("an oversized params array still parses");
        assert_eq!(
            request.params.expect("params present").len(),
            MAX_PARAMS + 1
        );
    }

    /// The id is checked as it is read, not buffered first: only a non-negative integer
    /// or a string is accepted.
    #[test]
    fn request_id_accepts_only_integers_and_strings() {
        assert!(matches!(
            request_with(r#""id":7"#).unwrap().id,
            RpcRequestId::Number(7)
        ));
        assert!(matches!(
            request_with(r#""id":"abc""#).unwrap().id,
            RpcRequestId::String(id) if id == "abc"
        ));
        assert!(matches!(
            request_with(r#""id":-1"#).unwrap().id,
            RpcRequestId::Signed(-1)
        ));
        assert!(matches!(
            request_with(r#""id":1.5"#).unwrap().id,
            RpcRequestId::Float(_)
        ));
        assert!(matches!(
            request_with(r#""id":null"#).unwrap().id,
            RpcRequestId::Null
        ));
        let huge_array = vec!["0"; 100_000].join(",");
        for id in ["{}", &format!("[{huge_array}]")] {
            assert!(
                request_with(&format!(r#""id":{id}"#)).is_err(),
                "id {id:.20} must be rejected"
            );
        }
    }

    #[test]
    fn request_new_converts_value_params() {
        let request = RpcRequest::new("eth_getBalance", Some(vec![serde_json::json!("0x01")]));
        let params = request.params.expect("params present");
        assert_eq!(params[0].get(), r#""0x01""#);
        let round_trip: RpcRequest =
            serde_json::from_str(&serde_json::to_string(&RpcRequest::new("m", None)).unwrap())
                .unwrap();
        assert!(round_trip.params.is_none());
    }

    #[test]
    fn revert_message_and_vm_error_codes_match_go_bsc() {
        // Error(string) "nope"
        let mut error_data = hex::decode("08c379a0").unwrap();
        error_data.extend_from_slice(&U256::from(32u64).to_big_endian());
        error_data.extend_from_slice(&U256::from(4u64).to_big_endian());
        let mut word = [0u8; 32];
        word[..4].copy_from_slice(b"nope");
        error_data.extend_from_slice(&word);
        assert_eq!(
            get_message_from_revert_data(&format!("0x{}", hex::encode(&error_data))).unwrap(),
            "nope"
        );

        // Panic(0x11) arithmetic underflow or overflow
        let mut panic_data = hex::decode("4e487b71").unwrap();
        panic_data.extend_from_slice(&U256::from(0x11u64).to_big_endian());
        assert_eq!(
            get_message_from_revert_data(&format!("0x{}", hex::encode(&panic_data))).unwrap(),
            "arithmetic underflow or overflow"
        );

        // Custom 4-byte error and empty revert data yield empty message -> "execution reverted"
        assert_eq!(get_message_from_revert_data("0xdeadbeef").unwrap(), "");
        assert_eq!(get_message_from_revert_data("0x").unwrap(), "");
        let revert_err: RpcErrorMetadata = RpcErr::Revert {
            data: "0xdeadbeef".to_owned(),
        }
        .into();
        assert_eq!(revert_err.code, 3);
        assert_eq!(revert_err.message, "execution reverted");

        let halt_err: RpcErrorMetadata = RpcErr::Halt {
            reason: "invalid opcode".to_owned(),
            gas_used: 21_000,
        }
        .into();
        assert_eq!(halt_err.code, -32000);

        let vm_err: RpcErrorMetadata = RpcErr::Vm("boom".to_owned()).into();
        assert_eq!(vm_err.code, -32000);
    }
}
