use std::time::Duration;

use chrono::Utc;
use did_core::{
    DidAction, DidDocument, DidEvent, DidRecord, KeyType, ServiceEndpoint, VerificationMethod,
};
use serde::{Deserialize, Serialize};
use sp_core::crypto::{AccountId32 as SpAccountId32, Ss58Codec};
use sp_core::{Pair as _, sr25519};
use sp_runtime::{
    MultiSignature as SpMultiSignature,
    traits::{IdentifyAccount, Verify},
};
use subxt::{
    Config, OnlineClient, PolkadotConfig,
    config::substrate::{AccountId32, MultiSignature},
    ext::codec::{Compact, Decode, Encode},
    tx::{Payload, Signer, SubmittableTransaction},
    utils::{AccountId32 as SubxtAccountId32, H256},
};
use thiserror::Error;
use tokio::time::{sleep, timeout};
use tracing::warn;
use url::Url;

#[allow(clippy::all)]
#[subxt::subxt(runtime_metadata_path = "metadata/parachain.scale")]
pub mod parachain {}

type BoundedBytes = parachain::runtime_types::bounded_collections::bounded_vec::BoundedVec<u8>;
type BoundedHistoryEntries = parachain::runtime_types::bounded_collections::bounded_vec::BoundedVec<
    parachain::runtime_types::pallet_did::pallet::DidHistoryEntry,
>;

#[derive(Debug, Clone)]
pub struct ChainClientConfig {
    pub ws_url: String,
    pub request_timeout: Duration,
    pub tx_timeout: Duration,
    pub max_submit_retries: u8,
    pub retry_backoff: Duration,
}

impl Default for ChainClientConfig {
    fn default() -> Self {
        Self {
            ws_url: "ws://127.0.0.1:9944".to_string(),
            request_timeout: Duration::from_secs(8),
            tx_timeout: Duration::from_secs(30),
            max_submit_retries: 2,
            retry_backoff: Duration::from_millis(250),
        }
    }
}

#[derive(Clone)]
pub struct Sr25519PairSigner {
    account_id: <PolkadotConfig as Config>::AccountId,
    signer: sr25519::Pair,
}

impl std::fmt::Debug for Sr25519PairSigner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Sr25519PairSigner")
    }
}

impl Sr25519PairSigner {
    pub fn from_uri(uri: &str) -> Result<Self, ChainClientError> {
        let signer = sr25519::Pair::from_string(uri, None)
            .map_err(|error| ChainClientError::InvalidData(error.to_string()))?;
        let account_id = <SpMultiSignature as Verify>::Signer::from(signer.public()).into_account();

        Ok(Self {
            account_id: AccountId32(account_id.into()),
            signer,
        })
    }

    pub fn account_ss58(&self) -> String {
        let account: SpAccountId32 = self.account_id.0.into();
        account.to_ss58check()
    }
}

impl subxt::tx::Signer<PolkadotConfig> for Sr25519PairSigner {
    fn account_id(&self) -> <PolkadotConfig as Config>::AccountId {
        self.account_id.clone()
    }

    fn sign(&self, signer_payload: &[u8]) -> <PolkadotConfig as Config>::Signature {
        let signature = self.signer.sign(signer_payload);
        MultiSignature::Sr25519(signature.0)
    }
}

pub trait DidTransactionSigner: Signer<PolkadotConfig> + Send + Sync {}

impl<T> DidTransactionSigner for T where T: Signer<PolkadotConfig> + Send + Sync {}

#[derive(Debug, Clone)]
pub struct VerificationMethodInput {
    pub id: String,
    pub controller: String,
    pub key_type: String,
    pub public_key_multibase: String,
}

#[derive(Debug, Clone)]
pub struct ServiceInput {
    pub id: String,
    pub service_type: String,
    pub service_endpoint: String,
}

#[derive(Debug, Clone)]
pub struct DidDocumentInput {
    pub did: String,
    pub verification_methods: Vec<VerificationMethodInput>,
    pub authentication: Vec<String>,
    pub assertion_method: Vec<String>,
    pub services: Vec<ServiceInput>,
    pub actor: String,
}

#[derive(Debug, Clone)]
pub struct TxReceipt {
    pub extrinsic_hash: String,
    pub block_hash: String,
    pub block_number: u32,
    pub finalized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TxIntent {
    pub operation: String,
    pub did: String,
    pub signer_account: String,
    pub signer_payload_hex: String,
    pub call_data_hex: String,
    pub nonce: u64,
    pub genesis_hash: String,
    pub spec_version: u32,
    pub transaction_version: u32,
}

impl TxIntent {
    pub fn signer_payload_bytes(&self) -> Result<Vec<u8>, ChainClientError> {
        decode_prefixed_hex(&self.signer_payload_hex, "signer payload")
    }

    pub fn call_data_bytes(&self) -> Result<Vec<u8>, ChainClientError> {
        decode_prefixed_hex(&self.call_data_hex, "call data")
    }
}

pub fn build_signed_extrinsic_hex_from_tx_intent(
    intent: &TxIntent,
    signer: &Sr25519PairSigner,
) -> Result<String, ChainClientError> {
    let expected_account = parse_subxt_account_id(&intent.signer_account)?;
    let signer_account = parse_subxt_account_id(&signer.account_ss58())?;
    if expected_account != signer_account {
        return Err(ChainClientError::InvalidData(format!(
            "intent signer account does not match signer uri account: intent={}, signer={}",
            intent.signer_account,
            signer.account_ss58()
        )));
    }

    let signer_payload = intent.signer_payload_bytes()?;
    let call_data = intent.call_data_bytes()?;
    let signature = signer.signer.sign(&signer_payload);

    let mut signed_payload = Vec::with_capacity(call_data.len() + 112);
    signed_payload.push(0x84);
    signed_payload.push(0x00);
    signed_payload.extend_from_slice(&signer_account.0);
    signed_payload.push(1);
    signed_payload.extend_from_slice(&signature.0);
    signed_payload.push(0x00);
    signed_payload.extend(Compact(intent.nonce).encode());
    signed_payload.extend(Compact(0u128).encode());
    signed_payload.extend_from_slice(&call_data);

    let signed_payload_len = u32::try_from(signed_payload.len()).map_err(|error| {
        ChainClientError::InvalidData(format!("signed payload length conversion failed: {error}"))
    })?;

    let mut extrinsic = Compact(signed_payload_len).encode();
    extrinsic.extend(signed_payload);

    Ok(format!("0x{}", hex::encode(extrinsic)))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TxLookupStatus {
    pub extrinsic_hash: String,
    pub block_hash: Option<String>,
    pub block_number: Option<u32>,
    pub included: bool,
    pub finalized: bool,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AnchorInput {
    pub anchor_id: String,
    pub owner: String,
    pub artifact_type: u8,
    pub encrypted_reference: String,
    pub content_hash_hex: String,
    pub status: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AnchorRecord {
    pub anchor_id: String,
    pub owner: String,
    pub artifact_type: u8,
    pub encrypted_reference: String,
    pub content_hash_hex: String,
    pub status: u8,
    pub version: u32,
    pub created_block: u32,
    pub updated_block: u32,
}

#[derive(Debug, Clone)]
pub struct DidChangedEvent {
    pub block_number: u32,
    pub block_hash: String,
    pub did: String,
    pub actor: String,
    pub operation: u8,
    pub version: u32,
    pub deactivated: bool,
    pub timestamp: chrono::DateTime<Utc>,
}

#[derive(Debug, Error)]
pub enum ChainClientError {
    #[error("connection failed: {0}")]
    Connection(String),
    #[error("rpc failed: {0}")]
    Rpc(String),
    #[error("transaction timed out while waiting for finalization")]
    TxTimeout,
    #[error("request timed out")]
    RequestTimeout,
    #[error("did not found: {0}")]
    NotFound(String),
    #[error("invalid data: {0}")]
    InvalidData(String),
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    #[error("nonce conflict: {0}")]
    NonceConflict(String),
    #[error("mortality mismatch: {0}")]
    MortalityMismatch(String),
    #[error("metadata mismatch: {0}")]
    MetadataMismatch(String),
}

#[derive(Clone)]
pub struct DidChainClient {
    client: OnlineClient<PolkadotConfig>,
    config: ChainClientConfig,
}

#[derive(Debug, Decode, Encode)]
struct RawAnchorRecord {
    anchor_id: Vec<u8>,
    owner: Vec<u8>,
    artifact_type: u8,
    reference: Vec<u8>,
    content_hash: Vec<u8>,
    status: u8,
    version: u32,
    created_block: u32,
    updated_block: u32,
}

impl DidChainClient {
    pub async fn connect(config: ChainClientConfig) -> Result<Self, ChainClientError> {
        let client = timeout(
            config.request_timeout,
            OnlineClient::<PolkadotConfig>::from_url(config.ws_url.clone()),
        )
        .await
        .map_err(|_| ChainClientError::RequestTimeout)?
        .map_err(|error| ChainClientError::Connection(error.to_string()))?;

        Ok(Self { client, config })
    }

    pub fn config(&self) -> &ChainClientConfig {
        &self.config
    }

    pub async fn finalized_block_number(&self) -> Result<u32, ChainClientError> {
        let finalized_ref = timeout(
            self.config.request_timeout,
            self.client.backend().latest_finalized_block_ref(),
        )
        .await
        .map_err(|_| ChainClientError::RequestTimeout)?
        .map_err(|error| ChainClientError::Rpc(error.to_string()))?;

        let finalized_hash = finalized_ref.hash();
        let header = timeout(
            self.config.request_timeout,
            self.client.backend().block_header(finalized_hash),
        )
        .await
        .map_err(|_| ChainClientError::RequestTimeout)?
        .map_err(|error| ChainClientError::Rpc(error.to_string()))?
        .ok_or_else(|| ChainClientError::NotFound("finalized header".to_string()))?;

        Ok(header.number)
    }

    pub async fn fetch_did_record(
        &self,
        did: &str,
        at_block: Option<u32>,
    ) -> Result<Option<DidRecord>, ChainClientError> {
        let did_bytes = did.as_bytes().to_vec();
        let storage_key = parachain::storage()
            .did()
            .did_documents(bounded_bytes(did_bytes.clone()));
        let history_key = parachain::storage()
            .did()
            .did_history(bounded_bytes(did_bytes));
        let controller_accounts = self.fetch_controller_accounts(did, at_block).await?;

        let document = match at_block {
            None => self
                .client
                .storage()
                .at_latest()
                .await
                .map_err(|error| ChainClientError::Rpc(error.to_string()))?
                .fetch(&storage_key)
                .await
                .map_err(|error| ChainClientError::Rpc(error.to_string()))?,
            Some(target) => {
                let hash = self
                    .block_hash(target)
                    .await?
                    .ok_or_else(|| ChainClientError::NotFound(format!("block {target}")))?;
                self.client
                    .storage()
                    .at(hash)
                    .fetch(&storage_key)
                    .await
                    .map_err(|error| ChainClientError::Rpc(error.to_string()))?
            }
        };

        let Some(document) = document else {
            return Ok(None);
        };

        let history = match at_block {
            None => self
                .client
                .storage()
                .at_latest()
                .await
                .map_err(|error| ChainClientError::Rpc(error.to_string()))?
                .fetch_or_default(&history_key)
                .await
                .map_err(|error| ChainClientError::Rpc(error.to_string()))?,
            Some(target) => {
                let hash = self
                    .block_hash(target)
                    .await?
                    .ok_or_else(|| ChainClientError::NotFound(format!("block {target}")))?;
                self.client
                    .storage()
                    .at(hash)
                    .fetch_or_default(&history_key)
                    .await
                    .map_err(|error| ChainClientError::Rpc(error.to_string()))?
            }
        };

        let document = map_document(document, controller_accounts)?;
        let history = map_history(history);

        Ok(Some(DidRecord { document, history }))
    }

    pub async fn fetch_did_record_at_hash(
        &self,
        did: &str,
        block_hash: H256,
    ) -> Result<Option<DidRecord>, ChainClientError> {
        let did_bytes = did.as_bytes().to_vec();
        let storage_key = parachain::storage()
            .did()
            .did_documents(bounded_bytes(did_bytes.clone()));
        let history_key = parachain::storage()
            .did()
            .did_history(bounded_bytes(did_bytes));

        let at = self.client.storage().at(block_hash);
        let Some(document) = at
            .fetch(&storage_key)
            .await
            .map_err(|error| ChainClientError::Rpc(error.to_string()))?
        else {
            return Ok(None);
        };

        let history = at
            .fetch_or_default(&history_key)
            .await
            .map_err(|error| ChainClientError::Rpc(error.to_string()))?;
        let controller_accounts = self
            .fetch_controller_accounts_at_hash(did, block_hash)
            .await?;

        Ok(Some(DidRecord {
            document: map_document(document, controller_accounts)?,
            history: map_history(history),
        }))
    }

    pub async fn query_did_events(
        &self,
        from_block: u32,
        to_block: u32,
        did_filter: Option<&str>,
    ) -> Result<Vec<DidChangedEvent>, ChainClientError> {
        if from_block > to_block {
            return Err(ChainClientError::InvalidData(format!(
                "from_block ({from_block}) must be <= to_block ({to_block})"
            )));
        }

        let timestamp_key = parachain::storage().timestamp().now();
        let mut output = Vec::new();
        for block_number in from_block..=to_block {
            let Some(block_hash) = self.block_hash(block_number).await? else {
                continue;
            };

            let block_timestamp_millis = self
                .client
                .storage()
                .at(block_hash)
                .fetch_or_default(&timestamp_key)
                .await
                .map_err(|error| ChainClientError::Rpc(error.to_string()))?;
            let block_timestamp = timestamp_from_unix_millis(block_timestamp_millis);

            let block = self
                .client
                .blocks()
                .at(block_hash)
                .await
                .map_err(|error| ChainClientError::Rpc(error.to_string()))?;
            let events = block
                .events()
                .await
                .map_err(|error| ChainClientError::Rpc(error.to_string()))?;

            for event in events.find::<parachain::did::events::DidChanged>() {
                let event = event.map_err(|error| ChainClientError::Rpc(error.to_string()))?;
                let did = bytes_to_string(&event.did.0);
                if let Some(filter) = did_filter
                    && did != filter
                {
                    continue;
                }

                output.push(DidChangedEvent {
                    block_number,
                    block_hash: to_hex_hash(block_hash),
                    did,
                    actor: bytes_to_string(&event.actor.0),
                    operation: event.operation,
                    version: event.version,
                    deactivated: event.deactivated,
                    timestamp: block_timestamp,
                });
            }
        }

        Ok(output)
    }

    pub async fn replay_did_record_from_events(
        &self,
        did: &str,
        at_block: Option<u32>,
    ) -> Result<Option<DidRecord>, ChainClientError> {
        let finalized = self.finalized_block_number().await?;
        let target_block = at_block.unwrap_or(finalized);

        if target_block > finalized {
            return Err(ChainClientError::InvalidData(format!(
                "atBlock ({target_block}) exceeds finalized block ({finalized})"
            )));
        }

        if target_block == 0 {
            return Ok(None);
        }

        let events = self.query_did_events(1, target_block, Some(did)).await?;
        let Some(latest_event) = events.last() else {
            return Ok(None);
        };

        let block_hash = self
            .block_hash(latest_event.block_number)
            .await?
            .ok_or_else(|| {
                ChainClientError::NotFound(format!("block {}", latest_event.block_number))
            })?;
        let Some(mut record) = self.fetch_did_record_at_hash(did, block_hash).await? else {
            return Ok(None);
        };

        let history = map_changed_events(&events);
        if let Some(first) = history.first() {
            record.document.created_at = first.timestamp;
        }
        if let Some(last) = history.last() {
            record.document.updated_at = last.timestamp;
            record.document.version = last.version;
        }
        record.document.deactivated = latest_event.deactivated;
        record.history = history;

        Ok(Some(record))
    }

    pub async fn replay_did_history_from_events(
        &self,
        did: &str,
        at_block: Option<u32>,
    ) -> Result<Option<Vec<DidEvent>>, ChainClientError> {
        let finalized = self.finalized_block_number().await?;
        let target_block = at_block.unwrap_or(finalized);

        if target_block > finalized {
            return Err(ChainClientError::InvalidData(format!(
                "atBlock ({target_block}) exceeds finalized block ({finalized})"
            )));
        }

        if target_block == 0 {
            return Ok(None);
        }

        let events = self.query_did_events(1, target_block, Some(did)).await?;
        if events.is_empty() {
            return Ok(None);
        }

        Ok(Some(map_changed_events(&events)))
    }

    pub async fn build_create_did_intent(
        &self,
        signer_account: &str,
        input: DidDocumentInput,
    ) -> Result<TxIntent, ChainClientError> {
        let tx = parachain::tx().did().create_did(
            input.did.clone().into_bytes(),
            convert_methods(input.verification_methods),
            convert_strings(input.authentication),
            convert_strings(input.assertion_method),
            convert_services(input.services),
            input.actor.into_bytes(),
        );
        self.build_tx_intent("did.create", &input.did, signer_account, &tx)
            .await
    }

    pub async fn build_update_did_intent(
        &self,
        signer_account: &str,
        input: DidDocumentInput,
    ) -> Result<TxIntent, ChainClientError> {
        let tx = parachain::tx().did().update_did(
            input.did.clone().into_bytes(),
            convert_methods(input.verification_methods),
            convert_strings(input.authentication),
            convert_strings(input.assertion_method),
            convert_services(input.services),
            input.actor.into_bytes(),
        );
        self.build_tx_intent("did.update", &input.did, signer_account, &tx)
            .await
    }

    pub async fn build_rotate_keys_intent(
        &self,
        signer_account: &str,
        did: String,
        verification_methods: Vec<VerificationMethodInput>,
        authentication: Vec<String>,
        assertion_method: Vec<String>,
        actor: String,
    ) -> Result<TxIntent, ChainClientError> {
        let tx = parachain::tx().did().rotate_keys(
            did.clone().into_bytes(),
            convert_methods(verification_methods),
            convert_strings(authentication),
            convert_strings(assertion_method),
            actor.into_bytes(),
        );
        self.build_tx_intent("did.rotate_keys", &did, signer_account, &tx)
            .await
    }

    pub async fn build_deactivate_did_intent(
        &self,
        signer_account: &str,
        did: String,
        actor: String,
    ) -> Result<TxIntent, ChainClientError> {
        let tx = parachain::tx()
            .did()
            .deactivate_did(did.clone().into_bytes(), actor.into_bytes());
        self.build_tx_intent("did.deactivate", &did, signer_account, &tx)
            .await
    }

    pub async fn build_recover_did_intent(
        &self,
        signer_account: &str,
        input: DidDocumentInput,
    ) -> Result<TxIntent, ChainClientError> {
        let tx = parachain::tx().did().recover_did(
            input.did.clone().into_bytes(),
            convert_methods(input.verification_methods),
            convert_strings(input.authentication),
            convert_strings(input.assertion_method),
            convert_services(input.services),
            input.actor.into_bytes(),
        );
        self.build_tx_intent("did.recover", &input.did, signer_account, &tx)
            .await
    }

    pub async fn lookup_tx_status(
        &self,
        extrinsic_hash: &str,
        block_hash: Option<&str>,
    ) -> Result<TxLookupStatus, ChainClientError> {
        let normalized_extrinsic_hash = normalize_hex_hash(extrinsic_hash)?;
        if let Some(block_hash) = block_hash {
            let hash = parse_h256_hex(block_hash)?;
            return self
                .lookup_tx_status_in_block(normalized_extrinsic_hash, hash)
                .await;
        }

        let finalized_block = self.finalized_block_number().await?;
        let start = finalized_block.saturating_sub(127);
        for block_number in (start..=finalized_block).rev() {
            let Some(hash) = self.block_hash(block_number).await? else {
                continue;
            };
            let status = self
                .lookup_tx_status_in_block(normalized_extrinsic_hash.clone(), hash)
                .await?;
            if status.included {
                return Ok(status);
            }
        }

        Ok(TxLookupStatus {
            extrinsic_hash: normalized_extrinsic_hash,
            block_hash: None,
            block_number: None,
            included: false,
            finalized: false,
            status: "not_found".to_string(),
        })
    }

    pub async fn submit_create_did<S>(
        &self,
        signer: &S,
        input: DidDocumentInput,
    ) -> Result<TxReceipt, ChainClientError>
    where
        S: DidTransactionSigner,
    {
        let tx = parachain::tx().did().create_did(
            input.did.into_bytes(),
            convert_methods(input.verification_methods),
            convert_strings(input.authentication),
            convert_strings(input.assertion_method),
            convert_services(input.services),
            input.actor.into_bytes(),
        );

        self.submit_payload(&tx, signer).await
    }

    pub async fn submit_update_did<S>(
        &self,
        signer: &S,
        input: DidDocumentInput,
    ) -> Result<TxReceipt, ChainClientError>
    where
        S: DidTransactionSigner,
    {
        let tx = parachain::tx().did().update_did(
            input.did.into_bytes(),
            convert_methods(input.verification_methods),
            convert_strings(input.authentication),
            convert_strings(input.assertion_method),
            convert_services(input.services),
            input.actor.into_bytes(),
        );

        self.submit_payload(&tx, signer).await
    }

    pub async fn submit_rotate_keys<S>(
        &self,
        signer: &S,
        did: String,
        verification_methods: Vec<VerificationMethodInput>,
        authentication: Vec<String>,
        assertion_method: Vec<String>,
        actor: String,
    ) -> Result<TxReceipt, ChainClientError>
    where
        S: DidTransactionSigner,
    {
        let tx = parachain::tx().did().rotate_keys(
            did.into_bytes(),
            convert_methods(verification_methods),
            convert_strings(authentication),
            convert_strings(assertion_method),
            actor.into_bytes(),
        );

        self.submit_payload(&tx, signer).await
    }

    pub async fn submit_deactivate_did<S>(
        &self,
        signer: &S,
        did: String,
        actor: String,
    ) -> Result<TxReceipt, ChainClientError>
    where
        S: DidTransactionSigner,
    {
        let tx = parachain::tx()
            .did()
            .deactivate_did(did.into_bytes(), actor.into_bytes());

        self.submit_payload(&tx, signer).await
    }

    pub async fn submit_recover_did<S>(
        &self,
        signer: &S,
        input: DidDocumentInput,
    ) -> Result<TxReceipt, ChainClientError>
    where
        S: DidTransactionSigner,
    {
        let tx = parachain::tx().did().recover_did(
            input.did.into_bytes(),
            convert_methods(input.verification_methods),
            convert_strings(input.authentication),
            convert_strings(input.assertion_method),
            convert_services(input.services),
            input.actor.into_bytes(),
        );

        self.submit_payload(&tx, signer).await
    }

    pub async fn submit_upsert_anchor<S>(
        &self,
        signer: &S,
        input: AnchorInput,
    ) -> Result<TxReceipt, ChainClientError>
    where
        S: DidTransactionSigner,
    {
        let content_hash = decode_anchor_hash_hex(&input.content_hash_hex)?;
        let tx = subxt::dynamic::tx(
            "Did",
            "upsert_anchor",
            vec![
                subxt::dynamic::Value::from_bytes(input.anchor_id.as_bytes()),
                subxt::dynamic::Value::from_bytes(input.owner.as_bytes()),
                subxt::dynamic::Value::u128(u128::from(input.artifact_type)),
                subxt::dynamic::Value::from_bytes(input.encrypted_reference.as_bytes()),
                subxt::dynamic::Value::from_bytes(&content_hash),
                subxt::dynamic::Value::u128(u128::from(input.status)),
            ],
        );
        self.submit_payload(&tx, signer).await
    }

    pub async fn fetch_anchor(
        &self,
        anchor_id: &str,
        at_block: Option<u32>,
    ) -> Result<Option<AnchorRecord>, ChainClientError> {
        let key = self.anchor_storage_key(anchor_id)?;
        let value = match at_block {
            Some(target) => {
                let hash = self
                    .block_hash(target)
                    .await?
                    .ok_or_else(|| ChainClientError::NotFound(format!("block {target}")))?;
                self.client
                    .storage()
                    .at(hash)
                    .fetch_raw(key)
                    .await
                    .map_err(|error| ChainClientError::Rpc(error.to_string()))?
            }
            None => {
                self.client
                    .storage()
                    .at_latest()
                    .await
                    .map_err(|error| ChainClientError::Rpc(error.to_string()))?
                    .fetch_raw(key)
                    .await
                    .map_err(|error| ChainClientError::Rpc(error.to_string()))?
            }
        };

        let Some(value) = value else {
            return Ok(None);
        };

        let raw = decode_raw_anchor_record(&value)?;
        Ok(Some(map_anchor_record(raw)))
    }

    pub async fn list_anchors_by_owner(
        &self,
        owner: &str,
        at_block: Option<u32>,
    ) -> Result<Vec<AnchorRecord>, ChainClientError> {
        let key = self.anchor_owner_index_storage_key(owner)?;
        let value = match at_block {
            Some(target) => {
                let hash = self
                    .block_hash(target)
                    .await?
                    .ok_or_else(|| ChainClientError::NotFound(format!("block {target}")))?;
                self.client
                    .storage()
                    .at(hash)
                    .fetch_raw(key)
                    .await
                    .map_err(|error| ChainClientError::Rpc(error.to_string()))?
            }
            None => {
                self.client
                    .storage()
                    .at_latest()
                    .await
                    .map_err(|error| ChainClientError::Rpc(error.to_string()))?
                    .fetch_raw(key)
                    .await
                    .map_err(|error| ChainClientError::Rpc(error.to_string()))?
            }
        };

        let anchor_ids = decode_anchor_owner_index(value)?;
        let mut anchors = Vec::with_capacity(anchor_ids.len());
        for anchor_id in anchor_ids {
            if let Some(anchor) = self.fetch_anchor(anchor_id.as_str(), at_block).await? {
                anchors.push(anchor);
            }
        }
        Ok(anchors)
    }

    pub async fn submit_signed_extrinsic_hex(
        &self,
        signed_extrinsic_hex: &str,
    ) -> Result<TxReceipt, ChainClientError> {
        let signed_extrinsic = decode_prefixed_hex(signed_extrinsic_hex, "signed extrinsic")?;
        self.submit_signed_extrinsic(signed_extrinsic).await
    }

    pub async fn submit_signed_extrinsic(
        &self,
        signed_extrinsic: Vec<u8>,
    ) -> Result<TxReceipt, ChainClientError> {
        if signed_extrinsic.is_empty() {
            return Err(ChainClientError::InvalidData(
                "signed extrinsic cannot be empty".to_string(),
            ));
        }

        let retries = self.config.max_submit_retries.max(1);
        for attempt in 1..=retries {
            let transaction =
                SubmittableTransaction::from_bytes(self.client.clone(), signed_extrinsic.clone());
            let extrinsic_hash = to_hex_hash(transaction.hash());

            let submit = timeout(self.config.request_timeout, transaction.submit_and_watch())
                .await
                .map_err(|_| ChainClientError::RequestTimeout);
            let progress = match submit {
                Ok(Ok(progress)) => progress,
                Ok(Err(error)) if attempt < retries => {
                    let message = error.to_string();
                    if !is_retryable_submit_error(&message) {
                        return Err(classify_transaction_error(message));
                    }
                    let backoff = retry_backoff(self.config.retry_backoff, attempt);
                    let retry_class = retry_classification(&message);
                    warn!(
                        attempt,
                        retries,
                        ?retry_class,
                        backoff_ms = backoff.as_millis(),
                        error = %message,
                        "retrying externally signed transaction submission"
                    );
                    sleep(backoff).await;
                    continue;
                }
                Ok(Err(error)) => return Err(classify_transaction_error(error.to_string())),
                Err(error) if attempt < retries => {
                    let backoff = retry_backoff(self.config.retry_backoff, attempt);
                    warn!(
                        attempt,
                        retries,
                        backoff_ms = backoff.as_millis(),
                        error = %error,
                        "retrying timed out externally signed transaction submission"
                    );
                    sleep(backoff).await;
                    continue;
                }
                Err(error) => return Err(error),
            };

            match self.finalize_progress(progress, extrinsic_hash).await {
                Ok(receipt) => return Ok(receipt),
                Err(error) if attempt < retries && is_retryable_chain_error(&error) => {
                    let backoff = retry_backoff(self.config.retry_backoff, attempt);
                    warn!(
                        attempt,
                        retries,
                        backoff_ms = backoff.as_millis(),
                        error = %error,
                        "retrying externally signed transaction finalization wait"
                    );
                    sleep(backoff).await;
                    continue;
                }
                Err(error) => return Err(error),
            }
        }

        Err(ChainClientError::Rpc(
            "unreachable retry state while submitting externally signed transaction".to_string(),
        ))
    }

    async fn submit_payload<Call, S>(
        &self,
        payload: &Call,
        signer: &S,
    ) -> Result<TxReceipt, ChainClientError>
    where
        Call: Payload,
        S: DidTransactionSigner,
    {
        let retries = self.config.max_submit_retries.max(1);

        for attempt in 1..=retries {
            let submit = timeout(
                self.config.request_timeout,
                self.client
                    .tx()
                    .sign_and_submit_then_watch_default(payload, signer),
            )
            .await
            .map_err(|_| ChainClientError::RequestTimeout)?;

            let progress = match submit {
                Ok(progress) => progress,
                Err(error) if attempt < retries => {
                    let error_message = error.to_string();
                    if !is_retryable_submit_error(&error_message) {
                        return Err(ChainClientError::Rpc(error_message));
                    }
                    let backoff = retry_backoff(self.config.retry_backoff, attempt);
                    let retry_class = retry_classification(&error_message);
                    warn!(
                        attempt,
                        retries,
                        ?retry_class,
                        backoff_ms = backoff.as_millis(),
                        error = %error_message,
                        "retrying transaction submission"
                    );
                    sleep(backoff).await;
                    continue;
                }
                Err(error) => return Err(classify_transaction_error(error.to_string())),
            };
            let extrinsic_hash = to_hex_hash(progress.extrinsic_hash());
            match self.finalize_progress(progress, extrinsic_hash).await {
                Ok(receipt) => return Ok(receipt),
                Err(error) if attempt < retries && is_retryable_chain_error(&error) => {
                    let backoff = retry_backoff(self.config.retry_backoff, attempt);
                    warn!(
                        attempt,
                        retries,
                        backoff_ms = backoff.as_millis(),
                        error = %error,
                        "retrying transaction finalization wait"
                    );
                    sleep(backoff).await;
                    continue;
                }
                Err(error) => return Err(error),
            }
        }

        Err(ChainClientError::Rpc(
            "unreachable retry state while submitting transaction".to_string(),
        ))
    }

    async fn finalize_progress(
        &self,
        progress: subxt::tx::TxProgress<PolkadotConfig, OnlineClient<PolkadotConfig>>,
        extrinsic_hash: String,
    ) -> Result<TxReceipt, ChainClientError> {
        let in_block = timeout(self.config.tx_timeout, progress.wait_for_finalized())
            .await
            .map_err(|_| ChainClientError::TxTimeout);

        let in_block = match in_block {
            Ok(Ok(in_block)) => in_block,
            Ok(Err(error)) => return Err(classify_transaction_error(error.to_string())),
            Err(error) => return Err(error),
        };

        let block_hash = in_block.block_hash();
        in_block
            .wait_for_success()
            .await
            .map_err(|error| classify_transaction_error(error.to_string()))?;

        let block = self
            .client
            .blocks()
            .at(block_hash)
            .await
            .map_err(|error| ChainClientError::Rpc(error.to_string()))?;
        let block_number_u64: u64 = block.number().into();
        let block_number = u32::try_from(block_number_u64)
            .map_err(|error| ChainClientError::InvalidData(error.to_string()))?;

        Ok(TxReceipt {
            extrinsic_hash,
            block_hash: to_hex_hash(block_hash),
            block_number,
            finalized: true,
        })
    }

    async fn build_tx_intent<Call>(
        &self,
        operation: &str,
        did: &str,
        signer_account: &str,
        tx: &Call,
    ) -> Result<TxIntent, ChainClientError>
    where
        Call: Payload,
    {
        let account = parse_subxt_account_id(signer_account)?;
        let nonce = timeout(
            self.config.request_timeout,
            self.client.tx().account_nonce(&account),
        )
        .await
        .map_err(|_| ChainClientError::RequestTimeout)?
        .map_err(|error| ChainClientError::Rpc(error.to_string()))?;

        let partial = timeout(
            self.config.request_timeout,
            self.client
                .tx()
                .create_partial(tx, &account, Default::default()),
        )
        .await
        .map_err(|_| ChainClientError::RequestTimeout)?
        .map_err(|error| ChainClientError::Rpc(error.to_string()))?;
        let signer_payload_hex = to_hex_hash(partial.signer_payload());
        let call_data_hex = to_hex_hash(partial.call_data());

        let runtime_version = self.client.runtime_version();
        Ok(TxIntent {
            operation: operation.to_string(),
            did: did.to_string(),
            signer_account: signer_account.to_string(),
            signer_payload_hex,
            call_data_hex,
            nonce,
            genesis_hash: to_hex_hash(self.client.genesis_hash()),
            spec_version: runtime_version.spec_version,
            transaction_version: runtime_version.transaction_version,
        })
    }

    async fn lookup_tx_status_in_block(
        &self,
        extrinsic_hash: String,
        block_hash: H256,
    ) -> Result<TxLookupStatus, ChainClientError> {
        let block = self
            .client
            .blocks()
            .at(block_hash)
            .await
            .map_err(|error| ChainClientError::Rpc(error.to_string()))?;
        let block_number_u64: u64 = block.number().into();
        let block_number = u32::try_from(block_number_u64)
            .map_err(|error| ChainClientError::InvalidData(error.to_string()))?;

        let block_extrinsics = block
            .extrinsics()
            .await
            .map_err(|error| ChainClientError::Rpc(error.to_string()))?;
        let included = block_extrinsics
            .iter()
            .any(|candidate| to_hex_hash(candidate.hash()) == extrinsic_hash);

        let finalized_hash = self.block_hash(block_number).await?;
        let finalized = finalized_hash == Some(block_hash);
        let status = if included && finalized {
            "finalized"
        } else if included {
            "in_block"
        } else {
            "not_found"
        };

        Ok(TxLookupStatus {
            extrinsic_hash,
            block_hash: Some(to_hex_hash(block_hash)),
            block_number: Some(block_number),
            included,
            finalized,
            status: status.to_string(),
        })
    }

    async fn block_hash(&self, block_number: u32) -> Result<Option<H256>, ChainClientError> {
        let current_ref = timeout(
            self.config.request_timeout,
            self.client.backend().latest_finalized_block_ref(),
        )
        .await
        .map_err(|_| ChainClientError::RequestTimeout)?
        .map_err(|error| ChainClientError::Rpc(error.to_string()))?;
        let mut current_hash = current_ref.hash();

        let mut current_header = timeout(
            self.config.request_timeout,
            self.client.backend().block_header(current_hash),
        )
        .await
        .map_err(|_| ChainClientError::RequestTimeout)?
        .map_err(|error| ChainClientError::Rpc(error.to_string()))?
        .ok_or_else(|| ChainClientError::NotFound("finalized header".to_string()))?;

        if block_number > current_header.number {
            return Ok(None);
        }

        while current_header.number > block_number {
            current_hash = current_header.parent_hash;
            current_header = timeout(
                self.config.request_timeout,
                self.client.backend().block_header(current_hash),
            )
            .await
            .map_err(|_| ChainClientError::RequestTimeout)?
            .map_err(|error| ChainClientError::Rpc(error.to_string()))?
            .ok_or_else(|| ChainClientError::NotFound("parent header".to_string()))?;
        }

        if current_header.number == block_number {
            Ok(Some(current_hash))
        } else {
            Ok(None)
        }
    }

    async fn fetch_controller_accounts(
        &self,
        did: &str,
        at_block: Option<u32>,
    ) -> Result<Vec<String>, ChainClientError> {
        match at_block {
            Some(target) => {
                let hash = self
                    .block_hash(target)
                    .await?
                    .ok_or_else(|| ChainClientError::NotFound(format!("block {target}")))?;
                self.fetch_controller_accounts_at_hash(did, hash).await
            }
            None => {
                let key = self.controller_accounts_storage_key(did)?;
                let value = self
                    .client
                    .storage()
                    .at_latest()
                    .await
                    .map_err(|error| ChainClientError::Rpc(error.to_string()))?
                    .fetch_raw(key)
                    .await
                    .map_err(|error| ChainClientError::Rpc(error.to_string()))?;
                decode_controller_accounts(value)
            }
        }
    }

    async fn fetch_controller_accounts_at_hash(
        &self,
        did: &str,
        block_hash: H256,
    ) -> Result<Vec<String>, ChainClientError> {
        let key = self.controller_accounts_storage_key(did)?;
        let value = self
            .client
            .storage()
            .at(block_hash)
            .fetch_raw(key)
            .await
            .map_err(|error| ChainClientError::Rpc(error.to_string()))?;
        decode_controller_accounts(value)
    }

    fn controller_accounts_storage_key(&self, did: &str) -> Result<Vec<u8>, ChainClientError> {
        let query = subxt::dynamic::storage(
            "Did",
            "DidControllerAccounts",
            vec![subxt::dynamic::Value::from_bytes(did.as_bytes())],
        );
        self.client
            .storage()
            .address_bytes(&query)
            .map_err(|error| ChainClientError::Rpc(error.to_string()))
    }

    fn anchor_storage_key(&self, anchor_id: &str) -> Result<Vec<u8>, ChainClientError> {
        let query = subxt::dynamic::storage(
            "Did",
            "Anchors",
            vec![subxt::dynamic::Value::from_bytes(anchor_id.as_bytes())],
        );
        self.client
            .storage()
            .address_bytes(&query)
            .map_err(|error| ChainClientError::Rpc(error.to_string()))
    }

    fn anchor_owner_index_storage_key(&self, owner: &str) -> Result<Vec<u8>, ChainClientError> {
        let query = subxt::dynamic::storage(
            "Did",
            "AnchorIndexByOwner",
            vec![subxt::dynamic::Value::from_bytes(owner.as_bytes())],
        );
        self.client
            .storage()
            .address_bytes(&query)
            .map_err(|error| ChainClientError::Rpc(error.to_string()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryClass {
    NonceConflict,
    Transient,
    NonRetryable,
}

fn retry_backoff(base: Duration, attempt: u8) -> Duration {
    let exponent = u32::from(attempt.saturating_sub(1)).min(5);
    let multiplier = 1u32 << exponent;
    base.saturating_mul(multiplier)
}

fn retry_classification(message: &str) -> RetryClass {
    let lower = message.to_ascii_lowercase();
    if contains_any(
        &lower,
        &[
            "priority is too low",
            "invalid transaction: stale",
            "transaction is outdated",
            "already imported",
            "future",
        ],
    ) {
        return RetryClass::NonceConflict;
    }

    if contains_any(
        &lower,
        &[
            "timeout",
            "temporarily unavailable",
            "connection",
            "disconnected",
            "closed",
            "restart required",
            "reorg",
            "pool is full",
        ],
    ) {
        return RetryClass::Transient;
    }

    RetryClass::NonRetryable
}

fn is_retryable_submit_error(message: &str) -> bool {
    !matches!(retry_classification(message), RetryClass::NonRetryable)
}

fn is_retryable_finalization_error(message: &str) -> bool {
    contains_any(
        &message.to_ascii_lowercase(),
        &[
            "timeout",
            "temporarily unavailable",
            "connection",
            "disconnected",
            "closed",
            "reorg",
        ],
    )
}

fn is_retryable_chain_error(error: &ChainClientError) -> bool {
    match error {
        ChainClientError::RequestTimeout | ChainClientError::TxTimeout => true,
        ChainClientError::NonceConflict(_) => true,
        ChainClientError::Rpc(message) => is_retryable_finalization_error(message),
        _ => false,
    }
}

fn classify_transaction_error(message: String) -> ChainClientError {
    let lower = message.to_ascii_lowercase();
    if contains_any(
        &lower,
        &[
            "bad proof",
            "invalid signature",
            "signature verification",
            "bad signature",
        ],
    ) {
        return ChainClientError::InvalidSignature(message);
    }

    if contains_any(
        &lower,
        &[
            "priority is too low",
            "invalid transaction: stale",
            "transaction is outdated",
            "already imported",
            "future",
            "invalid transaction: payment",
        ],
    ) {
        return ChainClientError::NonceConflict(message);
    }

    if contains_any(
        &lower,
        &[
            "mortality",
            "bad era",
            "ancient birth block",
            "transaction has expired",
            "invalid transaction: ancient birth block",
        ],
    ) {
        return ChainClientError::MortalityMismatch(message);
    }

    if contains_any(
        &lower,
        &[
            "spec version",
            "transaction version",
            "invalid transaction version",
            "metadata mismatch",
            "invalid transaction: bad version",
        ],
    ) {
        return ChainClientError::MetadataMismatch(message);
    }

    ChainClientError::Rpc(message)
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn convert_methods(
    methods: Vec<VerificationMethodInput>,
) -> Vec<parachain::runtime_types::pallet_did::pallet::VerificationMethodInput> {
    methods
        .into_iter()
        .map(
            |method| parachain::runtime_types::pallet_did::pallet::VerificationMethodInput {
                id: method.id.into_bytes(),
                controller: method.controller.into_bytes(),
                key_type: method.key_type.into_bytes(),
                public_key_multibase: method.public_key_multibase.into_bytes(),
            },
        )
        .collect()
}

fn convert_services(
    services: Vec<ServiceInput>,
) -> Vec<parachain::runtime_types::pallet_did::pallet::ServiceInput> {
    services
        .into_iter()
        .map(
            |service| parachain::runtime_types::pallet_did::pallet::ServiceInput {
                id: service.id.into_bytes(),
                service_type: service.service_type.into_bytes(),
                service_endpoint: service.service_endpoint.into_bytes(),
            },
        )
        .collect()
}

fn convert_strings(entries: Vec<String>) -> Vec<Vec<u8>> {
    entries.into_iter().map(String::into_bytes).collect()
}

fn bounded_bytes(value: Vec<u8>) -> BoundedBytes {
    parachain::runtime_types::bounded_collections::bounded_vec::BoundedVec(value)
}

fn map_document(
    value: parachain::runtime_types::pallet_did::pallet::DidDocument,
    controller_accounts: Vec<String>,
) -> Result<DidDocument, ChainClientError> {
    let id = bytes_to_string(&value.id.0);
    let verification_method = value
        .verification_methods
        .0
        .into_iter()
        .map(|method| VerificationMethod {
            id: bytes_to_string(&method.id.0),
            controller: bytes_to_string(&method.controller.0),
            key_type: parse_key_type(&bytes_to_string(&method.key_type.0)),
            public_key_multibase: bytes_to_string(&method.public_key_multibase.0),
        })
        .collect();

    let authentication = value
        .authentication
        .0
        .into_iter()
        .map(|entry| bytes_to_string(&entry.0))
        .collect();
    let assertion_method = value
        .assertion_method
        .0
        .into_iter()
        .map(|entry| bytes_to_string(&entry.0))
        .collect();

    let mut service = Vec::with_capacity(value.services.0.len());
    for item in value.services.0 {
        let endpoint = bytes_to_string(&item.service_endpoint.0);
        let parsed = Url::parse(&endpoint)
            .map_err(|error| ChainClientError::InvalidData(format!("service endpoint: {error}")))?;

        service.push(ServiceEndpoint {
            id: bytes_to_string(&item.id.0),
            service_type: bytes_to_string(&item.service_type.0),
            service_endpoint: parsed,
        });
    }

    let now = Utc::now();
    let controller = controller_accounts.first().cloned();
    Ok(DidDocument {
        id,
        controller,
        controllers: controller_accounts,
        also_known_as: vec![],
        verification_method,
        authentication,
        assertion_method,
        key_agreement: vec![],
        capability_invocation: vec![],
        capability_delegation: vec![],
        service,
        created_at: now,
        updated_at: now,
        version: value.version.into(),
        deactivated: value.deactivated,
        recovery_commitment: None,
    })
}

fn map_history(history: BoundedHistoryEntries) -> Vec<DidEvent> {
    history
        .0
        .into_iter()
        .map(|entry| DidEvent {
            version: entry.version.into(),
            action: map_operation(entry.operation),
            actor: bytes_to_string(&entry.actor.0),
            timestamp: Utc::now(),
            details: operation_details(entry.operation).to_string(),
        })
        .collect()
}

fn map_changed_events(events: &[DidChangedEvent]) -> Vec<DidEvent> {
    events
        .iter()
        .map(|event| DidEvent {
            version: u64::from(event.version),
            action: map_operation(event.operation),
            actor: event.actor.clone(),
            timestamp: event.timestamp,
            details: operation_details(event.operation).to_string(),
        })
        .collect()
}

fn map_operation(operation: u8) -> DidAction {
    match operation {
        0 => DidAction::Created,
        1 => DidAction::Updated,
        2 => DidAction::KeyRotated,
        3 => DidAction::Deactivated,
        4 => DidAction::Recovered,
        _ => DidAction::Updated,
    }
}

fn operation_details(operation: u8) -> &'static str {
    match operation {
        0 => "did created",
        1 => "did updated",
        2 => "verification method rotated",
        3 => "did deactivated",
        4 => "did recovered",
        _ => "did updated",
    }
}

fn parse_key_type(value: &str) -> KeyType {
    match value.to_ascii_lowercase().as_str() {
        "sr25519" => KeyType::Sr25519,
        "secp256k1" => KeyType::Secp256k1,
        _ => KeyType::Ed25519,
    }
}

fn decode_controller_accounts(value: Option<Vec<u8>>) -> Result<Vec<String>, ChainClientError> {
    let Some(raw) = value else {
        return Ok(vec![]);
    };

    let mut bytes = raw.as_slice();
    let accounts = <Vec<SubxtAccountId32> as subxt::ext::codec::Decode>::decode(&mut bytes)
        .map_err(|error| ChainClientError::InvalidData(format!("controller accounts: {error}")))?;
    if !bytes.is_empty() {
        return Err(ChainClientError::InvalidData(
            "controller accounts contain trailing bytes".to_string(),
        ));
    }

    let mut controllers = Vec::with_capacity(accounts.len());
    for account in accounts {
        let account_id = SpAccountId32::from(account.0);
        controllers.push(format!("did:pkh:polkadot:{}", account_id.to_ss58check()));
    }
    controllers.sort();
    controllers.dedup();
    Ok(controllers)
}

fn decode_raw_anchor_record(bytes: &[u8]) -> Result<RawAnchorRecord, ChainClientError> {
    let mut cursor = bytes;
    let record = RawAnchorRecord::decode(&mut cursor)
        .map_err(|error| ChainClientError::InvalidData(format!("anchor record: {error}")))?;
    if !cursor.is_empty() {
        return Err(ChainClientError::InvalidData(
            "anchor record contains trailing bytes".to_string(),
        ));
    }
    Ok(record)
}

fn decode_anchor_owner_index(value: Option<Vec<u8>>) -> Result<Vec<String>, ChainClientError> {
    let Some(raw) = value else {
        return Ok(vec![]);
    };
    let mut bytes = raw.as_slice();
    let decoded = <Vec<Vec<u8>> as Decode>::decode(&mut bytes)
        .map_err(|error| ChainClientError::InvalidData(format!("anchor owner index: {error}")))?;
    if !bytes.is_empty() {
        return Err(ChainClientError::InvalidData(
            "anchor owner index contains trailing bytes".to_string(),
        ));
    }
    Ok(decoded.into_iter().map(|value| bytes_to_string(&value)).collect())
}

fn map_anchor_record(record: RawAnchorRecord) -> AnchorRecord {
    AnchorRecord {
        anchor_id: bytes_to_string(&record.anchor_id),
        owner: bytes_to_string(&record.owner),
        artifact_type: record.artifact_type,
        encrypted_reference: bytes_to_string(&record.reference),
        content_hash_hex: to_hex_hash(record.content_hash),
        status: record.status,
        version: record.version,
        created_block: record.created_block,
        updated_block: record.updated_block,
    }
}

fn bytes_to_string(value: &[u8]) -> String {
    String::from_utf8_lossy(value).to_string()
}

fn to_hex_hash(hash: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(hash.as_ref()))
}

fn decode_prefixed_hex(value: &str, field_name: &str) -> Result<Vec<u8>, ChainClientError> {
    let normalized = value.trim();
    let normalized = normalized
        .strip_prefix("0x")
        .or_else(|| normalized.strip_prefix("0X"))
        .unwrap_or(normalized);
    let bytes = hex::decode(normalized).map_err(|error| {
        ChainClientError::InvalidData(format!("invalid {field_name} hex: {error}"))
    })?;
    if bytes.is_empty() {
        return Err(ChainClientError::InvalidData(format!(
            "{field_name} cannot be empty",
        )));
    }
    Ok(bytes)
}

fn decode_anchor_hash_hex(value: &str) -> Result<Vec<u8>, ChainClientError> {
    let trimmed = value.trim();
    let normalized =
        if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
            trimmed.to_string()
        } else {
            format!("0x{trimmed}")
        };
    let bytes = decode_prefixed_hex(&normalized, "anchor content hash")?;
    if bytes.len() != 32 {
        return Err(ChainClientError::InvalidData(format!(
            "anchor content hash must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

fn normalize_hex_hash(value: &str) -> Result<String, ChainClientError> {
    let parsed = parse_h256_hex(value)?;
    Ok(to_hex_hash(parsed))
}

fn parse_h256_hex(value: &str) -> Result<H256, ChainClientError> {
    let normalized = value.trim().trim_start_matches("0x");
    let bytes = hex::decode(normalized)
        .map_err(|error| ChainClientError::InvalidData(format!("invalid hex hash: {error}")))?;
    if bytes.len() != 32 {
        return Err(ChainClientError::InvalidData(format!(
            "invalid hash length: expected 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut output = [0u8; 32];
    output.copy_from_slice(&bytes);
    Ok(H256(output))
}

fn parse_subxt_account_id(value: &str) -> Result<SubxtAccountId32, ChainClientError> {
    let account = SpAccountId32::from_ss58check(value).map_err(|error| {
        ChainClientError::InvalidData(format!("invalid signer account SS58: {error}"))
    })?;
    Ok(SubxtAccountId32(account.into()))
}

fn timestamp_from_unix_millis(value: u64) -> chrono::DateTime<Utc> {
    let millis = i64::try_from(value).unwrap_or(i64::MAX);
    chrono::DateTime::<Utc>::from_timestamp_millis(millis).unwrap_or_else(Utc::now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use subxt::ext::codec::{Compact, Decode, Encode};

    fn lifecycle_input(did: &str, method_id: &str, public_key_multibase: &str) -> DidDocumentInput {
        DidDocumentInput {
            did: did.to_string(),
            verification_methods: vec![VerificationMethodInput {
                id: method_id.to_string(),
                controller: did.to_string(),
                key_type: "ed25519".to_string(),
                public_key_multibase: public_key_multibase.to_string(),
            }],
            authentication: vec![method_id.to_string()],
            assertion_method: vec![method_id.to_string()],
            services: vec![],
            actor: did.to_string(),
        }
    }

    fn unique_test_did() -> String {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time after unix epoch")
            .as_millis();
        format!("did:dtg:dev:chain-client-{millis}")
    }

    #[test]
    fn operation_mapping_matches_expected_actions() {
        assert_eq!(map_operation(0), DidAction::Created);
        assert_eq!(map_operation(1), DidAction::Updated);
        assert_eq!(map_operation(2), DidAction::KeyRotated);
        assert_eq!(map_operation(3), DidAction::Deactivated);
        assert_eq!(map_operation(4), DidAction::Recovered);
    }

    #[test]
    fn key_type_mapping_defaults_to_ed25519() {
        assert_eq!(parse_key_type("sr25519"), KeyType::Sr25519);
        assert_eq!(parse_key_type("secp256k1"), KeyType::Secp256k1);
        assert_eq!(parse_key_type("ed25519"), KeyType::Ed25519);
        assert_eq!(parse_key_type("unknown"), KeyType::Ed25519);
    }

    #[test]
    fn retry_classification_detects_nonce_conflict_and_transient_errors() {
        assert_eq!(
            retry_classification("Priority is too low: (2 vs 4)"),
            RetryClass::NonceConflict
        );
        assert!(is_retryable_submit_error("Priority is too low: (2 vs 4)"));
        assert!(is_retryable_submit_error("rpc connection closed by peer"));
        assert!(!is_retryable_submit_error(
            "Module error: Some(\"DidAlreadyExists\")"
        ));
    }

    #[test]
    fn retry_backoff_scales_exponentially_with_cap() {
        let base = Duration::from_millis(100);
        assert_eq!(retry_backoff(base, 1), Duration::from_millis(100));
        assert_eq!(retry_backoff(base, 2), Duration::from_millis(200));
        assert_eq!(retry_backoff(base, 3), Duration::from_millis(400));
        assert_eq!(retry_backoff(base, 7), Duration::from_millis(3_200));
        assert_eq!(retry_backoff(base, 8), Duration::from_millis(3_200));
    }

    #[test]
    fn signer_from_invalid_uri_returns_invalid_data_error() {
        let error = Sr25519PairSigner::from_uri("not-a-valid-uri").expect_err("invalid signer URI");
        assert!(matches!(error, ChainClientError::InvalidData(_)));
    }

    #[test]
    fn hash_and_account_parsers_validate_input() {
        assert!(parse_h256_hex("0x1234").is_err());
        let normalized = normalize_hex_hash(
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .expect("normalize hex hash");
        assert_eq!(
            normalized,
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );

        let invalid_account = parse_subxt_account_id("not-an-ss58-account");
        assert!(matches!(
            invalid_account,
            Err(ChainClientError::InvalidData(_))
        ));
    }

    #[test]
    fn decode_controller_accounts_maps_to_did_pkh_identifiers() {
        let encoded = vec![SubxtAccountId32([1u8; 32])].encode();
        let controllers =
            decode_controller_accounts(Some(encoded)).expect("decode controller accounts");
        assert_eq!(controllers.len(), 1);
        assert!(controllers[0].starts_with("did:pkh:polkadot:"));
    }

    #[test]
    fn tx_intent_hex_decoding_helpers_validate_input() {
        let intent = TxIntent {
            operation: "did.create".to_string(),
            did: "did:dtg:dev:test".to_string(),
            signer_account: "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".to_string(),
            signer_payload_hex: "0x010203".to_string(),
            call_data_hex: "0x0405".to_string(),
            nonce: 1,
            genesis_hash: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
            spec_version: 1,
            transaction_version: 1,
        };

        assert_eq!(
            intent
                .signer_payload_bytes()
                .expect("decode signer payload"),
            vec![1, 2, 3]
        );
        assert_eq!(
            intent.call_data_bytes().expect("decode call data"),
            vec![4, 5]
        );

        let invalid = TxIntent {
            signer_payload_hex: "0xz-not-hex".to_string(),
            ..intent
        };
        assert!(matches!(
            invalid.signer_payload_bytes(),
            Err(ChainClientError::InvalidData(_))
        ));
    }

    #[test]
    fn build_signed_extrinsic_from_tx_intent_rejects_signer_account_mismatch() {
        let signer = Sr25519PairSigner::from_uri("//Alice").expect("load signer");
        let intent = TxIntent {
            operation: "did.create".to_string(),
            did: "did:dtg:dev:test".to_string(),
            signer_account: "5FHneW46xGXgs5mUiveU4sbTyGBzmto4fM6Y4fNfJ4W7Dty7".to_string(),
            signer_payload_hex: "0x01020304".to_string(),
            call_data_hex: "0x05060708".to_string(),
            nonce: 1,
            genesis_hash: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
            spec_version: 1,
            transaction_version: 1,
        };

        let error = build_signed_extrinsic_hex_from_tx_intent(&intent, &signer)
            .expect_err("mismatched signer account must fail");
        assert!(matches!(error, ChainClientError::InvalidData(_)));
    }

    #[test]
    fn build_signed_extrinsic_from_tx_intent_encodes_length_prefix_and_call_data() {
        let signer = Sr25519PairSigner::from_uri("//Alice").expect("load signer");
        let signer_account = signer.account_ss58();
        let call_data = vec![0x99, 0x88, 0x77, 0x66];
        let intent = TxIntent {
            operation: "did.update".to_string(),
            did: "did:dtg:dev:test".to_string(),
            signer_account,
            signer_payload_hex: "0x01020304".to_string(),
            call_data_hex: format!("0x{}", hex::encode(&call_data)),
            nonce: 42,
            genesis_hash: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
            spec_version: 1,
            transaction_version: 1,
        };

        let signed_extrinsic_hex = build_signed_extrinsic_hex_from_tx_intent(&intent, &signer)
            .expect("build signed extrinsic");
        let encoded = decode_prefixed_hex(&signed_extrinsic_hex, "signed extrinsic")
            .expect("decode signed extrinsic");

        let mut cursor = &encoded[..];
        let compact_len =
            Compact::<u32>::decode(&mut cursor).expect("decode compact extrinsic length");
        let expected_len = usize::try_from(compact_len.0).expect("compact len to usize");
        assert_eq!(expected_len, cursor.len());
        assert_eq!(cursor[0], 0x84);
        assert_eq!(
            &cursor[cursor.len() - call_data.len()..],
            call_data.as_slice()
        );
    }

    #[test]
    fn classify_transaction_error_maps_wallet_signing_and_metadata_failures() {
        assert!(matches!(
            classify_transaction_error("bad signature".to_string()),
            ChainClientError::InvalidSignature(_)
        ));
        assert!(matches!(
            classify_transaction_error("Priority is too low: (2 vs 4)".to_string()),
            ChainClientError::NonceConflict(_)
        ));
        assert!(matches!(
            classify_transaction_error("Invalid transaction: ancient birth block".to_string()),
            ChainClientError::MortalityMismatch(_)
        ));
        assert!(matches!(
            classify_transaction_error("invalid transaction version".to_string()),
            ChainClientError::MetadataMismatch(_)
        ));
    }

    #[test]
    fn decode_prefixed_hex_rejects_invalid_or_empty_values() {
        assert!(matches!(
            decode_prefixed_hex("0x", "signed extrinsic"),
            Err(ChainClientError::InvalidData(_))
        ));
        assert!(matches!(
            decode_prefixed_hex("0xzz", "signed extrinsic"),
            Err(ChainClientError::InvalidData(_))
        ));
    }

    #[test]
    fn decode_anchor_hash_hex_enforces_32_byte_length() {
        let valid = decode_anchor_hash_hex(&format!("0x{}", "11".repeat(32)))
            .expect("valid 32-byte hash should decode");
        assert_eq!(valid.len(), 32);

        let invalid = decode_anchor_hash_hex("0x11").expect_err("short hash should fail");
        assert!(matches!(invalid, ChainClientError::InvalidData(_)));
    }

    #[test]
    fn map_anchor_record_and_owner_index_decode_scale_payloads() {
        let raw = RawAnchorRecord {
            anchor_id: b"anchor:test:1".to_vec(),
            owner: b"did:dtg:dev:alice".to_vec(),
            artifact_type: 0,
            reference: b"enc://wallet.local/credential/1".to_vec(),
            content_hash: vec![0xAB; 32],
            status: 2,
            version: 4,
            created_block: 12,
            updated_block: 14,
        };
        let encoded = raw.encode();
        let decoded = decode_raw_anchor_record(&encoded).expect("decode anchor record");
        let mapped = map_anchor_record(decoded);
        assert_eq!(mapped.anchor_id, "anchor:test:1");
        assert_eq!(mapped.owner, "did:dtg:dev:alice");
        assert_eq!(mapped.artifact_type, 0);
        assert_eq!(mapped.status, 2);
        assert_eq!(mapped.version, 4);
        assert_eq!(
            mapped.content_hash_hex,
            format!("0x{}", "ab".repeat(32))
        );

        let index_bytes = vec![b"anchor:test:1".to_vec(), b"anchor:test:2".to_vec()].encode();
        let owner_index = decode_anchor_owner_index(Some(index_bytes)).expect("decode owner index");
        assert_eq!(
            owner_index,
            vec!["anchor:test:1".to_string(), "anchor:test:2".to_string()]
        );
    }

    #[tokio::test]
    #[ignore = "requires local devnet with did-enabled runtime"]
    async fn integration_reads_finalized_head_from_devnet() {
        let client = DidChainClient::connect(ChainClientConfig::default())
            .await
            .expect("connect chain client");
        let finalized = client
            .finalized_block_number()
            .await
            .expect("read finalized block");
        let _ = finalized;
    }

    #[tokio::test]
    #[ignore = "requires local devnet with did-enabled runtime"]
    async fn integration_submits_did_lifecycle_extrinsics_on_devnet() {
        let client = DidChainClient::connect(ChainClientConfig::default())
            .await
            .expect("connect chain client");
        let signer = Sr25519PairSigner::from_uri("//Alice").expect("load Alice signer");

        let did = unique_test_did();
        let method_v1 = format!("{did}#key-1");
        let method_v2 = format!("{did}#key-2");

        let create = client
            .submit_create_did(
                &signer,
                lifecycle_input(&did, &method_v1, "z6MkCreateKey111"),
            )
            .await
            .expect("create did");
        let update = client
            .submit_update_did(
                &signer,
                DidDocumentInput {
                    services: vec![ServiceInput {
                        id: format!("{did}#svc"),
                        service_type: "LinkedDomains".to_string(),
                        service_endpoint: "https://wallet.local".to_string(),
                    }],
                    ..lifecycle_input(&did, &method_v1, "z6MkUpdateKey222")
                },
            )
            .await
            .expect("update did");
        let rotate = client
            .submit_rotate_keys(
                &signer,
                did.clone(),
                vec![VerificationMethodInput {
                    id: method_v2.clone(),
                    controller: did.clone(),
                    key_type: "ed25519".to_string(),
                    public_key_multibase: "z6MkRotateKey333".to_string(),
                }],
                vec![method_v2.clone()],
                vec![method_v2.clone()],
                did.clone(),
            )
            .await
            .expect("rotate keys");
        let deactivate = client
            .submit_deactivate_did(&signer, did.clone(), did.clone())
            .await
            .expect("deactivate did");
        let recover = client
            .submit_recover_did(
                &signer,
                lifecycle_input(&did, &method_v2, "z6MkRecoverKey444"),
            )
            .await
            .expect("recover did");

        assert!(create.finalized);
        assert!(update.finalized);
        assert!(rotate.finalized);
        assert!(deactivate.finalized);
        assert!(recover.finalized);

        let latest_record = client
            .replay_did_record_from_events(&did, None)
            .await
            .expect("replay latest did record")
            .expect("did record should exist");
        assert_eq!(latest_record.document.id, did);
        assert_eq!(latest_record.document.version, 5);
        assert!(!latest_record.document.deactivated);

        let replay_at_create = client
            .replay_did_record_from_events(&did, Some(create.block_number))
            .await
            .expect("replay at create block")
            .expect("did must exist at create block");
        assert_eq!(replay_at_create.document.version, 1);
        assert!(!replay_at_create.document.deactivated);

        let replay_at_update = client
            .replay_did_record_from_events(&did, Some(update.block_number))
            .await
            .expect("replay at update block")
            .expect("did must exist at update block");
        assert_eq!(replay_at_update.document.version, 2);
        assert!(!replay_at_update.document.deactivated);

        let replay_at_rotate = client
            .replay_did_record_from_events(&did, Some(rotate.block_number))
            .await
            .expect("replay at rotate block")
            .expect("did must exist at rotate block");
        assert_eq!(replay_at_rotate.document.version, 3);
        assert!(!replay_at_rotate.document.deactivated);

        let replay_at_deactivate = client
            .replay_did_record_from_events(&did, Some(deactivate.block_number))
            .await
            .expect("replay at deactivate block")
            .expect("did must exist at deactivate block");
        assert_eq!(replay_at_deactivate.document.version, 4);
        assert!(replay_at_deactivate.document.deactivated);

        let replay_history = client
            .replay_did_history_from_events(&did, Some(recover.block_number))
            .await
            .expect("replay did history")
            .expect("history should exist");
        let replay_actions: Vec<DidAction> =
            replay_history.iter().map(|entry| entry.action).collect();
        assert_eq!(
            replay_actions,
            vec![
                DidAction::Created,
                DidAction::Updated,
                DidAction::KeyRotated,
                DidAction::Deactivated,
                DidAction::Recovered
            ]
        );

        let finalized = client
            .finalized_block_number()
            .await
            .expect("read finalized block");
        let future_error = client
            .replay_did_record_from_events(&did, Some(finalized.saturating_add(100)))
            .await
            .expect_err("future atBlock should fail");
        assert!(matches!(future_error, ChainClientError::InvalidData(_)));

        let actions: Vec<DidAction> = latest_record
            .history
            .iter()
            .map(|entry| entry.action)
            .collect();
        assert!(actions.contains(&DidAction::Created));
        assert!(actions.contains(&DidAction::Updated));
        assert!(actions.contains(&DidAction::KeyRotated));
        assert!(actions.contains(&DidAction::Deactivated));
        assert!(actions.contains(&DidAction::Recovered));
    }

    #[tokio::test]
    #[ignore = "requires local devnet with did-enabled runtime"]
    async fn integration_submits_and_queries_anchors_on_devnet() {
        let client = DidChainClient::connect(ChainClientConfig::default())
            .await
            .expect("connect chain client");
        let signer = Sr25519PairSigner::from_uri("//Alice").expect("load Alice signer");

        let owner = unique_test_did();
        let anchor_id = format!("anchor:{owner}:vc:1");
        let receipt = client
            .submit_upsert_anchor(
                &signer,
                AnchorInput {
                    anchor_id: anchor_id.clone(),
                    owner: owner.clone(),
                    artifact_type: 0,
                    encrypted_reference: format!("enc://wallet.local/credentials/{owner}/1"),
                    content_hash_hex: format!("0x{}", "aa".repeat(32)),
                    status: 0,
                },
            )
            .await
            .expect("submit anchor");
        assert!(receipt.finalized);

        let anchor = client
            .fetch_anchor(anchor_id.as_str(), None)
            .await
            .expect("fetch anchor")
            .expect("anchor should exist");
        assert_eq!(anchor.anchor_id, anchor_id);
        assert_eq!(anchor.owner, owner);
        assert_eq!(anchor.content_hash_hex, format!("0x{}", "aa".repeat(32)));

        let anchors = client
            .list_anchors_by_owner(anchor.owner.as_str(), None)
            .await
            .expect("list anchors");
        assert!(anchors.iter().any(|entry| entry.anchor_id == anchor.anchor_id));
    }

    #[tokio::test]
    #[ignore = "requires local devnet with did-enabled runtime"]
    async fn integration_submits_externally_signed_extrinsic_on_devnet() {
        let client = DidChainClient::connect(ChainClientConfig::default())
            .await
            .expect("connect chain client");

        let pair = sr25519::Pair::from_string("//Alice", None).expect("load Alice pair");
        let account = <SpMultiSignature as Verify>::Signer::from(pair.public()).into_account();
        let signer_account = account.to_ss58check();
        let signer_account_id = parse_subxt_account_id(&signer_account).expect("parse account");

        let did = unique_test_did();
        let method = format!("{did}#key-1");
        let input = lifecycle_input(&did, &method, "z6MkExternalSignKey111");
        let tx = parachain::tx().did().create_did(
            input.did.clone().into_bytes(),
            convert_methods(input.verification_methods.clone()),
            convert_strings(input.authentication.clone()),
            convert_strings(input.assertion_method.clone()),
            convert_services(input.services.clone()),
            input.actor.clone().into_bytes(),
        );
        let mut partial = client
            .client
            .tx()
            .create_partial(&tx, &signer_account_id, Default::default())
            .await
            .expect("create partial tx");

        let signature = pair.sign(&partial.signer_payload());
        let signed_tx = partial.sign_with_account_and_signature(
            &signer_account_id,
            &MultiSignature::Sr25519(signature.0),
        );
        let signed_extrinsic_hex = to_hex_hash(signed_tx.encoded());

        let receipt = client
            .submit_signed_extrinsic_hex(&signed_extrinsic_hex)
            .await
            .expect("submit signed extrinsic");
        assert!(receipt.finalized);

        let record = client
            .replay_did_record_from_events(&did, None)
            .await
            .expect("replay did record")
            .expect("did must exist");
        assert_eq!(record.document.id, did);
        assert_eq!(record.document.version, 1);
    }
}
