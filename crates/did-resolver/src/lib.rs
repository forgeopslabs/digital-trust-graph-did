use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use did_api_types::{
    CreateDidRequest, DeactivateDidRequest, RecoverDidRequest, RotateKeyRequest, UpdateDidRequest,
};
use did_chain_client::{
    AnchorInput, AnchorRecord, ChainClientConfig, ChainClientError, DidChainClient,
    DidDocumentInput, ServiceInput, Sr25519PairSigner, TxIntent, TxLookupStatus, TxReceipt,
    VerificationMethodInput,
};
use did_core::{CreateDidInput, DidError, DidEvent, DidRecord, KeyType, RecoverDidInput};
use did_runtime::{DidRuntime, RuntimeDispatchError};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::RwLock;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("did already exists: {0}")]
    AlreadyExists(String),
    #[error("did not found: {0}")]
    NotFound(String),
    #[error("invalid query: {0}")]
    InvalidQuery(String),
    #[error("store operation failed: {0}")]
    Operation(String),
}

#[derive(Debug, Error)]
pub enum ResolverError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Domain(#[from] DidError),
    #[error(transparent)]
    Runtime(#[from] RuntimeDispatchError),
    #[error(transparent)]
    Chain(#[from] ChainClientError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolutionMetadata {
    pub did: String,
    pub version: u64,
    pub deactivated: bool,
    pub resolved_block: Option<u64>,
    pub finalized_block: Option<u64>,
    pub resolved_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolutionResult {
    pub document: did_core::DidDocument,
    pub metadata: ResolutionMetadata,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutationTxStatus {
    pub state: String,
    pub extrinsic_hash: Option<String>,
    pub block_hash: Option<String>,
    pub block_number: Option<u64>,
    pub finalized: bool,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutationResult {
    pub record: DidRecord,
    pub tx: MutationTxStatus,
}

#[async_trait]
pub trait DidStateStore: Send + Sync {
    async fn insert(&self, record: DidRecord) -> Result<(), StoreError>;
    async fn replace(&self, record: DidRecord) -> Result<(), StoreError>;
    async fn get(&self, did: &str) -> Result<Option<DidRecord>, StoreError>;
    async fn history(&self, did: &str) -> Result<Option<Vec<DidEvent>>, StoreError>;
}

#[derive(Debug, Clone, Default)]
pub struct InMemoryDidStore {
    records: Arc<RwLock<HashMap<String, DidRecord>>>,
}

#[async_trait]
impl DidStateStore for InMemoryDidStore {
    async fn insert(&self, record: DidRecord) -> Result<(), StoreError> {
        let mut records = self.records.write().await;
        if records.contains_key(&record.document.id) {
            return Err(StoreError::AlreadyExists(record.document.id));
        }
        records.insert(record.document.id.clone(), record);
        Ok(())
    }

    async fn replace(&self, record: DidRecord) -> Result<(), StoreError> {
        let mut records = self.records.write().await;
        if !records.contains_key(&record.document.id) {
            return Err(StoreError::NotFound(record.document.id));
        }
        records.insert(record.document.id.clone(), record);
        Ok(())
    }

    async fn get(&self, did: &str) -> Result<Option<DidRecord>, StoreError> {
        let records = self.records.read().await;
        Ok(records.get(did).cloned())
    }

    async fn history(&self, did: &str) -> Result<Option<Vec<DidEvent>>, StoreError> {
        let records = self.records.read().await;
        Ok(records.get(did).map(|record| record.history.clone()))
    }
}

#[async_trait]
pub trait DidChainReader: Send + Sync {
    async fn finalized_block_number(&self) -> Result<u64, StoreError>;
    async fn record_at(
        &self,
        did: &str,
        at_block: Option<u64>,
    ) -> Result<Option<DidRecord>, StoreError>;
    async fn history_at(
        &self,
        did: &str,
        at_block: Option<u64>,
    ) -> Result<Option<Vec<DidEvent>>, StoreError>;
}

#[derive(Debug, Clone)]
struct CachedDid {
    block_number: u64,
    record: DidRecord,
}

#[derive(Debug, Clone)]
pub struct CachedChainResolver<R>
where
    R: DidChainReader,
{
    reader: R,
    cache: Arc<RwLock<HashMap<String, CachedDid>>>,
}

impl<R> CachedChainResolver<R>
where
    R: DidChainReader,
{
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn resolve(&self, did: &str) -> Result<Option<ResolutionResult>, ResolverError> {
        let finalized = self.reader.finalized_block_number().await?;

        if let Some(cached) = self.cache.read().await.get(did).cloned()
            && cached.block_number == finalized
        {
            return Ok(Some(ResolutionResult {
                metadata: ResolutionMetadata {
                    did: cached.record.document.id.clone(),
                    version: cached.record.document.version,
                    deactivated: cached.record.document.deactivated,
                    resolved_block: Some(finalized),
                    finalized_block: Some(finalized),
                    resolved_at: Utc::now(),
                },
                document: cached.record.document,
            }));
        }

        let Some(record) = self.reader.record_at(did, Some(finalized)).await? else {
            return Ok(None);
        };

        self.cache.write().await.insert(
            did.to_string(),
            CachedDid {
                block_number: finalized,
                record: record.clone(),
            },
        );

        Ok(Some(ResolutionResult {
            metadata: ResolutionMetadata {
                did: record.document.id.clone(),
                version: record.document.version,
                deactivated: record.document.deactivated,
                resolved_block: Some(finalized),
                finalized_block: Some(finalized),
                resolved_at: Utc::now(),
            },
            document: record.document,
        }))
    }

    pub async fn history(&self, did: &str) -> Result<Option<Vec<DidEvent>>, ResolverError> {
        let finalized = self.reader.finalized_block_number().await?;
        self.reader
            .history_at(did, Some(finalized))
            .await
            .map_err(ResolverError::from)
    }
}

#[derive(Debug, Clone)]
pub struct DidRuntimeReader {
    runtime: Arc<RwLock<DidRuntime>>,
}

impl DidRuntimeReader {
    pub fn new(runtime: Arc<RwLock<DidRuntime>>) -> Self {
        Self { runtime }
    }
}

#[async_trait]
impl DidChainReader for DidRuntimeReader {
    async fn finalized_block_number(&self) -> Result<u64, StoreError> {
        Ok(self.runtime.read().await.finalized_block_number())
    }

    async fn record_at(
        &self,
        did: &str,
        at_block: Option<u64>,
    ) -> Result<Option<DidRecord>, StoreError> {
        Ok(self
            .runtime
            .read()
            .await
            .replay_did_record_at(did, at_block))
    }

    async fn history_at(
        &self,
        did: &str,
        at_block: Option<u64>,
    ) -> Result<Option<Vec<DidEvent>>, StoreError> {
        Ok(self
            .runtime
            .read()
            .await
            .replay_did_history_at(did, at_block))
    }
}

#[derive(Clone)]
pub struct SubxtDidChainReader {
    client: Arc<RwLock<DidChainClient>>,
    client_config: ChainClientConfig,
}

impl SubxtDidChainReader {
    pub fn new(client: DidChainClient) -> Self {
        Self {
            client_config: client.config().clone(),
            client: Arc::new(RwLock::new(client)),
        }
    }

    async fn reconnect(&self) -> Result<(), ChainClientError> {
        let mut client = self.client.write().await;
        *client = DidChainClient::connect(self.client_config.clone()).await?;
        Ok(())
    }

    async fn finalized_block_number_raw(&self) -> Result<u32, ChainClientError> {
        let client = self.client.read().await;
        client.finalized_block_number().await
    }

    async fn replay_record_raw(
        &self,
        did: &str,
        at_block: Option<u32>,
    ) -> Result<Option<DidRecord>, ChainClientError> {
        let client = self.client.read().await;
        client.replay_did_record_from_events(did, at_block).await
    }

    async fn replay_history_raw(
        &self,
        did: &str,
        at_block: Option<u32>,
    ) -> Result<Option<Vec<DidEvent>>, ChainClientError> {
        let client = self.client.read().await;
        client.replay_did_history_from_events(did, at_block).await
    }

    async fn submit_upsert_anchor(
        &self,
        signer: &Sr25519PairSigner,
        input: AnchorInput,
    ) -> Result<TxReceipt, ChainClientError> {
        let first = {
            let client = self.client.read().await;
            client.submit_upsert_anchor(signer, input.clone()).await
        };
        match first {
            Ok(receipt) => Ok(receipt),
            Err(error) if is_reconnectable_chain_error(&error) => {
                self.reconnect().await?;
                let client = self.client.read().await;
                client.submit_upsert_anchor(signer, input).await
            }
            Err(error) => Err(error),
        }
    }

    async fn fetch_anchor_raw(
        &self,
        anchor_id: &str,
        at_block: Option<u32>,
    ) -> Result<Option<AnchorRecord>, ChainClientError> {
        let first = {
            let client = self.client.read().await;
            client.fetch_anchor(anchor_id, at_block).await
        };
        match first {
            Ok(anchor) => Ok(anchor),
            Err(error) if is_reconnectable_chain_error(&error) => {
                self.reconnect().await?;
                let client = self.client.read().await;
                client.fetch_anchor(anchor_id, at_block).await
            }
            Err(error) => Err(error),
        }
    }

    async fn list_anchors_by_owner_raw(
        &self,
        owner: &str,
        at_block: Option<u32>,
    ) -> Result<Vec<AnchorRecord>, ChainClientError> {
        let first = {
            let client = self.client.read().await;
            client.list_anchors_by_owner(owner, at_block).await
        };
        match first {
            Ok(anchors) => Ok(anchors),
            Err(error) if is_reconnectable_chain_error(&error) => {
                self.reconnect().await?;
                let client = self.client.read().await;
                client.list_anchors_by_owner(owner, at_block).await
            }
            Err(error) => Err(error),
        }
    }

    async fn build_create_did_intent(
        &self,
        signer_account: &str,
        input: DidDocumentInput,
    ) -> Result<TxIntent, ChainClientError> {
        let first = {
            let client = self.client.read().await;
            client
                .build_create_did_intent(signer_account, input.clone())
                .await
        };
        match first {
            Ok(intent) => Ok(intent),
            Err(error) if is_reconnectable_chain_error(&error) => {
                self.reconnect().await?;
                let client = self.client.read().await;
                client.build_create_did_intent(signer_account, input).await
            }
            Err(error) => Err(error),
        }
    }

    async fn build_update_did_intent(
        &self,
        signer_account: &str,
        input: DidDocumentInput,
    ) -> Result<TxIntent, ChainClientError> {
        let first = {
            let client = self.client.read().await;
            client
                .build_update_did_intent(signer_account, input.clone())
                .await
        };
        match first {
            Ok(intent) => Ok(intent),
            Err(error) if is_reconnectable_chain_error(&error) => {
                self.reconnect().await?;
                let client = self.client.read().await;
                client.build_update_did_intent(signer_account, input).await
            }
            Err(error) => Err(error),
        }
    }

    async fn build_rotate_keys_intent(
        &self,
        signer_account: &str,
        did: String,
        verification_methods: Vec<VerificationMethodInput>,
        authentication: Vec<String>,
        assertion_method: Vec<String>,
        actor: String,
    ) -> Result<TxIntent, ChainClientError> {
        let first = {
            let client = self.client.read().await;
            client
                .build_rotate_keys_intent(
                    signer_account,
                    did.clone(),
                    verification_methods.clone(),
                    authentication.clone(),
                    assertion_method.clone(),
                    actor.clone(),
                )
                .await
        };
        match first {
            Ok(intent) => Ok(intent),
            Err(error) if is_reconnectable_chain_error(&error) => {
                self.reconnect().await?;
                let client = self.client.read().await;
                client
                    .build_rotate_keys_intent(
                        signer_account,
                        did,
                        verification_methods,
                        authentication,
                        assertion_method,
                        actor,
                    )
                    .await
            }
            Err(error) => Err(error),
        }
    }

    async fn build_deactivate_did_intent(
        &self,
        signer_account: &str,
        did: String,
        actor: String,
    ) -> Result<TxIntent, ChainClientError> {
        let first = {
            let client = self.client.read().await;
            client
                .build_deactivate_did_intent(signer_account, did.clone(), actor.clone())
                .await
        };
        match first {
            Ok(intent) => Ok(intent),
            Err(error) if is_reconnectable_chain_error(&error) => {
                self.reconnect().await?;
                let client = self.client.read().await;
                client
                    .build_deactivate_did_intent(signer_account, did, actor)
                    .await
            }
            Err(error) => Err(error),
        }
    }

    async fn build_recover_did_intent(
        &self,
        signer_account: &str,
        input: DidDocumentInput,
    ) -> Result<TxIntent, ChainClientError> {
        let first = {
            let client = self.client.read().await;
            client
                .build_recover_did_intent(signer_account, input.clone())
                .await
        };
        match first {
            Ok(intent) => Ok(intent),
            Err(error) if is_reconnectable_chain_error(&error) => {
                self.reconnect().await?;
                let client = self.client.read().await;
                client.build_recover_did_intent(signer_account, input).await
            }
            Err(error) => Err(error),
        }
    }

    async fn lookup_tx_status(
        &self,
        extrinsic_hash: &str,
        block_hash: Option<&str>,
    ) -> Result<TxLookupStatus, ChainClientError> {
        let first = {
            let client = self.client.read().await;
            client.lookup_tx_status(extrinsic_hash, block_hash).await
        };
        match first {
            Ok(status) => Ok(status),
            Err(error) if is_reconnectable_chain_error(&error) => {
                self.reconnect().await?;
                let client = self.client.read().await;
                client.lookup_tx_status(extrinsic_hash, block_hash).await
            }
            Err(error) => Err(error),
        }
    }

    async fn submit_create_did(
        &self,
        signer: &Sr25519PairSigner,
        input: DidDocumentInput,
    ) -> Result<TxReceipt, ChainClientError> {
        let first = {
            let client = self.client.read().await;
            client.submit_create_did(signer, input.clone()).await
        };
        match first {
            Ok(receipt) => Ok(receipt),
            Err(error) if is_reconnectable_chain_error(&error) => {
                self.reconnect().await?;
                let client = self.client.read().await;
                client.submit_create_did(signer, input).await
            }
            Err(error) => Err(error),
        }
    }

    async fn submit_update_did(
        &self,
        signer: &Sr25519PairSigner,
        input: DidDocumentInput,
    ) -> Result<TxReceipt, ChainClientError> {
        let first = {
            let client = self.client.read().await;
            client.submit_update_did(signer, input.clone()).await
        };
        match first {
            Ok(receipt) => Ok(receipt),
            Err(error) if is_reconnectable_chain_error(&error) => {
                self.reconnect().await?;
                let client = self.client.read().await;
                client.submit_update_did(signer, input).await
            }
            Err(error) => Err(error),
        }
    }

    async fn submit_rotate_keys(
        &self,
        signer: &Sr25519PairSigner,
        did: String,
        verification_methods: Vec<VerificationMethodInput>,
        authentication: Vec<String>,
        assertion_method: Vec<String>,
        actor: String,
    ) -> Result<TxReceipt, ChainClientError> {
        let first = {
            let client = self.client.read().await;
            client
                .submit_rotate_keys(
                    signer,
                    did.clone(),
                    verification_methods.clone(),
                    authentication.clone(),
                    assertion_method.clone(),
                    actor.clone(),
                )
                .await
        };
        match first {
            Ok(receipt) => Ok(receipt),
            Err(error) if is_reconnectable_chain_error(&error) => {
                self.reconnect().await?;
                let client = self.client.read().await;
                client
                    .submit_rotate_keys(
                        signer,
                        did,
                        verification_methods,
                        authentication,
                        assertion_method,
                        actor,
                    )
                    .await
            }
            Err(error) => Err(error),
        }
    }

    async fn submit_deactivate_did(
        &self,
        signer: &Sr25519PairSigner,
        did: String,
        actor: String,
    ) -> Result<TxReceipt, ChainClientError> {
        let first = {
            let client = self.client.read().await;
            client
                .submit_deactivate_did(signer, did.clone(), actor.clone())
                .await
        };
        match first {
            Ok(receipt) => Ok(receipt),
            Err(error) if is_reconnectable_chain_error(&error) => {
                self.reconnect().await?;
                let client = self.client.read().await;
                client.submit_deactivate_did(signer, did, actor).await
            }
            Err(error) => Err(error),
        }
    }

    async fn submit_recover_did(
        &self,
        signer: &Sr25519PairSigner,
        input: DidDocumentInput,
    ) -> Result<TxReceipt, ChainClientError> {
        let first = {
            let client = self.client.read().await;
            client.submit_recover_did(signer, input.clone()).await
        };
        match first {
            Ok(receipt) => Ok(receipt),
            Err(error) if is_reconnectable_chain_error(&error) => {
                self.reconnect().await?;
                let client = self.client.read().await;
                client.submit_recover_did(signer, input).await
            }
            Err(error) => Err(error),
        }
    }
}

impl std::fmt::Debug for SubxtDidChainReader {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SubxtDidChainReader")
    }
}

fn map_chain_store_error(error: ChainClientError) -> StoreError {
    match error {
        ChainClientError::InvalidData(message) => StoreError::InvalidQuery(message),
        other => StoreError::Operation(other.to_string()),
    }
}

#[async_trait]
impl DidChainReader for SubxtDidChainReader {
    async fn finalized_block_number(&self) -> Result<u64, StoreError> {
        let first = self.finalized_block_number_raw().await;
        let finalized = match first {
            Ok(value) => value,
            Err(error) if is_reconnectable_chain_error(&error) => {
                self.reconnect().await.map_err(map_chain_store_error)?;
                self.finalized_block_number_raw()
                    .await
                    .map_err(map_chain_store_error)?
            }
            Err(error) => return Err(map_chain_store_error(error)),
        };

        Ok(u64::from(finalized))
    }

    async fn record_at(
        &self,
        did: &str,
        at_block: Option<u64>,
    ) -> Result<Option<DidRecord>, StoreError> {
        let at_block = at_block
            .map(u32::try_from)
            .transpose()
            .map_err(|error| StoreError::InvalidQuery(error.to_string()))?;
        let first = self.replay_record_raw(did, at_block).await;
        match first {
            Ok(record) => Ok(record),
            Err(error) if is_reconnectable_chain_error(&error) => {
                self.reconnect().await.map_err(map_chain_store_error)?;
                self.replay_record_raw(did, at_block)
                    .await
                    .map_err(map_chain_store_error)
            }
            Err(error) => Err(map_chain_store_error(error)),
        }
    }

    async fn history_at(
        &self,
        did: &str,
        at_block: Option<u64>,
    ) -> Result<Option<Vec<DidEvent>>, StoreError> {
        let at_block = at_block
            .map(u32::try_from)
            .transpose()
            .map_err(|error| StoreError::InvalidQuery(error.to_string()))?;
        let first = self.replay_history_raw(did, at_block).await;
        match first {
            Ok(history) => Ok(history),
            Err(error) if is_reconnectable_chain_error(&error) => {
                self.reconnect().await.map_err(map_chain_store_error)?;
                self.replay_history_raw(did, at_block)
                    .await
                    .map_err(map_chain_store_error)
            }
            Err(error) => Err(map_chain_store_error(error)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ChainResolverEngine {
    chain_reader: SubxtDidChainReader,
    cached_chain_resolver: CachedChainResolver<SubxtDidChainReader>,
    signer: Option<Sr25519PairSigner>,
}

impl ChainResolverEngine {
    pub fn new(client: DidChainClient) -> Self {
        let chain_reader = SubxtDidChainReader::new(client);
        let cached_chain_resolver = CachedChainResolver::new(chain_reader.clone());
        Self {
            chain_reader,
            cached_chain_resolver,
            signer: None,
        }
    }

    pub fn with_signer(client: DidChainClient, signer: Sr25519PairSigner) -> Self {
        let mut engine = Self::new(client);
        engine.signer = Some(signer);
        engine
    }

    fn signer_required(&self) -> Result<&Sr25519PairSigner, ResolverError> {
        self.signer.as_ref().ok_or_else(|| {
            ResolverError::Store(StoreError::Operation(
                "chain signer is disabled; use wallet tx-intent flow".to_string(),
            ))
        })
    }

    pub async fn create_did_tx_intent(
        &self,
        signer_account: &str,
        request: CreateDidRequest,
    ) -> Result<TxIntent, ResolverError> {
        let did = request.did.clone();
        if self.chain_reader.record_at(&did, None).await?.is_some() {
            return Err(ResolverError::Store(StoreError::AlreadyExists(did)));
        }

        let actor = request.actor.clone();
        let planned_record = DidRecord::create(CreateDidInput {
            did: request.did,
            controller: request.controller,
            controllers: request.controllers,
            also_known_as: request.also_known_as,
            verification_method: request.verification_method,
            authentication: request.authentication,
            assertion_method: request.assertion_method,
            key_agreement: request.key_agreement,
            capability_invocation: request.capability_invocation,
            capability_delegation: request.capability_delegation,
            service: request.service,
            recovery_commitment: request.recovery_commitment,
            actor,
        })?;
        let chain_input = document_to_chain_input(&planned_record.document, request.actor);
        self.chain_reader
            .build_create_did_intent(signer_account, chain_input)
            .await
            .map_err(ResolverError::from)
    }

    pub async fn update_did_tx_intent(
        &self,
        signer_account: &str,
        did: &str,
        request: UpdateDidRequest,
    ) -> Result<TxIntent, ResolverError> {
        let mut current = self.fetch_required_record(did).await?;
        current.apply_update(request.patch, request.prev_version, request.actor.clone())?;
        let chain_input = document_to_chain_input(&current.document, request.actor);
        self.chain_reader
            .build_update_did_intent(signer_account, chain_input)
            .await
            .map_err(ResolverError::from)
    }

    pub async fn rotate_key_tx_intent(
        &self,
        signer_account: &str,
        did: &str,
        request: RotateKeyRequest,
    ) -> Result<TxIntent, ResolverError> {
        let mut current = self.fetch_required_record(did).await?;
        let actor = request.actor.clone();
        current.rotate_key(
            &request.previous_key_id,
            request.replacement,
            request.prev_version,
            actor.clone(),
        )?;

        self.chain_reader
            .build_rotate_keys_intent(
                signer_account,
                current.document.id.clone(),
                map_verification_methods(&current.document.verification_method),
                current.document.authentication.clone(),
                current.document.assertion_method.clone(),
                actor,
            )
            .await
            .map_err(ResolverError::from)
    }

    pub async fn deactivate_did_tx_intent(
        &self,
        signer_account: &str,
        did: &str,
        request: DeactivateDidRequest,
    ) -> Result<TxIntent, ResolverError> {
        let mut current = self.fetch_required_record(did).await?;
        current.deactivate(request.prev_version, request.actor.clone())?;
        self.chain_reader
            .build_deactivate_did_intent(signer_account, current.document.id.clone(), request.actor)
            .await
            .map_err(ResolverError::from)
    }

    pub async fn recover_did_tx_intent(
        &self,
        signer_account: &str,
        did: &str,
        request: RecoverDidRequest,
    ) -> Result<TxIntent, ResolverError> {
        let mut current = self.fetch_required_record(did).await?;
        let RecoverDidRequest {
            replacement_methods,
            authentication,
            assertion_method,
            key_agreement,
            capability_invocation,
            capability_delegation,
            also_known_as,
            controller,
            controllers,
            prev_version,
            recovery_proof,
            actor,
        } = request;

        current.recover(RecoverDidInput {
            replacement_methods,
            authentication,
            assertion_method,
            key_agreement,
            capability_invocation,
            capability_delegation,
            also_known_as,
            controller,
            controllers,
            prev_version,
            recovery_proof,
            actor: actor.clone(),
        })?;

        let chain_input = document_to_chain_input(&current.document, actor);
        self.chain_reader
            .build_recover_did_intent(signer_account, chain_input)
            .await
            .map_err(ResolverError::from)
    }

    pub async fn tx_status(
        &self,
        extrinsic_hash: &str,
        block_hash: Option<&str>,
    ) -> Result<TxLookupStatus, ResolverError> {
        self.chain_reader
            .lookup_tx_status(extrinsic_hash, block_hash)
            .await
            .map_err(ResolverError::from)
    }

    pub async fn upsert_anchor(
        &self,
        input: AnchorInput,
    ) -> Result<(AnchorRecord, MutationTxStatus), ResolverError> {
        let signer = self.signer_required()?;
        let anchor_id = input.anchor_id.clone();
        let receipt = self
            .chain_reader
            .submit_upsert_anchor(signer, input)
            .await
            .map_err(ResolverError::from)?;
        let anchor = self
            .chain_reader
            .fetch_anchor_raw(anchor_id.as_str(), None)
            .await
            .map_err(ResolverError::from)?
            .ok_or_else(|| {
                ResolverError::Store(StoreError::Operation(format!(
                    "anchor not found after mutation: {anchor_id}"
                )))
            })?;
        Ok((anchor, MutationTxStatus::from_receipt(receipt)))
    }

    pub async fn anchor(
        &self,
        anchor_id: &str,
        at_block: Option<u64>,
    ) -> Result<Option<AnchorRecord>, ResolverError> {
        let at_block = at_block
            .map(u32::try_from)
            .transpose()
            .map_err(|error| StoreError::InvalidQuery(error.to_string()))?;
        self.chain_reader
            .fetch_anchor_raw(anchor_id, at_block)
            .await
            .map_err(ResolverError::from)
    }

    pub async fn anchors_by_owner(
        &self,
        owner: &str,
        at_block: Option<u64>,
    ) -> Result<Vec<AnchorRecord>, ResolverError> {
        let at_block = at_block
            .map(u32::try_from)
            .transpose()
            .map_err(|error| StoreError::InvalidQuery(error.to_string()))?;
        self.chain_reader
            .list_anchors_by_owner_raw(owner, at_block)
            .await
            .map_err(ResolverError::from)
    }

    pub async fn create_did(
        &self,
        request: CreateDidRequest,
    ) -> Result<MutationResult, ResolverError> {
        let did = request.did.clone();
        if self.chain_reader.record_at(&did, None).await?.is_some() {
            return Err(ResolverError::Store(StoreError::AlreadyExists(did)));
        }

        let actor = request.actor.clone();
        let planned_record = DidRecord::create(CreateDidInput {
            did: request.did,
            controller: request.controller,
            controllers: request.controllers,
            also_known_as: request.also_known_as,
            verification_method: request.verification_method,
            authentication: request.authentication,
            assertion_method: request.assertion_method,
            key_agreement: request.key_agreement,
            capability_invocation: request.capability_invocation,
            capability_delegation: request.capability_delegation,
            service: request.service,
            recovery_commitment: request.recovery_commitment,
            actor,
        })?;
        let expected_version = planned_record.document.version;
        let chain_input = document_to_chain_input(&planned_record.document, request.actor);
        let signer = self.signer_required()?;

        match self
            .chain_reader
            .submit_create_did(signer, chain_input)
            .await
        {
            Ok(receipt) => self.finish_mutation(&did, receipt).await,
            Err(error) => {
                self.reconcile_mutation_after_error(&did, error, expected_version, Some(false))
                    .await
            }
        }
    }

    pub async fn update_did(
        &self,
        did: &str,
        request: UpdateDidRequest,
    ) -> Result<MutationResult, ResolverError> {
        let mut current = self.fetch_required_record(did).await?;
        current.apply_update(request.patch, request.prev_version, request.actor.clone())?;

        let expected_version = current.document.version;
        let chain_input = document_to_chain_input(&current.document, request.actor);
        let signer = self.signer_required()?;
        match self
            .chain_reader
            .submit_update_did(signer, chain_input)
            .await
        {
            Ok(receipt) => self.finish_mutation(did, receipt).await,
            Err(error) => {
                self.reconcile_mutation_after_error(did, error, expected_version, Some(false))
                    .await
            }
        }
    }

    pub async fn rotate_key(
        &self,
        did: &str,
        request: RotateKeyRequest,
    ) -> Result<MutationResult, ResolverError> {
        let mut current = self.fetch_required_record(did).await?;
        let actor = request.actor.clone();
        current.rotate_key(
            &request.previous_key_id,
            request.replacement,
            request.prev_version,
            actor.clone(),
        )?;

        let expected_version = current.document.version;
        let chain_did = current.document.id.clone();
        let signer = self.signer_required()?;
        match self
            .chain_reader
            .submit_rotate_keys(
                signer,
                chain_did,
                map_verification_methods(&current.document.verification_method),
                current.document.authentication.clone(),
                current.document.assertion_method.clone(),
                actor,
            )
            .await
        {
            Ok(receipt) => self.finish_mutation(did, receipt).await,
            Err(error) => {
                self.reconcile_mutation_after_error(did, error, expected_version, Some(false))
                    .await
            }
        }
    }

    pub async fn deactivate(
        &self,
        did: &str,
        request: DeactivateDidRequest,
    ) -> Result<MutationResult, ResolverError> {
        let mut current = self.fetch_required_record(did).await?;
        current.deactivate(request.prev_version, request.actor.clone())?;
        let expected_version = current.document.version;
        let signer = self.signer_required()?;

        match self
            .chain_reader
            .submit_deactivate_did(signer, current.document.id.clone(), request.actor)
            .await
        {
            Ok(receipt) => self.finish_mutation(did, receipt).await,
            Err(error) => {
                self.reconcile_mutation_after_error(did, error, expected_version, Some(true))
                    .await
            }
        }
    }

    pub async fn recover(
        &self,
        did: &str,
        request: RecoverDidRequest,
    ) -> Result<MutationResult, ResolverError> {
        let mut current = self.fetch_required_record(did).await?;
        let RecoverDidRequest {
            replacement_methods,
            authentication,
            assertion_method,
            key_agreement,
            capability_invocation,
            capability_delegation,
            also_known_as,
            controller,
            controllers,
            prev_version,
            recovery_proof,
            actor,
        } = request;

        current.recover(RecoverDidInput {
            replacement_methods,
            authentication,
            assertion_method,
            key_agreement,
            capability_invocation,
            capability_delegation,
            also_known_as,
            controller,
            controllers,
            prev_version,
            recovery_proof,
            actor: actor.clone(),
        })?;
        let expected_version = current.document.version;
        let chain_input = document_to_chain_input(&current.document, actor);
        let signer = self.signer_required()?;
        match self
            .chain_reader
            .submit_recover_did(signer, chain_input)
            .await
        {
            Ok(receipt) => self.finish_mutation(did, receipt).await,
            Err(error) => {
                self.reconcile_mutation_after_error(did, error, expected_version, Some(false))
                    .await
            }
        }
    }

    pub async fn resolve(
        &self,
        did: &str,
        at_block: Option<u64>,
    ) -> Result<Option<ResolutionResult>, ResolverError> {
        match at_block {
            None => self.cached_chain_resolver.resolve(did).await,
            Some(target_block) => {
                let finalized = self.chain_reader.finalized_block_number().await?;
                if target_block > finalized {
                    return Err(ResolverError::Store(StoreError::InvalidQuery(format!(
                        "atBlock ({target_block}) exceeds finalized block ({finalized})"
                    ))));
                }
                let Some(record) = self.chain_reader.record_at(did, Some(target_block)).await?
                else {
                    return Ok(None);
                };

                Ok(Some(ResolutionResult {
                    metadata: ResolutionMetadata {
                        did: record.document.id.clone(),
                        version: record.document.version,
                        deactivated: record.document.deactivated,
                        resolved_block: Some(target_block),
                        finalized_block: Some(finalized),
                        resolved_at: Utc::now(),
                    },
                    document: record.document,
                }))
            }
        }
    }

    pub async fn history(
        &self,
        did: &str,
        at_block: Option<u64>,
    ) -> Result<Option<Vec<DidEvent>>, ResolverError> {
        let finalized = self.chain_reader.finalized_block_number().await?;
        let target_block = at_block.unwrap_or(finalized);
        if target_block > finalized {
            return Err(ResolverError::Store(StoreError::InvalidQuery(format!(
                "atBlock ({target_block}) exceeds finalized block ({finalized})"
            ))));
        }
        self.chain_reader
            .history_at(did, Some(target_block))
            .await
            .map_err(ResolverError::from)
    }

    pub async fn finalized_block_number(&self) -> Result<u64, ResolverError> {
        self.chain_reader
            .finalized_block_number()
            .await
            .map_err(ResolverError::from)
    }

    async fn fetch_required_record(&self, did: &str) -> Result<DidRecord, ResolverError> {
        self.chain_reader
            .record_at(did, None)
            .await?
            .ok_or_else(|| ResolverError::Store(StoreError::NotFound(did.to_string())))
    }

    async fn finish_mutation(
        &self,
        did: &str,
        receipt: TxReceipt,
    ) -> Result<MutationResult, ResolverError> {
        let record = self.fetch_required_record(did).await?;
        Ok(MutationResult {
            record,
            tx: MutationTxStatus::from_receipt(receipt),
        })
    }

    async fn reconcile_mutation_after_error(
        &self,
        did: &str,
        error: ChainClientError,
        expected_min_version: u64,
        expected_deactivated: Option<bool>,
    ) -> Result<MutationResult, ResolverError> {
        if !is_ambiguous_chain_error(&error) {
            return Err(ResolverError::Chain(error));
        }

        if let Some(record) = self.chain_reader.record_at(did, None).await?
            && record.document.version >= expected_min_version
            && expected_deactivated.is_none_or(|value| record.document.deactivated == value)
        {
            return Ok(MutationResult {
                record,
                tx: MutationTxStatus::reconciled(error.to_string()),
            });
        }

        Err(ResolverError::Chain(error))
    }
}

impl MutationTxStatus {
    fn from_receipt(receipt: TxReceipt) -> Self {
        Self {
            state: "finalized".to_string(),
            extrinsic_hash: Some(receipt.extrinsic_hash),
            block_hash: Some(receipt.block_hash),
            block_number: Some(u64::from(receipt.block_number)),
            finalized: receipt.finalized,
            detail: None,
        }
    }

    fn reconciled(detail: String) -> Self {
        Self {
            state: "reconciled".to_string(),
            extrinsic_hash: None,
            block_hash: None,
            block_number: None,
            finalized: false,
            detail: Some(detail),
        }
    }
}

fn document_to_chain_input(document: &did_core::DidDocument, actor: String) -> DidDocumentInput {
    DidDocumentInput {
        did: document.id.clone(),
        verification_methods: map_verification_methods(&document.verification_method),
        authentication: document.authentication.clone(),
        assertion_method: document.assertion_method.clone(),
        services: document
            .service
            .iter()
            .map(|entry| ServiceInput {
                id: entry.id.clone(),
                service_type: entry.service_type.clone(),
                service_endpoint: entry.service_endpoint.to_string(),
            })
            .collect(),
        actor,
    }
}

fn map_verification_methods(
    methods: &[did_core::VerificationMethod],
) -> Vec<VerificationMethodInput> {
    methods
        .iter()
        .map(|method| VerificationMethodInput {
            id: method.id.clone(),
            controller: method.controller.clone(),
            key_type: key_type_name(method.key_type).to_string(),
            public_key_multibase: method.public_key_multibase.clone(),
        })
        .collect()
}

fn key_type_name(key_type: KeyType) -> &'static str {
    match key_type {
        KeyType::Ed25519 => "ed25519",
        KeyType::Sr25519 => "sr25519",
        KeyType::Secp256k1 => "secp256k1",
    }
}

fn is_reconnectable_chain_error(error: &ChainClientError) -> bool {
    match error {
        ChainClientError::Connection(_) | ChainClientError::RequestTimeout => true,
        ChainClientError::Rpc(message) => is_retryable_rpc_message(message),
        ChainClientError::TxTimeout
        | ChainClientError::NotFound(_)
        | ChainClientError::InvalidData(_)
        | ChainClientError::InvalidSignature(_)
        | ChainClientError::NonceConflict(_)
        | ChainClientError::MortalityMismatch(_)
        | ChainClientError::MetadataMismatch(_) => false,
    }
}

fn is_ambiguous_chain_error(error: &ChainClientError) -> bool {
    match error {
        ChainClientError::TxTimeout
        | ChainClientError::RequestTimeout
        | ChainClientError::NonceConflict(_) => true,
        ChainClientError::Rpc(message) => is_retryable_rpc_message(message),
        _ => false,
    }
}

fn is_retryable_rpc_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    [
        "priority is too low",
        "invalid transaction: stale",
        "transaction is outdated",
        "already imported",
        "future",
        "timeout",
        "temporarily unavailable",
        "connection",
        "disconnected",
        "closed",
        "restart required",
        "reorg",
    ]
    .iter()
    .any(|token| lower.contains(token))
}

#[derive(Debug, Clone)]
pub struct RuntimeResolverEngine {
    runtime: Arc<RwLock<DidRuntime>>,
    chain_reader: DidRuntimeReader,
    cached_chain_resolver: CachedChainResolver<DidRuntimeReader>,
}

impl RuntimeResolverEngine {
    pub fn new(runtime: Arc<RwLock<DidRuntime>>) -> Self {
        let chain_reader = DidRuntimeReader::new(runtime.clone());
        let cached_chain_resolver = CachedChainResolver::new(chain_reader.clone());

        Self {
            runtime,
            chain_reader,
            cached_chain_resolver,
        }
    }

    pub async fn ensure_min_balance(&self, account: &str, amount: u128) {
        let mut runtime = self.runtime.write().await;
        let current = runtime.balance_of(account);
        if current < amount {
            runtime.fund_account(account.to_string(), amount - current);
        }
    }

    pub async fn create_did(&self, request: CreateDidRequest) -> Result<DidRecord, ResolverError> {
        let did = request.did.clone();
        let actor = request.actor.clone();

        {
            let mut runtime = self.runtime.write().await;
            runtime.did_create(&actor, request)?;
        }

        self.chain_reader
            .record_at(&did, None)
            .await?
            .ok_or(ResolverError::Store(StoreError::NotFound(did)))
    }

    pub async fn update_did(
        &self,
        did: &str,
        request: UpdateDidRequest,
    ) -> Result<DidRecord, ResolverError> {
        let actor = request.actor.clone();
        {
            let mut runtime = self.runtime.write().await;
            runtime.did_update(&actor, did, request)?;
        }

        self.chain_reader
            .record_at(did, None)
            .await?
            .ok_or(ResolverError::Store(StoreError::NotFound(did.to_string())))
    }

    pub async fn rotate_key(
        &self,
        did: &str,
        request: RotateKeyRequest,
    ) -> Result<DidRecord, ResolverError> {
        let actor = request.actor.clone();
        {
            let mut runtime = self.runtime.write().await;
            runtime.did_rotate_key(&actor, did, request)?;
        }

        self.chain_reader
            .record_at(did, None)
            .await?
            .ok_or(ResolverError::Store(StoreError::NotFound(did.to_string())))
    }

    pub async fn deactivate(
        &self,
        did: &str,
        request: DeactivateDidRequest,
    ) -> Result<DidRecord, ResolverError> {
        let actor = request.actor.clone();
        {
            let mut runtime = self.runtime.write().await;
            runtime.did_deactivate(&actor, did, request)?;
        }

        self.chain_reader
            .record_at(did, None)
            .await?
            .ok_or(ResolverError::Store(StoreError::NotFound(did.to_string())))
    }

    pub async fn recover(
        &self,
        did: &str,
        request: RecoverDidRequest,
    ) -> Result<DidRecord, ResolverError> {
        let actor = request.actor.clone();
        {
            let mut runtime = self.runtime.write().await;
            runtime.did_recover(&actor, did, request)?;
        }

        self.chain_reader
            .record_at(did, None)
            .await?
            .ok_or(ResolverError::Store(StoreError::NotFound(did.to_string())))
    }

    pub async fn resolve(
        &self,
        did: &str,
        at_block: Option<u64>,
    ) -> Result<Option<ResolutionResult>, ResolverError> {
        match at_block {
            None => self.cached_chain_resolver.resolve(did).await,
            Some(target_block) => {
                let finalized = self.chain_reader.finalized_block_number().await?;
                let Some(record) = self.chain_reader.record_at(did, Some(target_block)).await?
                else {
                    return Ok(None);
                };

                Ok(Some(ResolutionResult {
                    metadata: ResolutionMetadata {
                        did: record.document.id.clone(),
                        version: record.document.version,
                        deactivated: record.document.deactivated,
                        resolved_block: Some(target_block),
                        finalized_block: Some(finalized),
                        resolved_at: Utc::now(),
                    },
                    document: record.document,
                }))
            }
        }
    }

    pub async fn history(
        &self,
        did: &str,
        at_block: Option<u64>,
    ) -> Result<Option<Vec<DidEvent>>, ResolverError> {
        let finalized = self.chain_reader.finalized_block_number().await?;
        let target_block = at_block.unwrap_or(finalized);
        self.chain_reader
            .history_at(did, Some(target_block))
            .await
            .map_err(ResolverError::from)
    }

    pub async fn finalized_block_number(&self) -> Result<u64, ResolverError> {
        self.chain_reader
            .finalized_block_number()
            .await
            .map_err(ResolverError::from)
    }
}

#[derive(Debug, Clone)]
pub struct ResolverEngine<S>
where
    S: DidStateStore,
{
    store: S,
}

impl<S> ResolverEngine<S>
where
    S: DidStateStore,
{
    pub fn new(store: S) -> Self {
        Self { store }
    }

    pub async fn create_did(&self, request: CreateDidRequest) -> Result<DidRecord, ResolverError> {
        let record = DidRecord::create(CreateDidInput {
            did: request.did,
            controller: request.controller,
            controllers: request.controllers,
            also_known_as: request.also_known_as,
            verification_method: request.verification_method,
            authentication: request.authentication,
            assertion_method: request.assertion_method,
            key_agreement: request.key_agreement,
            capability_invocation: request.capability_invocation,
            capability_delegation: request.capability_delegation,
            service: request.service,
            recovery_commitment: request.recovery_commitment,
            actor: request.actor,
        })?;
        self.store.insert(record.clone()).await?;
        Ok(record)
    }

    pub async fn resolve(&self, did: &str) -> Result<Option<ResolutionResult>, ResolverError> {
        let Some(record) = self.store.get(did).await? else {
            return Ok(None);
        };

        Ok(Some(ResolutionResult {
            metadata: ResolutionMetadata {
                did: record.document.id.clone(),
                version: record.document.version,
                deactivated: record.document.deactivated,
                resolved_block: None,
                finalized_block: None,
                resolved_at: Utc::now(),
            },
            document: record.document,
        }))
    }

    pub async fn history(&self, did: &str) -> Result<Option<Vec<DidEvent>>, ResolverError> {
        self.store.history(did).await.map_err(ResolverError::from)
    }

    pub async fn update_did(
        &self,
        did: &str,
        request: UpdateDidRequest,
    ) -> Result<DidRecord, ResolverError> {
        let mut record = self
            .store
            .get(did)
            .await?
            .ok_or_else(|| StoreError::NotFound(did.to_string()))?;

        record.apply_update(request.patch, request.prev_version, request.actor)?;
        self.store.replace(record.clone()).await?;
        Ok(record)
    }

    pub async fn rotate_key(
        &self,
        did: &str,
        request: RotateKeyRequest,
    ) -> Result<DidRecord, ResolverError> {
        let mut record = self
            .store
            .get(did)
            .await?
            .ok_or_else(|| StoreError::NotFound(did.to_string()))?;

        record.rotate_key(
            &request.previous_key_id,
            request.replacement,
            request.prev_version,
            request.actor,
        )?;

        self.store.replace(record.clone()).await?;
        Ok(record)
    }

    pub async fn deactivate(
        &self,
        did: &str,
        request: DeactivateDidRequest,
    ) -> Result<DidRecord, ResolverError> {
        let mut record = self
            .store
            .get(did)
            .await?
            .ok_or_else(|| StoreError::NotFound(did.to_string()))?;

        record.deactivate(request.prev_version, request.actor)?;
        self.store.replace(record.clone()).await?;
        Ok(record)
    }

    pub async fn recover(
        &self,
        did: &str,
        request: RecoverDidRequest,
    ) -> Result<DidRecord, ResolverError> {
        let mut record = self
            .store
            .get(did)
            .await?
            .ok_or_else(|| StoreError::NotFound(did.to_string()))?;

        record.recover(RecoverDidInput {
            replacement_methods: request.replacement_methods,
            authentication: request.authentication,
            assertion_method: request.assertion_method,
            key_agreement: request.key_agreement,
            capability_invocation: request.capability_invocation,
            capability_delegation: request.capability_delegation,
            also_known_as: request.also_known_as,
            controller: request.controller,
            controllers: request.controllers,
            prev_version: request.prev_version,
            recovery_proof: request.recovery_proof,
            actor: request.actor,
        })?;
        self.store.replace(record.clone()).await?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use did_core::{DidPatch, KeyType, VerificationMethod};
    use did_runtime::DidRuntime;

    #[test]
    fn chain_invalid_data_maps_to_invalid_query_store_error() {
        let mapped = map_chain_store_error(ChainClientError::InvalidData(
            "atBlock exceeds finalized".to_string(),
        ));
        assert!(matches!(mapped, StoreError::InvalidQuery(_)));
    }

    #[test]
    fn chain_timeout_errors_are_treated_as_ambiguous() {
        assert!(is_ambiguous_chain_error(&ChainClientError::TxTimeout));
        assert!(is_ambiguous_chain_error(&ChainClientError::RequestTimeout));
        assert!(is_ambiguous_chain_error(&ChainClientError::Rpc(
            "Priority is too low".to_string()
        )));
        assert!(!is_ambiguous_chain_error(&ChainClientError::Rpc(
            "DidAlreadyExists".to_string()
        )));
    }

    #[test]
    fn reconnectable_chain_errors_include_transport_disconnects() {
        assert!(is_reconnectable_chain_error(&ChainClientError::Connection(
            "connection refused".to_string()
        )));
        assert!(is_reconnectable_chain_error(
            &ChainClientError::RequestTimeout
        ));
        assert!(is_reconnectable_chain_error(&ChainClientError::Rpc(
            "The background task closed connection closed; restart required".to_string()
        )));
        assert!(!is_reconnectable_chain_error(
            &ChainClientError::InvalidData("atBlock exceeds finalized block".to_string())
        ));
    }

    #[tokio::test]
    async fn create_and_resolve_roundtrip() {
        let store = InMemoryDidStore::default();
        let engine = ResolverEngine::new(store);

        let created = engine
            .create_did(CreateDidRequest {
                did: "did:dtg:dev:alice".to_string(),
                controller: None,
                controllers: vec![],
                also_known_as: vec![],
                verification_method: vec![VerificationMethod {
                    id: "did:dtg:dev:alice#key-1".to_string(),
                    controller: "did:dtg:dev:alice".to_string(),
                    key_type: KeyType::Ed25519,
                    public_key_multibase: "z6Mkg4...".to_string(),
                }],
                authentication: vec!["did:dtg:dev:alice#key-1".to_string()],
                assertion_method: vec!["did:dtg:dev:alice#key-1".to_string()],
                key_agreement: vec![],
                capability_invocation: vec![],
                capability_delegation: vec![],
                service: vec![],
                recovery_commitment: None,
                actor: "alice".to_string(),
            })
            .await
            .expect("create should pass");

        assert_eq!(created.document.version, 1);

        let resolved = engine
            .resolve("did:dtg:dev:alice")
            .await
            .expect("resolve should pass")
            .expect("did should exist");

        assert_eq!(resolved.metadata.version, 1);
        assert_eq!(resolved.document.id, "did:dtg:dev:alice");
    }

    #[tokio::test]
    async fn chain_cached_resolver_invalidates_on_new_finalized_block() {
        let did = "did:dtg:dev:alice".to_string();
        let runtime = Arc::new(RwLock::new(DidRuntime::default()));

        {
            let mut runtime_guard = runtime.write().await;
            runtime_guard.fund_account("alice", 100);
            runtime_guard
                .did_create(
                    "alice",
                    CreateDidRequest {
                        did: did.clone(),
                        controller: None,
                        controllers: vec![],
                        also_known_as: vec![],
                        verification_method: vec![VerificationMethod {
                            id: format!("{did}#key-1"),
                            controller: did.clone(),
                            key_type: KeyType::Ed25519,
                            public_key_multibase: "z6Mkg4...".to_string(),
                        }],
                        authentication: vec![format!("{did}#key-1")],
                        assertion_method: vec![format!("{did}#key-1")],
                        key_agreement: vec![],
                        capability_invocation: vec![],
                        capability_delegation: vec![],
                        service: vec![],
                        recovery_commitment: None,
                        actor: "alice".to_string(),
                    },
                )
                .expect("create should pass");
        }

        let reader = DidRuntimeReader::new(runtime.clone());
        let resolver = CachedChainResolver::new(reader);

        let first = resolver
            .resolve(&did)
            .await
            .expect("resolve should pass")
            .expect("did should exist");
        assert_eq!(first.metadata.version, 1);

        {
            let mut runtime_guard = runtime.write().await;
            runtime_guard
                .did_update(
                    "alice",
                    &did,
                    UpdateDidRequest {
                        patch: DidPatch::default(),
                        prev_version: 1,
                        actor: "alice".to_string(),
                    },
                )
                .expect("update should pass");
        }

        let second = resolver
            .resolve(&did)
            .await
            .expect("resolve should pass")
            .expect("did should exist");
        assert_eq!(second.metadata.version, 2);
        assert_eq!(second.metadata.resolved_block, Some(2));
        assert_eq!(second.metadata.finalized_block, Some(2));
    }

    #[tokio::test]
    async fn runtime_resolver_engine_resolves_at_specific_block() {
        let did = "did:dtg:dev:alice".to_string();
        let runtime = Arc::new(RwLock::new(DidRuntime::default()));
        let engine = RuntimeResolverEngine::new(runtime);

        engine.ensure_min_balance("alice", 10).await;

        engine
            .create_did(CreateDidRequest {
                did: did.clone(),
                controller: None,
                controllers: vec![],
                also_known_as: vec![],
                verification_method: vec![VerificationMethod {
                    id: format!("{did}#key-1"),
                    controller: did.clone(),
                    key_type: KeyType::Ed25519,
                    public_key_multibase: "z6Mkg4...".to_string(),
                }],
                authentication: vec![format!("{did}#key-1")],
                assertion_method: vec![format!("{did}#key-1")],
                key_agreement: vec![],
                capability_invocation: vec![],
                capability_delegation: vec![],
                service: vec![],
                recovery_commitment: None,
                actor: "alice".to_string(),
            })
            .await
            .expect("create should pass");

        engine.ensure_min_balance("alice", 10).await;
        engine
            .update_did(
                &did,
                UpdateDidRequest {
                    patch: DidPatch::default(),
                    prev_version: 1,
                    actor: "alice".to_string(),
                },
            )
            .await
            .expect("update should pass");

        let latest = engine
            .resolve(&did, None)
            .await
            .expect("latest resolve should pass")
            .expect("did should exist");
        assert_eq!(latest.metadata.version, 2);
        assert_eq!(latest.metadata.resolved_block, Some(2));

        let at_block_1 = engine
            .resolve(&did, Some(1))
            .await
            .expect("point-in-time resolve should pass")
            .expect("did should exist");
        assert_eq!(at_block_1.metadata.version, 1);
        assert_eq!(at_block_1.metadata.resolved_block, Some(1));
    }
}
