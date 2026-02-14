use std::time::Duration;

use chrono::Utc;
use did_core::{
    DidAction, DidDocument, DidEvent, DidRecord, KeyType, ServiceEndpoint, VerificationMethod,
};
use subxt::{
    OnlineClient, PolkadotConfig,
    tx::{Payload, Signer},
    utils::H256,
};
use thiserror::Error;
use tokio::time::timeout;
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
}

impl Default for ChainClientConfig {
    fn default() -> Self {
        Self {
            ws_url: "ws://127.0.0.1:9944".to_string(),
            request_timeout: Duration::from_secs(8),
            tx_timeout: Duration::from_secs(30),
            max_submit_retries: 2,
        }
    }
}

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

#[derive(Debug, Clone)]
pub struct DidChangedEvent {
    pub block_number: u32,
    pub block_hash: String,
    pub did: String,
    pub actor: String,
    pub operation: u8,
    pub version: u32,
    pub deactivated: bool,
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
}

#[derive(Clone)]
pub struct DidChainClient {
    client: OnlineClient<PolkadotConfig>,
    config: ChainClientConfig,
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

        let document = map_document(document)?;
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

        Ok(Some(DidRecord {
            document: map_document(document)?,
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

        let mut output = Vec::new();
        for block_number in from_block..=to_block {
            let Some(block_hash) = self.block_hash(block_number).await? else {
                continue;
            };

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
                });
            }
        }

        Ok(output)
    }

    pub async fn submit_create_did<S>(
        &self,
        signer: &S,
        input: DidDocumentInput,
    ) -> Result<TxReceipt, ChainClientError>
    where
        S: Signer<PolkadotConfig>,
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
        S: Signer<PolkadotConfig>,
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
        S: Signer<PolkadotConfig>,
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
        S: Signer<PolkadotConfig>,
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
        S: Signer<PolkadotConfig>,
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

    async fn submit_payload<Call, S>(
        &self,
        payload: &Call,
        signer: &S,
    ) -> Result<TxReceipt, ChainClientError>
    where
        Call: Payload,
        S: Signer<PolkadotConfig>,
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
                    warn!(attempt, retries, error = %error, "retrying transaction submission");
                    continue;
                }
                Err(error) => return Err(ChainClientError::Rpc(error.to_string())),
            };

            let extrinsic_hash = to_hex_hash(progress.extrinsic_hash());
            let in_block = timeout(self.config.tx_timeout, progress.wait_for_finalized())
                .await
                .map_err(|_| ChainClientError::TxTimeout);

            let in_block = match in_block {
                Ok(Ok(in_block)) => in_block,
                Ok(Err(error)) if attempt < retries => {
                    warn!(attempt, retries, error = %error, "retrying transaction finalization wait");
                    continue;
                }
                Ok(Err(error)) => return Err(ChainClientError::Rpc(error.to_string())),
                Err(error) if attempt < retries => {
                    warn!(attempt, retries, error = %error, "retrying timed out transaction");
                    continue;
                }
                Err(error) => return Err(error),
            };

            let block_hash = in_block.block_hash();
            in_block
                .wait_for_success()
                .await
                .map_err(|error| ChainClientError::Rpc(error.to_string()))?;

            let block = self
                .client
                .blocks()
                .at(block_hash)
                .await
                .map_err(|error| ChainClientError::Rpc(error.to_string()))?;
            let block_number_u64: u64 = block.number().into();
            let block_number = u32::try_from(block_number_u64)
                .map_err(|error| ChainClientError::InvalidData(error.to_string()))?;

            return Ok(TxReceipt {
                extrinsic_hash,
                block_hash: to_hex_hash(block_hash),
                block_number,
                finalized: true,
            });
        }

        Err(ChainClientError::Rpc(
            "unreachable retry state while submitting transaction".to_string(),
        ))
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
    Ok(DidDocument {
        id,
        controller: None,
        controllers: vec![],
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

fn bytes_to_string(value: &[u8]) -> String {
    String::from_utf8_lossy(value).to_string()
}

fn to_hex_hash(hash: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(hash.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sp_core::{Pair as _, sr25519};
    use sp_runtime::{
        MultiSignature as SpMultiSignature,
        traits::{IdentifyAccount, Verify},
    };
    use std::time::{SystemTime, UNIX_EPOCH};
    use subxt::{
        Config,
        config::substrate::{AccountId32, MultiSignature},
    };

    #[derive(Clone)]
    struct Sr25519PairSigner {
        account_id: <PolkadotConfig as Config>::AccountId,
        signer: sr25519::Pair,
    }

    impl Sr25519PairSigner {
        fn from_dev_uri(uri: &str) -> Self {
            let signer = sr25519::Pair::from_string(uri, None).expect("valid dev signer URI");
            let account_id =
                <SpMultiSignature as Verify>::Signer::from(signer.public()).into_account();
            Self {
                account_id: AccountId32(account_id.into()),
                signer,
            }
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
        let signer = Sr25519PairSigner::from_dev_uri("//Alice");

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

        let record = client
            .fetch_did_record(&did, None)
            .await
            .expect("fetch did record")
            .expect("did record should exist");
        assert_eq!(record.document.id, did);
        assert_eq!(record.document.version, 5);
        assert!(!record.document.deactivated);

        let events = client
            .query_did_events(
                create.block_number,
                recover.block_number,
                Some(&record.document.id),
            )
            .await
            .expect("query did events");
        assert!(events.len() >= 5);

        let actions: Vec<DidAction> = record.history.iter().map(|entry| entry.action).collect();
        assert!(actions.contains(&DidAction::Created));
        assert!(actions.contains(&DidAction::Updated));
        assert!(actions.contains(&DidAction::KeyRotated));
        assert!(actions.contains(&DidAction::Deactivated));
        assert!(actions.contains(&DidAction::Recovered));
    }
}
