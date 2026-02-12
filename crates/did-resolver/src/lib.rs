use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use did_api_types::{
    CreateDidRequest, DeactivateDidRequest, RecoverDidRequest, RotateKeyRequest, UpdateDidRequest,
};
use did_core::{CreateDidInput, DidError, DidEvent, DidRecord};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::RwLock;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("did already exists: {0}")]
    AlreadyExists(String),
    #[error("did not found: {0}")]
    NotFound(String),
    #[error("store operation failed: {0}")]
    Operation(String),
}

#[derive(Debug, Error)]
pub enum ResolverError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Domain(#[from] DidError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolutionMetadata {
    pub did: String,
    pub version: u64,
    pub deactivated: bool,
    pub resolved_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolutionResult {
    pub document: did_core::DidDocument,
    pub metadata: ResolutionMetadata,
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
            verification_method: request.verification_method,
            authentication: request.authentication,
            assertion_method: request.assertion_method,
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

        record.recover(
            request.replacement_methods,
            request.authentication,
            request.assertion_method,
            request.prev_version,
            &request.recovery_proof,
            request.actor,
        )?;
        self.store.replace(record.clone()).await?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use did_core::{KeyType, VerificationMethod};

    #[tokio::test]
    async fn create_and_resolve_roundtrip() {
        let store = InMemoryDidStore::default();
        let engine = ResolverEngine::new(store);

        let created = engine
            .create_did(CreateDidRequest {
                did: "did:dtg:dev:alice".to_string(),
                controller: None,
                verification_method: vec![VerificationMethod {
                    id: "did:dtg:dev:alice#key-1".to_string(),
                    controller: "did:dtg:dev:alice".to_string(),
                    key_type: KeyType::Ed25519,
                    public_key_multibase: "z6Mkg4...".to_string(),
                }],
                authentication: vec!["did:dtg:dev:alice#key-1".to_string()],
                assertion_method: vec!["did:dtg:dev:alice#key-1".to_string()],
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
}
