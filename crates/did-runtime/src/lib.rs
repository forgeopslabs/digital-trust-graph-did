use std::collections::HashMap;

use did_api_types::{
    CreateDidRequest, DeactivateDidRequest, RecoverDidRequest, RotateKeyRequest, UpdateDidRequest,
};
use did_core::{CreateDidInput, DidError, DidEvent, DidRecord};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeConfig {
    pub base_tx_fee: u128,
    pub max_services: usize,
    pub max_verification_methods: usize,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            base_tx_fee: 1,
            max_services: 32,
            max_verification_methods: 32,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeReceipt {
    pub block_number: u64,
    pub did: String,
    pub version: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VersionedDidRecord {
    pub block_number: u64,
    pub record: DidRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum RuntimeEvent {
    DidCreated {
        owner: String,
        input: CreateDidInput,
        emitted_event: DidEvent,
    },
    DidUpdated {
        did: String,
        caller: String,
        request: UpdateDidRequest,
        emitted_event: DidEvent,
    },
    DidKeyRotated {
        did: String,
        caller: String,
        request: RotateKeyRequest,
        emitted_event: DidEvent,
    },
    DidRecovered {
        did: String,
        caller: String,
        request: RecoverDidRequest,
        emitted_event: DidEvent,
    },
    DidDeactivated {
        did: String,
        caller: String,
        request: DeactivateDidRequest,
        emitted_event: DidEvent,
    },
    FeeCharged {
        account: String,
        amount: u128,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeEventEnvelope {
    pub block_number: u64,
    pub event: RuntimeEvent,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[repr(u16)]
pub enum RuntimeErrorCode {
    DidAlreadyExists = 1001,
    DidNotFound = 1002,
    Unauthorized = 1003,
    InsufficientBalance = 1004,
    DidValidation = 1005,
    ConstraintsViolation = 1006,
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
#[error("{message}")]
pub struct RuntimeDispatchError {
    pub code: RuntimeErrorCode,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct DidRuntime {
    config: RuntimeConfig,
    block_number: u64,
    balances: HashMap<String, u128>,
    did_owner: HashMap<String, String>,
    did_records: HashMap<String, DidRecord>,
    snapshots: HashMap<String, Vec<VersionedDidRecord>>,
    events: Vec<RuntimeEventEnvelope>,
}

impl Default for DidRuntime {
    fn default() -> Self {
        Self::new(RuntimeConfig::default())
    }
}

impl DidRuntime {
    pub fn new(config: RuntimeConfig) -> Self {
        Self {
            config,
            block_number: 0,
            balances: HashMap::new(),
            did_owner: HashMap::new(),
            did_records: HashMap::new(),
            snapshots: HashMap::new(),
            events: Vec::new(),
        }
    }

    pub fn fund_account(&mut self, account: impl Into<String>, amount: u128) {
        let balance = self.balances.entry(account.into()).or_insert(0);
        *balance += amount;
    }

    pub fn finalized_block_number(&self) -> u64 {
        self.block_number
    }

    pub fn events(&self) -> &[RuntimeEventEnvelope] {
        &self.events
    }

    pub fn balance_of(&self, account: &str) -> u128 {
        *self.balances.get(account).unwrap_or(&0)
    }

    pub fn did_record_at(&self, did: &str, at_block: Option<u64>) -> Option<DidRecord> {
        match at_block {
            None => self.did_records.get(did).cloned(),
            Some(target_block) => self
                .snapshots
                .get(did)
                .and_then(|entries| {
                    entries
                        .iter()
                        .rev()
                        .find(|entry| entry.block_number <= target_block)
                        .cloned()
                })
                .map(|entry| entry.record),
        }
    }

    pub fn did_history_at(&self, did: &str, at_block: Option<u64>) -> Option<Vec<DidEvent>> {
        self.did_record_at(did, at_block)
            .map(|record| record.history)
    }

    pub fn replay_did_record_at(&self, did: &str, at_block: Option<u64>) -> Option<DidRecord> {
        let target_block = at_block.unwrap_or(self.block_number);
        let mut replayed: Option<DidRecord> = None;

        for envelope in self
            .events
            .iter()
            .filter(|item| item.block_number <= target_block)
        {
            match &envelope.event {
                RuntimeEvent::DidCreated {
                    input,
                    emitted_event,
                    ..
                } if input.did == did => {
                    let mut record = DidRecord::create(input.clone()).ok()?;
                    normalize_created_event(&mut record, emitted_event);
                    replayed = Some(record);
                }
                RuntimeEvent::DidUpdated {
                    did: event_did,
                    request,
                    emitted_event,
                    ..
                } if event_did == did => {
                    let record = replayed.as_mut()?;
                    record
                        .apply_update(
                            request.patch.clone(),
                            request.prev_version,
                            request.actor.clone(),
                        )
                        .ok()?;
                    normalize_latest_event(record, emitted_event);
                }
                RuntimeEvent::DidKeyRotated {
                    did: event_did,
                    request,
                    emitted_event,
                    ..
                } if event_did == did => {
                    let record = replayed.as_mut()?;
                    record
                        .rotate_key(
                            &request.previous_key_id,
                            request.replacement.clone(),
                            request.prev_version,
                            request.actor.clone(),
                        )
                        .ok()?;
                    normalize_latest_event(record, emitted_event);
                }
                RuntimeEvent::DidRecovered {
                    did: event_did,
                    request,
                    emitted_event,
                    ..
                } if event_did == did => {
                    let record = replayed.as_mut()?;
                    record
                        .recover(
                            request.replacement_methods.clone(),
                            request.authentication.clone(),
                            request.assertion_method.clone(),
                            request.prev_version,
                            &request.recovery_proof,
                            request.actor.clone(),
                        )
                        .ok()?;
                    normalize_latest_event(record, emitted_event);
                }
                RuntimeEvent::DidDeactivated {
                    did: event_did,
                    request,
                    emitted_event,
                    ..
                } if event_did == did => {
                    let record = replayed.as_mut()?;
                    record
                        .deactivate(request.prev_version, request.actor.clone())
                        .ok()?;
                    normalize_latest_event(record, emitted_event);
                }
                _ => {}
            }
        }

        replayed
    }

    pub fn replay_did_history_at(&self, did: &str, at_block: Option<u64>) -> Option<Vec<DidEvent>> {
        self.replay_did_record_at(did, at_block)
            .map(|record| record.history)
    }

    pub fn did_create(
        &mut self,
        caller: &str,
        request: CreateDidRequest,
    ) -> Result<RuntimeReceipt, RuntimeDispatchError> {
        if self.did_records.contains_key(&request.did) {
            return Err(Self::dispatch_error(
                RuntimeErrorCode::DidAlreadyExists,
                format!("did already exists: {}", request.did),
            ));
        }

        if caller != request.actor {
            return Err(Self::dispatch_error(
                RuntimeErrorCode::Unauthorized,
                "caller must match actor for did_create".to_string(),
            ));
        }

        if request.verification_method.len() > self.config.max_verification_methods {
            return Err(Self::dispatch_error(
                RuntimeErrorCode::ConstraintsViolation,
                "verification methods exceed configured max".to_string(),
            ));
        }

        if request.service.len() > self.config.max_services {
            return Err(Self::dispatch_error(
                RuntimeErrorCode::ConstraintsViolation,
                "service endpoints exceed configured max".to_string(),
            ));
        }

        self.charge_fee(caller, self.config.base_tx_fee)?;

        let did = request.did.clone();
        let create_input = CreateDidInput {
            did: request.did,
            controller: request.controller,
            verification_method: request.verification_method,
            authentication: request.authentication,
            assertion_method: request.assertion_method,
            service: request.service,
            recovery_commitment: request.recovery_commitment,
            actor: request.actor,
        };

        let record = DidRecord::create(create_input.clone()).map_err(Self::map_did_error)?;

        self.block_number += 1;
        let version = record.latest_version();
        let emitted_event = record
            .history
            .last()
            .cloned()
            .expect("create should emit history event");

        self.did_owner.insert(did.clone(), caller.to_string());
        self.did_records.insert(did.clone(), record.clone());
        self.record_snapshot(&did, record);
        self.events.push(RuntimeEventEnvelope {
            block_number: self.block_number,
            event: RuntimeEvent::DidCreated {
                owner: caller.to_string(),
                input: create_input,
                emitted_event,
            },
        });

        Ok(RuntimeReceipt {
            block_number: self.block_number,
            did,
            version,
        })
    }

    pub fn did_update(
        &mut self,
        caller: &str,
        did: &str,
        request: UpdateDidRequest,
    ) -> Result<RuntimeReceipt, RuntimeDispatchError> {
        self.ensure_owner(caller, did)?;
        self.charge_fee(caller, self.config.base_tx_fee)?;
        let event_request = request.clone();

        let record = self.did_records.get_mut(did).ok_or_else(|| {
            Self::dispatch_error(
                RuntimeErrorCode::DidNotFound,
                format!("did not found: {did}"),
            )
        })?;

        record
            .apply_update(request.patch, request.prev_version, request.actor)
            .map_err(Self::map_did_error)?;

        self.block_number += 1;
        let version = record.latest_version();
        let emitted_event = record
            .history
            .last()
            .cloned()
            .expect("update should emit history event");
        let updated = record.clone();
        self.record_snapshot(did, updated);

        self.events.push(RuntimeEventEnvelope {
            block_number: self.block_number,
            event: RuntimeEvent::DidUpdated {
                did: did.to_string(),
                caller: caller.to_string(),
                request: event_request,
                emitted_event,
            },
        });

        Ok(RuntimeReceipt {
            block_number: self.block_number,
            did: did.to_string(),
            version,
        })
    }

    pub fn did_rotate_key(
        &mut self,
        caller: &str,
        did: &str,
        request: RotateKeyRequest,
    ) -> Result<RuntimeReceipt, RuntimeDispatchError> {
        self.ensure_owner(caller, did)?;
        self.charge_fee(caller, self.config.base_tx_fee)?;
        let event_request = request.clone();

        let record = self.did_records.get_mut(did).ok_or_else(|| {
            Self::dispatch_error(
                RuntimeErrorCode::DidNotFound,
                format!("did not found: {did}"),
            )
        })?;

        record
            .rotate_key(
                &request.previous_key_id,
                request.replacement,
                request.prev_version,
                request.actor,
            )
            .map_err(Self::map_did_error)?;

        self.block_number += 1;
        let version = record.latest_version();
        let emitted_event = record
            .history
            .last()
            .cloned()
            .expect("rotate should emit history event");
        let updated = record.clone();
        self.record_snapshot(did, updated);
        self.events.push(RuntimeEventEnvelope {
            block_number: self.block_number,
            event: RuntimeEvent::DidKeyRotated {
                did: did.to_string(),
                caller: caller.to_string(),
                request: event_request,
                emitted_event,
            },
        });

        Ok(RuntimeReceipt {
            block_number: self.block_number,
            did: did.to_string(),
            version,
        })
    }

    pub fn did_deactivate(
        &mut self,
        caller: &str,
        did: &str,
        request: DeactivateDidRequest,
    ) -> Result<RuntimeReceipt, RuntimeDispatchError> {
        self.ensure_owner(caller, did)?;
        self.charge_fee(caller, self.config.base_tx_fee)?;
        let event_request = request.clone();

        let record = self.did_records.get_mut(did).ok_or_else(|| {
            Self::dispatch_error(
                RuntimeErrorCode::DidNotFound,
                format!("did not found: {did}"),
            )
        })?;

        record
            .deactivate(request.prev_version, request.actor)
            .map_err(Self::map_did_error)?;

        self.block_number += 1;
        let version = record.latest_version();
        let emitted_event = record
            .history
            .last()
            .cloned()
            .expect("deactivate should emit history event");
        let updated = record.clone();
        self.record_snapshot(did, updated);
        self.events.push(RuntimeEventEnvelope {
            block_number: self.block_number,
            event: RuntimeEvent::DidDeactivated {
                did: did.to_string(),
                caller: caller.to_string(),
                request: event_request,
                emitted_event,
            },
        });

        Ok(RuntimeReceipt {
            block_number: self.block_number,
            did: did.to_string(),
            version,
        })
    }

    pub fn did_recover(
        &mut self,
        caller: &str,
        did: &str,
        request: RecoverDidRequest,
    ) -> Result<RuntimeReceipt, RuntimeDispatchError> {
        self.charge_fee(caller, self.config.base_tx_fee)?;
        let event_request = request.clone();

        let record = self.did_records.get_mut(did).ok_or_else(|| {
            Self::dispatch_error(
                RuntimeErrorCode::DidNotFound,
                format!("did not found: {did}"),
            )
        })?;

        record
            .recover(
                request.replacement_methods,
                request.authentication,
                request.assertion_method,
                request.prev_version,
                &request.recovery_proof,
                request.actor.clone(),
            )
            .map_err(Self::map_did_error)?;

        self.block_number += 1;
        let version = record.latest_version();
        let emitted_event = record
            .history
            .last()
            .cloned()
            .expect("recover should emit history event");
        let updated = record.clone();
        self.record_snapshot(did, updated);
        self.events.push(RuntimeEventEnvelope {
            block_number: self.block_number,
            event: RuntimeEvent::DidRecovered {
                did: did.to_string(),
                caller: caller.to_string(),
                request: event_request,
                emitted_event,
            },
        });

        Ok(RuntimeReceipt {
            block_number: self.block_number,
            did: did.to_string(),
            version,
        })
    }

    fn ensure_owner(&self, caller: &str, did: &str) -> Result<(), RuntimeDispatchError> {
        let owner = self.did_owner.get(did).ok_or_else(|| {
            Self::dispatch_error(
                RuntimeErrorCode::DidNotFound,
                format!("did not found: {did}"),
            )
        })?;

        if owner != caller {
            return Err(Self::dispatch_error(
                RuntimeErrorCode::Unauthorized,
                format!("caller {caller} is not DID owner"),
            ));
        }

        Ok(())
    }

    fn charge_fee(&mut self, caller: &str, fee: u128) -> Result<(), RuntimeDispatchError> {
        let balance = self.balances.entry(caller.to_string()).or_insert(0);
        if *balance < fee {
            return Err(Self::dispatch_error(
                RuntimeErrorCode::InsufficientBalance,
                format!("insufficient balance for account {caller}"),
            ));
        }

        *balance -= fee;

        self.events.push(RuntimeEventEnvelope {
            block_number: self.block_number,
            event: RuntimeEvent::FeeCharged {
                account: caller.to_string(),
                amount: fee,
            },
        });

        Ok(())
    }

    fn record_snapshot(&mut self, did: &str, record: DidRecord) {
        self.snapshots
            .entry(did.to_string())
            .or_default()
            .push(VersionedDidRecord {
                block_number: self.block_number,
                record,
            });
    }

    fn map_did_error(error: DidError) -> RuntimeDispatchError {
        Self::dispatch_error(RuntimeErrorCode::DidValidation, error.to_string())
    }

    fn dispatch_error(code: RuntimeErrorCode, message: String) -> RuntimeDispatchError {
        RuntimeDispatchError { code, message }
    }
}

fn normalize_created_event(record: &mut DidRecord, emitted_event: &DidEvent) {
    if let Some(first) = record.history.first_mut() {
        *first = emitted_event.clone();
    }
    record.document.created_at = emitted_event.timestamp;
    record.document.updated_at = emitted_event.timestamp;
}

fn normalize_latest_event(record: &mut DidRecord, emitted_event: &DidEvent) {
    if let Some(last) = record.history.last_mut() {
        *last = emitted_event.clone();
    }
    record.document.updated_at = emitted_event.timestamp;
}

#[cfg(test)]
mod tests {
    use super::*;
    use did_core::{KeyType, ServiceEndpoint, VerificationMethod};
    use proptest::prelude::*;
    use url::Url;

    fn sample_create_request(did: &str, actor: &str) -> CreateDidRequest {
        CreateDidRequest {
            did: did.to_string(),
            controller: None,
            verification_method: vec![VerificationMethod {
                id: format!("{did}#key-1"),
                controller: did.to_string(),
                key_type: KeyType::Ed25519,
                public_key_multibase: "z6Mkg4...".to_string(),
            }],
            authentication: vec![format!("{did}#key-1")],
            assertion_method: vec![format!("{did}#key-1")],
            service: vec![ServiceEndpoint {
                id: format!("{did}#svc-1"),
                service_type: "OIDC".to_string(),
                service_endpoint: Url::parse("https://example.com/oidc").expect("valid url"),
            }],
            recovery_commitment: Some("recovery-proof".to_string()),
            actor: actor.to_string(),
        }
    }

    #[test]
    fn runtime_dispatch_lifecycle_flow() {
        let mut runtime = DidRuntime::default();
        runtime.fund_account("alice", 100);

        let did = "did:dtg:dev:alice";

        let create_receipt = runtime
            .did_create("alice", sample_create_request(did, "alice"))
            .expect("create should succeed");
        assert_eq!(create_receipt.block_number, 1);
        assert_eq!(create_receipt.version, 1);

        let update_receipt = runtime
            .did_update(
                "alice",
                did,
                UpdateDidRequest {
                    patch: did_core::DidPatch {
                        remove_service_ids: vec![format!("{did}#svc-1")],
                        ..did_core::DidPatch::default()
                    },
                    prev_version: 1,
                    actor: "alice".to_string(),
                },
            )
            .expect("update should succeed");
        assert_eq!(update_receipt.version, 2);

        let rotate_receipt = runtime
            .did_rotate_key(
                "alice",
                did,
                RotateKeyRequest {
                    previous_key_id: format!("{did}#key-1"),
                    replacement: VerificationMethod {
                        id: format!("{did}#key-2"),
                        controller: did.to_string(),
                        key_type: KeyType::Ed25519,
                        public_key_multibase: "z6Mkg4rotated...".to_string(),
                    },
                    prev_version: 2,
                    actor: "alice".to_string(),
                },
            )
            .expect("rotation should succeed");
        assert_eq!(rotate_receipt.version, 3);

        let deactivate_receipt = runtime
            .did_deactivate(
                "alice",
                did,
                DeactivateDidRequest {
                    prev_version: 3,
                    actor: "alice".to_string(),
                },
            )
            .expect("deactivate should succeed");
        assert_eq!(deactivate_receipt.version, 4);

        let recover_receipt = runtime
            .did_recover(
                "alice",
                did,
                RecoverDidRequest {
                    replacement_methods: vec![VerificationMethod {
                        id: format!("{did}#key-3"),
                        controller: did.to_string(),
                        key_type: KeyType::Ed25519,
                        public_key_multibase: "z6Mkg4recovered...".to_string(),
                    }],
                    authentication: vec![format!("{did}#key-3")],
                    assertion_method: vec![format!("{did}#key-3")],
                    prev_version: 4,
                    recovery_proof: "recovery-proof".to_string(),
                    actor: "recovery-controller".to_string(),
                },
            )
            .expect("recovery should succeed");

        assert_eq!(recover_receipt.version, 5);
        assert_eq!(runtime.finalized_block_number(), 5);
    }

    #[test]
    fn event_replay_reconstructs_latest_and_point_in_time_state() {
        let mut runtime = DidRuntime::default();
        runtime.fund_account("alice", 100);

        let did = "did:dtg:dev:alice";

        runtime
            .did_create("alice", sample_create_request(did, "alice"))
            .expect("create should succeed");

        runtime
            .did_update(
                "alice",
                did,
                UpdateDidRequest {
                    patch: did_core::DidPatch {
                        remove_service_ids: vec![format!("{did}#svc-1")],
                        ..did_core::DidPatch::default()
                    },
                    prev_version: 1,
                    actor: "alice".to_string(),
                },
            )
            .expect("update should succeed");

        runtime
            .did_deactivate(
                "alice",
                did,
                DeactivateDidRequest {
                    prev_version: 2,
                    actor: "alice".to_string(),
                },
            )
            .expect("deactivate should succeed");

        runtime
            .did_recover(
                "alice",
                did,
                RecoverDidRequest {
                    replacement_methods: vec![VerificationMethod {
                        id: format!("{did}#key-9"),
                        controller: did.to_string(),
                        key_type: KeyType::Ed25519,
                        public_key_multibase: "z6Mkg4recovered...".to_string(),
                    }],
                    authentication: vec![format!("{did}#key-9")],
                    assertion_method: vec![format!("{did}#key-9")],
                    prev_version: 3,
                    recovery_proof: "recovery-proof".to_string(),
                    actor: "recovery-controller".to_string(),
                },
            )
            .expect("recover should succeed");

        let snapshot_latest = runtime
            .did_record_at(did, None)
            .expect("snapshot latest should exist");
        let replay_latest = runtime
            .replay_did_record_at(did, None)
            .expect("replay latest should exist");

        assert_eq!(
            snapshot_latest.document.version,
            replay_latest.document.version
        );
        assert_eq!(
            snapshot_latest.document.deactivated,
            replay_latest.document.deactivated
        );
        assert_eq!(snapshot_latest.history, replay_latest.history);

        let snapshot_block_2 = runtime
            .did_record_at(did, Some(2))
            .expect("snapshot block 2 should exist");
        let replay_block_2 = runtime
            .replay_did_record_at(did, Some(2))
            .expect("replay block 2 should exist");

        assert_eq!(snapshot_block_2.document.version, 2);
        assert_eq!(
            snapshot_block_2.document.version,
            replay_block_2.document.version
        );
        assert_eq!(
            snapshot_block_2.document.deactivated,
            replay_block_2.document.deactivated
        );
    }

    #[test]
    fn replay_history_matches_runtime_history() {
        let mut runtime = DidRuntime::default();
        runtime.fund_account("alice", 100);
        let did = "did:dtg:dev:alice";

        runtime
            .did_create("alice", sample_create_request(did, "alice"))
            .expect("create should succeed");
        runtime
            .did_update(
                "alice",
                did,
                UpdateDidRequest {
                    patch: did_core::DidPatch::default(),
                    prev_version: 1,
                    actor: "alice".to_string(),
                },
            )
            .expect("update should succeed");

        let history_snapshot = runtime
            .did_history_at(did, None)
            .expect("snapshot history should exist");
        let history_replay = runtime
            .replay_did_history_at(did, None)
            .expect("replay history should exist");

        assert_eq!(history_snapshot, history_replay);
    }

    #[test]
    fn stale_version_is_rejected() {
        let mut runtime = DidRuntime::default();
        runtime.fund_account("alice", 100);
        let did = "did:dtg:dev:alice";

        runtime
            .did_create("alice", sample_create_request(did, "alice"))
            .expect("create should succeed");

        let error = runtime
            .did_deactivate(
                "alice",
                did,
                DeactivateDidRequest {
                    prev_version: 42,
                    actor: "alice".to_string(),
                },
            )
            .expect_err("stale version must fail");

        assert_eq!(error.code, RuntimeErrorCode::DidValidation);
    }

    #[test]
    fn unauthorized_update_is_rejected() {
        let mut runtime = DidRuntime::default();
        runtime.fund_account("alice", 100);
        runtime.fund_account("mallory", 100);

        let did = "did:dtg:dev:alice";
        runtime
            .did_create("alice", sample_create_request(did, "alice"))
            .expect("create should succeed");

        let error = runtime
            .did_update(
                "mallory",
                did,
                UpdateDidRequest {
                    patch: did_core::DidPatch::default(),
                    prev_version: 1,
                    actor: "mallory".to_string(),
                },
            )
            .expect_err("non-owner update should fail");

        assert_eq!(error.code, RuntimeErrorCode::Unauthorized);
    }

    proptest! {
        #[test]
        fn property_created_dids_always_have_non_empty_methods(ops in 1usize..20usize) {
            let mut runtime = DidRuntime::default();
            runtime.fund_account("alice", 1_000);

            for i in 0..ops {
                let did = format!("did:dtg:dev:prop-{i}");
                let receipt = runtime.did_create("alice", sample_create_request(&did, "alice"));
                prop_assert!(receipt.is_ok());

                let record = runtime.did_record_at(&did, None).expect("did exists");
                prop_assert!(!record.document.verification_method.is_empty());
                prop_assert!(record.document.version >= 1);
            }
        }
    }
}
