use std::collections::HashMap;

use did_api_types::{
    CreateDidRequest, DeactivateDidRequest, RecoverDidRequest, RotateKeyRequest, UpdateDidRequest,
};
use did_core::{CreateDidInput, DidError, DidEvent, DidRecord, RecoverDidInput};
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
                        .recover(RecoverDidInput {
                            replacement_methods: request.replacement_methods.clone(),
                            authentication: request.authentication.clone(),
                            assertion_method: request.assertion_method.clone(),
                            key_agreement: request.key_agreement.clone(),
                            capability_invocation: request.capability_invocation.clone(),
                            capability_delegation: request.capability_delegation.clone(),
                            also_known_as: request.also_known_as.clone(),
                            controller: request.controller.clone(),
                            controllers: request.controllers.clone(),
                            prev_version: request.prev_version,
                            recovery_proof: request.recovery_proof.clone(),
                            actor: request.actor.clone(),
                        })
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

        let did = request.did.clone();
        let create_input = CreateDidInput {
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
        };

        let record = DidRecord::create(create_input.clone()).map_err(Self::map_did_error)?;
        self.ensure_limits(&record)?;

        let block_number = self.next_block_number();
        self.charge_fee(caller, self.config.base_tx_fee, block_number)?;
        self.block_number = block_number;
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
            block_number,
            event: RuntimeEvent::DidCreated {
                owner: caller.to_string(),
                input: create_input,
                emitted_event,
            },
        });

        Ok(RuntimeReceipt {
            block_number,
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
        self.ensure_actor(caller, &request.actor, "did_update")?;
        let event_request = request.clone();
        let mut updated_record = self.did_records.get(did).cloned().ok_or_else(|| {
            Self::dispatch_error(
                RuntimeErrorCode::DidNotFound,
                format!("did not found: {did}"),
            )
        })?;

        updated_record
            .apply_update(request.patch, request.prev_version, request.actor)
            .map_err(Self::map_did_error)?;
        self.ensure_limits(&updated_record)?;

        let block_number = self.next_block_number();
        self.charge_fee(caller, self.config.base_tx_fee, block_number)?;
        self.block_number = block_number;
        let version = updated_record.latest_version();
        let emitted_event = updated_record
            .history
            .last()
            .cloned()
            .expect("update should emit history event");
        self.did_records
            .insert(did.to_string(), updated_record.clone());
        self.record_snapshot(did, updated_record);

        self.events.push(RuntimeEventEnvelope {
            block_number,
            event: RuntimeEvent::DidUpdated {
                did: did.to_string(),
                caller: caller.to_string(),
                request: event_request,
                emitted_event,
            },
        });

        Ok(RuntimeReceipt {
            block_number,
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
        self.ensure_actor(caller, &request.actor, "did_rotate_key")?;
        let event_request = request.clone();
        let mut updated_record = self.did_records.get(did).cloned().ok_or_else(|| {
            Self::dispatch_error(
                RuntimeErrorCode::DidNotFound,
                format!("did not found: {did}"),
            )
        })?;

        updated_record
            .rotate_key(
                &request.previous_key_id,
                request.replacement,
                request.prev_version,
                request.actor,
            )
            .map_err(Self::map_did_error)?;
        self.ensure_limits(&updated_record)?;

        let block_number = self.next_block_number();
        self.charge_fee(caller, self.config.base_tx_fee, block_number)?;
        self.block_number = block_number;
        let version = updated_record.latest_version();
        let emitted_event = updated_record
            .history
            .last()
            .cloned()
            .expect("rotate should emit history event");
        self.did_records
            .insert(did.to_string(), updated_record.clone());
        self.record_snapshot(did, updated_record);
        self.events.push(RuntimeEventEnvelope {
            block_number,
            event: RuntimeEvent::DidKeyRotated {
                did: did.to_string(),
                caller: caller.to_string(),
                request: event_request,
                emitted_event,
            },
        });

        Ok(RuntimeReceipt {
            block_number,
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
        self.ensure_actor(caller, &request.actor, "did_deactivate")?;
        let event_request = request.clone();
        let mut updated_record = self.did_records.get(did).cloned().ok_or_else(|| {
            Self::dispatch_error(
                RuntimeErrorCode::DidNotFound,
                format!("did not found: {did}"),
            )
        })?;

        updated_record
            .deactivate(request.prev_version, request.actor)
            .map_err(Self::map_did_error)?;
        self.ensure_limits(&updated_record)?;

        let block_number = self.next_block_number();
        self.charge_fee(caller, self.config.base_tx_fee, block_number)?;
        self.block_number = block_number;
        let version = updated_record.latest_version();
        let emitted_event = updated_record
            .history
            .last()
            .cloned()
            .expect("deactivate should emit history event");
        self.did_records
            .insert(did.to_string(), updated_record.clone());
        self.record_snapshot(did, updated_record);
        self.events.push(RuntimeEventEnvelope {
            block_number,
            event: RuntimeEvent::DidDeactivated {
                did: did.to_string(),
                caller: caller.to_string(),
                request: event_request,
                emitted_event,
            },
        });

        Ok(RuntimeReceipt {
            block_number,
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
        self.ensure_actor(caller, &request.actor, "did_recover")?;
        let event_request = request.clone();
        let mut updated_record = self.did_records.get(did).cloned().ok_or_else(|| {
            Self::dispatch_error(
                RuntimeErrorCode::DidNotFound,
                format!("did not found: {did}"),
            )
        })?;

        updated_record
            .recover(RecoverDidInput {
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
            })
            .map_err(Self::map_did_error)?;
        self.ensure_limits(&updated_record)?;

        let block_number = self.next_block_number();
        self.charge_fee(caller, self.config.base_tx_fee, block_number)?;
        self.block_number = block_number;
        let version = updated_record.latest_version();
        let emitted_event = updated_record
            .history
            .last()
            .cloned()
            .expect("recover should emit history event");
        self.did_records
            .insert(did.to_string(), updated_record.clone());
        self.record_snapshot(did, updated_record);
        self.events.push(RuntimeEventEnvelope {
            block_number,
            event: RuntimeEvent::DidRecovered {
                did: did.to_string(),
                caller: caller.to_string(),
                request: event_request,
                emitted_event,
            },
        });

        Ok(RuntimeReceipt {
            block_number,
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

    fn ensure_actor(
        &self,
        caller: &str,
        actor: &str,
        operation: &str,
    ) -> Result<(), RuntimeDispatchError> {
        if caller != actor {
            return Err(Self::dispatch_error(
                RuntimeErrorCode::Unauthorized,
                format!("caller must match actor for {operation}"),
            ));
        }
        Ok(())
    }

    fn ensure_limits(&self, record: &DidRecord) -> Result<(), RuntimeDispatchError> {
        if record.document.verification_method.len() > self.config.max_verification_methods {
            return Err(Self::dispatch_error(
                RuntimeErrorCode::ConstraintsViolation,
                "verification methods exceed configured max".to_string(),
            ));
        }

        if record.document.service.len() > self.config.max_services {
            return Err(Self::dispatch_error(
                RuntimeErrorCode::ConstraintsViolation,
                "service endpoints exceed configured max".to_string(),
            ));
        }

        Ok(())
    }

    fn next_block_number(&self) -> u64 {
        self.block_number + 1
    }

    fn charge_fee(
        &mut self,
        caller: &str,
        fee: u128,
        block_number: u64,
    ) -> Result<(), RuntimeDispatchError> {
        let balance = self.balances.entry(caller.to_string()).or_insert(0);
        if *balance < fee {
            return Err(Self::dispatch_error(
                RuntimeErrorCode::InsufficientBalance,
                format!("insufficient balance for account {caller}"),
            ));
        }

        *balance -= fee;

        self.events.push(RuntimeEventEnvelope {
            block_number,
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
            controllers: vec![],
            also_known_as: vec![],
            verification_method: vec![VerificationMethod {
                id: format!("{did}#key-1"),
                controller: did.to_string(),
                key_type: KeyType::Ed25519,
                public_key_multibase: "z6Mkg4...".to_string(),
            }],
            authentication: vec![format!("{did}#key-1")],
            assertion_method: vec![format!("{did}#key-1")],
            key_agreement: vec![],
            capability_invocation: vec![],
            capability_delegation: vec![],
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
        runtime.fund_account("recovery-controller", 100);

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
                "recovery-controller",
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
                    key_agreement: vec![],
                    capability_invocation: vec![],
                    capability_delegation: vec![],
                    also_known_as: vec![],
                    controller: None,
                    controllers: vec![],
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
        runtime.fund_account("recovery-controller", 100);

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
                "recovery-controller",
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
                    key_agreement: vec![],
                    capability_invocation: vec![],
                    capability_delegation: vec![],
                    also_known_as: vec![],
                    controller: None,
                    controllers: vec![],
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

    #[test]
    fn create_rejects_actor_mismatch() {
        let mut runtime = DidRuntime::default();
        runtime.fund_account("alice", 100);
        let did = "did:dtg:dev:alice";

        let error = runtime
            .did_create("alice", sample_create_request(did, "mallory"))
            .expect_err("create should fail when actor does not match caller");

        assert_eq!(error.code, RuntimeErrorCode::Unauthorized);
        assert_eq!(runtime.finalized_block_number(), 0);
        assert!(runtime.events().is_empty());
        assert!(runtime.did_record_at(did, None).is_none());
    }

    #[test]
    fn recover_rejects_actor_mismatch() {
        let mut runtime = DidRuntime::default();
        runtime.fund_account("alice", 100);
        let did = "did:dtg:dev:alice";

        runtime
            .did_create("alice", sample_create_request(did, "alice"))
            .expect("create should succeed");

        let error = runtime
            .did_recover(
                "alice",
                did,
                RecoverDidRequest {
                    replacement_methods: vec![VerificationMethod {
                        id: format!("{did}#key-2"),
                        controller: did.to_string(),
                        key_type: KeyType::Ed25519,
                        public_key_multibase: "z6Mkg4recovered...".to_string(),
                    }],
                    authentication: vec![format!("{did}#key-2")],
                    assertion_method: vec![format!("{did}#key-2")],
                    key_agreement: vec![],
                    capability_invocation: vec![],
                    capability_delegation: vec![],
                    also_known_as: vec![],
                    controller: None,
                    controllers: vec![],
                    prev_version: 1,
                    recovery_proof: "recovery-proof".to_string(),
                    actor: "recovery-controller".to_string(),
                },
            )
            .expect_err("recover should fail when actor does not match caller");

        assert_eq!(error.code, RuntimeErrorCode::Unauthorized);
        assert_eq!(runtime.finalized_block_number(), 1);
        assert_eq!(runtime.events().len(), 2);
    }

    #[test]
    fn deactivated_did_blocks_update_and_rotate() {
        let mut runtime = DidRuntime::default();
        runtime.fund_account("alice", 100);
        let did = "did:dtg:dev:alice";

        runtime
            .did_create("alice", sample_create_request(did, "alice"))
            .expect("create should succeed");
        runtime
            .did_deactivate(
                "alice",
                did,
                DeactivateDidRequest {
                    prev_version: 1,
                    actor: "alice".to_string(),
                },
            )
            .expect("deactivate should succeed");

        let update_error = runtime
            .did_update(
                "alice",
                did,
                UpdateDidRequest {
                    patch: did_core::DidPatch::default(),
                    prev_version: 2,
                    actor: "alice".to_string(),
                },
            )
            .expect_err("update on deactivated did should fail");
        assert_eq!(update_error.code, RuntimeErrorCode::DidValidation);
        assert!(update_error.message.contains("deactivated"));

        let rotate_error = runtime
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
            .expect_err("rotation on deactivated did should fail");
        assert_eq!(rotate_error.code, RuntimeErrorCode::DidValidation);
        assert!(rotate_error.message.contains("deactivated"));

        assert_eq!(runtime.finalized_block_number(), 2);
        assert_eq!(runtime.events().len(), 4);
    }

    #[test]
    fn constraints_violation_on_update_and_recover_is_rejected() {
        let mut runtime = DidRuntime::new(RuntimeConfig {
            base_tx_fee: 1,
            max_services: 1,
            max_verification_methods: 1,
        });
        runtime.fund_account("alice", 100);
        runtime.fund_account("recovery-controller", 100);

        let did = "did:dtg:dev:alice";
        runtime
            .did_create("alice", sample_create_request(did, "alice"))
            .expect("create should succeed");

        let update_error = runtime
            .did_update(
                "alice",
                did,
                UpdateDidRequest {
                    patch: did_core::DidPatch {
                        add_services: vec![ServiceEndpoint {
                            id: format!("{did}#svc-2"),
                            service_type: "Messaging".to_string(),
                            service_endpoint: Url::parse("https://example.com/msg")
                                .expect("valid url"),
                        }],
                        ..did_core::DidPatch::default()
                    },
                    prev_version: 1,
                    actor: "alice".to_string(),
                },
            )
            .expect_err("update should violate max services");
        assert_eq!(update_error.code, RuntimeErrorCode::ConstraintsViolation);

        let recover_error = runtime
            .did_recover(
                "recovery-controller",
                did,
                RecoverDidRequest {
                    replacement_methods: vec![
                        VerificationMethod {
                            id: format!("{did}#key-2"),
                            controller: did.to_string(),
                            key_type: KeyType::Ed25519,
                            public_key_multibase: "z6Mkg4recovered-2...".to_string(),
                        },
                        VerificationMethod {
                            id: format!("{did}#key-3"),
                            controller: did.to_string(),
                            key_type: KeyType::Ed25519,
                            public_key_multibase: "z6Mkg4recovered-3...".to_string(),
                        },
                    ],
                    authentication: vec![format!("{did}#key-2"), format!("{did}#key-3")],
                    assertion_method: vec![format!("{did}#key-2"), format!("{did}#key-3")],
                    key_agreement: vec![],
                    capability_invocation: vec![],
                    capability_delegation: vec![],
                    also_known_as: vec![],
                    controller: None,
                    controllers: vec![],
                    prev_version: 1,
                    recovery_proof: "recovery-proof".to_string(),
                    actor: "recovery-controller".to_string(),
                },
            )
            .expect_err("recover should violate max verification methods");
        assert_eq!(recover_error.code, RuntimeErrorCode::ConstraintsViolation);

        let record = runtime
            .did_record_at(did, None)
            .expect("record should still be present");
        assert_eq!(record.document.version, 1);
        assert_eq!(record.document.service.len(), 1);
        assert_eq!(record.document.verification_method.len(), 1);
        assert_eq!(runtime.finalized_block_number(), 1);
        assert_eq!(runtime.events().len(), 2);
    }

    #[test]
    fn fee_and_domain_events_share_block_and_failed_dispatch_does_not_advance_block() {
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

        assert_eq!(runtime.finalized_block_number(), 2);
        let events = runtime.events();
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].block_number, 1);
        assert_eq!(events[1].block_number, 1);
        assert_eq!(events[2].block_number, 2);
        assert_eq!(events[3].block_number, 2);
        assert!(matches!(&events[0].event, RuntimeEvent::FeeCharged { .. }));
        assert!(matches!(&events[1].event, RuntimeEvent::DidCreated { .. }));
        assert!(matches!(&events[2].event, RuntimeEvent::FeeCharged { .. }));
        assert!(matches!(&events[3].event, RuntimeEvent::DidUpdated { .. }));

        let mut unfunded_runtime = DidRuntime::default();
        let error = unfunded_runtime
            .did_create(
                "alice",
                sample_create_request("did:dtg:dev:unfunded", "alice"),
            )
            .expect_err("unfunded create should fail");
        assert_eq!(error.code, RuntimeErrorCode::InsufficientBalance);
        assert_eq!(unfunded_runtime.finalized_block_number(), 0);
        assert!(unfunded_runtime.events().is_empty());
        assert!(
            unfunded_runtime
                .did_record_at("did:dtg:dev:unfunded", None)
                .is_none()
        );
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

        #[test]
        fn property_replay_parity_holds_across_random_lifecycle_ops(
            ops in proptest::collection::vec(0u8..8u8, 1usize..40usize)
        ) {
            let mut runtime = DidRuntime::default();
            runtime.fund_account("alice", 10_000);
            runtime.fund_account("recovery-controller", 10_000);

            let did = "did:dtg:dev:prop-seq";
            runtime
                .did_create("alice", sample_create_request(did, "alice"))
                .expect("create should succeed");

            let mut successful_ops: u64 = 1;
            let mut next_key_index = 2usize;

            for op in ops {
                let before = runtime
                    .did_record_at(did, None)
                    .expect("record should exist before operation");
                let before_block = runtime.finalized_block_number();
                let current_version = before.document.version;
                let was_deactivated = before.document.deactivated;

                match op % 4 {
                    0 => {
                        let result = runtime.did_update(
                            "alice",
                            did,
                            UpdateDidRequest {
                                patch: did_core::DidPatch::default(),
                                prev_version: current_version,
                                actor: "alice".to_string(),
                            },
                        );

                        if was_deactivated {
                            let error = result.expect_err("update should fail for deactivated did");
                            prop_assert_eq!(error.code, RuntimeErrorCode::DidValidation);
                            prop_assert_eq!(runtime.finalized_block_number(), before_block);
                            let after = runtime
                                .did_record_at(did, None)
                                .expect("record should still exist");
                            prop_assert_eq!(after, before);
                        } else {
                            let receipt = result.expect("update should succeed");
                            successful_ops += 1;
                            prop_assert_eq!(receipt.block_number, before_block + 1);
                            prop_assert_eq!(receipt.version, current_version + 1);
                        }
                    }
                    1 => {
                        let previous_key_id = before
                            .document
                            .verification_method
                            .first()
                            .expect("at least one method must always exist")
                            .id
                            .clone();
                        let replacement_id = format!("{did}#prop-key-{next_key_index}");
                        let result = runtime.did_rotate_key(
                            "alice",
                            did,
                            RotateKeyRequest {
                                previous_key_id,
                                replacement: VerificationMethod {
                                    id: replacement_id.clone(),
                                    controller: did.to_string(),
                                    key_type: KeyType::Ed25519,
                                    public_key_multibase: format!("z6Mkg4-{replacement_id}"),
                                },
                                prev_version: current_version,
                                actor: "alice".to_string(),
                            },
                        );

                        if was_deactivated {
                            let error = result.expect_err("rotate should fail for deactivated did");
                            prop_assert_eq!(error.code, RuntimeErrorCode::DidValidation);
                            prop_assert_eq!(runtime.finalized_block_number(), before_block);
                            let after = runtime
                                .did_record_at(did, None)
                                .expect("record should still exist");
                            prop_assert_eq!(after, before);
                        } else {
                            let receipt = result.expect("rotation should succeed");
                            successful_ops += 1;
                            next_key_index += 1;
                            prop_assert_eq!(receipt.block_number, before_block + 1);
                            prop_assert_eq!(receipt.version, current_version + 1);
                        }
                    }
                    2 => {
                        let result = runtime.did_deactivate(
                            "alice",
                            did,
                            DeactivateDidRequest {
                                prev_version: current_version,
                                actor: "alice".to_string(),
                            },
                        );

                        if was_deactivated {
                            let error =
                                result.expect_err("deactivate should fail for already deactivated did");
                            prop_assert_eq!(error.code, RuntimeErrorCode::DidValidation);
                            prop_assert_eq!(runtime.finalized_block_number(), before_block);
                            let after = runtime
                                .did_record_at(did, None)
                                .expect("record should still exist");
                            prop_assert_eq!(after, before);
                        } else {
                            let receipt = result.expect("deactivate should succeed");
                            successful_ops += 1;
                            prop_assert_eq!(receipt.block_number, before_block + 1);
                            prop_assert_eq!(receipt.version, current_version + 1);
                        }
                    }
                    _ => {
                        let replacement_id = format!("{did}#prop-recover-key-{next_key_index}");
                        let valid_proof = op < 4;
                        let result = runtime.did_recover(
                            "recovery-controller",
                            did,
                            RecoverDidRequest {
                                replacement_methods: vec![VerificationMethod {
                                    id: replacement_id.clone(),
                                    controller: did.to_string(),
                                    key_type: KeyType::Ed25519,
                                    public_key_multibase: format!("z6Mkg4-{replacement_id}"),
                                }],
                                authentication: vec![replacement_id.clone()],
                                assertion_method: vec![replacement_id],
                                key_agreement: vec![],
                                capability_invocation: vec![],
                                capability_delegation: vec![],
                                also_known_as: vec![],
                                controller: None,
                                controllers: vec![],
                                prev_version: current_version,
                                recovery_proof: if valid_proof {
                                    "recovery-proof".to_string()
                                } else {
                                    "invalid-proof".to_string()
                                },
                                actor: "recovery-controller".to_string(),
                            },
                        );

                        if valid_proof {
                            let receipt = result.expect("recover should succeed with valid proof");
                            successful_ops += 1;
                            next_key_index += 1;
                            prop_assert_eq!(receipt.block_number, before_block + 1);
                            prop_assert_eq!(receipt.version, current_version + 1);
                        } else {
                            let error = result.expect_err("recover should fail with invalid proof");
                            prop_assert_eq!(error.code, RuntimeErrorCode::DidValidation);
                            prop_assert_eq!(runtime.finalized_block_number(), before_block);
                            let after = runtime
                                .did_record_at(did, None)
                                .expect("record should still exist");
                            prop_assert_eq!(after, before);
                        }
                    }
                }

                let snapshot_latest = runtime
                    .did_record_at(did, None)
                    .expect("snapshot record should exist");
                let replay_latest = runtime
                    .replay_did_record_at(did, None)
                    .expect("replay record should exist");
                prop_assert!(!snapshot_latest.document.verification_method.is_empty());
                prop_assert_eq!(snapshot_latest, replay_latest);
                prop_assert_eq!(runtime.finalized_block_number(), successful_ops);
                prop_assert_eq!(runtime.events().len(), (successful_ops * 2) as usize);
            }
        }
    }
}
