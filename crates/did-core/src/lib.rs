use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum KeyType {
    Sr25519,
    Ed25519,
    Secp256k1,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VerificationMethod {
    pub id: String,
    pub controller: String,
    pub key_type: KeyType,
    pub public_key_multibase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServiceEndpoint {
    pub id: String,
    pub service_type: String,
    pub service_endpoint: Url,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DidDocument {
    pub id: String,
    pub controller: Option<String>,
    #[serde(default)]
    pub controllers: Vec<String>,
    #[serde(default)]
    pub also_known_as: Vec<String>,
    pub verification_method: Vec<VerificationMethod>,
    pub authentication: Vec<String>,
    pub assertion_method: Vec<String>,
    #[serde(default)]
    pub key_agreement: Vec<String>,
    #[serde(default)]
    pub capability_invocation: Vec<String>,
    #[serde(default)]
    pub capability_delegation: Vec<String>,
    pub service: Vec<ServiceEndpoint>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub version: u64,
    pub deactivated: bool,
    pub recovery_commitment: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum DidAction {
    Created,
    Updated,
    KeyRotated,
    Deactivated,
    Recovered,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DidEvent {
    pub version: u64,
    pub action: DidAction,
    pub actor: String,
    pub timestamp: DateTime<Utc>,
    pub details: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DidPatch {
    pub controller: Option<Option<String>>,
    pub add_controllers: Vec<String>,
    pub remove_controllers: Vec<String>,
    pub add_also_known_as: Vec<String>,
    pub remove_also_known_as: Vec<String>,
    pub add_verification_methods: Vec<VerificationMethod>,
    pub remove_verification_method_ids: Vec<String>,
    pub add_services: Vec<ServiceEndpoint>,
    pub remove_service_ids: Vec<String>,
    pub add_authentication: Vec<String>,
    pub remove_authentication: Vec<String>,
    pub add_assertion_methods: Vec<String>,
    pub remove_assertion_methods: Vec<String>,
    pub add_key_agreement: Vec<String>,
    pub remove_key_agreement: Vec<String>,
    pub add_capability_invocation: Vec<String>,
    pub remove_capability_invocation: Vec<String>,
    pub add_capability_delegation: Vec<String>,
    pub remove_capability_delegation: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DidRecord {
    pub document: DidDocument,
    pub history: Vec<DidEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CreateDidInput {
    pub did: String,
    pub controller: Option<String>,
    #[serde(default)]
    pub controllers: Vec<String>,
    #[serde(default)]
    pub also_known_as: Vec<String>,
    pub verification_method: Vec<VerificationMethod>,
    pub authentication: Vec<String>,
    pub assertion_method: Vec<String>,
    #[serde(default)]
    pub key_agreement: Vec<String>,
    #[serde(default)]
    pub capability_invocation: Vec<String>,
    #[serde(default)]
    pub capability_delegation: Vec<String>,
    pub service: Vec<ServiceEndpoint>,
    pub recovery_commitment: Option<String>,
    pub actor: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RecoverDidInput {
    pub replacement_methods: Vec<VerificationMethod>,
    pub authentication: Vec<String>,
    pub assertion_method: Vec<String>,
    #[serde(default)]
    pub key_agreement: Vec<String>,
    #[serde(default)]
    pub capability_invocation: Vec<String>,
    #[serde(default)]
    pub capability_delegation: Vec<String>,
    #[serde(default)]
    pub also_known_as: Vec<String>,
    pub controller: Option<String>,
    #[serde(default)]
    pub controllers: Vec<String>,
    pub prev_version: u64,
    pub recovery_proof: String,
    pub actor: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DidError {
    #[error("invalid DID: {0}")]
    InvalidDid(String),
    #[error("controller must be a valid DID if present")]
    InvalidController,
    #[error("alsoKnownAs entry must be a valid URI: {0}")]
    InvalidAlsoKnownAs(String),
    #[error("invalid verification relationship reference in {field}: {reference}")]
    InvalidRelationshipReference { field: String, reference: String },
    #[error("invalid verification method id: {0}")]
    InvalidVerificationMethodId(String),
    #[error("invalid service id: {0}")]
    InvalidServiceId(String),
    #[error("at least one verification method is required")]
    EmptyVerificationMethods,
    #[error("duplicate verification method id: {0}")]
    DuplicateVerificationMethod(String),
    #[error("duplicate service id: {0}")]
    DuplicateService(String),
    #[error("did has been deactivated")]
    Deactivated,
    #[error("invalid version. expected {expected}, received {received}")]
    InvalidVersion { expected: u64, received: u64 },
    #[error("reference not found: {0}")]
    NotFound(String),
    #[error("recovery is not configured")]
    RecoveryNotConfigured,
    #[error("recovery proof is invalid")]
    RecoveryFailed,
}

impl DidRecord {
    pub fn create(input: CreateDidInput) -> Result<Self, DidError> {
        let CreateDidInput {
            did,
            controller,
            controllers,
            also_known_as,
            verification_method,
            authentication,
            assertion_method,
            key_agreement,
            capability_invocation,
            capability_delegation,
            service,
            recovery_commitment,
            actor,
        } = input;

        validate_did(&did)?;
        if let Some(controller) = &controller {
            validate_did(controller).map_err(|_| DidError::InvalidController)?;
        }
        if verification_method.is_empty() {
            return Err(DidError::EmptyVerificationMethods);
        }
        ensure_unique_methods(&verification_method)?;
        ensure_unique_services(&service)?;
        validate_verification_methods(&verification_method)?;
        validate_service_endpoints(&service)?;

        let now = Utc::now();
        let mut document = DidDocument {
            id: did,
            controller,
            controllers,
            also_known_as,
            verification_method,
            authentication,
            assertion_method,
            key_agreement,
            capability_invocation,
            capability_delegation,
            service,
            created_at: now,
            updated_at: now,
            version: 1,
            deactivated: false,
            recovery_commitment,
        };
        normalize_document(&mut document)?;

        Ok(Self {
            document,
            history: vec![DidEvent {
                version: 1,
                action: DidAction::Created,
                actor,
                timestamp: now,
                details: "did created".to_string(),
            }],
        })
    }

    pub fn apply_update(
        &mut self,
        patch: DidPatch,
        prev_version: u64,
        actor: String,
    ) -> Result<(), DidError> {
        self.ensure_active()?;
        self.ensure_version(prev_version)?;

        if let Some(controller) = patch.controller {
            if let Some(controller_value) = controller.as_ref() {
                validate_did(controller_value).map_err(|_| DidError::InvalidController)?;
            }
            self.document.controller = controller;
        }
        apply_list_patch(
            &mut self.document.controllers,
            patch.add_controllers,
            patch.remove_controllers,
        );

        for method in patch.remove_verification_method_ids {
            remove_by_id(&mut self.document.verification_method, &method, |item| {
                &item.id
            })?;
            self.document
                .authentication
                .retain(|entry| entry != &method);
            self.document
                .assertion_method
                .retain(|entry| entry != &method);
            remove_reference_from_relationships(
                &mut self.document.key_agreement,
                &self.document.id,
                &method,
            );
            remove_reference_from_relationships(
                &mut self.document.capability_invocation,
                &self.document.id,
                &method,
            );
            remove_reference_from_relationships(
                &mut self.document.capability_delegation,
                &self.document.id,
                &method,
            );
        }

        for method in patch.add_verification_methods {
            if self
                .document
                .verification_method
                .iter()
                .any(|existing| existing.id == method.id)
            {
                return Err(DidError::DuplicateVerificationMethod(method.id));
            }
            self.document.verification_method.push(method);
        }

        for service_id in patch.remove_service_ids {
            remove_by_id(&mut self.document.service, &service_id, |entry| &entry.id)?;
        }

        for service in patch.add_services {
            if self
                .document
                .service
                .iter()
                .any(|existing| existing.id == service.id)
            {
                return Err(DidError::DuplicateService(service.id));
            }
            self.document.service.push(service);
        }

        apply_list_patch(
            &mut self.document.authentication,
            patch.add_authentication,
            patch.remove_authentication,
        );
        apply_list_patch(
            &mut self.document.assertion_method,
            patch.add_assertion_methods,
            patch.remove_assertion_methods,
        );
        apply_list_patch(
            &mut self.document.also_known_as,
            patch.add_also_known_as,
            patch.remove_also_known_as,
        );
        apply_list_patch(
            &mut self.document.key_agreement,
            patch.add_key_agreement,
            patch.remove_key_agreement,
        );
        apply_list_patch(
            &mut self.document.capability_invocation,
            patch.add_capability_invocation,
            patch.remove_capability_invocation,
        );
        apply_list_patch(
            &mut self.document.capability_delegation,
            patch.add_capability_delegation,
            patch.remove_capability_delegation,
        );

        ensure_unique_methods(&self.document.verification_method)?;
        ensure_unique_services(&self.document.service)?;
        validate_verification_methods(&self.document.verification_method)?;
        validate_service_endpoints(&self.document.service)?;
        normalize_document(&mut self.document)?;
        self.bump(DidAction::Updated, actor, "did updated");
        Ok(())
    }

    pub fn rotate_key(
        &mut self,
        previous_key_id: &str,
        replacement: VerificationMethod,
        prev_version: u64,
        actor: String,
    ) -> Result<(), DidError> {
        self.ensure_active()?;
        self.ensure_version(prev_version)?;

        remove_by_id(
            &mut self.document.verification_method,
            previous_key_id,
            |item| &item.id,
        )?;

        self.document
            .authentication
            .retain(|entry| entry != previous_key_id);
        self.document
            .assertion_method
            .retain(|entry| entry != previous_key_id);
        remove_reference_from_relationships(
            &mut self.document.key_agreement,
            &self.document.id,
            previous_key_id,
        );
        remove_reference_from_relationships(
            &mut self.document.capability_invocation,
            &self.document.id,
            previous_key_id,
        );
        remove_reference_from_relationships(
            &mut self.document.capability_delegation,
            &self.document.id,
            previous_key_id,
        );

        let replacement_id = replacement.id.clone();
        self.document.verification_method.push(replacement);

        if !self
            .document
            .authentication
            .iter()
            .any(|entry| entry == &replacement_id)
        {
            self.document.authentication.push(replacement_id.clone());
        }
        if !self
            .document
            .assertion_method
            .iter()
            .any(|entry| entry == &replacement_id)
        {
            self.document.assertion_method.push(replacement_id);
        }

        ensure_unique_methods(&self.document.verification_method)?;
        validate_verification_methods(&self.document.verification_method)?;
        normalize_document(&mut self.document)?;
        self.bump(DidAction::KeyRotated, actor, "verification method rotated");
        Ok(())
    }

    pub fn deactivate(&mut self, prev_version: u64, actor: String) -> Result<(), DidError> {
        self.ensure_active()?;
        self.ensure_version(prev_version)?;
        self.document.deactivated = true;
        self.bump(DidAction::Deactivated, actor, "did deactivated");
        Ok(())
    }

    pub fn recover(&mut self, input: RecoverDidInput) -> Result<(), DidError> {
        let RecoverDidInput {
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
        } = input;

        self.ensure_version(prev_version)?;
        let commitment = self
            .document
            .recovery_commitment
            .as_ref()
            .ok_or(DidError::RecoveryNotConfigured)?;

        if commitment != &recovery_proof {
            return Err(DidError::RecoveryFailed);
        }

        if replacement_methods.is_empty() {
            return Err(DidError::EmptyVerificationMethods);
        }

        ensure_unique_methods(&replacement_methods)?;
        let recovered_method_ids: std::collections::BTreeSet<String> = replacement_methods
            .iter()
            .map(|method| method.id.clone())
            .collect();
        let key_agreement_was_supplied = !key_agreement.is_empty();
        let capability_invocation_was_supplied = !capability_invocation.is_empty();
        let capability_delegation_was_supplied = !capability_delegation.is_empty();
        let mut next_key_agreement = if key_agreement_was_supplied {
            key_agreement
        } else {
            self.document.key_agreement.clone()
        };
        let mut next_capability_invocation = if capability_invocation_was_supplied {
            capability_invocation
        } else {
            self.document.capability_invocation.clone()
        };
        let mut next_capability_delegation = if capability_delegation_was_supplied {
            capability_delegation
        } else {
            self.document.capability_delegation.clone()
        };
        let next_also_known_as = if also_known_as.is_empty() {
            self.document.also_known_as.clone()
        } else {
            also_known_as
        };
        let controller_was_supplied = controller.is_some() || !controllers.is_empty();
        let next_controller = if controller_was_supplied {
            controller
        } else {
            self.document.controller.clone()
        };
        let next_controllers = if controller_was_supplied {
            controllers
        } else {
            self.document.controllers.clone()
        };
        if !key_agreement_was_supplied {
            retain_relationship_references(
                &mut next_key_agreement,
                &self.document.id,
                &recovered_method_ids,
            );
        }
        if !capability_invocation_was_supplied {
            retain_relationship_references(
                &mut next_capability_invocation,
                &self.document.id,
                &recovered_method_ids,
            );
        }
        if !capability_delegation_was_supplied {
            retain_relationship_references(
                &mut next_capability_delegation,
                &self.document.id,
                &recovered_method_ids,
            );
        }

        self.document.verification_method = replacement_methods;
        self.document.authentication = authentication;
        self.document.assertion_method = assertion_method;
        self.document.key_agreement = next_key_agreement;
        self.document.capability_invocation = next_capability_invocation;
        self.document.capability_delegation = next_capability_delegation;
        self.document.also_known_as = next_also_known_as;
        self.document.controller = next_controller;
        self.document.controllers = next_controllers;
        self.document.deactivated = false;
        validate_verification_methods(&self.document.verification_method)?;
        normalize_document(&mut self.document)?;
        self.bump(DidAction::Recovered, actor, "did recovered");
        Ok(())
    }

    pub fn latest_version(&self) -> u64 {
        self.document.version
    }

    fn ensure_active(&self) -> Result<(), DidError> {
        if self.document.deactivated {
            return Err(DidError::Deactivated);
        }
        Ok(())
    }

    fn ensure_version(&self, prev_version: u64) -> Result<(), DidError> {
        if self.document.version != prev_version {
            return Err(DidError::InvalidVersion {
                expected: self.document.version,
                received: prev_version,
            });
        }
        Ok(())
    }

    fn bump(&mut self, action: DidAction, actor: String, details: &str) {
        let now = Utc::now();
        self.document.version += 1;
        self.document.updated_at = now;
        self.history.push(DidEvent {
            version: self.document.version,
            action,
            actor,
            timestamp: now,
            details: details.to_string(),
        });
    }
}

pub fn validate_did(did: &str) -> Result<(), DidError> {
    if did.starts_with("did:dtg:") && did.split(':').count() >= 4 {
        return Ok(());
    }
    Err(DidError::InvalidDid(did.to_string()))
}

fn ensure_unique_methods(methods: &[VerificationMethod]) -> Result<(), DidError> {
    let mut unique_ids = std::collections::BTreeSet::new();
    for method in methods {
        if !unique_ids.insert(method.id.clone()) {
            return Err(DidError::DuplicateVerificationMethod(method.id.clone()));
        }
    }
    Ok(())
}

fn validate_verification_methods(methods: &[VerificationMethod]) -> Result<(), DidError> {
    for method in methods {
        if method.id.trim().is_empty() {
            return Err(DidError::InvalidVerificationMethodId(method.id.clone()));
        }
        if let Some((did, fragment)) = method.id.split_once('#') {
            validate_did(did)?;
            if fragment.trim().is_empty() {
                return Err(DidError::InvalidVerificationMethodId(method.id.clone()));
            }
        } else {
            return Err(DidError::InvalidVerificationMethodId(method.id.clone()));
        }
        validate_did(&method.controller).map_err(|_| DidError::InvalidController)?;
    }
    Ok(())
}

fn validate_service_endpoints(services: &[ServiceEndpoint]) -> Result<(), DidError> {
    for service in services {
        let trimmed = service.id.trim();
        if trimmed.is_empty() {
            return Err(DidError::InvalidServiceId(service.id.clone()));
        }
        if let Some(fragment) = trimmed.strip_prefix('#') {
            if fragment.trim().is_empty() {
                return Err(DidError::InvalidServiceId(service.id.clone()));
            }
            continue;
        }
        if let Some((did, fragment)) = trimmed.split_once('#') {
            validate_did(did)?;
            if fragment.trim().is_empty() {
                return Err(DidError::InvalidServiceId(service.id.clone()));
            }
            continue;
        }
        if Url::parse(trimmed).is_ok() {
            continue;
        }
        return Err(DidError::InvalidServiceId(service.id.clone()));
    }
    Ok(())
}

fn ensure_unique_services(services: &[ServiceEndpoint]) -> Result<(), DidError> {
    let mut unique_ids = std::collections::BTreeSet::new();
    for service in services {
        if !unique_ids.insert(service.id.clone()) {
            return Err(DidError::DuplicateService(service.id.clone()));
        }
    }
    Ok(())
}

fn remove_by_id<T, F>(items: &mut Vec<T>, id: &str, id_fn: F) -> Result<(), DidError>
where
    F: Fn(&T) -> &str,
{
    let before = items.len();
    items.retain(|item| id_fn(item) != id);
    if items.len() == before {
        return Err(DidError::NotFound(id.to_string()));
    }
    Ok(())
}

fn apply_list_patch(list: &mut Vec<String>, add: Vec<String>, remove: Vec<String>) {
    for item in add {
        if !list.iter().any(|entry| entry == &item) {
            list.push(item);
        }
    }
    for item in remove {
        list.retain(|entry| entry != &item);
    }
    dedup_sort_strings(list);
}

fn remove_reference_from_relationships(list: &mut Vec<String>, did: &str, method_id: &str) {
    list.retain(|entry| {
        if entry == method_id {
            return false;
        }
        if let Some(fragment) = entry.strip_prefix('#')
            && method_id == format!("{did}#{fragment}")
        {
            return false;
        }
        true
    });
    dedup_sort_strings(list);
}

fn normalize_document(document: &mut DidDocument) -> Result<(), DidError> {
    dedup_sort_strings(&mut document.controllers);
    dedup_sort_strings(&mut document.also_known_as);
    dedup_sort_strings(&mut document.authentication);
    dedup_sort_strings(&mut document.assertion_method);
    dedup_sort_strings(&mut document.key_agreement);
    dedup_sort_strings(&mut document.capability_invocation);
    dedup_sort_strings(&mut document.capability_delegation);
    document
        .verification_method
        .sort_by(|left, right| left.id.cmp(&right.id));
    document
        .service
        .sort_by(|left, right| left.id.cmp(&right.id));

    if let Some(controller) = document.controller.as_ref() {
        validate_did(controller).map_err(|_| DidError::InvalidController)?;
    }
    for controller in &document.controllers {
        validate_did(controller).map_err(|_| DidError::InvalidController)?;
    }

    if let Some(primary_controller) = document.controller.clone()
        && !document
            .controllers
            .iter()
            .any(|entry| entry == &primary_controller)
    {
        document.controllers.push(primary_controller);
        dedup_sort_strings(&mut document.controllers);
    }
    if document.controller.is_none() && !document.controllers.is_empty() {
        document.controller = document.controllers.first().cloned();
    }
    if document.controllers.is_empty() {
        document.controller = None;
    }

    for entry in &document.also_known_as {
        if Url::parse(entry).is_err() {
            return Err(DidError::InvalidAlsoKnownAs(entry.clone()));
        }
    }
    validate_service_endpoints(&document.service)?;

    let method_ids: std::collections::BTreeSet<String> = document
        .verification_method
        .iter()
        .map(|method| method.id.clone())
        .collect();
    validate_relationship_reference_list(
        "authentication",
        &document.id,
        &document.authentication,
        &method_ids,
    )?;
    validate_relationship_reference_list(
        "assertionMethod",
        &document.id,
        &document.assertion_method,
        &method_ids,
    )?;
    validate_relationship_reference_list(
        "keyAgreement",
        &document.id,
        &document.key_agreement,
        &method_ids,
    )?;
    validate_relationship_reference_list(
        "capabilityInvocation",
        &document.id,
        &document.capability_invocation,
        &method_ids,
    )?;
    validate_relationship_reference_list(
        "capabilityDelegation",
        &document.id,
        &document.capability_delegation,
        &method_ids,
    )?;
    Ok(())
}

fn validate_relationship_reference_list(
    field: &str,
    document_did: &str,
    references: &[String],
    method_ids: &std::collections::BTreeSet<String>,
) -> Result<(), DidError> {
    for reference in references {
        let local_reference = normalize_reference(reference, document_did).map_err(|_| {
            DidError::InvalidRelationshipReference {
                field: field.to_string(),
                reference: reference.clone(),
            }
        })?;

        if let Some(local_reference) = local_reference
            && !method_ids.contains(&local_reference)
        {
            return Err(DidError::InvalidRelationshipReference {
                field: field.to_string(),
                reference: reference.clone(),
            });
        }
    }
    Ok(())
}

fn normalize_reference(reference: &str, document_did: &str) -> Result<Option<String>, DidError> {
    let trimmed = reference.trim();
    if trimmed.is_empty() {
        return Err(DidError::InvalidRelationshipReference {
            field: "reference".to_string(),
            reference: reference.to_string(),
        });
    }

    if let Some(fragment) = trimmed.strip_prefix('#') {
        if fragment.trim().is_empty() {
            return Err(DidError::InvalidRelationshipReference {
                field: "reference".to_string(),
                reference: reference.to_string(),
            });
        }
        return Ok(Some(format!("{document_did}#{fragment}")));
    }

    if let Some((did, fragment)) = trimmed.split_once('#') {
        validate_did(did)?;
        if fragment.trim().is_empty() {
            return Err(DidError::InvalidRelationshipReference {
                field: "reference".to_string(),
                reference: reference.to_string(),
            });
        }
        if did == document_did {
            return Ok(Some(trimmed.to_string()));
        }
        return Ok(None);
    }

    Err(DidError::InvalidRelationshipReference {
        field: "reference".to_string(),
        reference: reference.to_string(),
    })
}

fn dedup_sort_strings(list: &mut Vec<String>) {
    list.sort();
    list.dedup();
}

fn retain_relationship_references(
    references: &mut Vec<String>,
    document_did: &str,
    method_ids: &std::collections::BTreeSet<String>,
) {
    references.retain(
        |reference| match normalize_reference(reference, document_did) {
            Ok(Some(local_reference)) => method_ids.contains(&local_reference),
            Ok(None) => true,
            Err(_) => false,
        },
    );
    dedup_sort_strings(references);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_method(id: &str) -> VerificationMethod {
        VerificationMethod {
            id: id.to_string(),
            controller: "did:dtg:dev:alice".to_string(),
            key_type: KeyType::Ed25519,
            public_key_multibase: "z6Mkg4...".to_string(),
        }
    }

    #[test]
    fn lifecycle_happy_path() {
        let mut record = DidRecord::create(CreateDidInput {
            did: "did:dtg:dev:alice".to_string(),
            controller: None,
            controllers: vec![],
            also_known_as: vec![],
            verification_method: vec![sample_method("did:dtg:dev:alice#key-1")],
            authentication: vec!["did:dtg:dev:alice#key-1".to_string()],
            assertion_method: vec!["did:dtg:dev:alice#key-1".to_string()],
            key_agreement: vec![],
            capability_invocation: vec![],
            capability_delegation: vec![],
            service: vec![],
            recovery_commitment: Some("recovery-secret".to_string()),
            actor: "alice".to_string(),
        })
        .expect("create should pass");

        record
            .apply_update(
                DidPatch {
                    add_services: vec![ServiceEndpoint {
                        id: "did:dtg:dev:alice#svc-1".to_string(),
                        service_type: "OIDC".to_string(),
                        service_endpoint: Url::parse("https://example.com/oidc").expect("url"),
                    }],
                    ..DidPatch::default()
                },
                1,
                "alice".to_string(),
            )
            .expect("update should pass");

        record
            .rotate_key(
                "did:dtg:dev:alice#key-1",
                sample_method("did:dtg:dev:alice#key-2"),
                2,
                "alice".to_string(),
            )
            .expect("rotation should pass");

        record
            .deactivate(3, "alice".to_string())
            .expect("deactivate should pass");

        assert!(record.document.deactivated);
        assert_eq!(record.document.version, 4);
        assert_eq!(record.history.len(), 4);
    }

    #[test]
    fn stale_version_is_rejected() {
        let mut record = DidRecord::create(CreateDidInput {
            did: "did:dtg:dev:alice".to_string(),
            controller: None,
            controllers: vec![],
            also_known_as: vec![],
            verification_method: vec![sample_method("did:dtg:dev:alice#key-1")],
            authentication: vec![],
            assertion_method: vec![],
            key_agreement: vec![],
            capability_invocation: vec![],
            capability_delegation: vec![],
            service: vec![],
            recovery_commitment: None,
            actor: "alice".to_string(),
        })
        .expect("create should pass");

        let error = record
            .deactivate(99, "alice".to_string())
            .expect_err("stale version should fail");

        assert_eq!(
            error,
            DidError::InvalidVersion {
                expected: 1,
                received: 99,
            }
        );
    }

    #[test]
    fn recovery_requires_valid_proof() {
        let mut record = DidRecord::create(CreateDidInput {
            did: "did:dtg:dev:alice".to_string(),
            controller: None,
            controllers: vec![],
            also_known_as: vec![],
            verification_method: vec![sample_method("did:dtg:dev:alice#key-1")],
            authentication: vec![],
            assertion_method: vec![],
            key_agreement: vec![],
            capability_invocation: vec![],
            capability_delegation: vec![],
            service: vec![],
            recovery_commitment: Some("correct-proof".to_string()),
            actor: "alice".to_string(),
        })
        .expect("create should pass");

        let invalid = record.recover(RecoverDidInput {
            replacement_methods: vec![sample_method("did:dtg:dev:alice#key-2")],
            authentication: vec!["did:dtg:dev:alice#key-2".to_string()],
            assertion_method: vec!["did:dtg:dev:alice#key-2".to_string()],
            key_agreement: vec![],
            capability_invocation: vec![],
            capability_delegation: vec![],
            also_known_as: vec![],
            controller: None,
            controllers: vec![],
            prev_version: 1,
            recovery_proof: "wrong-proof".to_string(),
            actor: "recovery-controller".to_string(),
        });
        assert_eq!(invalid, Err(DidError::RecoveryFailed));

        let valid = record.recover(RecoverDidInput {
            replacement_methods: vec![sample_method("did:dtg:dev:alice#key-2")],
            authentication: vec!["did:dtg:dev:alice#key-2".to_string()],
            assertion_method: vec!["did:dtg:dev:alice#key-2".to_string()],
            key_agreement: vec![],
            capability_invocation: vec![],
            capability_delegation: vec![],
            also_known_as: vec![],
            controller: None,
            controllers: vec![],
            prev_version: 1,
            recovery_proof: "correct-proof".to_string(),
            actor: "recovery-controller".to_string(),
        });
        assert!(valid.is_ok());
        assert_eq!(record.document.version, 2);
        assert_eq!(
            record.document.verification_method[0].id,
            "did:dtg:dev:alice#key-2"
        );
    }

    #[test]
    fn create_rejects_invalid_relationship_reference() {
        let error = DidRecord::create(CreateDidInput {
            did: "did:dtg:dev:alice".to_string(),
            controller: None,
            controllers: vec![],
            also_known_as: vec![],
            verification_method: vec![sample_method("did:dtg:dev:alice#key-1")],
            authentication: vec!["#missing".to_string()],
            assertion_method: vec![],
            key_agreement: vec![],
            capability_invocation: vec![],
            capability_delegation: vec![],
            service: vec![],
            recovery_commitment: None,
            actor: "alice".to_string(),
        })
        .expect_err("invalid relationship reference should fail");

        assert_eq!(
            error,
            DidError::InvalidRelationshipReference {
                field: "authentication".to_string(),
                reference: "#missing".to_string()
            }
        );
    }

    #[test]
    fn create_rejects_invalid_service_id() {
        let error = DidRecord::create(CreateDidInput {
            did: "did:dtg:dev:alice".to_string(),
            controller: None,
            controllers: vec![],
            also_known_as: vec![],
            verification_method: vec![sample_method("did:dtg:dev:alice#key-1")],
            authentication: vec!["did:dtg:dev:alice#key-1".to_string()],
            assertion_method: vec!["did:dtg:dev:alice#key-1".to_string()],
            key_agreement: vec![],
            capability_invocation: vec![],
            capability_delegation: vec![],
            service: vec![ServiceEndpoint {
                id: "not-a-uri-or-did-reference".to_string(),
                service_type: "OIDC".to_string(),
                service_endpoint: Url::parse("https://example.com/oidc").expect("url"),
            }],
            recovery_commitment: None,
            actor: "alice".to_string(),
        })
        .expect_err("invalid service id should fail");

        assert_eq!(
            error,
            DidError::InvalidServiceId("not-a-uri-or-did-reference".to_string())
        );
    }

    #[test]
    fn update_rejects_invalid_also_known_as_uri() {
        let mut record = DidRecord::create(CreateDidInput {
            did: "did:dtg:dev:alice".to_string(),
            controller: None,
            controllers: vec![],
            also_known_as: vec![],
            verification_method: vec![sample_method("did:dtg:dev:alice#key-1")],
            authentication: vec!["did:dtg:dev:alice#key-1".to_string()],
            assertion_method: vec!["did:dtg:dev:alice#key-1".to_string()],
            key_agreement: vec![],
            capability_invocation: vec![],
            capability_delegation: vec![],
            service: vec![],
            recovery_commitment: None,
            actor: "alice".to_string(),
        })
        .expect("create should pass");

        let error = record
            .apply_update(
                DidPatch {
                    add_also_known_as: vec!["not a valid uri".to_string()],
                    ..DidPatch::default()
                },
                1,
                "alice".to_string(),
            )
            .expect_err("invalid alsoKnownAs should fail");

        assert_eq!(
            error,
            DidError::InvalidAlsoKnownAs("not a valid uri".to_string())
        );
    }

    #[test]
    fn recover_applies_extended_fields_and_legacy_fallback() {
        let mut record = DidRecord::create(CreateDidInput {
            did: "did:dtg:dev:alice".to_string(),
            controller: Some("did:dtg:dev:controller-1".to_string()),
            controllers: vec!["did:dtg:dev:controller-1".to_string()],
            also_known_as: vec!["https://wallet.example/alice".to_string()],
            verification_method: vec![sample_method("did:dtg:dev:alice#key-1")],
            authentication: vec!["did:dtg:dev:alice#key-1".to_string()],
            assertion_method: vec!["did:dtg:dev:alice#key-1".to_string()],
            key_agreement: vec!["#key-1".to_string()],
            capability_invocation: vec!["#key-1".to_string()],
            capability_delegation: vec!["#key-1".to_string()],
            service: vec![],
            recovery_commitment: Some("proof-1".to_string()),
            actor: "alice".to_string(),
        })
        .expect("create should pass");

        record
            .recover(RecoverDidInput {
                replacement_methods: vec![sample_method("did:dtg:dev:alice#key-2")],
                authentication: vec!["did:dtg:dev:alice#key-2".to_string()],
                assertion_method: vec!["did:dtg:dev:alice#key-2".to_string()],
                key_agreement: vec!["#key-2".to_string()],
                capability_invocation: vec!["#key-2".to_string()],
                capability_delegation: vec!["#key-2".to_string()],
                also_known_as: vec!["https://wallet.example/alice-v2".to_string()],
                controller: Some("did:dtg:dev:controller-2".to_string()),
                controllers: vec![
                    "did:dtg:dev:controller-3".to_string(),
                    "did:dtg:dev:controller-2".to_string(),
                ],
                prev_version: 1,
                recovery_proof: "proof-1".to_string(),
                actor: "recovery-controller".to_string(),
            })
            .expect("recover with extended fields should pass");

        assert_eq!(
            record.document.also_known_as,
            vec!["https://wallet.example/alice-v2".to_string()]
        );
        assert_eq!(record.document.key_agreement, vec!["#key-2".to_string()]);
        assert_eq!(
            record.document.capability_invocation,
            vec!["#key-2".to_string()]
        );
        assert_eq!(
            record.document.capability_delegation,
            vec!["#key-2".to_string()]
        );
        assert_eq!(
            record.document.controller,
            Some("did:dtg:dev:controller-2".to_string())
        );
        assert_eq!(
            record.document.controllers,
            vec![
                "did:dtg:dev:controller-2".to_string(),
                "did:dtg:dev:controller-3".to_string(),
            ]
        );

        record
            .recover(RecoverDidInput {
                replacement_methods: vec![sample_method("did:dtg:dev:alice#key-3")],
                authentication: vec!["did:dtg:dev:alice#key-3".to_string()],
                assertion_method: vec!["did:dtg:dev:alice#key-3".to_string()],
                key_agreement: vec![],
                capability_invocation: vec![],
                capability_delegation: vec![],
                also_known_as: vec![],
                controller: None,
                controllers: vec![],
                prev_version: 2,
                recovery_proof: "proof-1".to_string(),
                actor: "recovery-controller".to_string(),
            })
            .expect("legacy recover payload should preserve optional fields");

        assert_eq!(
            record.document.also_known_as,
            vec!["https://wallet.example/alice-v2".to_string()]
        );
        assert!(record.document.key_agreement.is_empty());
        assert!(record.document.capability_invocation.is_empty());
        assert!(record.document.capability_delegation.is_empty());
        assert_eq!(
            record.document.controller,
            Some("did:dtg:dev:controller-2".to_string())
        );
        assert_eq!(
            record.document.controllers,
            vec![
                "did:dtg:dev:controller-2".to_string(),
                "did:dtg:dev:controller-3".to_string(),
            ]
        );
    }

    #[test]
    fn normalize_document_enforces_deterministic_ordering() {
        let record = DidRecord::create(CreateDidInput {
            did: "did:dtg:dev:alice".to_string(),
            controller: Some("did:dtg:dev:controller-b".to_string()),
            controllers: vec![
                "did:dtg:dev:controller-c".to_string(),
                "did:dtg:dev:controller-a".to_string(),
                "did:dtg:dev:controller-b".to_string(),
                "did:dtg:dev:controller-a".to_string(),
            ],
            also_known_as: vec![
                "https://wallet.example/z".to_string(),
                "https://wallet.example/a".to_string(),
                "https://wallet.example/a".to_string(),
            ],
            verification_method: vec![
                sample_method("did:dtg:dev:alice#key-2"),
                sample_method("did:dtg:dev:alice#key-1"),
            ],
            authentication: vec![
                "did:dtg:dev:alice#key-2".to_string(),
                "did:dtg:dev:alice#key-1".to_string(),
                "did:dtg:dev:alice#key-1".to_string(),
            ],
            assertion_method: vec![
                "did:dtg:dev:alice#key-2".to_string(),
                "did:dtg:dev:alice#key-1".to_string(),
            ],
            key_agreement: vec!["#key-2".to_string(), "#key-1".to_string()],
            capability_invocation: vec!["#key-2".to_string(), "#key-1".to_string()],
            capability_delegation: vec!["#key-2".to_string(), "#key-1".to_string()],
            service: vec![
                ServiceEndpoint {
                    id: "did:dtg:dev:alice#svc-2".to_string(),
                    service_type: "OIDC".to_string(),
                    service_endpoint: Url::parse("https://example.com/oidc").expect("url"),
                },
                ServiceEndpoint {
                    id: "did:dtg:dev:alice#svc-1".to_string(),
                    service_type: "Messaging".to_string(),
                    service_endpoint: Url::parse("https://example.com/msg").expect("url"),
                },
            ],
            recovery_commitment: None,
            actor: "alice".to_string(),
        })
        .expect("create should pass");

        assert_eq!(
            record.document.controllers,
            vec![
                "did:dtg:dev:controller-a".to_string(),
                "did:dtg:dev:controller-b".to_string(),
                "did:dtg:dev:controller-c".to_string(),
            ]
        );
        assert_eq!(
            record.document.also_known_as,
            vec![
                "https://wallet.example/a".to_string(),
                "https://wallet.example/z".to_string(),
            ]
        );
        assert_eq!(
            record
                .document
                .verification_method
                .iter()
                .map(|item| item.id.clone())
                .collect::<Vec<_>>(),
            vec![
                "did:dtg:dev:alice#key-1".to_string(),
                "did:dtg:dev:alice#key-2".to_string(),
            ]
        );
        assert_eq!(
            record
                .document
                .service
                .iter()
                .map(|item| item.id.clone())
                .collect::<Vec<_>>(),
            vec![
                "did:dtg:dev:alice#svc-1".to_string(),
                "did:dtg:dev:alice#svc-2".to_string(),
            ]
        );
        assert_eq!(
            record.document.authentication,
            vec![
                "did:dtg:dev:alice#key-1".to_string(),
                "did:dtg:dev:alice#key-2".to_string(),
            ]
        );
    }
}
