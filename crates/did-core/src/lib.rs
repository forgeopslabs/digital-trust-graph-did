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
    pub verification_method: Vec<VerificationMethod>,
    pub authentication: Vec<String>,
    pub assertion_method: Vec<String>,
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
    pub add_verification_methods: Vec<VerificationMethod>,
    pub remove_verification_method_ids: Vec<String>,
    pub add_services: Vec<ServiceEndpoint>,
    pub remove_service_ids: Vec<String>,
    pub add_authentication: Vec<String>,
    pub remove_authentication: Vec<String>,
    pub add_assertion_methods: Vec<String>,
    pub remove_assertion_methods: Vec<String>,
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
    pub verification_method: Vec<VerificationMethod>,
    pub authentication: Vec<String>,
    pub assertion_method: Vec<String>,
    pub service: Vec<ServiceEndpoint>,
    pub recovery_commitment: Option<String>,
    pub actor: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DidError {
    #[error("invalid DID: {0}")]
    InvalidDid(String),
    #[error("controller must be a valid DID if present")]
    InvalidController,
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
            verification_method,
            authentication,
            assertion_method,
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

        let now = Utc::now();
        let document = DidDocument {
            id: did,
            controller,
            verification_method,
            authentication,
            assertion_method,
            service,
            created_at: now,
            updated_at: now,
            version: 1,
            deactivated: false,
            recovery_commitment,
        };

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

        ensure_unique_methods(&self.document.verification_method)?;
        ensure_unique_services(&self.document.service)?;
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

    pub fn recover(
        &mut self,
        replacement_methods: Vec<VerificationMethod>,
        authentication: Vec<String>,
        assertion_method: Vec<String>,
        prev_version: u64,
        recovery_proof: &str,
        actor: String,
    ) -> Result<(), DidError> {
        self.ensure_version(prev_version)?;
        let commitment = self
            .document
            .recovery_commitment
            .as_ref()
            .ok_or(DidError::RecoveryNotConfigured)?;

        if commitment != recovery_proof {
            return Err(DidError::RecoveryFailed);
        }

        if replacement_methods.is_empty() {
            return Err(DidError::EmptyVerificationMethods);
        }

        ensure_unique_methods(&replacement_methods)?;
        self.document.verification_method = replacement_methods;
        self.document.authentication = authentication;
        self.document.assertion_method = assertion_method;
        self.document.deactivated = false;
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
            verification_method: vec![sample_method("did:dtg:dev:alice#key-1")],
            authentication: vec!["did:dtg:dev:alice#key-1".to_string()],
            assertion_method: vec!["did:dtg:dev:alice#key-1".to_string()],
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
            verification_method: vec![sample_method("did:dtg:dev:alice#key-1")],
            authentication: vec![],
            assertion_method: vec![],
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
            verification_method: vec![sample_method("did:dtg:dev:alice#key-1")],
            authentication: vec![],
            assertion_method: vec![],
            service: vec![],
            recovery_commitment: Some("correct-proof".to_string()),
            actor: "alice".to_string(),
        })
        .expect("create should pass");

        let invalid = record.recover(
            vec![sample_method("did:dtg:dev:alice#key-2")],
            vec!["did:dtg:dev:alice#key-2".to_string()],
            vec!["did:dtg:dev:alice#key-2".to_string()],
            1,
            "wrong-proof",
            "recovery-controller".to_string(),
        );
        assert_eq!(invalid, Err(DidError::RecoveryFailed));

        let valid = record.recover(
            vec![sample_method("did:dtg:dev:alice#key-2")],
            vec!["did:dtg:dev:alice#key-2".to_string()],
            vec!["did:dtg:dev:alice#key-2".to_string()],
            1,
            "correct-proof",
            "recovery-controller".to_string(),
        );
        assert!(valid.is_ok());
        assert_eq!(record.document.version, 2);
        assert_eq!(
            record.document.verification_method[0].id,
            "did:dtg:dev:alice#key-2"
        );
    }
}
