use chrono::{DateTime, Utc};
use did_core::{DidPatch, ServiceEndpoint, VerificationMethod};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CreateDidRequest {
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
pub struct UpdateDidRequest {
    pub patch: DidPatch,
    pub prev_version: u64,
    pub actor: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RotateKeyRequest {
    pub previous_key_id: String,
    pub replacement: VerificationMethod,
    pub prev_version: u64,
    pub actor: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeactivateDidRequest {
    pub prev_version: u64,
    pub actor: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RecoverDidRequest {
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeRequest {
    pub did: String,
    pub client_id: String,
    pub domain: String,
    pub audience: Option<String>,
    pub redirect_uri: Option<String>,
    pub state: Option<String>,
    pub scope: Option<String>,
    pub nonce: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeResponse {
    pub challenge_id: Uuid,
    pub nonce: String,
    pub message: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VerifyRequest {
    pub challenge_id: Uuid,
    pub did: String,
    pub signature_base64: String,
    pub verification_method_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VerifyResponse {
    pub valid: bool,
    pub authorization_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TokenRequest {
    #[serde(alias = "grant_type")]
    pub grant_type: String,
    pub code: String,
    #[serde(alias = "client_id")]
    pub client_id: String,
    #[serde(alias = "redirect_uri")]
    pub redirect_uri: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TokenResponse {
    pub access_token: String,
    pub id_token: String,
    pub token_type: String,
    pub expires_in: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VcIssueRequest {
    pub issuer_did: String,
    pub verification_method_id: String,
    pub issuer_secret_key_multibase: String,
    pub schema_id: String,
    pub credential_subject: Value,
    #[serde(default)]
    pub additional_context: Vec<String>,
    pub credential_id: Option<String>,
    pub expires_in_seconds: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VcIssueResponse {
    pub jwt: String,
    pub credential_id: String,
    pub issuer_did: String,
    pub schema_id: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VcVerifyRequest {
    pub jwt: String,
    pub check_revocation: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VcVerifyResponse {
    pub valid: bool,
    pub revoked: bool,
    pub status_known: bool,
    pub issuer_did: Option<String>,
    pub credential_id: Option<String>,
    pub schema_id: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VcRevokeRequest {
    pub credential_id: String,
    pub issuer_did: String,
    pub verification_method_id: String,
    pub issuer_secret_key_multibase: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VcRevokeResponse {
    pub credential_id: String,
    pub revoked: bool,
    pub revoked_at: DateTime<Utc>,
    pub anchor_index: u64,
    pub anchor_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VcStatusResponse {
    pub credential_id: String,
    pub issuer_did: Option<String>,
    pub schema_id: Option<String>,
    pub issued_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked: bool,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revocation_reason: Option<String>,
    pub revocation_anchor_index: Option<u64>,
    pub revocation_anchor_hash: Option<String>,
    pub anchor_head_index: Option<u64>,
    pub anchor_head_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ErrorResponse {
    pub code: String,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn create_request_backfills_new_fields_for_legacy_payload() {
        let payload = json!({
            "did": "did:dtg:dev:alice",
            "controller": "did:dtg:dev:alice",
            "verificationMethod": [{
                "id": "did:dtg:dev:alice#key-1",
                "controller": "did:dtg:dev:alice",
                "keyType": "ed25519",
                "publicKeyMultibase": "z6MkoDummyPublicKeyMaterial"
            }],
            "authentication": ["did:dtg:dev:alice#key-1"],
            "assertionMethod": ["did:dtg:dev:alice#key-1"],
            "service": [],
            "recoveryCommitment": "recovery-proof",
            "actor": "did:dtg:dev:alice"
        });

        let request: CreateDidRequest =
            serde_json::from_value(payload).expect("legacy create payload should deserialize");

        assert!(request.controllers.is_empty());
        assert!(request.also_known_as.is_empty());
        assert!(request.key_agreement.is_empty());
        assert!(request.capability_invocation.is_empty());
        assert!(request.capability_delegation.is_empty());
    }

    #[test]
    fn recover_request_backfills_new_fields_for_legacy_payload() {
        let payload = json!({
            "replacementMethods": [{
                "id": "did:dtg:dev:alice#key-2",
                "controller": "did:dtg:dev:alice",
                "keyType": "ed25519",
                "publicKeyMultibase": "z6MkoDummyPublicKeyMaterial"
            }],
            "authentication": ["did:dtg:dev:alice#key-2"],
            "assertionMethod": ["did:dtg:dev:alice#key-2"],
            "prevVersion": 1,
            "recoveryProof": "recovery-proof",
            "actor": "did:dtg:dev:recovery-controller"
        });

        let request: RecoverDidRequest =
            serde_json::from_value(payload).expect("legacy recover payload should deserialize");

        assert!(request.key_agreement.is_empty());
        assert!(request.capability_invocation.is_empty());
        assert!(request.capability_delegation.is_empty());
        assert!(request.also_known_as.is_empty());
        assert!(request.controllers.is_empty());
        assert_eq!(request.controller, None);
    }

    #[test]
    fn did_document_backfills_new_fields_for_legacy_stored_record_shape() {
        let payload = json!({
            "id": "did:dtg:dev:alice",
            "controller": "did:dtg:dev:alice",
            "verificationMethod": [{
                "id": "did:dtg:dev:alice#key-1",
                "controller": "did:dtg:dev:alice",
                "keyType": "ed25519",
                "publicKeyMultibase": "z6MkoDummyPublicKeyMaterial"
            }],
            "authentication": ["did:dtg:dev:alice#key-1"],
            "assertionMethod": ["did:dtg:dev:alice#key-1"],
            "service": [],
            "createdAt": "2026-02-14T00:00:00Z",
            "updatedAt": "2026-02-14T00:00:00Z",
            "version": 1,
            "deactivated": false,
            "recoveryCommitment": null
        });

        let document: did_core::DidDocument =
            serde_json::from_value(payload).expect("legacy did document should deserialize");

        assert!(document.controllers.is_empty());
        assert!(document.also_known_as.is_empty());
        assert!(document.key_agreement.is_empty());
        assert!(document.capability_invocation.is_empty());
        assert!(document.capability_delegation.is_empty());
    }

    #[test]
    fn token_request_accepts_snake_case_oidc_fields() {
        let payload = json!({
            "grant_type": "authorization_code",
            "code": "abc123",
            "client_id": "wallet-ui",
            "redirect_uri": "http://localhost:3000/callback"
        });

        let request: TokenRequest =
            serde_json::from_value(payload).expect("snake_case token payload should deserialize");

        assert_eq!(request.grant_type, "authorization_code");
        assert_eq!(request.code, "abc123");
        assert_eq!(request.client_id, "wallet-ui");
        assert_eq!(
            request.redirect_uri.as_deref(),
            Some("http://localhost:3000/callback")
        );
    }
}
