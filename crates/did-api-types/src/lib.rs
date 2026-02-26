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
pub struct OidcAuthorizationDetail {
    #[serde(rename = "type")]
    pub authorization_type: String,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub locations: Option<Vec<String>>,
    #[serde(default)]
    #[serde(alias = "credential_configuration_id")]
    pub credential_configuration_id: Option<String>,
    #[serde(default)]
    #[serde(alias = "credential_identifier")]
    pub credential_identifier: Option<String>,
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
    #[serde(alias = "code_challenge")]
    pub code_challenge: Option<String>,
    #[serde(alias = "code_challenge_method")]
    pub code_challenge_method: Option<String>,
    #[serde(default)]
    #[serde(alias = "authorization_details")]
    pub authorization_details: Option<Vec<OidcAuthorizationDetail>>,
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
    #[serde(rename = "grant_type")]
    #[serde(alias = "grantType")]
    pub grant_type: String,
    pub code: Option<String>,
    #[serde(rename = "pre-authorized_code")]
    #[serde(alias = "pre_authorized_code")]
    #[serde(alias = "preAuthorizedCode")]
    pub pre_authorized_code: Option<String>,
    #[serde(rename = "tx_code")]
    #[serde(alias = "txCode")]
    pub tx_code: Option<String>,
    #[serde(default)]
    #[serde(rename = "client_id")]
    #[serde(alias = "clientId")]
    pub client_id: String,
    #[serde(default)]
    #[serde(rename = "client_secret")]
    #[serde(alias = "clientSecret")]
    pub client_secret: Option<String>,
    #[serde(rename = "redirect_uri")]
    #[serde(alias = "redirectUri")]
    pub redirect_uri: Option<String>,
    #[serde(rename = "code_verifier")]
    #[serde(alias = "codeVerifier")]
    pub code_verifier: Option<String>,
    #[serde(rename = "c_nonce")]
    #[serde(alias = "cNonce")]
    pub c_nonce: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TokenResponse {
    pub access_token: String,
    pub id_token: String,
    pub token_type: String,
    pub expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c_nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c_nonce_expires_in: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VpRequestObjectRequest {
    #[serde(alias = "client_id")]
    pub client_id: String,
    #[serde(alias = "response_uri")]
    pub response_uri: Option<String>,
    #[serde(alias = "redirect_uri")]
    pub redirect_uri: Option<String>,
    #[serde(alias = "response_mode")]
    pub response_mode: String,
    pub nonce: String,
    pub state: String,
    #[serde(alias = "session_id")]
    pub session_id: String,
    pub scope: Option<String>,
    // Compatibility-only field. OIDC4VP final profile derives request-object aud from client_id.
    pub audience: Option<String>,
    #[serde(alias = "presentation_definition")]
    pub presentation_definition: Option<Value>,
    #[serde(default)]
    pub dcql: Option<Value>,
    #[serde(alias = "expires_in_seconds")]
    pub expires_in_seconds: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VpRequestObjectResponse {
    pub request_object: String,
    pub request_uri: String,
    pub request_object_id: String,
    pub transaction_id: String,
    pub response_uri: String,
    pub expires_at: DateTime<Utc>,
    pub nonce: String,
    pub state: String,
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VpValidateRequestObjectRequest {
    #[serde(alias = "request_object")]
    pub request_object: String,
    #[serde(alias = "request_object_id")]
    pub request_object_id: String,
    #[serde(alias = "client_id")]
    pub client_id: String,
    #[serde(alias = "response_uri")]
    pub response_uri: Option<String>,
    #[serde(alias = "redirect_uri")]
    pub redirect_uri: Option<String>,
    pub nonce: String,
    pub state: String,
    #[serde(alias = "session_id")]
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VpValidateRequestObjectResponse {
    pub valid: bool,
    pub reason: Option<String>,
    pub claims: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VpDirectPostResponseRequest {
    #[serde(alias = "request_object_id")]
    pub request_object_id: String,
    #[serde(alias = "client_id")]
    pub client_id: String,
    #[serde(alias = "response_uri")]
    pub response_uri: Option<String>,
    #[serde(alias = "redirect_uri")]
    pub redirect_uri: Option<String>,
    pub nonce: String,
    pub state: String,
    #[serde(alias = "session_id")]
    pub session_id: String,
    #[serde(alias = "transaction_id")]
    pub transaction_id: String,
    #[serde(alias = "vp_token")]
    pub vp_token: String,
    #[serde(alias = "presentation_submission")]
    pub presentation_submission: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VpDirectPostJwtResponseRequest {
    #[serde(alias = "response_jwt")]
    pub response_jwt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VpPolicyDecision {
    pub decision: String,
    #[serde(default)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    #[serde(default)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    pub claim_set_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VpSessionTokenSet {
    #[serde(alias = "session_id")]
    pub session_id: String,
    #[serde(alias = "session_token")]
    pub session_token: String,
    #[serde(alias = "refresh_token")]
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub refresh_expires_in: u64,
    pub expires_at: DateTime<Utc>,
    pub refresh_expires_at: DateTime<Utc>,
    pub subject_did: String,
    pub client_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VpPresentationResponse {
    pub accepted: bool,
    pub mode: String,
    pub request_object_id: String,
    pub transaction_id: String,
    pub verification_result: String,
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<Oidc4VpPolicyDecision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<Oidc4VpSessionTokenSet>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VpSessionRefreshRequest {
    #[serde(alias = "refresh_token")]
    pub refresh_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VpSessionLogoutRequest {
    #[serde(alias = "session_token")]
    pub session_token: Option<String>,
    #[serde(alias = "refresh_token")]
    pub refresh_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VpSessionLogoutResponse {
    pub revoked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VciTxCode {
    #[serde(alias = "input_mode")]
    pub input_mode: String,
    pub length: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VciCreateCredentialOfferRequest {
    #[serde(alias = "credential_configuration_id")]
    pub credential_configuration_id: String,
    #[serde(alias = "credential_subject_did")]
    pub credential_subject_did: String,
    #[serde(alias = "pre_authorized_code")]
    pub pre_authorized_code: Option<String>,
    #[serde(alias = "issuer_state")]
    pub issuer_state: Option<String>,
    #[serde(alias = "tx_code")]
    pub tx_code: Option<Oidc4VciTxCode>,
    #[serde(alias = "expires_in_seconds")]
    pub expires_in_seconds: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VciCredentialOfferResponse {
    pub offer_id: String,
    #[serde(alias = "credential_offer_uri")]
    pub credential_offer_uri: String,
    #[serde(alias = "credential_offer_endpoint")]
    pub credential_offer_endpoint: String,
    #[serde(alias = "credential_offer")]
    pub credential_offer: Value,
    #[serde(alias = "pre_authorized_code")]
    pub pre_authorized_code: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VciCredentialProof {
    #[serde(alias = "proof_type")]
    pub proof_type: String,
    pub jwt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VciCredentialProofSet {
    #[serde(default)]
    pub jwt: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VciIssuedCredential {
    pub format: String,
    pub credential: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VciCredentialRequest {
    pub format: String,
    #[serde(alias = "credential_configuration_id")]
    pub credential_configuration_id: Option<String>,
    #[serde(alias = "credential_configuration_ids")]
    pub credential_configuration_ids: Option<Vec<String>>,
    #[serde(alias = "credential_identifier")]
    pub credential_identifier: Option<String>,
    #[serde(alias = "credential_identifiers")]
    pub credential_identifiers: Option<Vec<String>>,
    #[serde(default)]
    pub proof: Oidc4VciCredentialProof,
    #[serde(default)]
    pub proofs: Option<Oidc4VciCredentialProofSet>,
    #[serde(alias = "credential_subject")]
    pub credential_subject: Option<Value>,
    pub deferred: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VciCredentialResponse {
    pub format: String,
    pub credential: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credentials: Option<Vec<Oidc4VciIssuedCredential>>,
    pub deferred: bool,
    pub transaction_id: Option<String>,
    pub acceptance_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c_nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c_nonce_expires_in: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Oidc4VciDeferredCredentialRequest {
    #[serde(alias = "transaction_id")]
    pub transaction_id: String,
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
            "redirect_uri": "http://localhost:3000/callback",
            "code_verifier": "pkce-verifier-1234567890123456789012345678901234567890123",
            "c_nonce": "nonce-1"
        });

        let request: TokenRequest =
            serde_json::from_value(payload).expect("snake_case token payload should deserialize");

        assert_eq!(request.grant_type, "authorization_code");
        assert_eq!(request.code.as_deref(), Some("abc123"));
        assert_eq!(request.pre_authorized_code, None);
        assert_eq!(request.tx_code, None);
        assert_eq!(request.client_id, "wallet-ui");
        assert!(request.client_secret.is_none());
        assert_eq!(
            request.redirect_uri.as_deref(),
            Some("http://localhost:3000/callback")
        );
        assert_eq!(
            request.code_verifier.as_deref(),
            Some("pkce-verifier-1234567890123456789012345678901234567890123")
        );
        assert_eq!(request.c_nonce.as_deref(), Some("nonce-1"));
    }

    #[test]
    fn token_request_supports_pre_authorized_grant_fields() {
        let payload = json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:pre-authorized_code",
            "pre_authorized_code": "pre-auth-1",
            "tx_code": "123456",
            "client_id": "wallet-ui"
        });

        let request: TokenRequest =
            serde_json::from_value(payload).expect("pre-authorized token payload");
        assert_eq!(
            request.grant_type,
            "urn:ietf:params:oauth:grant-type:pre-authorized_code"
        );
        assert_eq!(request.pre_authorized_code.as_deref(), Some("pre-auth-1"));
        assert_eq!(request.tx_code.as_deref(), Some("123456"));
        assert_eq!(request.code, None);
        assert_eq!(request.code_verifier, None);
        assert!(request.client_secret.is_none());
    }

    #[test]
    fn token_request_supports_hyphenated_pre_authorized_grant_fields() {
        let payload = json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:pre-authorized_code",
            "pre-authorized_code": "pre-auth-std-1",
            "tx_code": "654321",
            "client_id": "wallet-ui"
        });

        let request: TokenRequest = serde_json::from_value(payload)
            .expect("hyphenated pre-authorized token payload should deserialize");
        assert_eq!(
            request.grant_type,
            "urn:ietf:params:oauth:grant-type:pre-authorized_code"
        );
        assert_eq!(
            request.pre_authorized_code.as_deref(),
            Some("pre-auth-std-1")
        );
        assert_eq!(request.tx_code.as_deref(), Some("654321"));
    }

    #[test]
    fn token_request_supports_legacy_camel_case_aliases() {
        let payload = json!({
            "grantType": "urn:ietf:params:oauth:grant-type:pre-authorized_code",
            "preAuthorizedCode": "pre-auth-camel-1",
            "clientId": "wallet-ui"
        });

        let request: TokenRequest =
            serde_json::from_value(payload).expect("camelCase token payload should deserialize");
        assert_eq!(
            request.grant_type,
            "urn:ietf:params:oauth:grant-type:pre-authorized_code"
        );
        assert_eq!(
            request.pre_authorized_code.as_deref(),
            Some("pre-auth-camel-1")
        );
        assert_eq!(request.client_id, "wallet-ui");
    }

    #[test]
    fn token_request_allows_omitted_client_id_for_anonymous_mode() {
        let payload = json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:pre-authorized_code",
            "pre_authorized_code": "pre-auth-anon",
            "client_secret": "legacy-secret"
        });

        let request: TokenRequest =
            serde_json::from_value(payload).expect("anonymous pre-authorized token payload");
        assert_eq!(
            request.grant_type,
            "urn:ietf:params:oauth:grant-type:pre-authorized_code"
        );
        assert_eq!(
            request.pre_authorized_code.as_deref(),
            Some("pre-auth-anon")
        );
        assert_eq!(request.client_id, "");
        assert_eq!(request.client_secret.as_deref(), Some("legacy-secret"));
    }

    #[test]
    fn token_request_serializes_with_standard_parameter_names() {
        let request = TokenRequest {
            grant_type: "urn:ietf:params:oauth:grant-type:pre-authorized_code".to_string(),
            code: None,
            pre_authorized_code: Some("pre-auth-std-2".to_string()),
            tx_code: Some("111222".to_string()),
            client_id: "wallet-ui".to_string(),
            client_secret: None,
            redirect_uri: None,
            code_verifier: None,
            c_nonce: Some("nonce-1".to_string()),
        };
        let payload = serde_json::to_value(&request).expect("token request should serialize");
        assert_eq!(
            payload["grant_type"],
            json!("urn:ietf:params:oauth:grant-type:pre-authorized_code")
        );
        assert_eq!(payload["pre-authorized_code"], json!("pre-auth-std-2"));
        assert_eq!(payload["client_id"], json!("wallet-ui"));
        assert_eq!(payload["tx_code"], json!("111222"));
        assert_eq!(payload["c_nonce"], json!("nonce-1"));
        assert!(payload.get("grantType").is_none());
        assert!(payload.get("pre_authorized_code").is_none());
        assert!(payload.get("preAuthorizedCode").is_none());
    }

    #[test]
    fn challenge_request_accepts_pkce_aliases() {
        let payload = json!({
            "did": "did:dtg:dev:alice",
            "clientId": "wallet-ui",
            "domain": "wallet.local",
            "code_challenge": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "code_challenge_method": "S256"
        });

        let request: ChallengeRequest =
            serde_json::from_value(payload).expect("challenge payload with pkce aliases");
        assert_eq!(
            request.code_challenge.as_deref(),
            Some("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        );
        assert_eq!(request.code_challenge_method.as_deref(), Some("S256"));
        assert!(request.authorization_details.is_none());
    }

    #[test]
    fn challenge_request_accepts_authorization_details_aliases() {
        let payload = json!({
            "did": "did:dtg:dev:alice",
            "clientId": "wallet-ui",
            "domain": "wallet.local",
            "authorization_details": [{
                "type": "openid_credential",
                "locations": ["http://127.0.0.1:8082"],
                "credential_configuration_id": "IdentityCredential",
                "credential_identifier": "IdentityCredential:alice",
                "format": "dc+sd-jwt"
            }]
        });

        let request: ChallengeRequest =
            serde_json::from_value(payload).expect("challenge payload with authorization details");
        let details = request
            .authorization_details
            .expect("authorization details should deserialize");
        assert_eq!(details.len(), 1);
        assert_eq!(details[0].authorization_type, "openid_credential");
        assert_eq!(
            details[0].credential_configuration_id.as_deref(),
            Some("IdentityCredential")
        );
        assert_eq!(
            details[0].credential_identifier.as_deref(),
            Some("IdentityCredential:alice")
        );
        assert_eq!(details[0].format.as_deref(), Some("dc+sd-jwt"));
        assert_eq!(
            details[0].locations,
            Some(vec!["http://127.0.0.1:8082".to_string()])
        );
    }

    #[test]
    fn oidc4vp_request_object_request_accepts_oidc_snake_case_aliases() {
        let payload = json!({
            "client_id": "wallet-ui",
            "response_uri": "https://wallet.example/response",
            "redirect_uri": "https://wallet.example/callback",
            "response_mode": "direct_post",
            "nonce": "nonce-1",
            "state": "state-1",
            "session_id": "session-1",
            "scope": "openid",
            "audience": "wallet-ui",
            "presentation_definition": {
                "id": "pd-1",
                "input_descriptors": []
            },
            "dcql": {
                "credentials": [{
                    "id": "cred-1"
                }]
            },
            "expires_in_seconds": 300
        });

        let request: Oidc4VpRequestObjectRequest =
            serde_json::from_value(payload).expect("oidc4vp payload should deserialize");
        assert_eq!(request.client_id, "wallet-ui");
        assert_eq!(
            request.response_uri.as_deref(),
            Some("https://wallet.example/response")
        );
        assert_eq!(
            request.redirect_uri.as_deref(),
            Some("https://wallet.example/callback")
        );
        assert_eq!(request.response_mode, "direct_post");
        assert_eq!(request.nonce, "nonce-1");
        assert_eq!(request.state, "state-1");
        assert_eq!(request.session_id, "session-1");
        assert_eq!(request.expires_in_seconds, Some(300));
        assert!(request.presentation_definition.is_some());
        assert!(request.dcql.is_some());
    }

    #[test]
    fn oidc4vp_validate_request_accepts_oidc_snake_case_aliases() {
        let payload = json!({
            "requestObject": "eyJhbGciOiJFZERTQSJ9.payload.signature",
            "requestObjectId": "4d4197c6-31ae-4898-8f27-bae74e03a8db",
            "client_id": "wallet-ui",
            "response_uri": "https://wallet.example/response",
            "redirect_uri": "https://wallet.example/callback",
            "nonce": "nonce-1",
            "state": "state-1",
            "sessionId": "session-1"
        });

        let request: Oidc4VpValidateRequestObjectRequest =
            serde_json::from_value(payload).expect("oidc4vp validate payload should deserialize");
        assert_eq!(request.client_id, "wallet-ui");
        assert_eq!(
            request.response_uri.as_deref(),
            Some("https://wallet.example/response")
        );
        assert_eq!(
            request.redirect_uri.as_deref(),
            Some("https://wallet.example/callback")
        );
        assert_eq!(request.session_id, "session-1");
    }

    #[test]
    fn oidc4vp_direct_post_request_accepts_oidc_snake_case_aliases() {
        let payload = json!({
            "request_object_id": "req-1",
            "client_id": "wallet-ui",
            "response_uri": "https://wallet.example/response",
            "redirect_uri": "https://wallet.example/callback",
            "nonce": "nonce-1",
            "state": "state-1",
            "session_id": "session-1",
            "transaction_id": "tx-1",
            "vp_token": "a.b.c",
            "presentation_submission": {
                "id": "ps-1",
                "descriptor_map": []
            }
        });

        let request: Oidc4VpDirectPostResponseRequest =
            serde_json::from_value(payload).expect("direct_post payload should deserialize");
        assert_eq!(request.request_object_id, "req-1");
        assert_eq!(request.client_id, "wallet-ui");
        assert_eq!(
            request.response_uri.as_deref(),
            Some("https://wallet.example/response")
        );
        assert_eq!(
            request.redirect_uri.as_deref(),
            Some("https://wallet.example/callback")
        );
        assert_eq!(request.transaction_id, "tx-1");
        assert_eq!(request.vp_token, "a.b.c");
    }

    #[test]
    fn oidc4vp_direct_post_jwt_request_accepts_oidc_snake_case_aliases() {
        let payload = json!({
            "response_jwt": "a.b.c"
        });
        let request: Oidc4VpDirectPostJwtResponseRequest =
            serde_json::from_value(payload).expect("direct_post.jwt payload should deserialize");
        assert_eq!(request.response_jwt, "a.b.c");
    }

    #[test]
    fn oidc4vp_session_refresh_request_accepts_oidc_snake_case_aliases() {
        let payload = json!({
            "refresh_token": "refresh-1"
        });
        let request: Oidc4VpSessionRefreshRequest =
            serde_json::from_value(payload).expect("session refresh payload should deserialize");
        assert_eq!(request.refresh_token, "refresh-1");
    }

    #[test]
    fn oidc4vp_presentation_response_supports_policy_and_session_payloads() {
        let payload = json!({
            "accepted": true,
            "mode": "direct_post",
            "requestObjectId": "req-1",
            "transactionId": "tx-1",
            "verificationResult": "accepted",
            "reason": null,
            "policy": {
                "decision": "allow",
                "roles": ["member"],
                "scopes": ["rp:basic"],
                "claimSetHash": "0xabc",
                "reason": null
            },
            "session": {
                "sessionId": "session-1",
                "sessionToken": "session-token-1",
                "refreshToken": "refresh-token-1",
                "tokenType": "Bearer",
                "expiresIn": 600,
                "refreshExpiresIn": 1800,
                "expiresAt": "2026-02-20T00:10:00Z",
                "refreshExpiresAt": "2026-02-20T00:30:00Z",
                "subjectDid": "did:dtg:dev:alice",
                "clientId": "wallet-ui"
            }
        });
        let response: Oidc4VpPresentationResponse =
            serde_json::from_value(payload).expect("presentation response should deserialize");
        assert_eq!(
            response
                .policy
                .as_ref()
                .map(|policy| policy.decision.as_str()),
            Some("allow")
        );
        assert_eq!(
            response
                .session
                .as_ref()
                .map(|session| session.session_token.as_str()),
            Some("session-token-1")
        );
    }

    #[test]
    fn oidc4vci_create_offer_request_accepts_oidc_snake_case_aliases() {
        let payload = json!({
            "credential_configuration_id": "IdentityCredential",
            "credential_subject_did": "did:dtg:dev:alice",
            "pre_authorized_code": "pre-code-1",
            "issuer_state": "state-1",
            "tx_code": {
                "input_mode": "numeric",
                "length": 6
            },
            "expires_in_seconds": 300
        });

        let request: Oidc4VciCreateCredentialOfferRequest =
            serde_json::from_value(payload).expect("oidc4vci create offer payload");
        assert_eq!(request.credential_configuration_id, "IdentityCredential");
        assert_eq!(request.credential_subject_did, "did:dtg:dev:alice");
        assert_eq!(request.pre_authorized_code.as_deref(), Some("pre-code-1"));
        assert_eq!(request.issuer_state.as_deref(), Some("state-1"));
        assert_eq!(
            request.tx_code,
            Some(Oidc4VciTxCode {
                input_mode: "numeric".to_string(),
                length: 6
            })
        );
        assert_eq!(request.expires_in_seconds, Some(300));
    }

    #[test]
    fn oidc4vci_credential_request_accepts_oidc_snake_case_aliases() {
        let payload = json!({
            "format": "vc+sd-jwt",
            "credential_configuration_id": "IdentityCredential",
            "credential_configuration_ids": ["IdentityCredential"],
            "credential_identifier": "IdentityCredential:alice",
            "credential_identifiers": ["IdentityCredential:alice"],
            "proof": {
                "proof_type": "jwt",
                "jwt": "a.b.c"
            },
            "credential_subject": {
                "givenName": "Alice"
            },
            "deferred": false
        });

        let request: Oidc4VciCredentialRequest =
            serde_json::from_value(payload).expect("oidc4vci credential request");
        assert_eq!(request.format, "vc+sd-jwt");
        assert_eq!(
            request.credential_configuration_id.as_deref(),
            Some("IdentityCredential")
        );
        assert_eq!(
            request.credential_configuration_ids,
            Some(vec!["IdentityCredential".to_string()])
        );
        assert_eq!(
            request.credential_identifier.as_deref(),
            Some("IdentityCredential:alice")
        );
        assert_eq!(
            request.credential_identifiers,
            Some(vec!["IdentityCredential:alice".to_string()])
        );
        assert_eq!(request.proof.proof_type, "jwt");
        assert_eq!(request.proof.jwt, "a.b.c");
        assert!(request.proofs.is_none());
        assert_eq!(request.deferred, Some(false));
        assert!(request.credential_subject.is_some());
    }

    #[test]
    fn oidc4vci_credential_request_accepts_final_model_proofs_shape() {
        let payload = json!({
            "format": "dc+sd-jwt",
            "credentialConfigurationId": "IdentityCredential",
            "proofs": {
                "jwt": ["proof-1.jwt", "proof-2.jwt"]
            },
            "credentialSubject": {
                "givenName": "Alice"
            },
            "deferred": false
        });

        let request: Oidc4VciCredentialRequest =
            serde_json::from_value(payload).expect("oidc4vci final-model credential request");
        assert_eq!(request.format, "dc+sd-jwt");
        assert_eq!(
            request.credential_configuration_id.as_deref(),
            Some("IdentityCredential")
        );
        assert!(request.credential_identifier.is_none());
        assert!(request.credential_identifiers.is_none());
        assert!(request.proof.proof_type.is_empty());
        assert!(request.proof.jwt.is_empty());
        assert_eq!(
            request.proofs,
            Some(Oidc4VciCredentialProofSet {
                jwt: vec!["proof-1.jwt".to_string(), "proof-2.jwt".to_string()]
            })
        );
    }

    #[test]
    fn oidc4vci_deferred_request_accepts_snake_case_alias() {
        let payload = json!({
            "transaction_id": "tx-1"
        });
        let request: Oidc4VciDeferredCredentialRequest =
            serde_json::from_value(payload).expect("oidc4vci deferred request");
        assert_eq!(request.transaction_id, "tx-1");

        let serialized = serde_json::to_value(&request).expect("serialize deferred request");
        assert_eq!(
            serialized,
            json!({
                "transactionId": "tx-1"
            })
        );
    }
}
