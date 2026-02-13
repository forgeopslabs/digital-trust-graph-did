use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration as StdDuration};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderName, Request, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{DateTime, Duration, Utc};
use did_api_types::{
    ErrorResponse, VcIssueRequest, VcIssueResponse, VcRevokeRequest, VcRevokeResponse,
    VcStatusResponse, VcVerifyRequest, VcVerifyResponse,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tower_http::{
    cors::CorsLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};
use tracing::{error, info, warn};
use uuid::Uuid;

const REQUEST_ID_HEADER: &str = "x-request-id";
const DEFAULT_VC_TTL_SECONDS: i64 = 3_600;
const DEFAULT_MAX_VC_TTL_SECONDS: i64 = 31_536_000;
const DEFAULT_RESOLVER_TIMEOUT_MS: u64 = 3_000;
const W3C_VC_CONTEXT: &str = "https://www.w3.org/2018/credentials/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SchemaPolicy {
    schema_id: String,
    allowed_issuers: Vec<String>,
    credential_types: Vec<String>,
    required_subject_claims: Vec<String>,
    max_ttl_seconds: i64,
}

#[derive(Debug, Clone)]
struct AnchorReference {
    index: u64,
    hash: String,
}

#[derive(Debug, Clone)]
struct CredentialRecord {
    credential_id: String,
    issuer_did: String,
    schema_id: String,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    revocation_reason: Option<String>,
    revocation_anchor: Option<AnchorReference>,
}

impl CredentialRecord {
    fn revoked(&self) -> bool {
        self.revoked_at.is_some()
    }
}

#[derive(Debug, Clone)]
struct RevocationAnchor {
    index: u64,
    previous_hash: Option<String>,
    hash: String,
    credential_id: String,
    issuer_did: String,
    revoked_at: DateTime<Utc>,
    reason: Option<String>,
}

#[derive(Clone)]
struct AppState {
    credentials: Arc<RwLock<HashMap<String, CredentialRecord>>>,
    revocation_anchors: Arc<RwLock<Vec<RevocationAnchor>>>,
    schema_policies: Arc<HashMap<String, SchemaPolicy>>,
    resolver_base_url: String,
    resolver_timeout: StdDuration,
    default_ttl_seconds: i64,
    max_ttl_seconds: i64,
    http: Client,
}

impl AppState {
    fn new(
        resolver_base_url: String,
        schema_policies: HashMap<String, SchemaPolicy>,
        default_ttl_seconds: i64,
        max_ttl_seconds: i64,
        resolver_timeout: StdDuration,
    ) -> Self {
        Self {
            credentials: Arc::new(RwLock::new(HashMap::new())),
            revocation_anchors: Arc::new(RwLock::new(Vec::new())),
            schema_policies: Arc::new(schema_policies),
            resolver_base_url,
            resolver_timeout,
            default_ttl_seconds,
            max_ttl_seconds,
            http: Client::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolverDidResponse {
    document: ResolverDidDocument,
    metadata: ResolverDidMetadata,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolverDidDocument {
    id: String,
    verification_method: Vec<ResolverVerificationMethod>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolverDidMetadata {
    #[serde(default)]
    deactivated: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolverVerificationMethod {
    id: String,
    #[serde(default)]
    key_type: String,
    public_key_multibase: String,
}

#[derive(Debug, Clone)]
struct ResolvedVerificationMethod {
    public_key: VerifyingKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JwtHeader {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JwtCredentialClaims {
    iss: String,
    sub: String,
    jti: String,
    iat: i64,
    nbf: i64,
    exp: i64,
    vc: JwtVcPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JwtVcPayload {
    #[serde(rename = "@context")]
    context: Vec<String>,
    #[serde(rename = "type")]
    credential_type: Vec<String>,
    credential_schema: JwtCredentialSchema,
    credential_subject: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JwtCredentialSchema {
    id: String,
    #[serde(rename = "type")]
    schema_type: String,
}

#[derive(Debug, Clone)]
struct VerifiedCredential {
    issuer_did: String,
    credential_id: String,
    schema_id: String,
}

enum CredentialVerification {
    Valid(VerifiedCredential),
    Invalid {
        issuer_did: Option<String>,
        credential_id: Option<String>,
        schema_id: Option<String>,
        reason: String,
    },
}

impl CredentialVerification {
    fn invalid(
        issuer_did: Option<String>,
        credential_id: Option<String>,
        schema_id: Option<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self::Invalid {
            issuer_did,
            credential_id,
            schema_id,
            reason: reason.into(),
        }
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "vc_service=info,tower_http=info".to_string()),
        )
        .init();

    let resolver_base_url =
        std::env::var("RESOLVER_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:8081".to_string());
    let default_ttl_seconds = std::env::var("VC_DEFAULT_TTL_SECONDS")
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(DEFAULT_VC_TTL_SECONDS);
    let max_ttl_seconds = std::env::var("VC_MAX_TTL_SECONDS")
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(DEFAULT_MAX_VC_TTL_SECONDS);
    let resolver_timeout_ms = std::env::var("VC_RESOLVER_TIMEOUT_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(DEFAULT_RESOLVER_TIMEOUT_MS);

    let schema_policies = load_schema_policies_from_env().expect("load vc schema policies");

    let state = AppState::new(
        resolver_base_url.clone(),
        schema_policies,
        default_ttl_seconds,
        max_ttl_seconds,
        StdDuration::from_millis(resolver_timeout_ms),
    );
    let app = build_app(state.clone());

    let port = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(8083);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    info!(
        %addr,
        resolver_base_url = resolver_base_url,
        default_ttl_seconds = default_ttl_seconds,
        max_ttl_seconds = max_ttl_seconds,
        resolver_timeout_ms = resolver_timeout_ms,
        policy_count = state.schema_policies.len(),
        "starting vc service"
    );

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind vc service listener");

    axum::serve(listener, app).await.expect("run vc service");
}

fn build_app(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/vc/issue", post(issue_vc))
        .route("/v1/vc/verify", post(verify_vc))
        .route("/v1/vc/revoke", post(revoke_vc))
        .route("/v1/vc/status/{credential_id}", get(vc_status))
        .layer(CorsLayer::permissive())
        .layer(PropagateRequestIdLayer::new(request_id_header()))
        .layer(SetRequestIdLayer::new(request_id_header(), MakeRequestUuid))
        .layer(
            TraceLayer::new_for_http().make_span_with(|request: &Request<_>| {
                let request_id = request
                    .headers()
                    .get(REQUEST_ID_HEADER)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("missing")
                    .to_string();

                tracing::info_span!(
                    "http_request",
                    method = %request.method(),
                    uri = %request.uri(),
                    request_id = %request_id
                )
            }),
        )
        .with_state(state)
}

async fn healthz() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

async fn readyz(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    check_resolver_health(&state).await?;

    let credential_count = state.credentials.read().await.len();
    let anchors = state.revocation_anchors.read().await;
    let anchor_head = anchors.last().map(|anchor| {
        json!({
            "index": anchor.index,
            "hash": anchor.hash,
            "credentialId": anchor.credential_id,
            "issuerDid": anchor.issuer_did,
            "revokedAt": anchor.revoked_at,
            "reason": anchor.reason,
            "previousHash": anchor.previous_hash
        })
    });

    Ok(Json(json!({
        "status": "ready",
        "resolverBaseUrl": state.resolver_base_url,
        "resolverTimeoutMs": state.resolver_timeout.as_millis(),
        "policyCount": state.schema_policies.len(),
        "credentialCount": credential_count,
        "revocationAnchorCount": anchors.len(),
        "revocationAnchorHead": anchor_head
    })))
}

async fn issue_vc(
    State(state): State<AppState>,
    Json(request): Json<VcIssueRequest>,
) -> Result<Json<VcIssueResponse>, ApiError> {
    validate_non_empty("issuerDid", &request.issuer_did)?;
    validate_non_empty("verificationMethodId", &request.verification_method_id)?;
    validate_non_empty(
        "issuerSecretKeyMultibase",
        &request.issuer_secret_key_multibase,
    )?;
    validate_non_empty("schemaId", &request.schema_id)?;

    let policy = lookup_policy(&state, &request.schema_id)?;
    enforce_issuer_policy(&policy, &request.issuer_did).map_err(ApiError::Forbidden)?;

    let subject_id = validate_subject_claims(&policy, &request.credential_subject)
        .map_err(ApiError::BadRequest)?;
    let ttl_seconds = resolve_ttl_seconds(&state, &policy, request.expires_in_seconds)
        .map_err(ApiError::BadRequest)?;

    let resolved_method =
        resolve_verification_method(&state, &request.issuer_did, &request.verification_method_id)
            .await?;

    let signing_key = decode_signing_key(&request.issuer_secret_key_multibase)?;
    if signing_key.verifying_key().to_bytes() != resolved_method.public_key.to_bytes() {
        return Err(ApiError::Forbidden(
            "issuer signing key does not match resolved DID verification method".to_string(),
        ));
    }

    let credential_id = request
        .credential_id
        .unwrap_or_else(|| format!("urn:uuid:{}", Uuid::new_v4()));
    validate_non_empty("credentialId", &credential_id)?;

    {
        let credentials = state.credentials.read().await;
        if credentials.contains_key(&credential_id) {
            return Err(ApiError::Conflict(format!(
                "credential already exists: {credential_id}"
            )));
        }
    }

    let issued_at = Utc::now();
    let expires_at = issued_at + Duration::seconds(ttl_seconds);

    let claims = JwtCredentialClaims {
        iss: request.issuer_did.clone(),
        sub: subject_id,
        jti: credential_id.clone(),
        iat: issued_at.timestamp(),
        nbf: issued_at.timestamp(),
        exp: expires_at.timestamp(),
        vc: JwtVcPayload {
            context: build_context(&request.additional_context),
            credential_type: policy.credential_types.clone(),
            credential_schema: JwtCredentialSchema {
                id: policy.schema_id.clone(),
                schema_type: "JsonSchemaValidator2018".to_string(),
            },
            credential_subject: request.credential_subject,
        },
    };

    let jwt = sign_credential_jwt(&claims, &request.verification_method_id, &signing_key)?;

    state.credentials.write().await.insert(
        credential_id.clone(),
        CredentialRecord {
            credential_id: credential_id.clone(),
            issuer_did: request.issuer_did.clone(),
            schema_id: policy.schema_id.clone(),
            issued_at,
            expires_at,
            revoked_at: None,
            revocation_reason: None,
            revocation_anchor: None,
        },
    );

    Ok(Json(VcIssueResponse {
        jwt,
        credential_id,
        issuer_did: request.issuer_did,
        schema_id: policy.schema_id,
        issued_at,
        expires_at,
    }))
}

async fn verify_vc(
    State(state): State<AppState>,
    Json(request): Json<VcVerifyRequest>,
) -> Result<Json<VcVerifyResponse>, ApiError> {
    validate_non_empty("jwt", &request.jwt)?;

    let check_revocation = request.check_revocation.unwrap_or(true);
    let parsed = match verify_jwt_credential(&state, &request.jwt).await? {
        CredentialVerification::Valid(parsed) => parsed,
        CredentialVerification::Invalid {
            issuer_did,
            credential_id,
            schema_id,
            reason,
        } => {
            return Ok(Json(VcVerifyResponse {
                valid: false,
                revoked: false,
                status_known: false,
                issuer_did,
                credential_id,
                schema_id,
                reason: Some(reason),
            }));
        }
    };

    let mut response = VcVerifyResponse {
        valid: true,
        revoked: false,
        status_known: false,
        issuer_did: Some(parsed.issuer_did.clone()),
        credential_id: Some(parsed.credential_id.clone()),
        schema_id: Some(parsed.schema_id.clone()),
        reason: None,
    };

    let record = state
        .credentials
        .read()
        .await
        .get(&parsed.credential_id)
        .cloned();

    if check_revocation {
        if let Some(record) = record {
            response.status_known = true;
            if record.issuer_did != parsed.issuer_did {
                response.valid = false;
                response.reason = Some(
                    "credential issuer does not match registry issuer for credentialId".to_string(),
                );
                return Ok(Json(response));
            }
            if record.schema_id != parsed.schema_id {
                response.valid = false;
                response.reason = Some(
                    "credential schema does not match registry schema for credentialId".to_string(),
                );
                return Ok(Json(response));
            }

            if record.revoked() {
                response.valid = false;
                response.revoked = true;
                response.reason = Some("credential revoked".to_string());
            }
        } else {
            warn!(
                credential_id = %parsed.credential_id,
                "credential status is unknown in local registry"
            );
        }
    } else {
        response.status_known = record.is_some();
    }

    Ok(Json(response))
}

async fn revoke_vc(
    State(state): State<AppState>,
    Json(request): Json<VcRevokeRequest>,
) -> Result<Json<VcRevokeResponse>, ApiError> {
    validate_non_empty("credentialId", &request.credential_id)?;
    validate_non_empty("issuerDid", &request.issuer_did)?;
    validate_non_empty("verificationMethodId", &request.verification_method_id)?;
    validate_non_empty(
        "issuerSecretKeyMultibase",
        &request.issuer_secret_key_multibase,
    )?;

    let resolved_method =
        resolve_verification_method(&state, &request.issuer_did, &request.verification_method_id)
            .await?;
    let signing_key = decode_signing_key(&request.issuer_secret_key_multibase)?;
    if signing_key.verifying_key().to_bytes() != resolved_method.public_key.to_bytes() {
        return Err(ApiError::Forbidden(
            "issuer signing key does not match resolved DID verification method".to_string(),
        ));
    }

    let mut credentials = state.credentials.write().await;
    let record = credentials.get_mut(&request.credential_id).ok_or_else(|| {
        ApiError::NotFound(format!("credential not found: {}", request.credential_id))
    })?;

    if record.issuer_did != request.issuer_did {
        return Err(ApiError::Forbidden(
            "credential can only be revoked by its issuer".to_string(),
        ));
    }

    if let (Some(revoked_at), Some(anchor)) = (record.revoked_at, record.revocation_anchor.clone())
    {
        return Ok(Json(VcRevokeResponse {
            credential_id: request.credential_id,
            revoked: true,
            revoked_at,
            anchor_index: anchor.index,
            anchor_hash: anchor.hash,
        }));
    }

    let revoked_at = Utc::now();
    let reason = request.reason.clone();

    let mut anchors = state.revocation_anchors.write().await;
    let anchor = append_revocation_anchor(
        &mut anchors,
        &request.credential_id,
        &request.issuer_did,
        revoked_at,
        reason.clone(),
    );

    record.revoked_at = Some(revoked_at);
    record.revocation_reason = reason;
    record.revocation_anchor = Some(AnchorReference {
        index: anchor.index,
        hash: anchor.hash.clone(),
    });

    Ok(Json(VcRevokeResponse {
        credential_id: request.credential_id,
        revoked: true,
        revoked_at,
        anchor_index: anchor.index,
        anchor_hash: anchor.hash,
    }))
}

async fn vc_status(
    State(state): State<AppState>,
    Path(credential_id): Path<String>,
) -> Result<Json<VcStatusResponse>, ApiError> {
    let record = state
        .credentials
        .read()
        .await
        .get(&credential_id)
        .cloned()
        .ok_or_else(|| ApiError::NotFound(format!("credential not found: {credential_id}")))?;
    let revoked = record.revoked();

    let anchor_head = state.revocation_anchors.read().await.last().cloned();

    Ok(Json(VcStatusResponse {
        credential_id: record.credential_id,
        issuer_did: Some(record.issuer_did),
        schema_id: Some(record.schema_id),
        issued_at: Some(record.issued_at),
        expires_at: Some(record.expires_at),
        revoked,
        revoked_at: record.revoked_at,
        revocation_reason: record.revocation_reason,
        revocation_anchor_index: record.revocation_anchor.as_ref().map(|anchor| anchor.index),
        revocation_anchor_hash: record
            .revocation_anchor
            .as_ref()
            .map(|anchor| anchor.hash.clone()),
        anchor_head_index: anchor_head.as_ref().map(|anchor| anchor.index),
        anchor_head_hash: anchor_head.map(|anchor| anchor.hash),
    }))
}

fn lookup_policy(state: &AppState, schema_id: &str) -> Result<SchemaPolicy, ApiError> {
    state
        .schema_policies
        .get(schema_id)
        .cloned()
        .ok_or_else(|| ApiError::BadRequest(format!("unsupported schemaId: {schema_id}")))
}

fn resolve_ttl_seconds(
    state: &AppState,
    policy: &SchemaPolicy,
    requested_ttl: Option<i64>,
) -> Result<i64, String> {
    let ttl_seconds = requested_ttl.unwrap_or(state.default_ttl_seconds);
    if ttl_seconds <= 0 {
        return Err("expiresInSeconds must be greater than zero".to_string());
    }

    let max_allowed = policy.max_ttl_seconds.min(state.max_ttl_seconds);
    if ttl_seconds > max_allowed {
        return Err(format!(
            "expiresInSeconds exceeds policy maximum ({max_allowed})"
        ));
    }

    Ok(ttl_seconds)
}

fn enforce_issuer_policy(policy: &SchemaPolicy, issuer_did: &str) -> Result<(), String> {
    if policy.allowed_issuers.is_empty() {
        return Ok(());
    }

    if policy
        .allowed_issuers
        .iter()
        .any(|allowed| allowed == issuer_did)
    {
        Ok(())
    } else {
        Err(format!(
            "issuerDid is not allowed for schema {}",
            policy.schema_id
        ))
    }
}

fn validate_credential_types(
    policy: &SchemaPolicy,
    credential_types: &[String],
) -> Result<(), String> {
    for expected_type in &policy.credential_types {
        if !credential_types.iter().any(|value| value == expected_type) {
            return Err(format!(
                "vc.type does not satisfy schema policy type requirement: {expected_type}"
            ));
        }
    }

    Ok(())
}

fn validate_subject_claims(
    policy: &SchemaPolicy,
    credential_subject: &Value,
) -> Result<String, String> {
    let subject = credential_subject
        .as_object()
        .ok_or_else(|| "credentialSubject must be a JSON object".to_string())?;

    for claim in &policy.required_subject_claims {
        let missing = subject.get(claim).is_none_or(Value::is_null);
        if missing {
            return Err(format!("credentialSubject missing required claim: {claim}"));
        }
    }

    subject
        .get("id")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(ToString::to_string)
        .ok_or_else(|| "credentialSubject.id must be a non-empty string".to_string())
}

fn validate_temporal_window(claims: &JwtCredentialClaims) -> Result<(), String> {
    if claims.exp <= claims.iat {
        return Err("credential exp must be greater than iat".to_string());
    }

    let now = Utc::now().timestamp();
    if now < claims.nbf {
        return Err("credential not yet valid".to_string());
    }
    if now >= claims.exp {
        return Err("credential expired".to_string());
    }

    Ok(())
}

fn build_context(additional_context: &[String]) -> Vec<String> {
    let mut context = vec![W3C_VC_CONTEXT.to_string()];
    for item in additional_context {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !context.iter().any(|existing| existing == trimmed) {
            context.push(trimmed.to_string());
        }
    }

    context
}

fn sign_credential_jwt(
    claims: &JwtCredentialClaims,
    verification_method_id: &str,
    signing_key: &SigningKey,
) -> Result<String, ApiError> {
    let header = JwtHeader {
        alg: "EdDSA".to_string(),
        typ: "JWT".to_string(),
        kid: verification_method_id.to_string(),
    };

    let header_bytes = serde_json::to_vec(&header)
        .map_err(|error| ApiError::Internal(format!("serialize JWT header failed: {error}")))?;
    let payload_bytes = serde_json::to_vec(claims)
        .map_err(|error| ApiError::Internal(format!("serialize JWT payload failed: {error}")))?;

    let header_segment = URL_SAFE_NO_PAD.encode(header_bytes);
    let payload_segment = URL_SAFE_NO_PAD.encode(payload_bytes);
    let signing_input = format!("{header_segment}.{payload_segment}");

    let signature = signing_key.sign(signing_input.as_bytes());
    let signature_segment = URL_SAFE_NO_PAD.encode(signature.to_bytes());

    Ok(format!("{signing_input}.{signature_segment}"))
}

async fn verify_jwt_credential(
    state: &AppState,
    jwt: &str,
) -> Result<CredentialVerification, ApiError> {
    let (header_segment, payload_segment, signature_segment) = match split_jwt(jwt) {
        Ok(parts) => parts,
        Err(reason) => return Ok(CredentialVerification::invalid(None, None, None, reason)),
    };

    let header_bytes = match decode_base64url(header_segment, "jwt header") {
        Ok(bytes) => bytes,
        Err(reason) => return Ok(CredentialVerification::invalid(None, None, None, reason)),
    };
    let header: JwtHeader = match serde_json::from_slice(&header_bytes) {
        Ok(value) => value,
        Err(_) => {
            return Ok(CredentialVerification::invalid(
                None,
                None,
                None,
                "jwt header is invalid JSON",
            ));
        }
    };

    if !header.alg.eq_ignore_ascii_case("EdDSA") {
        return Ok(CredentialVerification::invalid(
            None,
            None,
            None,
            "jwt header alg must be EdDSA",
        ));
    }
    if header.kid.trim().is_empty() {
        return Ok(CredentialVerification::invalid(
            None,
            None,
            None,
            "jwt header kid must be present",
        ));
    }

    let payload_bytes = match decode_base64url(payload_segment, "jwt payload") {
        Ok(bytes) => bytes,
        Err(reason) => return Ok(CredentialVerification::invalid(None, None, None, reason)),
    };
    let claims: JwtCredentialClaims = match serde_json::from_slice(&payload_bytes) {
        Ok(value) => value,
        Err(_) => {
            return Ok(CredentialVerification::invalid(
                None,
                None,
                None,
                "jwt payload is invalid JSON",
            ));
        }
    };

    let issuer_did = claims.iss.trim().to_string();
    let credential_id = claims.jti.trim().to_string();
    let schema_id = claims.vc.credential_schema.id.trim().to_string();

    if issuer_did.is_empty() {
        return Ok(CredentialVerification::invalid(
            None,
            Some(credential_id),
            Some(schema_id),
            "credential issuer (iss) is missing",
        ));
    }
    if credential_id.is_empty() {
        return Ok(CredentialVerification::invalid(
            Some(issuer_did),
            None,
            Some(schema_id),
            "credential id (jti) is missing",
        ));
    }
    if schema_id.is_empty() {
        return Ok(CredentialVerification::invalid(
            Some(issuer_did),
            Some(credential_id),
            None,
            "credential schema id is missing",
        ));
    }

    let resolved_method = match resolve_verification_method(state, &issuer_did, &header.kid).await {
        Ok(method) => method,
        Err(ApiError::NotFound(message))
        | Err(ApiError::BadRequest(message))
        | Err(ApiError::Forbidden(message)) => {
            return Ok(CredentialVerification::invalid(
                Some(issuer_did),
                Some(credential_id),
                Some(schema_id),
                message,
            ));
        }
        Err(error) => return Err(error),
    };

    let signature_bytes = match decode_base64url(signature_segment, "jwt signature") {
        Ok(bytes) => bytes,
        Err(reason) => {
            return Ok(CredentialVerification::invalid(
                Some(issuer_did),
                Some(credential_id),
                Some(schema_id),
                reason,
            ));
        }
    };
    let signature = match Signature::from_slice(&signature_bytes) {
        Ok(value) => value,
        Err(_) => {
            return Ok(CredentialVerification::invalid(
                Some(issuer_did),
                Some(credential_id),
                Some(schema_id),
                "jwt signature has invalid length",
            ));
        }
    };

    let signing_input = format!("{header_segment}.{payload_segment}");
    if resolved_method
        .public_key
        .verify(signing_input.as_bytes(), &signature)
        .is_err()
    {
        return Ok(CredentialVerification::invalid(
            Some(issuer_did),
            Some(credential_id),
            Some(schema_id),
            "signature verification failed",
        ));
    }

    if let Err(reason) = validate_temporal_window(&claims) {
        return Ok(CredentialVerification::invalid(
            Some(issuer_did),
            Some(credential_id),
            Some(schema_id),
            reason,
        ));
    }

    let policy = match lookup_policy(state, &schema_id) {
        Ok(policy) => policy,
        Err(ApiError::BadRequest(message)) => {
            return Ok(CredentialVerification::invalid(
                Some(issuer_did),
                Some(credential_id),
                Some(schema_id),
                message,
            ));
        }
        Err(error) => return Err(error),
    };

    if let Err(reason) = enforce_issuer_policy(&policy, &issuer_did) {
        return Ok(CredentialVerification::invalid(
            Some(issuer_did),
            Some(credential_id),
            Some(schema_id),
            reason,
        ));
    }

    if let Err(reason) = validate_credential_types(&policy, &claims.vc.credential_type) {
        return Ok(CredentialVerification::invalid(
            Some(issuer_did),
            Some(credential_id),
            Some(schema_id),
            reason,
        ));
    }

    if let Err(reason) = validate_subject_claims(&policy, &claims.vc.credential_subject) {
        return Ok(CredentialVerification::invalid(
            Some(issuer_did),
            Some(credential_id),
            Some(schema_id),
            reason,
        ));
    }

    Ok(CredentialVerification::Valid(VerifiedCredential {
        issuer_did,
        credential_id,
        schema_id,
    }))
}

fn split_jwt(jwt: &str) -> Result<(&str, &str, &str), String> {
    let mut parts = jwt.split('.');
    let header = parts
        .next()
        .ok_or_else(|| "jwt must have three compact segments".to_string())?;
    let payload = parts
        .next()
        .ok_or_else(|| "jwt must have three compact segments".to_string())?;
    let signature = parts
        .next()
        .ok_or_else(|| "jwt must have three compact segments".to_string())?;

    if parts.next().is_some() {
        return Err("jwt must have exactly three compact segments".to_string());
    }
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err("jwt compact segments must not be empty".to_string());
    }

    Ok((header, payload, signature))
}

fn decode_base64url(segment: &str, field_name: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| format!("{field_name} is not valid base64url"))
}

fn decode_signing_key(secret_key_multibase: &str) -> Result<SigningKey, ApiError> {
    let key_bytes =
        decode_multibase_key_material(secret_key_multibase, "issuerSecretKeyMultibase")?;

    let secret_bytes = match key_bytes.len() {
        32 => key_bytes,
        64 => key_bytes[..32].to_vec(),
        _ => {
            return Err(ApiError::BadRequest(
                "issuerSecretKeyMultibase must decode to 32-byte seed or 64-byte keypair"
                    .to_string(),
            ));
        }
    };

    let secret: [u8; 32] = secret_bytes
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::BadRequest("invalid ed25519 signing key length".to_string()))?;

    Ok(SigningKey::from_bytes(&secret))
}

fn decode_public_key_material(public_key_multibase: &str) -> Result<[u8; 32], ApiError> {
    let key_bytes = decode_multibase_key_material(public_key_multibase, "publicKeyMultibase")?;
    key_bytes
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::BadRequest("public key must decode to 32 bytes".to_string()))
}

fn decode_multibase_key_material(value: &str, field_name: &str) -> Result<Vec<u8>, ApiError> {
    if let Some(raw_base64) = value.strip_prefix("base64:") {
        return STANDARD
            .decode(raw_base64)
            .map_err(|_| ApiError::BadRequest(format!("{field_name} base64 value is invalid")));
    }

    multibase::decode(value)
        .map(|(_, bytes)| bytes)
        .map_err(|_| ApiError::BadRequest(format!("{field_name} multibase value is invalid")))
}

async fn resolve_verification_method(
    state: &AppState,
    did: &str,
    verification_method_id: &str,
) -> Result<ResolvedVerificationMethod, ApiError> {
    let endpoint = format!("{}/v1/dids/{did}", state.resolver_base_url);
    let response = state
        .http
        .get(&endpoint)
        .timeout(state.resolver_timeout)
        .send()
        .await
        .map_err(|error| {
            if error.is_timeout() {
                ApiError::Upstream(format!(
                    "resolver request timed out after {:?}",
                    state.resolver_timeout
                ))
            } else {
                ApiError::Upstream(format!("resolver request failed: {error}"))
            }
        })?;

    if response.status() == StatusCode::NOT_FOUND {
        return Err(ApiError::NotFound(format!("did not found: {did}")));
    }

    if !response.status().is_success() {
        return Err(ApiError::Upstream(format!(
            "resolver returned non-success status: {}",
            response.status()
        )));
    }

    let payload: ResolverDidResponse = response
        .json()
        .await
        .map_err(|error| ApiError::Upstream(format!("resolver response parse failed: {error}")))?;

    if payload.document.id != did {
        return Err(ApiError::Upstream(
            "resolver returned mismatched DID document".to_string(),
        ));
    }

    if payload.metadata.deactivated {
        return Err(ApiError::Forbidden("did is deactivated".to_string()));
    }

    let method = payload
        .document
        .verification_method
        .into_iter()
        .find(|method| method.id == verification_method_id)
        .ok_or_else(|| ApiError::BadRequest("verification method not found for did".to_string()))?;

    if !method.key_type.eq_ignore_ascii_case("ed25519") {
        return Err(ApiError::BadRequest(
            "verification method key type is not supported".to_string(),
        ));
    }

    let public_key_material = decode_public_key_material(&method.public_key_multibase)?;
    let public_key = VerifyingKey::from_bytes(&public_key_material)
        .map_err(|_| ApiError::BadRequest("public key format is invalid".to_string()))?;

    Ok(ResolvedVerificationMethod { public_key })
}

async fn check_resolver_health(state: &AppState) -> Result<(), ApiError> {
    let endpoint = format!("{}/healthz", state.resolver_base_url);
    let response = state
        .http
        .get(&endpoint)
        .timeout(state.resolver_timeout)
        .send()
        .await
        .map_err(|error| {
            if error.is_timeout() {
                ApiError::NotReady(format!(
                    "resolver health check timed out after {:?}",
                    state.resolver_timeout
                ))
            } else {
                ApiError::NotReady(format!("resolver health check failed: {error}"))
            }
        })?;

    if !response.status().is_success() {
        return Err(ApiError::NotReady(format!(
            "resolver health endpoint returned status {}",
            response.status()
        )));
    }

    Ok(())
}

fn append_revocation_anchor(
    anchors: &mut Vec<RevocationAnchor>,
    credential_id: &str,
    issuer_did: &str,
    revoked_at: DateTime<Utc>,
    reason: Option<String>,
) -> RevocationAnchor {
    let previous_hash = anchors.last().map(|entry| entry.hash.clone());
    let mut hasher = Sha256::new();
    hasher.update(previous_hash.as_deref().unwrap_or("GENESIS").as_bytes());
    hasher.update(b"|");
    hasher.update(credential_id.as_bytes());
    hasher.update(b"|");
    hasher.update(issuer_did.as_bytes());
    hasher.update(b"|");
    hasher.update(revoked_at.to_rfc3339().as_bytes());

    let hash = hex::encode(hasher.finalize());
    let anchor = RevocationAnchor {
        index: (anchors.len() as u64) + 1,
        previous_hash,
        hash,
        credential_id: credential_id.to_string(),
        issuer_did: issuer_did.to_string(),
        revoked_at,
        reason,
    };

    anchors.push(anchor.clone());
    anchor
}

fn validate_non_empty(field_name: &str, value: &str) -> Result<(), ApiError> {
    if value.trim().is_empty() {
        Err(ApiError::BadRequest(format!(
            "{field_name} must not be empty"
        )))
    } else {
        Ok(())
    }
}

fn load_schema_policies_from_env() -> Result<HashMap<String, SchemaPolicy>, String> {
    let policies = if let Ok(raw) = std::env::var("VC_SCHEMA_POLICIES_JSON") {
        serde_json::from_str::<Vec<SchemaPolicy>>(&raw)
            .map_err(|error| format!("VC_SCHEMA_POLICIES_JSON is invalid JSON: {error}"))?
    } else {
        default_schema_policies()
    };

    if policies.is_empty() {
        return Err("at least one VC schema policy is required".to_string());
    }

    let mut map = HashMap::new();
    for policy in policies {
        validate_schema_policy(&policy)?;
        if map
            .insert(policy.schema_id.clone(), policy.clone())
            .is_some()
        {
            return Err(format!("duplicate schema policy id: {}", policy.schema_id));
        }
    }

    Ok(map)
}

fn validate_schema_policy(policy: &SchemaPolicy) -> Result<(), String> {
    if policy.schema_id.trim().is_empty() {
        return Err("schema policy schemaId must not be empty".to_string());
    }
    if policy.credential_types.is_empty() {
        return Err(format!(
            "schema policy {} must define at least one credential type",
            policy.schema_id
        ));
    }
    if policy.max_ttl_seconds <= 0 {
        return Err(format!(
            "schema policy {} maxTtlSeconds must be greater than zero",
            policy.schema_id
        ));
    }

    Ok(())
}

fn default_schema_policies() -> Vec<SchemaPolicy> {
    vec![
        SchemaPolicy {
            schema_id: "schema:dtg:kyc:v1".to_string(),
            allowed_issuers: vec!["did:dtg:issuer:kyc-authority".to_string()],
            credential_types: vec![
                "VerifiableCredential".to_string(),
                "KycCredential".to_string(),
            ],
            required_subject_claims: vec![
                "id".to_string(),
                "givenName".to_string(),
                "familyName".to_string(),
            ],
            max_ttl_seconds: 31_536_000,
        },
        SchemaPolicy {
            schema_id: "schema:dtg:access:v1".to_string(),
            allowed_issuers: Vec::new(),
            credential_types: vec![
                "VerifiableCredential".to_string(),
                "AccessCredential".to_string(),
            ],
            required_subject_claims: vec!["id".to_string(), "role".to_string()],
            max_ttl_seconds: 2_592_000,
        },
    ]
}

#[derive(Debug)]
enum ApiError {
    BadRequest(String),
    NotFound(String),
    Conflict(String),
    Forbidden(String),
    Upstream(String),
    NotReady(String),
    Internal(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            ApiError::BadRequest(message) => (StatusCode::BAD_REQUEST, message),
            ApiError::NotFound(message) => (StatusCode::NOT_FOUND, message),
            ApiError::Conflict(message) => (StatusCode::CONFLICT, message),
            ApiError::Forbidden(message) => (StatusCode::FORBIDDEN, message),
            ApiError::Upstream(message) => (StatusCode::BAD_GATEWAY, message),
            ApiError::NotReady(message) => (StatusCode::SERVICE_UNAVAILABLE, message),
            ApiError::Internal(message) => (StatusCode::INTERNAL_SERVER_ERROR, message),
        };

        if status.is_server_error() {
            error!(%message, "vc service internal error");
        }

        let body = ErrorResponse {
            code: status.as_u16().to_string(),
            message,
        };

        (status, Json(body)).into_response()
    }
}

fn request_id_header() -> HeaderName {
    HeaderName::from_static(REQUEST_ID_HEADER)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{extract::Path, routing::get};
    use serde::Deserialize;

    const ISSUER_DID: &str = "did:dtg:issuer:kyc-authority";
    const VERIFICATION_METHOD_ID: &str = "did:dtg:issuer:kyc-authority#keys-1";
    const SCHEMA_ID: &str = "schema:dtg:kyc:v1";

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct IssueVector {
        credential_id: String,
        schema_id: String,
        credential_subject: Value,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct InvalidMissingClaimVector {
        credential_id: String,
        schema_id: String,
        credential_subject: Value,
        expected_missing_claim: String,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct RevokedVector {
        credential_id: String,
        schema_id: String,
        credential_subject: Value,
        revoke_reason: String,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct VcTestVectors {
        valid: IssueVector,
        invalid_missing_claim: InvalidMissingClaimVector,
        revoked: RevokedVector,
    }

    #[tokio::test]
    async fn issue_and_verify_valid_credential() {
        let vectors = load_test_vectors();
        let signing_key = test_signing_key();
        let (resolver_url, resolver_handle) =
            spawn_resolver_stub(public_key_multibase(&signing_key)).await;
        let (vc_url, vc_handle) = spawn_vc_service(resolver_url).await;

        let client = Client::new();
        let issue_response: VcIssueResponse = client
            .post(format!("{vc_url}/v1/vc/issue"))
            .json(&VcIssueRequest {
                issuer_did: ISSUER_DID.to_string(),
                verification_method_id: VERIFICATION_METHOD_ID.to_string(),
                issuer_secret_key_multibase: secret_key_multibase(&signing_key),
                schema_id: vectors.valid.schema_id.clone(),
                credential_subject: vectors.valid.credential_subject.clone(),
                additional_context: Vec::new(),
                credential_id: Some(vectors.valid.credential_id.clone()),
                expires_in_seconds: Some(600),
            })
            .send()
            .await
            .expect("issue request")
            .error_for_status()
            .expect("issue success")
            .json()
            .await
            .expect("issue payload");

        let verify_response: VcVerifyResponse = client
            .post(format!("{vc_url}/v1/vc/verify"))
            .json(&VcVerifyRequest {
                jwt: issue_response.jwt.clone(),
                check_revocation: Some(true),
            })
            .send()
            .await
            .expect("verify request")
            .error_for_status()
            .expect("verify success")
            .json()
            .await
            .expect("verify payload");

        assert!(verify_response.valid);
        assert!(!verify_response.revoked);
        assert!(verify_response.status_known);
        assert_eq!(
            verify_response.credential_id.as_deref(),
            Some(vectors.valid.credential_id.as_str())
        );

        let status_response: VcStatusResponse = client
            .get(format!(
                "{vc_url}/v1/vc/status/{}",
                vectors.valid.credential_id
            ))
            .send()
            .await
            .expect("status request")
            .error_for_status()
            .expect("status success")
            .json()
            .await
            .expect("status payload");

        assert!(!status_response.revoked);
        assert_eq!(status_response.issuer_did.as_deref(), Some(ISSUER_DID));

        vc_handle.abort();
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn verify_rejects_tampered_credential() {
        let vectors = load_test_vectors();
        let signing_key = test_signing_key();
        let (resolver_url, resolver_handle) =
            spawn_resolver_stub(public_key_multibase(&signing_key)).await;
        let (vc_url, vc_handle) = spawn_vc_service(resolver_url).await;

        let client = Client::new();
        let issue_response: VcIssueResponse = client
            .post(format!("{vc_url}/v1/vc/issue"))
            .json(&VcIssueRequest {
                issuer_did: ISSUER_DID.to_string(),
                verification_method_id: VERIFICATION_METHOD_ID.to_string(),
                issuer_secret_key_multibase: secret_key_multibase(&signing_key),
                schema_id: vectors.valid.schema_id.clone(),
                credential_subject: vectors.valid.credential_subject.clone(),
                additional_context: Vec::new(),
                credential_id: Some("urn:uuid:test-vector-tamper-001".to_string()),
                expires_in_seconds: Some(600),
            })
            .send()
            .await
            .expect("issue request")
            .error_for_status()
            .expect("issue success")
            .json()
            .await
            .expect("issue payload");

        let tampered_jwt = tamper_jwt_payload(&issue_response.jwt);
        let verify_response: VcVerifyResponse = client
            .post(format!("{vc_url}/v1/vc/verify"))
            .json(&VcVerifyRequest {
                jwt: tampered_jwt,
                check_revocation: Some(true),
            })
            .send()
            .await
            .expect("verify request")
            .error_for_status()
            .expect("verify success")
            .json()
            .await
            .expect("verify payload");

        assert!(!verify_response.valid);
        assert!(!verify_response.revoked);
        assert!(verify_response.reason.is_some());
        assert!(
            verify_response
                .reason
                .as_deref()
                .expect("verify reason")
                .contains("signature verification failed")
        );

        vc_handle.abort();
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn revoked_credential_fails_verification() {
        let vectors = load_test_vectors();
        let signing_key = test_signing_key();
        let (resolver_url, resolver_handle) =
            spawn_resolver_stub(public_key_multibase(&signing_key)).await;
        let (vc_url, vc_handle) = spawn_vc_service(resolver_url).await;

        let client = Client::new();
        let issue_response: VcIssueResponse = client
            .post(format!("{vc_url}/v1/vc/issue"))
            .json(&VcIssueRequest {
                issuer_did: ISSUER_DID.to_string(),
                verification_method_id: VERIFICATION_METHOD_ID.to_string(),
                issuer_secret_key_multibase: secret_key_multibase(&signing_key),
                schema_id: vectors.revoked.schema_id.clone(),
                credential_subject: vectors.revoked.credential_subject.clone(),
                additional_context: Vec::new(),
                credential_id: Some(vectors.revoked.credential_id.clone()),
                expires_in_seconds: Some(600),
            })
            .send()
            .await
            .expect("issue request")
            .error_for_status()
            .expect("issue success")
            .json()
            .await
            .expect("issue payload");

        let revoke_response: VcRevokeResponse = client
            .post(format!("{vc_url}/v1/vc/revoke"))
            .json(&VcRevokeRequest {
                credential_id: vectors.revoked.credential_id.clone(),
                issuer_did: ISSUER_DID.to_string(),
                verification_method_id: VERIFICATION_METHOD_ID.to_string(),
                issuer_secret_key_multibase: secret_key_multibase(&signing_key),
                reason: Some(vectors.revoked.revoke_reason.clone()),
            })
            .send()
            .await
            .expect("revoke request")
            .error_for_status()
            .expect("revoke success")
            .json()
            .await
            .expect("revoke payload");

        assert!(revoke_response.revoked);
        assert_eq!(revoke_response.anchor_index, 1);

        let verify_response: VcVerifyResponse = client
            .post(format!("{vc_url}/v1/vc/verify"))
            .json(&VcVerifyRequest {
                jwt: issue_response.jwt,
                check_revocation: Some(true),
            })
            .send()
            .await
            .expect("verify request")
            .error_for_status()
            .expect("verify success")
            .json()
            .await
            .expect("verify payload");

        assert!(!verify_response.valid);
        assert!(verify_response.revoked);
        assert!(verify_response.status_known);
        assert_eq!(
            verify_response.reason.as_deref(),
            Some("credential revoked")
        );

        let status_response: VcStatusResponse = client
            .get(format!(
                "{vc_url}/v1/vc/status/{}",
                vectors.revoked.credential_id
            ))
            .send()
            .await
            .expect("status request")
            .error_for_status()
            .expect("status success")
            .json()
            .await
            .expect("status payload");

        assert!(status_response.revoked);
        assert_eq!(status_response.revocation_anchor_index, Some(1));
        assert!(status_response.revocation_anchor_hash.is_some());

        vc_handle.abort();
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn issue_enforces_schema_subject_claim_requirements() {
        let vectors = load_test_vectors();
        let signing_key = test_signing_key();
        let (resolver_url, resolver_handle) =
            spawn_resolver_stub(public_key_multibase(&signing_key)).await;
        let (vc_url, vc_handle) = spawn_vc_service(resolver_url).await;

        let client = Client::new();
        let response = client
            .post(format!("{vc_url}/v1/vc/issue"))
            .json(&VcIssueRequest {
                issuer_did: ISSUER_DID.to_string(),
                verification_method_id: VERIFICATION_METHOD_ID.to_string(),
                issuer_secret_key_multibase: secret_key_multibase(&signing_key),
                schema_id: vectors.invalid_missing_claim.schema_id.clone(),
                credential_subject: vectors.invalid_missing_claim.credential_subject.clone(),
                additional_context: Vec::new(),
                credential_id: Some(vectors.invalid_missing_claim.credential_id.clone()),
                expires_in_seconds: Some(600),
            })
            .send()
            .await
            .expect("issue request");

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let error_payload: ErrorResponse = response.json().await.expect("error payload");
        assert!(error_payload.message.contains(&format!(
            "credentialSubject missing required claim: {}",
            vectors.invalid_missing_claim.expected_missing_claim
        )));

        vc_handle.abort();
        resolver_handle.abort();
    }

    fn test_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn secret_key_multibase(signing_key: &SigningKey) -> String {
        multibase::encode(multibase::Base::Base58Btc, signing_key.to_bytes())
    }

    fn public_key_multibase(signing_key: &SigningKey) -> String {
        multibase::encode(
            multibase::Base::Base58Btc,
            signing_key.verifying_key().to_bytes(),
        )
    }

    fn test_policies() -> HashMap<String, SchemaPolicy> {
        let mut map = HashMap::new();
        map.insert(
            SCHEMA_ID.to_string(),
            SchemaPolicy {
                schema_id: SCHEMA_ID.to_string(),
                allowed_issuers: vec![ISSUER_DID.to_string()],
                credential_types: vec![
                    "VerifiableCredential".to_string(),
                    "KycCredential".to_string(),
                ],
                required_subject_claims: vec![
                    "id".to_string(),
                    "givenName".to_string(),
                    "familyName".to_string(),
                ],
                max_ttl_seconds: 86_400,
            },
        );
        map
    }

    fn tamper_jwt_payload(jwt: &str) -> String {
        let mut segments: Vec<String> = jwt.split('.').map(ToString::to_string).collect();
        assert_eq!(segments.len(), 3, "jwt must have 3 segments");

        let mut signature = URL_SAFE_NO_PAD
            .decode(segments[2].as_bytes())
            .expect("decode signature");
        assert!(!signature.is_empty(), "jwt signature should not be empty");
        signature[0] ^= 0x01;
        segments[2] = URL_SAFE_NO_PAD.encode(signature);

        format!("{}.{}.{}", segments[0], segments[1], segments[2])
    }

    fn load_test_vectors() -> VcTestVectors {
        serde_json::from_str(include_str!("../tests/vc_test_vectors.json"))
            .expect("valid vc test vectors")
    }

    async fn spawn_vc_service(resolver_base_url: String) -> (String, tokio::task::JoinHandle<()>) {
        let state = AppState::new(
            resolver_base_url,
            test_policies(),
            600,
            86_400,
            StdDuration::from_secs(2),
        );
        let app = build_app(state);
        spawn_server(app).await
    }

    async fn spawn_resolver_stub(
        public_key_multibase: String,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let issuer_did = Arc::new(ISSUER_DID.to_string());
        let verification_method_id = Arc::new(VERIFICATION_METHOD_ID.to_string());
        let public_key = Arc::new(public_key_multibase);

        let app = Router::new()
            .route("/healthz", get(|| async { Json(json!({"status": "ok"})) }))
            .route(
                "/v1/dids/{did}",
                get({
                    let issuer_did = Arc::clone(&issuer_did);
                    let verification_method_id = Arc::clone(&verification_method_id);
                    let public_key = Arc::clone(&public_key);
                    move |Path(did): Path<String>| {
                        let issuer_did = Arc::clone(&issuer_did);
                        let verification_method_id = Arc::clone(&verification_method_id);
                        let public_key = Arc::clone(&public_key);

                        async move {
                            if did != *issuer_did {
                                return (
                                    StatusCode::NOT_FOUND,
                                    Json(json!({"code": "404", "message": "did not found"})),
                                );
                            }

                            (
                                StatusCode::OK,
                                Json(json!({
                                    "document": {
                                        "id": did,
                                        "verificationMethod": [
                                            {
                                                "id": verification_method_id.as_ref(),
                                                "keyType": "ed25519",
                                                "publicKeyMultibase": public_key.as_ref()
                                            }
                                        ]
                                    },
                                    "metadata": {
                                        "deactivated": false
                                    }
                                })),
                            )
                        }
                    }
                }),
            );

        spawn_server(app).await
    }

    async fn spawn_server(app: Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let address = listener.local_addr().expect("local address");

        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("test server should run");
        });

        (format!("http://{}", address), handle)
    }
}
