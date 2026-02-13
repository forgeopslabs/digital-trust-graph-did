use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration as StdDuration};

use axum::{
    Json, Router,
    extract::{Query, State},
    http::{HeaderName, Request, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine;
use chrono::{Duration, Utc};
use did_api_types::{
    ChallengeRequest, ChallengeResponse, ErrorResponse, TokenRequest, TokenResponse, VerifyRequest,
    VerifyResponse,
};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use reqwest::Client;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::RwLock;
use tower_http::{
    cors::CorsLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};
use tracing::{error, info, warn};
use uuid::Uuid;

#[derive(Clone, Debug)]
struct ChallengeRecord {
    did: String,
    client_id: String,
    domain: String,
    audience: String,
    message: String,
    expires_at: chrono::DateTime<Utc>,
    used: bool,
}

#[derive(Clone, Debug)]
struct AuthCodeRecord {
    did: String,
    client_id: String,
}

#[derive(Clone)]
struct AppState {
    challenges: Arc<RwLock<HashMap<Uuid, ChallengeRecord>>>,
    auth_codes: Arc<RwLock<HashMap<String, AuthCodeRecord>>>,
    http: Client,
    resolver_base_url: String,
    challenge_ttl_seconds: i64,
}

impl AppState {
    fn new(resolver_base_url: String, challenge_ttl_seconds: i64) -> Self {
        Self {
            challenges: Arc::new(RwLock::new(HashMap::new())),
            auth_codes: Arc::new(RwLock::new(HashMap::new())),
            http: Client::new(),
            resolver_base_url,
            challenge_ttl_seconds,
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

const REQUEST_ID_HEADER: &str = "x-request-id";
const DEFAULT_CHALLENGE_TTL_SECONDS: i64 = 300;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "oidc_bridge_service=info,tower_http=info".to_string()),
        )
        .init();

    let resolver_base_url =
        std::env::var("RESOLVER_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:8081".to_string());
    let challenge_ttl_seconds = std::env::var("CHALLENGE_TTL_SECONDS")
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(DEFAULT_CHALLENGE_TTL_SECONDS);

    let state = AppState::new(resolver_base_url.clone(), challenge_ttl_seconds);

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route(
            "/.well-known/openid-configuration",
            get(openid_configuration),
        )
        .route("/jwks.json", get(jwks))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .route("/did/challenge", post(create_challenge))
        .route("/did/verify", post(verify_challenge))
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
        .with_state(state.clone());

    let port = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(8082);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    info!(
        %addr,
        resolver_base_url = resolver_base_url,
        challenge_ttl_seconds = challenge_ttl_seconds,
        "starting oidc bridge service"
    );

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind oidc bridge listener");

    axum::serve(listener, app)
        .await
        .expect("run oidc bridge service");
}

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({"status": "ok"}))
}

async fn readyz(State(state): State<AppState>) -> Json<serde_json::Value> {
    let challenge_count = state.challenges.read().await.len();
    let auth_code_count = state.auth_codes.read().await.len();

    Json(json!({
        "status": "ready",
        "challengeStoreSize": challenge_count,
        "authCodeStoreSize": auth_code_count,
        "resolverBaseUrl": state.resolver_base_url
    }))
}

async fn openid_configuration() -> Json<serde_json::Value> {
    Json(json!({
        "issuer": "did:dtg:oidc-bridge",
        "authorization_endpoint": "/authorize",
        "token_endpoint": "/token",
        "jwks_uri": "/jwks.json",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"]
    }))
}

async fn jwks() -> Json<serde_json::Value> {
    Json(json!({"keys": []}))
}

#[derive(Debug, Deserialize)]
struct AuthorizeQuery {
    client_id: String,
    redirect_uri: Option<String>,
    state: Option<String>,
}

async fn authorize(Query(query): Query<AuthorizeQuery>) -> Json<serde_json::Value> {
    Json(json!({
        "message": "Use /did/challenge and /did/verify for DID-native proof, then exchange code at /token.",
        "clientId": query.client_id,
        "redirectUri": query.redirect_uri,
        "state": query.state
    }))
}

async fn create_challenge(
    State(state): State<AppState>,
    Json(request): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, ApiError> {
    if !request.did.starts_with("did:dtg:") {
        return Err(ApiError::BadRequest(
            "did must use did:dtg method".to_string(),
        ));
    }

    if request.client_id.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "client_id must not be empty".to_string(),
        ));
    }
    if request.domain.trim().is_empty() {
        return Err(ApiError::BadRequest("domain must not be empty".to_string()));
    }

    let audience = request
        .audience
        .clone()
        .unwrap_or_else(|| request.client_id.clone());
    if audience.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "audience must not be empty".to_string(),
        ));
    }

    let challenge_id = Uuid::new_v4();
    let nonce = Uuid::new_v4().to_string();
    let expires_at = Utc::now() + Duration::seconds(state.challenge_ttl_seconds);
    let message = format!(
        "did-auth\ndid={did}\nnonce={nonce}\naudience={audience}\nclient_id={client_id}\ndomain={domain}\nexp={exp}",
        did = request.did,
        nonce = nonce,
        audience = audience,
        client_id = request.client_id,
        domain = request.domain,
        exp = expires_at.timestamp(),
    );

    let record = ChallengeRecord {
        did: request.did.clone(),
        client_id: request.client_id.clone(),
        domain: request.domain.clone(),
        audience: audience.clone(),
        message: message.clone(),
        expires_at,
        used: false,
    };

    state.challenges.write().await.insert(challenge_id, record);
    info!(
        event = "did_auth_challenge",
        result = "issued",
        reason = "challenge_created",
        did = %request.did,
        audience = %audience,
        challenge_id = %challenge_id,
        "challenge issued"
    );

    Ok(Json(ChallengeResponse {
        challenge_id,
        nonce,
        message,
        expires_at,
    }))
}

async fn verify_challenge(
    State(state): State<AppState>,
    Json(request): Json<VerifyRequest>,
) -> Result<Json<VerifyResponse>, ApiError> {
    let challenge = {
        let challenges = state.challenges.read().await;
        challenges.get(&request.challenge_id).cloned()
    };

    let Some(challenge) = challenge else {
        log_auth_decision(
            "rejected",
            "challenge_not_found",
            &request.did,
            request.challenge_id,
        );
        return Err(ApiError::NotFound("challenge not found".to_string()));
    };

    if challenge.used {
        log_auth_decision(
            "rejected",
            "challenge_replayed",
            &request.did,
            request.challenge_id,
        );
        return Err(ApiError::Conflict(
            "challenge has already been used".to_string(),
        ));
    }

    if Utc::now() > challenge.expires_at {
        log_auth_decision(
            "rejected",
            "challenge_expired",
            &request.did,
            request.challenge_id,
        );
        return Err(ApiError::BadRequest("challenge has expired".to_string()));
    }

    if challenge.did != request.did {
        log_auth_decision(
            "rejected",
            "did_mismatch",
            &request.did,
            request.challenge_id,
        );
        return Err(ApiError::BadRequest(
            "challenge did does not match payload did".to_string(),
        ));
    }

    let did_verifying_key =
        match resolve_verifying_key(&state, &request.did, &request.verification_method_id).await {
            Ok(key) => key,
            Err((error, reason)) => {
                log_auth_decision("rejected", reason, &request.did, request.challenge_id);
                return Err(error);
            }
        };

    let is_valid = match verify_signature(
        challenge.message.as_bytes(),
        &request.signature_base64,
        &did_verifying_key,
    ) {
        Ok(valid) => valid,
        Err(error) => {
            log_auth_decision(
                "rejected",
                "invalid_signature_payload",
                &request.did,
                request.challenge_id,
            );
            return Err(error);
        }
    };

    if !is_valid {
        log_auth_decision(
            "rejected",
            "invalid_signature",
            &request.did,
            request.challenge_id,
        );
        return Ok(Json(VerifyResponse {
            valid: false,
            authorization_code: None,
        }));
    }

    {
        let mut challenges = state.challenges.write().await;
        let challenge = challenges
            .get_mut(&request.challenge_id)
            .ok_or_else(|| ApiError::NotFound("challenge not found".to_string()))?;
        if challenge.used {
            log_auth_decision(
                "rejected",
                "challenge_replayed",
                &request.did,
                request.challenge_id,
            );
            return Err(ApiError::Conflict(
                "challenge has already been used".to_string(),
            ));
        }
        challenge.used = true;
    }

    let authorization_code = Uuid::new_v4().to_string();
    state.auth_codes.write().await.insert(
        authorization_code.clone(),
        AuthCodeRecord {
            did: challenge.did.clone(),
            client_id: challenge.client_id.clone(),
        },
    );

    log_auth_decision("success", "verified", &request.did, request.challenge_id);
    info!(
        event = "did_auth_verify",
        did = %request.did,
        client_id = %challenge.client_id,
        audience = %challenge.audience,
        domain = %challenge.domain,
        verification_method_id = %request.verification_method_id,
        "did auth verification succeeded"
    );
    Ok(Json(VerifyResponse {
        valid: true,
        authorization_code: Some(authorization_code),
    }))
}

async fn token(
    State(state): State<AppState>,
    Json(request): Json<TokenRequest>,
) -> Result<Json<TokenResponse>, ApiError> {
    if request.grant_type != "authorization_code" {
        return Err(ApiError::BadRequest(
            "unsupported grant_type, expected authorization_code".to_string(),
        ));
    }

    let code_record = state
        .auth_codes
        .write()
        .await
        .remove(&request.code)
        .ok_or_else(|| ApiError::BadRequest("invalid authorization code".to_string()))?;

    if code_record.client_id != request.client_id {
        return Err(ApiError::BadRequest(
            "client_id does not match authorization code".to_string(),
        ));
    }

    let token = TokenResponse {
        access_token: Uuid::new_v4().to_string(),
        id_token: format!("did-subject:{}", code_record.did),
        token_type: "Bearer".to_string(),
        expires_in: 3600,
    };

    Ok(Json(token))
}

async fn resolve_verifying_key(
    state: &AppState,
    did: &str,
    verification_method_id: &str,
) -> Result<VerifyingKey, (ApiError, &'static str)> {
    let endpoint = format!("{}/v1/dids/{did}", state.resolver_base_url);
    let response = state
        .http
        .get(&endpoint)
        .timeout(StdDuration::from_secs(3))
        .send()
        .await
        .map_err(|error| {
            (
                ApiError::Upstream(format!("resolver request failed: {error}")),
                "resolver_upstream_error",
            )
        })?;

    if response.status() == StatusCode::NOT_FOUND {
        return Err((
            ApiError::NotFound("did not found".to_string()),
            "did_not_found",
        ));
    }

    if !response.status().is_success() {
        return Err((
            ApiError::Upstream(format!(
                "resolver returned non-success status: {}",
                response.status()
            )),
            "resolver_upstream_error",
        ));
    }

    let payload: ResolverDidResponse = response.json().await.map_err(|error| {
        (
            ApiError::Upstream(format!("resolver response parse failed: {error}")),
            "resolver_parse_error",
        )
    })?;

    if payload.document.id != did {
        return Err((
            ApiError::BadRequest("resolver response did mismatch".to_string()),
            "resolver_did_mismatch",
        ));
    }

    if payload.metadata.deactivated {
        return Err((
            ApiError::BadRequest("did is deactivated".to_string()),
            "did_deactivated",
        ));
    }

    let method = payload
        .document
        .verification_method
        .into_iter()
        .find(|method| method.id == verification_method_id)
        .ok_or_else(|| {
            (
                ApiError::BadRequest("verification method not found for did".to_string()),
                "verification_method_not_found",
            )
        })?;

    if !method.key_type.eq_ignore_ascii_case("ed25519") {
        return Err((
            ApiError::BadRequest("verification method key type is not supported".to_string()),
            "unsupported_key_type",
        ));
    }

    let public_key = decode_public_key_material(&method.public_key_multibase)
        .map_err(|error| (error, "invalid_verification_key_material"))?;

    VerifyingKey::from_bytes(&public_key).map_err(|_| {
        (
            ApiError::BadRequest("public key format is invalid".to_string()),
            "invalid_verification_key_material",
        )
    })
}

fn verify_signature(
    message: &[u8],
    signature_base64: &str,
    public_key: &VerifyingKey,
) -> Result<bool, ApiError> {
    let signature_bytes = base64::engine::general_purpose::STANDARD
        .decode(signature_base64)
        .map_err(|_| ApiError::BadRequest("signature_base64 is invalid".to_string()))?;

    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| ApiError::BadRequest("signature has invalid length".to_string()))?;

    Ok(public_key.verify(message, &signature).is_ok())
}

fn decode_public_key_material(public_key_multibase: &str) -> Result<[u8; 32], ApiError> {
    let decoded_key = if let Some(raw_base64) = public_key_multibase.strip_prefix("base64:") {
        base64::engine::general_purpose::STANDARD
            .decode(raw_base64)
            .map_err(|_| ApiError::BadRequest("public key base64 is invalid".to_string()))?
    } else {
        multibase::decode(public_key_multibase)
            .map(|(_, bytes)| bytes)
            .map_err(|_| ApiError::BadRequest("publicKeyMultibase is invalid".to_string()))?
    };

    decoded_key
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::BadRequest("public key must be 32 bytes".to_string()))
}

fn log_auth_decision(result: &str, reason: &str, did: &str, challenge_id: Uuid) {
    if result == "success" {
        info!(
            event = "did_auth_decision",
            result = result,
            reason = reason,
            did = did,
            challenge_id = %challenge_id,
            "auth decision"
        );
    } else {
        warn!(
            event = "did_auth_decision",
            result = result,
            reason = reason,
            did = did,
            challenge_id = %challenge_id,
            "auth decision"
        );
    }
}

#[derive(Debug)]
enum ApiError {
    BadRequest(String),
    NotFound(String),
    Conflict(String),
    Upstream(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            ApiError::BadRequest(message) => (StatusCode::BAD_REQUEST, message),
            ApiError::NotFound(message) => (StatusCode::NOT_FOUND, message),
            ApiError::Conflict(message) => (StatusCode::CONFLICT, message),
            ApiError::Upstream(message) => (StatusCode::BAD_GATEWAY, message),
        };

        if status.is_server_error() {
            error!(%message, "oidc bridge internal error");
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
    use std::sync::Arc;

    use super::*;
    use axum::{extract::Path, http::StatusCode, routing::get};
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn signature_verification_succeeds_for_valid_payload() {
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let message = b"did-auth-message";
        let signature = signing_key.sign(message);

        let signature_base64 =
            base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());

        let is_valid = verify_signature(message, &signature_base64, &verifying_key)
            .expect("verification should not fail");
        assert!(is_valid);
    }

    #[tokio::test]
    async fn verify_challenge_uses_resolved_key_and_rejects_replay() {
        let did = "did:dtg:dev:alice";
        let verification_method_id = format!("{did}#key-1");

        let signing_key = SigningKey::from_bytes(&[11u8; 32]);
        let public_key_multibase = multibase::encode(
            multibase::Base::Base58Btc,
            signing_key.verifying_key().to_bytes(),
        );

        let resolver_payload = json!({
            "document": {
                "id": did,
                "verificationMethod": [{
                    "id": verification_method_id,
                    "keyType": "ed25519",
                    "publicKeyMultibase": public_key_multibase
                }]
            },
            "metadata": {
                "deactivated": false
            }
        });

        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload).await;
        let state = AppState::new(resolver_base_url, DEFAULT_CHALLENGE_TTL_SECONDS);

        let challenge_response = create_challenge(
            State(state.clone()),
            Json(ChallengeRequest {
                did: did.to_string(),
                client_id: "wallet-ui".to_string(),
                domain: "wallet.local".to_string(),
                audience: Some("wallet-audience".to_string()),
            }),
        )
        .await
        .expect("challenge should be created")
        .0;

        let signature = signing_key.sign(challenge_response.message.as_bytes());
        let signature_base64 =
            base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());

        let verify_request = VerifyRequest {
            challenge_id: challenge_response.challenge_id,
            did: did.to_string(),
            signature_base64,
            verification_method_id: verification_method_id.clone(),
        };

        let verify_response = verify_challenge(State(state.clone()), Json(verify_request.clone()))
            .await
            .expect("verification should succeed")
            .0;

        assert!(verify_response.valid);
        let auth_code = verify_response
            .authorization_code
            .expect("authorization code should be present");

        let token_response = token(
            State(state.clone()),
            Json(TokenRequest {
                grant_type: "authorization_code".to_string(),
                code: auth_code,
                client_id: "wallet-ui".to_string(),
            }),
        )
        .await
        .expect("token exchange should succeed")
        .0;

        assert_eq!(token_response.token_type, "Bearer");

        let replay_error = verify_challenge(State(state.clone()), Json(verify_request))
            .await
            .expect_err("replay must be rejected");
        assert!(matches!(replay_error, ApiError::Conflict(_)));

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn verify_challenge_rejects_expired_and_mismatched_did() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
        );

        let did = "did:dtg:dev:bob";
        let challenge_response = create_challenge(
            State(state.clone()),
            Json(ChallengeRequest {
                did: did.to_string(),
                client_id: "wallet-ui".to_string(),
                domain: "wallet.local".to_string(),
                audience: None,
            }),
        )
        .await
        .expect("challenge should be created")
        .0;

        let mismatch_error = verify_challenge(
            State(state.clone()),
            Json(VerifyRequest {
                challenge_id: challenge_response.challenge_id,
                did: "did:dtg:dev:mallory".to_string(),
                signature_base64: "ZmFrZQ==".to_string(),
                verification_method_id: format!("{did}#key-1"),
            }),
        )
        .await
        .expect_err("did mismatch should be rejected");

        match mismatch_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("does not match"), "{message}");
            }
            _ => panic!("expected bad request for mismatch"),
        }

        {
            let mut challenges = state.challenges.write().await;
            let challenge = challenges
                .get_mut(&challenge_response.challenge_id)
                .expect("challenge should be present");
            challenge.expires_at = Utc::now() - Duration::seconds(1);
        }

        let expired_error = verify_challenge(
            State(state.clone()),
            Json(VerifyRequest {
                challenge_id: challenge_response.challenge_id,
                did: did.to_string(),
                signature_base64: "ZmFrZQ==".to_string(),
                verification_method_id: format!("{did}#key-1"),
            }),
        )
        .await
        .expect_err("expired challenge should be rejected");

        match expired_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("expired"), "{message}");
            }
            _ => panic!("expected bad request for expired challenge"),
        }
    }

    #[tokio::test]
    async fn token_exchange_rejects_client_id_mismatch() {
        let did = "did:dtg:dev:carol";
        let verification_method_id = format!("{did}#key-1");

        let signing_key = SigningKey::from_bytes(&[21u8; 32]);
        let public_key_multibase = multibase::encode(
            multibase::Base::Base58Btc,
            signing_key.verifying_key().to_bytes(),
        );
        let resolver_payload = json!({
            "document": {
                "id": did,
                "verificationMethod": [{
                    "id": verification_method_id,
                    "keyType": "ed25519",
                    "publicKeyMultibase": public_key_multibase
                }]
            },
            "metadata": {
                "deactivated": false
            }
        });

        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload).await;
        let state = AppState::new(resolver_base_url, DEFAULT_CHALLENGE_TTL_SECONDS);

        let challenge_response = create_challenge(
            State(state.clone()),
            Json(ChallengeRequest {
                did: did.to_string(),
                client_id: "trusted-rp".to_string(),
                domain: "trusted.example".to_string(),
                audience: Some("trusted-rp".to_string()),
            }),
        )
        .await
        .expect("challenge should be created")
        .0;

        let signature = signing_key.sign(challenge_response.message.as_bytes());
        let signature_base64 =
            base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
        let verify_response = verify_challenge(
            State(state.clone()),
            Json(VerifyRequest {
                challenge_id: challenge_response.challenge_id,
                did: did.to_string(),
                signature_base64,
                verification_method_id: verification_method_id.clone(),
            }),
        )
        .await
        .expect("verification should succeed")
        .0;

        let code = verify_response
            .authorization_code
            .expect("authorization code");
        let token_error = token(
            State(state.clone()),
            Json(TokenRequest {
                grant_type: "authorization_code".to_string(),
                code,
                client_id: "untrusted-rp".to_string(),
            }),
        )
        .await
        .expect_err("client mismatch should fail");

        assert!(matches!(token_error, ApiError::BadRequest(_)));
        resolver_handle.abort();
    }

    async fn spawn_resolver_stub(
        response_payload: serde_json::Value,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let payload = Arc::new(response_payload);
        let app = Router::new().route(
            "/v1/dids/{did}",
            get({
                let payload = Arc::clone(&payload);
                move |Path(_did): Path<String>| {
                    let payload = Arc::clone(&payload);
                    async move { (StatusCode::OK, Json((*payload).clone())) }
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind resolver stub");
        let addr = listener.local_addr().expect("resolver stub local addr");
        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("resolver stub should run");
        });

        (format!("http://{}", addr), handle)
    }
}
