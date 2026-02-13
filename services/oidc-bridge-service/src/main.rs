use std::{collections::HashMap, net::SocketAddr, sync::Arc};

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
use serde::Deserialize;
use serde_json::json;
use tokio::sync::RwLock;
use tower_http::{
    cors::CorsLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};
use tracing::{error, info};
use uuid::Uuid;

#[derive(Clone, Debug)]
struct ChallengeRecord {
    did: String,
    message: String,
    expires_at: chrono::DateTime<Utc>,
    used: bool,
}

#[derive(Clone, Default)]
struct AppState {
    challenges: Arc<RwLock<HashMap<Uuid, ChallengeRecord>>>,
    auth_codes: Arc<RwLock<HashMap<String, String>>>,
}

const REQUEST_ID_HEADER: &str = "x-request-id";

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "oidc_bridge_service=info,tower_http=info".to_string()),
        )
        .init();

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
        .with_state(AppState::default());

    let port = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(8082);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    info!(%addr, "starting oidc bridge service");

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
        "authCodeStoreSize": auth_code_count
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

    let challenge_id = Uuid::new_v4();
    let nonce = Uuid::new_v4().to_string();
    let expires_at = Utc::now() + Duration::minutes(5);
    let message = format!(
        "did-auth\ndid={did}\nnonce={nonce}\nclient_id={client_id}\ndomain={domain}\nexp={exp}",
        did = request.did,
        nonce = nonce,
        client_id = request.client_id,
        domain = request.domain,
        exp = expires_at.timestamp(),
    );

    let record = ChallengeRecord {
        did: request.did,
        message: message.clone(),
        expires_at,
        used: false,
    };

    state.challenges.write().await.insert(challenge_id, record);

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
    let mut challenges = state.challenges.write().await;
    let challenge = challenges
        .get_mut(&request.challenge_id)
        .ok_or_else(|| ApiError::NotFound("challenge not found".to_string()))?;

    if challenge.used {
        return Err(ApiError::Conflict(
            "challenge has already been used".to_string(),
        ));
    }

    if Utc::now() > challenge.expires_at {
        return Err(ApiError::BadRequest("challenge has expired".to_string()));
    }

    if challenge.did != request.did {
        return Err(ApiError::BadRequest(
            "challenge did does not match payload did".to_string(),
        ));
    }

    if !verify_signature(
        challenge.message.as_bytes(),
        &request.signature_base64,
        &request.public_key_base64,
    )? {
        return Ok(Json(VerifyResponse {
            valid: false,
            authorization_code: None,
        }));
    }

    challenge.used = true;

    let authorization_code = Uuid::new_v4().to_string();
    state
        .auth_codes
        .write()
        .await
        .insert(authorization_code.clone(), challenge.did.clone());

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

    let did = state
        .auth_codes
        .write()
        .await
        .remove(&request.code)
        .ok_or_else(|| ApiError::BadRequest("invalid authorization code".to_string()))?;

    let token = TokenResponse {
        access_token: Uuid::new_v4().to_string(),
        id_token: format!("did-subject:{did}"),
        token_type: "Bearer".to_string(),
        expires_in: 3600,
    };

    Ok(Json(token))
}

fn verify_signature(
    message: &[u8],
    signature_base64: &str,
    public_key_base64: &str,
) -> Result<bool, ApiError> {
    let signature_bytes = base64::engine::general_purpose::STANDARD
        .decode(signature_base64)
        .map_err(|_| ApiError::BadRequest("signature_base64 is invalid".to_string()))?;

    let public_key_bytes = base64::engine::general_purpose::STANDARD
        .decode(public_key_base64)
        .map_err(|_| ApiError::BadRequest("public_key_base64 is invalid".to_string()))?;

    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| ApiError::BadRequest("signature has invalid length".to_string()))?;

    let public_key_bytes: [u8; 32] = public_key_bytes
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::BadRequest("public key must be 32 bytes".to_string()))?;

    let public_key = VerifyingKey::from_bytes(&public_key_bytes)
        .map_err(|_| ApiError::BadRequest("public key format is invalid".to_string()))?;

    Ok(public_key.verify(message, &signature).is_ok())
}

#[derive(Debug)]
enum ApiError {
    BadRequest(String),
    NotFound(String),
    Conflict(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            ApiError::BadRequest(message) => (StatusCode::BAD_REQUEST, message),
            ApiError::NotFound(message) => (StatusCode::NOT_FOUND, message),
            ApiError::Conflict(message) => (StatusCode::CONFLICT, message),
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
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn signature_verification_succeeds_for_valid_payload() {
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let message = b"did-auth-message";
        let signature = signing_key.sign(message);

        let signature_base64 =
            base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
        let public_key_base64 =
            base64::engine::general_purpose::STANDARD.encode(verifying_key.to_bytes());

        let is_valid = verify_signature(message, &signature_base64, &public_key_base64)
            .expect("verification should not fail");
        assert!(is_valid);
    }
}
