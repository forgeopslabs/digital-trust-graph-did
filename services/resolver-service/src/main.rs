use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderName, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use did_api_types::{
    CreateDidRequest, DeactivateDidRequest, ErrorResponse, RecoverDidRequest, RotateKeyRequest,
    UpdateDidRequest,
};
use did_resolver::{
    InMemoryDidStore, ResolverEngine, ResolverError, RuntimeResolverEngine, StoreError,
};
use did_runtime::{DidRuntime, RuntimeErrorCode};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::RwLock;
use tower_http::{
    cors::CorsLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};
use tracing::{error, info};

#[derive(Clone)]
enum ResolverBackend {
    InMemory(ResolverEngine<InMemoryDidStore>),
    Runtime(RuntimeResolverEngine),
}

impl ResolverBackend {
    fn as_str(&self) -> &'static str {
        match self {
            Self::InMemory(_) => "inmemory",
            Self::Runtime(_) => "runtime",
        }
    }
}

#[derive(Clone)]
struct AppState {
    backend: ResolverBackend,
    runtime_min_balance: u128,
    rate_limiter: RateLimiter,
}

#[derive(Clone, Debug)]
struct RateLimiter {
    entries: Arc<RwLock<HashMap<String, RateLimitEntry>>>,
    window_seconds: i64,
    max_requests: u32,
}

#[derive(Clone, Debug)]
struct RateLimitEntry {
    window_start: chrono::DateTime<Utc>,
    count: u32,
}

impl RateLimiter {
    fn new(window_seconds: i64, max_requests: u32) -> Self {
        Self {
            entries: Arc::new(RwLock::new(HashMap::new())),
            window_seconds,
            max_requests,
        }
    }

    async fn allow(&self, key: &str) -> bool {
        let now = Utc::now();
        let mut entries = self.entries.write().await;
        let entry = entries
            .entry(key.to_string())
            .or_insert_with(|| RateLimitEntry {
                window_start: now,
                count: 0,
            });

        let elapsed = (now - entry.window_start).num_seconds();
        if elapsed >= self.window_seconds {
            entry.window_start = now;
            entry.count = 0;
        }

        if entry.count >= self.max_requests {
            return false;
        }

        entry.count += 1;
        true
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct BlockQuery {
    at_block: Option<u64>,
}

const REQUEST_ID_HEADER: &str = "x-request-id";
const DEFAULT_RATE_LIMIT_WINDOW_SECONDS: i64 = 60;
const DEFAULT_RATE_LIMIT_MAX_REQUESTS: u32 = 120;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "resolver_service=info,tower_http=info".to_string()),
        )
        .init();

    let backend = match std::env::var("RESOLVER_BACKEND")
        .unwrap_or_else(|_| "inmemory".to_string())
        .to_lowercase()
        .as_str()
    {
        "runtime" => {
            let runtime = Arc::new(RwLock::new(DidRuntime::default()));
            ResolverBackend::Runtime(RuntimeResolverEngine::new(runtime))
        }
        _ => ResolverBackend::InMemory(ResolverEngine::new(InMemoryDidStore::default())),
    };

    let runtime_min_balance = std::env::var("RUNTIME_MIN_BALANCE")
        .ok()
        .and_then(|value| value.parse::<u128>().ok())
        .unwrap_or(1_000);
    let rate_limit_window_seconds = std::env::var("RATE_LIMIT_WINDOW_SECONDS")
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(DEFAULT_RATE_LIMIT_WINDOW_SECONDS)
        .max(1);
    let rate_limit_max_requests = std::env::var("RATE_LIMIT_MAX_REQUESTS")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(DEFAULT_RATE_LIMIT_MAX_REQUESTS)
        .max(1);

    let state = AppState {
        backend,
        runtime_min_balance,
        rate_limiter: RateLimiter::new(rate_limit_window_seconds, rate_limit_max_requests),
    };
    let app = build_app(state.clone());

    let port = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(8081);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    info!(
        %addr,
        backend = state.backend.as_str(),
        runtime_min_balance = state.runtime_min_balance,
        rate_limit_window_seconds = rate_limit_window_seconds,
        rate_limit_max_requests = rate_limit_max_requests,
        "starting resolver service"
    );

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind resolver service listener");

    axum::serve(listener, app)
        .await
        .expect("run resolver service");
}

fn build_app(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/dids", post(create_did))
        .route("/v1/dids/{did}", get(resolve_did).patch(update_did))
        .route("/v1/dids/{did}/history", get(get_history))
        .route("/v1/dids/{did}/rotate-key", post(rotate_key))
        .route("/v1/dids/{did}/deactivate", post(deactivate_did))
        .route("/v1/dids/{did}/recover", post(recover_did))
        .layer(CorsLayer::permissive())
        .layer(PropagateRequestIdLayer::new(request_id_header()))
        .layer(SetRequestIdLayer::new(request_id_header(), MakeRequestUuid))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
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

async fn healthz(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({"status": "ok", "backend": state.backend.as_str()}))
}

async fn readyz(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    let payload = match &state.backend {
        ResolverBackend::InMemory(_) => json!({
            "status": "ready",
            "backend": "inmemory",
            "rateLimitWindowSeconds": state.rate_limiter.window_seconds,
            "rateLimitMaxRequests": state.rate_limiter.max_requests
        }),
        ResolverBackend::Runtime(engine) => {
            let finalized_block = engine
                .finalized_block_number()
                .await
                .map_err(ApiError::from)?;
            json!({
                "status": "ready",
                "backend": "runtime",
                "finalizedBlock": finalized_block,
                "rateLimitWindowSeconds": state.rate_limiter.window_seconds,
                "rateLimitMaxRequests": state.rate_limiter.max_requests
            })
        }
    };

    Ok(Json(payload))
}

async fn rate_limit_middleware(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    let method = request.method().clone();
    let scope = rate_limit_scope(&method, &path);

    if let Some(scope) = scope {
        let identity = rate_limit_identity(request.headers());
        let key = format!("{scope}:{identity}");
        if !state.rate_limiter.allow(&key).await {
            tracing::warn!(
                event = "abuse_control_decision",
                result = "rejected",
                reason = "rate_limit_exceeded",
                scope = scope,
                identity = %identity,
                "request rejected by rate limiter"
            );
            return ApiError::TooManyRequests(format!(
                "rate limit exceeded for {scope}; retry in {} seconds",
                state.rate_limiter.window_seconds
            ))
            .into_response();
        }
    }

    next.run(request).await
}

async fn create_did(
    State(state): State<AppState>,
    Json(request): Json<CreateDidRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let record = match &state.backend {
        ResolverBackend::InMemory(engine) => {
            engine.create_did(request).await.map_err(ApiError::from)?
        }
        ResolverBackend::Runtime(engine) => {
            engine
                .ensure_min_balance(&request.actor, state.runtime_min_balance)
                .await;
            engine.create_did(request).await.map_err(ApiError::from)?
        }
    };

    Ok(Json(
        json!({ "document": record.document, "history": record.history }),
    ))
}

async fn resolve_did(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Query(query): Query<BlockQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let resolution = match &state.backend {
        ResolverBackend::InMemory(engine) => {
            if query.at_block.is_some() {
                return Err(ApiError::BadRequest(
                    "atBlock is supported only with runtime backend".to_string(),
                ));
            }
            engine.resolve(&did).await.map_err(ApiError::from)?
        }
        ResolverBackend::Runtime(engine) => engine
            .resolve(&did, query.at_block)
            .await
            .map_err(ApiError::from)?,
    };

    let Some(resolution) = resolution else {
        return Err(ApiError::NotFound(format!("did not found: {did}")));
    };

    Ok(Json(
        json!({ "document": resolution.document, "metadata": resolution.metadata }),
    ))
}

async fn get_history(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Query(query): Query<BlockQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let history = match &state.backend {
        ResolverBackend::InMemory(engine) => {
            if query.at_block.is_some() {
                return Err(ApiError::BadRequest(
                    "atBlock is supported only with runtime backend".to_string(),
                ));
            }
            engine.history(&did).await.map_err(ApiError::from)?
        }
        ResolverBackend::Runtime(engine) => engine
            .history(&did, query.at_block)
            .await
            .map_err(ApiError::from)?,
    };

    let Some(history) = history else {
        return Err(ApiError::NotFound(format!("did not found: {did}")));
    };
    Ok(Json(json!({ "events": history })))
}

async fn update_did(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Json(request): Json<UpdateDidRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let record = match &state.backend {
        ResolverBackend::InMemory(engine) => engine
            .update_did(&did, request)
            .await
            .map_err(ApiError::from)?,
        ResolverBackend::Runtime(engine) => {
            engine
                .ensure_min_balance(&request.actor, state.runtime_min_balance)
                .await;
            engine
                .update_did(&did, request)
                .await
                .map_err(ApiError::from)?
        }
    };

    Ok(Json(
        json!({ "document": record.document, "history": record.history }),
    ))
}

async fn rotate_key(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Json(request): Json<RotateKeyRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let record = match &state.backend {
        ResolverBackend::InMemory(engine) => engine
            .rotate_key(&did, request)
            .await
            .map_err(ApiError::from)?,
        ResolverBackend::Runtime(engine) => {
            engine
                .ensure_min_balance(&request.actor, state.runtime_min_balance)
                .await;
            engine
                .rotate_key(&did, request)
                .await
                .map_err(ApiError::from)?
        }
    };

    Ok(Json(
        json!({ "document": record.document, "history": record.history }),
    ))
}

async fn deactivate_did(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Json(request): Json<DeactivateDidRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let record = match &state.backend {
        ResolverBackend::InMemory(engine) => engine
            .deactivate(&did, request)
            .await
            .map_err(ApiError::from)?,
        ResolverBackend::Runtime(engine) => {
            engine
                .ensure_min_balance(&request.actor, state.runtime_min_balance)
                .await;
            engine
                .deactivate(&did, request)
                .await
                .map_err(ApiError::from)?
        }
    };

    Ok(Json(
        json!({ "document": record.document, "history": record.history }),
    ))
}

async fn recover_did(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Json(request): Json<RecoverDidRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let record = match &state.backend {
        ResolverBackend::InMemory(engine) => engine
            .recover(&did, request)
            .await
            .map_err(ApiError::from)?,
        ResolverBackend::Runtime(engine) => {
            engine
                .ensure_min_balance(&request.actor, state.runtime_min_balance)
                .await;
            engine
                .recover(&did, request)
                .await
                .map_err(ApiError::from)?
        }
    };

    Ok(Json(
        json!({ "document": record.document, "history": record.history }),
    ))
}

fn rate_limit_scope(method: &axum::http::Method, path: &str) -> Option<&'static str> {
    match (method.as_str(), path) {
        (_, "/healthz") | (_, "/readyz") => None,
        ("POST", "/v1/dids") => Some("did_create"),
        ("PATCH", value) if value.starts_with("/v1/dids/") && !value.ends_with("/history") => {
            Some("did_update")
        }
        ("POST", value) if value.ends_with("/rotate-key") => Some("did_rotate_key"),
        ("POST", value) if value.ends_with("/deactivate") => Some("did_deactivate"),
        ("POST", value) if value.ends_with("/recover") => Some("did_recover"),
        _ => None,
    }
}

fn rate_limit_identity(headers: &axum::http::HeaderMap) -> String {
    for header in ["x-forwarded-for", "x-real-ip"] {
        let value = headers
            .get(header)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .trim();
        if !value.is_empty() {
            return value
                .split(',')
                .next()
                .map(str::trim)
                .filter(|candidate| !candidate.is_empty())
                .unwrap_or("unknown")
                .to_string();
        }
    }

    "unknown".to_string()
}

#[derive(Debug)]
enum ApiError {
    BadRequest(String),
    NotFound(String),
    Conflict(String),
    Forbidden(String),
    PaymentRequired(String),
    TooManyRequests(String),
    Internal(String),
}

impl From<ResolverError> for ApiError {
    fn from(value: ResolverError) -> Self {
        match value {
            ResolverError::Store(StoreError::AlreadyExists(message)) => ApiError::Conflict(message),
            ResolverError::Store(StoreError::NotFound(message)) => ApiError::NotFound(message),
            ResolverError::Store(StoreError::Operation(message)) => ApiError::Internal(message),
            ResolverError::Domain(error) => ApiError::BadRequest(error.to_string()),
            ResolverError::Runtime(error) => match error.code {
                RuntimeErrorCode::DidAlreadyExists => ApiError::Conflict(error.message),
                RuntimeErrorCode::DidNotFound => ApiError::NotFound(error.message),
                RuntimeErrorCode::Unauthorized => ApiError::Forbidden(error.message),
                RuntimeErrorCode::InsufficientBalance => ApiError::PaymentRequired(error.message),
                RuntimeErrorCode::DidValidation => ApiError::BadRequest(error.message),
                RuntimeErrorCode::ConstraintsViolation => ApiError::BadRequest(error.message),
            },
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            ApiError::BadRequest(message) => (StatusCode::BAD_REQUEST, message),
            ApiError::NotFound(message) => (StatusCode::NOT_FOUND, message),
            ApiError::Conflict(message) => (StatusCode::CONFLICT, message),
            ApiError::Forbidden(message) => (StatusCode::FORBIDDEN, message),
            ApiError::PaymentRequired(message) => (StatusCode::PAYMENT_REQUIRED, message),
            ApiError::TooManyRequests(message) => (StatusCode::TOO_MANY_REQUESTS, message),
            ApiError::Internal(message) => (StatusCode::INTERNAL_SERVER_ERROR, message),
        };

        if status.is_server_error() {
            error!(%message, "resolver service internal error");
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
    use axum::http::StatusCode;
    use reqwest::Client;
    use serde_json::json;

    #[tokio::test]
    async fn security_rate_limit_blocks_repeated_mutation_requests() {
        let state = AppState {
            backend: ResolverBackend::InMemory(ResolverEngine::new(InMemoryDidStore::default())),
            runtime_min_balance: 1_000,
            rate_limiter: RateLimiter::new(60, 1),
        };
        let (base_url, handle) = spawn_test_server(build_app(state)).await;
        let client = Client::new();

        let first = client
            .post(format!("{base_url}/v1/dids"))
            .header("x-forwarded-for", "203.0.113.24")
            .json(&create_request_payload("did:dtg:dev:ratelimit-1"))
            .send()
            .await
            .expect("first create request");
        assert_eq!(first.status(), StatusCode::OK);

        let second = client
            .post(format!("{base_url}/v1/dids"))
            .header("x-forwarded-for", "203.0.113.24")
            .json(&create_request_payload("did:dtg:dev:ratelimit-2"))
            .send()
            .await
            .expect("second create request");
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        let body: ErrorResponse = second.json().await.expect("rate limit response");
        assert_eq!(body.code, "429");

        handle.abort();
    }

    fn create_request_payload(did: &str) -> serde_json::Value {
        json!({
            "did": did,
            "controller": did,
            "verificationMethod": [{
                "id": format!("{did}#key-1"),
                "controller": did,
                "keyType": "ed25519",
                "publicKeyMultibase": "z6MkoDummyPublicKeyMaterial"
            }],
            "authentication": [format!("{did}#key-1")],
            "assertionMethod": [format!("{did}#key-1")],
            "service": [],
            "recoveryCommitment": "recovery-proof",
            "actor": "did:dtg:actor:tester"
        })
    }

    async fn spawn_test_server(app: Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server listener");
        let addr = listener.local_addr().expect("test server local addr");
        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("test server should run");
        });

        (format!("http://{}", addr), handle)
    }
}
