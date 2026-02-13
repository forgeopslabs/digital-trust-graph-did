use std::{net::SocketAddr, sync::Arc};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderName, Request, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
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
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct BlockQuery {
    at_block: Option<u64>,
}

const REQUEST_ID_HEADER: &str = "x-request-id";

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

    let state = AppState {
        backend,
        runtime_min_balance,
    };

    let app = Router::new()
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
        .unwrap_or(8081);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    info!(
        %addr,
        backend = state.backend.as_str(),
        runtime_min_balance = state.runtime_min_balance,
        "starting resolver service"
    );

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind resolver service listener");

    axum::serve(listener, app)
        .await
        .expect("run resolver service");
}

async fn healthz(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({"status": "ok", "backend": state.backend.as_str()}))
}

async fn readyz(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    let payload = match &state.backend {
        ResolverBackend::InMemory(_) => json!({"status": "ready", "backend": "inmemory"}),
        ResolverBackend::Runtime(engine) => {
            let finalized_block = engine
                .finalized_block_number()
                .await
                .map_err(ApiError::from)?;
            json!({
                "status": "ready",
                "backend": "runtime",
                "finalizedBlock": finalized_block
            })
        }
    };

    Ok(Json(payload))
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

#[derive(Debug)]
enum ApiError {
    BadRequest(String),
    NotFound(String),
    Conflict(String),
    Forbidden(String),
    PaymentRequired(String),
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
