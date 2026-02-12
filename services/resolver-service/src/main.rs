use std::net::SocketAddr;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use did_api_types::{
    CreateDidRequest, DeactivateDidRequest, ErrorResponse, RecoverDidRequest, RotateKeyRequest,
    UpdateDidRequest,
};
use did_resolver::{InMemoryDidStore, ResolverEngine, ResolverError, StoreError};
use serde_json::json;
use tower_http::{cors::CorsLayer, trace::TraceLayer};
use tracing::{error, info};

#[derive(Clone)]
struct AppState {
    engine: ResolverEngine<InMemoryDidStore>,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "resolver_service=info,tower_http=info".to_string()),
        )
        .init();

    let state = AppState {
        engine: ResolverEngine::new(InMemoryDidStore::default()),
    };

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/dids", post(create_did))
        .route("/v1/dids/{did}", get(resolve_did).patch(update_did))
        .route("/v1/dids/{did}/history", get(get_history))
        .route("/v1/dids/{did}/rotate-key", post(rotate_key))
        .route("/v1/dids/{did}/deactivate", post(deactivate_did))
        .route("/v1/dids/{did}/recover", post(recover_did))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let port = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(8081);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    info!(%addr, "starting resolver service");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind resolver service listener");

    axum::serve(listener, app)
        .await
        .expect("run resolver service");
}

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({"status": "ok"}))
}

async fn create_did(
    State(state): State<AppState>,
    Json(request): Json<CreateDidRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let record = state
        .engine
        .create_did(request)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(
        json!({ "document": record.document, "history": record.history }),
    ))
}

async fn resolve_did(
    State(state): State<AppState>,
    Path(did): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let resolution = state.engine.resolve(&did).await.map_err(ApiError::from)?;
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
) -> Result<Json<serde_json::Value>, ApiError> {
    let history = state.engine.history(&did).await.map_err(ApiError::from)?;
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
    let record = state
        .engine
        .update_did(&did, request)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(
        json!({ "document": record.document, "history": record.history }),
    ))
}

async fn rotate_key(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Json(request): Json<RotateKeyRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let record = state
        .engine
        .rotate_key(&did, request)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(
        json!({ "document": record.document, "history": record.history }),
    ))
}

async fn deactivate_did(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Json(request): Json<DeactivateDidRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let record = state
        .engine
        .deactivate(&did, request)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(
        json!({ "document": record.document, "history": record.history }),
    ))
}

async fn recover_did(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Json(request): Json<RecoverDidRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let record = state
        .engine
        .recover(&did, request)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(
        json!({ "document": record.document, "history": record.history }),
    ))
}

#[derive(Debug)]
enum ApiError {
    BadRequest(String),
    NotFound(String),
    Conflict(String),
    Internal(String),
}

impl From<ResolverError> for ApiError {
    fn from(value: ResolverError) -> Self {
        match value {
            ResolverError::Store(StoreError::AlreadyExists(message)) => ApiError::Conflict(message),
            ResolverError::Store(StoreError::NotFound(message)) => ApiError::NotFound(message),
            ResolverError::Store(StoreError::Operation(message)) => ApiError::Internal(message),
            ResolverError::Domain(error) => ApiError::BadRequest(error.to_string()),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            ApiError::BadRequest(message) => (StatusCode::BAD_REQUEST, message),
            ApiError::NotFound(message) => (StatusCode::NOT_FOUND, message),
            ApiError::Conflict(message) => (StatusCode::CONFLICT, message),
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
