use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderName, Request, StatusCode, header::ACCEPT},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use did_api_types::{
    CreateDidRequest, DeactivateDidRequest, ErrorResponse, RecoverDidRequest, RotateKeyRequest,
    UpdateDidRequest,
};
use did_chain_client::{
    AnchorInput, AnchorRecord, ChainClientConfig, ChainClientError, DidChainClient,
    Sr25519PairSigner,
};
use did_core::validate_did;
use did_resolver::{
    ChainResolverEngine, InMemoryDidStore, ResolverEngine, ResolverError, RuntimeResolverEngine,
    StoreError,
};
use did_runtime::{DidRuntime, RuntimeErrorCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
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
    Chain(Box<ChainResolverEngine>),
}

impl ResolverBackend {
    fn as_str(&self) -> &'static str {
        match self {
            Self::InMemory(_) => "inmemory",
            Self::Runtime(_) => "runtime",
            Self::Chain(_) => "chain",
        }
    }
}

#[derive(Clone)]
struct AppState {
    backend: ResolverBackend,
    runtime_min_balance: u128,
    rate_limiter: RateLimiter,
    tx_intent_ttl_seconds: i64,
    tx_intent_signer_limiter: RateLimiter,
    anchors: Arc<RwLock<HashMap<String, AnchorRecord>>>,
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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AnchorUpsertRequest {
    anchor_id: String,
    owner: String,
    artifact_type: u8,
    encrypted_reference: String,
    content_hash_hex: String,
    status: u8,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AnchorListQuery {
    owner: String,
    at_block: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TxIntentRequest<T> {
    signer_account: String,
    #[serde(flatten)]
    request: T,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct TxStatusQuery {
    block_hash: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TxIntentSecurityMetadata {
    intent_id: String,
    intent_digest_sha256: String,
    signer_payload_digest_sha256: String,
    call_data_digest_sha256: String,
    issued_at: chrono::DateTime<Utc>,
    expires_at: chrono::DateTime<Utc>,
}

const REQUEST_ID_HEADER: &str = "x-request-id";
const DEFAULT_RATE_LIMIT_WINDOW_SECONDS: i64 = 60;
const DEFAULT_RATE_LIMIT_MAX_REQUESTS: u32 = 120;
const DEFAULT_TX_INTENT_TTL_SECONDS: i64 = 120;
const DEFAULT_TX_INTENT_SIGNER_WINDOW_SECONDS: i64 = 60;
const DEFAULT_TX_INTENT_SIGNER_MAX_REQUESTS: u32 = 30;
const DID_JSON_MEDIA_TYPE: &str = "application/did+json";
const DID_JSON_LD_MEDIA_TYPE: &str = "application/did+ld+json";
const DID_LD_PROFILE_MEDIA_TYPE: &str = "application/ld+json";
const DID_CORE_CONTEXT_V1: &str = "https://www.w3.org/ns/did/v1";
const DEFAULT_MIGRATION_STAGE: &str = "full_cutover";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DidRepresentation {
    Json,
    JsonLd,
}

impl DidRepresentation {
    fn media_type(self) -> &'static str {
        match self {
            Self::Json => DID_JSON_MEDIA_TYPE,
            Self::JsonLd => DID_JSON_LD_MEDIA_TYPE,
        }
    }
}

#[derive(Clone, Debug)]
struct MigrationRuntimeConfig {
    stage: String,
    legacy_write_compatibility_enabled: bool,
    compatibility_window_end_utc: Option<String>,
}

impl MigrationRuntimeConfig {
    fn from_env() -> Self {
        Self {
            stage: std::env::var("MIGRATION_STAGE")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| DEFAULT_MIGRATION_STAGE.to_string()),
            legacy_write_compatibility_enabled: parse_bool_env(
                "LEGACY_WRITE_COMPATIBILITY_ENABLED",
                false,
            ),
            compatibility_window_end_utc: std::env::var("MIGRATION_COMPAT_WINDOW_END_UTC")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
        }
    }
}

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
        "chain" => {
            let ws_url =
                std::env::var("CHAIN_WS_URL").unwrap_or_else(|_| "ws://127.0.0.1:9944".into());
            let chain_client = DidChainClient::connect(ChainClientConfig {
                ws_url,
                ..ChainClientConfig::default()
            })
            .await
            .expect("connect did chain client");
            let anchor_signer = std::env::var("CHAIN_ANCHOR_SIGNER_URI")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .map(|uri| {
                    Sr25519PairSigner::from_uri(uri.as_str())
                        .expect("valid CHAIN_ANCHOR_SIGNER_URI")
                });
            let engine = match anchor_signer {
                Some(signer) => ChainResolverEngine::with_signer(chain_client, signer),
                None => ChainResolverEngine::new(chain_client),
            };
            ResolverBackend::Chain(Box::new(engine))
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
    let tx_intent_ttl_seconds = std::env::var("TX_INTENT_TTL_SECONDS")
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(DEFAULT_TX_INTENT_TTL_SECONDS)
        .max(1);
    let tx_intent_signer_window_seconds =
        std::env::var("TX_INTENT_SIGNER_RATE_LIMIT_WINDOW_SECONDS")
            .ok()
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(DEFAULT_TX_INTENT_SIGNER_WINDOW_SECONDS)
            .max(1);
    let tx_intent_signer_max_requests = std::env::var("TX_INTENT_SIGNER_RATE_LIMIT_MAX_REQUESTS")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(DEFAULT_TX_INTENT_SIGNER_MAX_REQUESTS)
        .max(1);

    let state = AppState {
        backend,
        runtime_min_balance,
        rate_limiter: RateLimiter::new(rate_limit_window_seconds, rate_limit_max_requests),
        tx_intent_ttl_seconds,
        tx_intent_signer_limiter: RateLimiter::new(
            tx_intent_signer_window_seconds,
            tx_intent_signer_max_requests,
        ),
        anchors: Arc::new(RwLock::new(HashMap::new())),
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
        tx_intent_ttl_seconds = state.tx_intent_ttl_seconds,
        tx_intent_signer_window_seconds = state.tx_intent_signer_limiter.window_seconds,
        tx_intent_signer_max_requests = state.tx_intent_signer_limiter.max_requests,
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
        .route("/v1/capabilities", get(capabilities))
        .route("/v1/dids", post(create_did))
        .route("/v1/dids/{did}", get(resolve_did).patch(update_did))
        .route("/v1/identifiers/{did}", get(resolve_did_envelope))
        .route("/v1/dereference", get(dereference_did_url))
        .route("/v1/anchors", post(upsert_anchor).get(list_anchors))
        .route("/v1/anchors/{anchorId}", get(get_anchor))
        .route("/v1/dids/{did}/history", get(get_history))
        .route("/v1/dids/{did}/rotate-key", post(rotate_key))
        .route("/v1/dids/{did}/deactivate", post(deactivate_did))
        .route("/v1/dids/{did}/recover", post(recover_did))
        .route("/v1/tx-intents/dids", post(create_did_tx_intent))
        .route(
            "/v1/tx-intents/dids/{did}/update",
            post(update_did_tx_intent),
        )
        .route(
            "/v1/tx-intents/dids/{did}/rotate-key",
            post(rotate_key_tx_intent),
        )
        .route(
            "/v1/tx-intents/dids/{did}/deactivate",
            post(deactivate_did_tx_intent),
        )
        .route(
            "/v1/tx-intents/dids/{did}/recover",
            post(recover_did_tx_intent),
        )
        .route("/v1/tx-status/{extrinsicHash}", get(get_tx_status))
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
    let migration = MigrationRuntimeConfig::from_env();
    let write_flow_mode = write_flow_mode(&state.backend, &migration).to_string();

    let payload = match &state.backend {
        ResolverBackend::InMemory(_) => json!({
            "status": "ready",
            "backend": "inmemory",
            "rateLimitWindowSeconds": state.rate_limiter.window_seconds,
            "rateLimitMaxRequests": state.rate_limiter.max_requests,
            "txIntentTtlSeconds": state.tx_intent_ttl_seconds,
            "txIntentSignerRateLimitWindowSeconds": state.tx_intent_signer_limiter.window_seconds,
            "txIntentSignerRateLimitMaxRequests": state.tx_intent_signer_limiter.max_requests,
            "migrationStage": migration.stage,
            "legacyWriteCompatibilityEnabled": migration.legacy_write_compatibility_enabled,
            "compatibilityWindowEndUtc": migration.compatibility_window_end_utc,
            "writeFlowMode": write_flow_mode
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
                "rateLimitMaxRequests": state.rate_limiter.max_requests,
                "txIntentTtlSeconds": state.tx_intent_ttl_seconds,
                "txIntentSignerRateLimitWindowSeconds": state.tx_intent_signer_limiter.window_seconds,
                "txIntentSignerRateLimitMaxRequests": state.tx_intent_signer_limiter.max_requests,
                "migrationStage": migration.stage,
                "legacyWriteCompatibilityEnabled": migration.legacy_write_compatibility_enabled,
                "compatibilityWindowEndUtc": migration.compatibility_window_end_utc,
                "writeFlowMode": write_flow_mode
            })
        }
        ResolverBackend::Chain(engine) => {
            let finalized_block = engine
                .finalized_block_number()
                .await
                .map_err(ApiError::from)?;
            json!({
                "status": "ready",
                "backend": "chain",
                "finalizedBlock": finalized_block,
                "rateLimitWindowSeconds": state.rate_limiter.window_seconds,
                "rateLimitMaxRequests": state.rate_limiter.max_requests,
                "txIntentTtlSeconds": state.tx_intent_ttl_seconds,
                "txIntentSignerRateLimitWindowSeconds": state.tx_intent_signer_limiter.window_seconds,
                "txIntentSignerRateLimitMaxRequests": state.tx_intent_signer_limiter.max_requests,
                "migrationStage": migration.stage,
                "legacyWriteCompatibilityEnabled": migration.legacy_write_compatibility_enabled,
                "compatibilityWindowEndUtc": migration.compatibility_window_end_utc,
                "writeFlowMode": write_flow_mode
            })
        }
    };

    Ok(Json(payload))
}

async fn capabilities(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(resolver_capabilities_payload(
        state.backend.as_str(),
        backend_supports_direct_mutations(&state.backend),
        &MigrationRuntimeConfig::from_env(),
    ))
}

fn parse_bool_env(name: &str, default_value: bool) -> bool {
    match std::env::var(name) {
        Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "y" | "on" => true,
            "0" | "false" | "no" | "n" | "off" => false,
            _ => default_value,
        },
        Err(_) => default_value,
    }
}

fn backend_supports_direct_mutations(backend: &ResolverBackend) -> bool {
    !matches!(backend, ResolverBackend::Chain(_))
}

fn write_flow_mode(backend: &ResolverBackend, migration: &MigrationRuntimeConfig) -> &'static str {
    if matches!(backend, ResolverBackend::Chain(_)) {
        "wallet_tx_intent_only"
    } else if migration.legacy_write_compatibility_enabled {
        "legacy_and_wallet_tx_intent"
    } else {
        "wallet_tx_intent_preferred"
    }
}

fn resolver_capabilities_payload(
    backend: &str,
    direct_mutations_supported: bool,
    migration: &MigrationRuntimeConfig,
) -> serde_json::Value {
    let tx_intent_endpoints = json!([
        "/v1/tx-intents/dids",
        "/v1/tx-intents/dids/{did}/update",
        "/v1/tx-intents/dids/{did}/rotate-key",
        "/v1/tx-intents/dids/{did}/deactivate",
        "/v1/tx-intents/dids/{did}/recover"
    ]);

    let direct_mutation_endpoints = json!([
        "/v1/dids",
        "/v1/dids/{did}",
        "/v1/dids/{did}/rotate-key",
        "/v1/dids/{did}/deactivate",
        "/v1/dids/{did}/recover"
    ]);
    let anchor_endpoints = json!(["/v1/anchors", "/v1/anchors/{anchorId}"]);

    let direct_mutation_endpoints_enabled =
        direct_mutations_supported && migration.legacy_write_compatibility_enabled;

    json!({
        "backend": backend,
        "capabilityVersion": "2026-02-16",
        "writeFlow": {
            "mode": if matches!(backend, "chain") {
                "wallet_tx_intent_only"
            } else if migration.legacy_write_compatibility_enabled {
                "legacy_and_wallet_tx_intent"
            } else {
                "wallet_tx_intent_preferred"
            },
            "txIntentRequired": !direct_mutations_supported,
            "txIntentEndpoints": tx_intent_endpoints,
            "txStatusEndpoint": "/v1/tx-status/{extrinsicHash}",
            "directMutationEndpoints": direct_mutation_endpoints,
            "directMutationEndpointsEnabled": direct_mutation_endpoints_enabled
        },
        "anchorFlow": {
            "endpoints": anchor_endpoints,
            "onChainPersistence": matches!(backend, "chain")
        },
        "migration": {
            "stage": migration.stage,
            "legacyWriteCompatibilityEnabled": migration.legacy_write_compatibility_enabled,
            "compatibilityWindowEndUtc": migration.compatibility_window_end_utc
        }
    })
}

fn chain_mode_tx_intent_hint(endpoint: &str) -> String {
    format!(
        "chain mode requires wallet tx intents; use POST {endpoint} (discover via GET /v1/capabilities)"
    )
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
    let (record, tx_status) = match &state.backend {
        ResolverBackend::InMemory(engine) => (
            engine.create_did(request).await.map_err(ApiError::from)?,
            None,
        ),
        ResolverBackend::Runtime(engine) => {
            engine
                .ensure_min_balance(&request.actor, state.runtime_min_balance)
                .await;
            (
                engine.create_did(request).await.map_err(ApiError::from)?,
                None,
            )
        }
        ResolverBackend::Chain(engine) => {
            let _ = engine;
            return Err(ApiError::BadRequest(chain_mode_tx_intent_hint(
                "/v1/tx-intents/dids",
            )));
        }
    };

    Ok(Json(mutation_response(record, tx_status)))
}

fn normalize_anchor_hash_hex(value: &str) -> Result<String, ApiError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ApiError::BadRequest(
            "contentHashHex must not be empty".to_string(),
        ));
    }
    let normalized = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let decoded = hex::decode(normalized)
        .map_err(|error| ApiError::BadRequest(format!("contentHashHex is invalid: {error}")))?;
    if decoded.len() != 32 {
        return Err(ApiError::BadRequest(
            "contentHashHex must decode to 32 bytes".to_string(),
        ));
    }
    Ok(format!("0x{}", hex::encode(decoded)))
}

fn to_anchor_input(request: AnchorUpsertRequest) -> Result<AnchorInput, ApiError> {
    if request.anchor_id.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "anchorId must not be empty".to_string(),
        ));
    }
    if request.owner.trim().is_empty() {
        return Err(ApiError::BadRequest("owner must not be empty".to_string()));
    }
    if request.encrypted_reference.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "encryptedReference must not be empty".to_string(),
        ));
    }

    Ok(AnchorInput {
        anchor_id: request.anchor_id,
        owner: request.owner,
        artifact_type: request.artifact_type,
        encrypted_reference: request.encrypted_reference,
        content_hash_hex: normalize_anchor_hash_hex(&request.content_hash_hex)?,
        status: request.status,
    })
}

async fn upsert_anchor_in_memory(
    state: &AppState,
    input: AnchorInput,
) -> Result<AnchorRecord, ApiError> {
    let mut anchors = state.anchors.write().await;
    if let Some(existing) = anchors.get_mut(&input.anchor_id) {
        if existing.owner != input.owner {
            return Err(ApiError::Conflict(format!(
                "anchor owner mismatch for {}",
                input.anchor_id
            )));
        }
        existing.artifact_type = input.artifact_type;
        existing.encrypted_reference = input.encrypted_reference;
        existing.content_hash_hex = input.content_hash_hex;
        existing.status = input.status;
        existing.version = existing.version.saturating_add(1);
        existing.updated_block = existing.updated_block.saturating_add(1);
        return Ok(existing.clone());
    }

    let next_block = u32::try_from(anchors.len())
        .unwrap_or(u32::MAX)
        .saturating_add(1);
    let record = AnchorRecord {
        anchor_id: input.anchor_id.clone(),
        owner: input.owner,
        artifact_type: input.artifact_type,
        encrypted_reference: input.encrypted_reference,
        content_hash_hex: input.content_hash_hex,
        status: input.status,
        version: 1,
        created_block: next_block,
        updated_block: next_block,
    };
    anchors.insert(input.anchor_id, record.clone());
    Ok(record)
}

async fn upsert_anchor(
    State(state): State<AppState>,
    Json(request): Json<AnchorUpsertRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let input = to_anchor_input(request)?;
    let response = match &state.backend {
        ResolverBackend::Chain(engine) => {
            let (anchor, tx) = engine.upsert_anchor(input).await.map_err(ApiError::from)?;
            json!({ "anchor": anchor, "tx": tx })
        }
        ResolverBackend::InMemory(_) | ResolverBackend::Runtime(_) => {
            let anchor = upsert_anchor_in_memory(&state, input).await?;
            json!({
                "anchor": anchor,
                "tx": {
                    "state": "simulated",
                    "extrinsicHash": serde_json::Value::Null,
                    "blockHash": serde_json::Value::Null,
                    "blockNumber": serde_json::Value::Null,
                    "finalized": false,
                    "detail": "inmemory/runtime backend does not persist anchor mutations on-chain"
                }
            })
        }
    };

    Ok(Json(response))
}

async fn get_anchor(
    State(state): State<AppState>,
    Path(anchor_id): Path<String>,
    Query(query): Query<BlockQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if anchor_id.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "anchorId must not be empty".to_string(),
        ));
    }
    let anchor = match &state.backend {
        ResolverBackend::Chain(engine) => engine
            .anchor(anchor_id.as_str(), query.at_block)
            .await
            .map_err(ApiError::from)?,
        ResolverBackend::InMemory(_) | ResolverBackend::Runtime(_) => {
            state.anchors.read().await.get(&anchor_id).cloned()
        }
    }
    .ok_or_else(|| ApiError::NotFound(format!("anchor not found: {anchor_id}")))?;

    Ok(Json(json!({ "anchor": anchor })))
}

async fn list_anchors(
    State(state): State<AppState>,
    Query(query): Query<AnchorListQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let owner = query.owner.trim().to_string();
    if owner.is_empty() {
        return Err(ApiError::BadRequest("owner is required".to_string()));
    }

    let mut anchors = match &state.backend {
        ResolverBackend::Chain(engine) => engine
            .anchors_by_owner(owner.as_str(), query.at_block)
            .await
            .map_err(ApiError::from)?,
        ResolverBackend::InMemory(_) | ResolverBackend::Runtime(_) => state
            .anchors
            .read()
            .await
            .values()
            .filter(|record| record.owner == owner)
            .cloned()
            .collect(),
    };
    anchors.sort_by(|left, right| left.anchor_id.cmp(&right.anchor_id));
    Ok(Json(json!({
        "owner": owner,
        "anchors": anchors
    })))
}

async fn resolve_did(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Query(query): Query<BlockQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let resolution = resolve_with_backend(&state, &did, query.at_block).await?;

    let Some(resolution) = resolution else {
        return Err(ApiError::NotFound(format!("did not found: {did}")));
    };

    Ok(Json(
        json!({ "document": resolution.document, "metadata": resolution.metadata }),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DereferenceQuery {
    did_url: String,
    #[serde(default)]
    at_block: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DidResolutionEnvelope {
    did_document: Option<Value>,
    did_resolution_metadata: DidResolutionMetadataEnvelope,
    did_document_metadata: DidDocumentMetadataEnvelope,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DidResolutionMetadataEnvelope {
    content_type: Option<String>,
    error: Option<String>,
    message: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DidDocumentMetadataEnvelope {
    version_id: Option<String>,
    deactivated: Option<bool>,
    created: Option<chrono::DateTime<Utc>>,
    updated: Option<chrono::DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DidDereferencingEnvelope {
    dereferencing_metadata: DidResolutionMetadataEnvelope,
    content_stream: Option<Value>,
    content_metadata: Value,
}

async fn resolve_did_envelope(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Query(query): Query<BlockQuery>,
    headers: HeaderMap,
) -> Response {
    let representation = match negotiate_representation(&headers) {
        Ok(value) => value,
        Err(message) => {
            return (
                StatusCode::NOT_ACCEPTABLE,
                Json(resolution_error_envelope(
                    "representation-not-supported",
                    &message,
                )),
            )
                .into_response();
        }
    };

    if validate_did(&did).is_err() {
        return (
            StatusCode::BAD_REQUEST,
            Json(resolution_error_envelope("invalid-did", "invalid did")),
        )
            .into_response();
    }

    let resolution = match resolve_with_backend(&state, &did, query.at_block).await {
        Ok(result) => result,
        Err(ApiError::BadRequest(message)) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(resolution_error_envelope("invalid-did", &message)),
            )
                .into_response();
        }
        Err(error) => return error.into_response(),
    };

    let Some(resolution) = resolution else {
        return (
            StatusCode::NOT_FOUND,
            Json(resolution_error_envelope("not-found", "did not found")),
        )
            .into_response();
    };

    if resolution.metadata.deactivated {
        let payload = DidResolutionEnvelope {
            did_document: Some(did_document_representation(
                &resolution.document,
                representation,
            )),
            did_resolution_metadata: DidResolutionMetadataEnvelope {
                content_type: Some(representation.media_type().to_string()),
                error: Some("deactivated".to_string()),
                message: Some("did is deactivated".to_string()),
            },
            did_document_metadata: DidDocumentMetadataEnvelope {
                version_id: Some(resolution.metadata.version.to_string()),
                deactivated: Some(true),
                created: Some(resolution.document.created_at),
                updated: Some(resolution.document.updated_at),
            },
        };
        return (StatusCode::GONE, Json(payload)).into_response();
    }

    let payload = DidResolutionEnvelope {
        did_document: Some(did_document_representation(
            &resolution.document,
            representation,
        )),
        did_resolution_metadata: DidResolutionMetadataEnvelope {
            content_type: Some(representation.media_type().to_string()),
            error: None,
            message: None,
        },
        did_document_metadata: DidDocumentMetadataEnvelope {
            version_id: Some(resolution.metadata.version.to_string()),
            deactivated: Some(resolution.metadata.deactivated),
            created: Some(resolution.document.created_at),
            updated: Some(resolution.document.updated_at),
        },
    };

    (StatusCode::OK, Json(payload)).into_response()
}

async fn dereference_did_url(
    State(state): State<AppState>,
    Query(query): Query<DereferenceQuery>,
    headers: HeaderMap,
) -> Response {
    let representation = match negotiate_representation(&headers) {
        Ok(value) => value,
        Err(message) => {
            return (
                StatusCode::NOT_ACCEPTABLE,
                Json(DidDereferencingEnvelope {
                    dereferencing_metadata: DidResolutionMetadataEnvelope {
                        content_type: None,
                        error: Some("representation-not-supported".to_string()),
                        message: Some(message),
                    },
                    content_stream: None,
                    content_metadata: json!({}),
                }),
            )
                .into_response();
        }
    };

    let parsed = match parse_did_url(&query.did_url) {
        Ok(value) => value,
        Err(message) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(DidDereferencingEnvelope {
                    dereferencing_metadata: DidResolutionMetadataEnvelope {
                        content_type: None,
                        error: Some("invalid-did-url".to_string()),
                        message: Some(message),
                    },
                    content_stream: None,
                    content_metadata: json!({}),
                }),
            )
                .into_response();
        }
    };

    let resolution = match resolve_with_backend(&state, &parsed.did, query.at_block).await {
        Ok(result) => result,
        Err(error) => return error.into_response(),
    };
    let Some(resolution) = resolution else {
        return (
            StatusCode::NOT_FOUND,
            Json(DidDereferencingEnvelope {
                dereferencing_metadata: DidResolutionMetadataEnvelope {
                    content_type: None,
                    error: Some("not-found".to_string()),
                    message: Some("did not found".to_string()),
                },
                content_stream: None,
                content_metadata: json!({}),
            }),
        )
            .into_response();
    };

    if resolution.metadata.deactivated {
        return (
            StatusCode::GONE,
            Json(DidDereferencingEnvelope {
                dereferencing_metadata: DidResolutionMetadataEnvelope {
                    content_type: None,
                    error: Some("deactivated".to_string()),
                    message: Some("did is deactivated".to_string()),
                },
                content_stream: None,
                content_metadata: json!({}),
            }),
        )
            .into_response();
    }

    let content = if let Some(fragment) = parsed.fragment {
        let absolute_id = format!("{}#{fragment}", parsed.did);
        if let Some(method) = resolution
            .document
            .verification_method
            .iter()
            .find(|item| item.id == absolute_id)
        {
            Some(representation_value(json!(method), representation))
        } else {
            resolution
                .document
                .service
                .iter()
                .find(|item| item.id == absolute_id)
                .map(|service| representation_value(json!(service), representation))
        }
    } else {
        Some(did_document_representation(
            &resolution.document,
            representation,
        ))
    };

    let Some(content_stream) = content else {
        return (
            StatusCode::NOT_FOUND,
            Json(DidDereferencingEnvelope {
                dereferencing_metadata: DidResolutionMetadataEnvelope {
                    content_type: None,
                    error: Some("not-found".to_string()),
                    message: Some("dereference target not found".to_string()),
                },
                content_stream: None,
                content_metadata: json!({}),
            }),
        )
            .into_response();
    };

    (
        StatusCode::OK,
        Json(DidDereferencingEnvelope {
            dereferencing_metadata: DidResolutionMetadataEnvelope {
                content_type: Some(representation.media_type().to_string()),
                error: None,
                message: None,
            },
            content_stream: Some(content_stream),
            content_metadata: json!({}),
        }),
    )
        .into_response()
}

#[derive(Debug)]
struct ParsedDidUrl {
    did: String,
    fragment: Option<String>,
}

fn parse_did_url(value: &str) -> Result<ParsedDidUrl, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("didUrl must not be empty".to_string());
    }
    let (did, fragment) = match trimmed.split_once('#') {
        Some((did, fragment)) => {
            if fragment.trim().is_empty() {
                return Err("didUrl fragment must not be empty".to_string());
            }
            (did, Some(fragment.to_string()))
        }
        None => (trimmed, None),
    };
    if validate_did(did).is_err() {
        return Err("didUrl must include a valid did:dtg identifier".to_string());
    }
    Ok(ParsedDidUrl {
        did: did.to_string(),
        fragment,
    })
}

fn negotiate_representation(headers: &HeaderMap) -> Result<DidRepresentation, String> {
    let Some(raw_accept) = headers.get(ACCEPT).and_then(|value| value.to_str().ok()) else {
        return Ok(DidRepresentation::Json);
    };
    let accept = raw_accept.trim();
    if accept.is_empty() {
        return Ok(DidRepresentation::Json);
    }

    let mut saw_wildcard = false;
    for raw_entry in accept.split(',') {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        let mut parts = entry.split(';');
        let media_type = parts.next().unwrap_or_default().trim().to_ascii_lowercase();
        let parameters: Vec<String> = parts.map(|part| part.trim().to_string()).collect();

        match media_type.as_str() {
            DID_JSON_MEDIA_TYPE => return Ok(DidRepresentation::Json),
            DID_JSON_LD_MEDIA_TYPE => return Ok(DidRepresentation::JsonLd),
            DID_LD_PROFILE_MEDIA_TYPE if has_did_ld_profile(&parameters) => {
                return Ok(DidRepresentation::JsonLd);
            }
            "*/*" | "application/*" => {
                saw_wildcard = true;
            }
            _ => {}
        }
    }

    if saw_wildcard {
        return Ok(DidRepresentation::Json);
    }

    Err(format!(
        "unsupported Accept representation; supported values: {DID_JSON_MEDIA_TYPE}, {DID_JSON_LD_MEDIA_TYPE}"
    ))
}

fn has_did_ld_profile(parameters: &[String]) -> bool {
    parameters.iter().any(|parameter| {
        let mut pair = parameter.splitn(2, '=');
        let key = pair.next().unwrap_or_default().trim().to_ascii_lowercase();
        let value = pair
            .next()
            .unwrap_or_default()
            .trim()
            .trim_matches('"')
            .trim_matches('\'');
        key == "profile" && value == DID_CORE_CONTEXT_V1
    })
}

fn did_document_representation(
    document: &did_core::DidDocument,
    representation: DidRepresentation,
) -> Value {
    representation_value(json!(document), representation)
}

fn representation_value(mut value: Value, representation: DidRepresentation) -> Value {
    if matches!(representation, DidRepresentation::JsonLd)
        && let Some(object) = value.as_object_mut()
    {
        object.insert("@context".to_string(), json!([DID_CORE_CONTEXT_V1]));
    }
    value
}

fn resolution_error_envelope(error: &str, message: &str) -> DidResolutionEnvelope {
    DidResolutionEnvelope {
        did_document: None,
        did_resolution_metadata: DidResolutionMetadataEnvelope {
            content_type: None,
            error: Some(error.to_string()),
            message: Some(message.to_string()),
        },
        did_document_metadata: DidDocumentMetadataEnvelope {
            version_id: None,
            deactivated: None,
            created: None,
            updated: None,
        },
    }
}

async fn resolve_with_backend(
    state: &AppState,
    did: &str,
    at_block: Option<u64>,
) -> Result<Option<did_resolver::ResolutionResult>, ApiError> {
    match &state.backend {
        ResolverBackend::InMemory(engine) => {
            if at_block.is_some() {
                return Err(ApiError::BadRequest(
                    "atBlock is supported only with runtime or chain backend".to_string(),
                ));
            }
            engine.resolve(did).await.map_err(ApiError::from)
        }
        ResolverBackend::Runtime(engine) => {
            engine.resolve(did, at_block).await.map_err(ApiError::from)
        }
        ResolverBackend::Chain(engine) => {
            engine.resolve(did, at_block).await.map_err(ApiError::from)
        }
    }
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
                    "atBlock is supported only with runtime or chain backend".to_string(),
                ));
            }
            engine.history(&did).await.map_err(ApiError::from)?
        }
        ResolverBackend::Runtime(engine) => engine
            .history(&did, query.at_block)
            .await
            .map_err(ApiError::from)?,
        ResolverBackend::Chain(engine) => engine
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
    let (record, tx_status) = match &state.backend {
        ResolverBackend::InMemory(engine) => (
            engine
                .update_did(&did, request)
                .await
                .map_err(ApiError::from)?,
            None,
        ),
        ResolverBackend::Runtime(engine) => {
            engine
                .ensure_min_balance(&request.actor, state.runtime_min_balance)
                .await;
            (
                engine
                    .update_did(&did, request)
                    .await
                    .map_err(ApiError::from)?,
                None,
            )
        }
        ResolverBackend::Chain(engine) => {
            let _ = engine;
            return Err(ApiError::BadRequest(chain_mode_tx_intent_hint(
                "/v1/tx-intents/dids/{did}/update",
            )));
        }
    };

    Ok(Json(mutation_response(record, tx_status)))
}

async fn rotate_key(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Json(request): Json<RotateKeyRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (record, tx_status) = match &state.backend {
        ResolverBackend::InMemory(engine) => (
            engine
                .rotate_key(&did, request)
                .await
                .map_err(ApiError::from)?,
            None,
        ),
        ResolverBackend::Runtime(engine) => {
            engine
                .ensure_min_balance(&request.actor, state.runtime_min_balance)
                .await;
            (
                engine
                    .rotate_key(&did, request)
                    .await
                    .map_err(ApiError::from)?,
                None,
            )
        }
        ResolverBackend::Chain(engine) => {
            let _ = engine;
            return Err(ApiError::BadRequest(chain_mode_tx_intent_hint(
                "/v1/tx-intents/dids/{did}/rotate-key",
            )));
        }
    };

    Ok(Json(mutation_response(record, tx_status)))
}

async fn deactivate_did(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Json(request): Json<DeactivateDidRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (record, tx_status) = match &state.backend {
        ResolverBackend::InMemory(engine) => (
            engine
                .deactivate(&did, request)
                .await
                .map_err(ApiError::from)?,
            None,
        ),
        ResolverBackend::Runtime(engine) => {
            engine
                .ensure_min_balance(&request.actor, state.runtime_min_balance)
                .await;
            (
                engine
                    .deactivate(&did, request)
                    .await
                    .map_err(ApiError::from)?,
                None,
            )
        }
        ResolverBackend::Chain(engine) => {
            let _ = engine;
            return Err(ApiError::BadRequest(chain_mode_tx_intent_hint(
                "/v1/tx-intents/dids/{did}/deactivate",
            )));
        }
    };

    Ok(Json(mutation_response(record, tx_status)))
}

async fn recover_did(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Json(request): Json<RecoverDidRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (record, tx_status) = match &state.backend {
        ResolverBackend::InMemory(engine) => (
            engine
                .recover(&did, request)
                .await
                .map_err(ApiError::from)?,
            None,
        ),
        ResolverBackend::Runtime(engine) => {
            engine
                .ensure_min_balance(&request.actor, state.runtime_min_balance)
                .await;
            (
                engine
                    .recover(&did, request)
                    .await
                    .map_err(ApiError::from)?,
                None,
            )
        }
        ResolverBackend::Chain(engine) => {
            let _ = engine;
            return Err(ApiError::BadRequest(chain_mode_tx_intent_hint(
                "/v1/tx-intents/dids/{did}/recover",
            )));
        }
    };

    Ok(Json(mutation_response(record, tx_status)))
}

async fn create_did_tx_intent(
    State(state): State<AppState>,
    Json(payload): Json<TxIntentRequest<CreateDidRequest>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    enforce_tx_intent_signer_limit(
        &state,
        "did.create",
        payload.request.did.as_str(),
        payload.signer_account.as_str(),
    )
    .await?;

    let chain = require_chain_backend(&state.backend)?;
    let intent = chain
        .create_did_tx_intent(payload.signer_account.as_str(), payload.request)
        .await
        .map_err(ApiError::from)?;
    let (response, security) = tx_intent_response(&intent, state.tx_intent_ttl_seconds);
    log_tx_intent_issued(
        "did.create",
        intent.did.as_str(),
        intent.signer_account.as_str(),
        intent.nonce,
        intent.spec_version,
        intent.transaction_version,
        &security,
    );
    Ok(Json(response))
}

async fn update_did_tx_intent(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Json(payload): Json<TxIntentRequest<UpdateDidRequest>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    enforce_tx_intent_signer_limit(
        &state,
        "did.update",
        did.as_str(),
        payload.signer_account.as_str(),
    )
    .await?;

    let chain = require_chain_backend(&state.backend)?;
    let intent = chain
        .update_did_tx_intent(payload.signer_account.as_str(), &did, payload.request)
        .await
        .map_err(ApiError::from)?;
    let (response, security) = tx_intent_response(&intent, state.tx_intent_ttl_seconds);
    log_tx_intent_issued(
        "did.update",
        intent.did.as_str(),
        intent.signer_account.as_str(),
        intent.nonce,
        intent.spec_version,
        intent.transaction_version,
        &security,
    );
    Ok(Json(response))
}

async fn rotate_key_tx_intent(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Json(payload): Json<TxIntentRequest<RotateKeyRequest>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    enforce_tx_intent_signer_limit(
        &state,
        "did.rotate_keys",
        did.as_str(),
        payload.signer_account.as_str(),
    )
    .await?;

    let chain = require_chain_backend(&state.backend)?;
    let intent = chain
        .rotate_key_tx_intent(payload.signer_account.as_str(), &did, payload.request)
        .await
        .map_err(ApiError::from)?;
    let (response, security) = tx_intent_response(&intent, state.tx_intent_ttl_seconds);
    log_tx_intent_issued(
        "did.rotate_keys",
        intent.did.as_str(),
        intent.signer_account.as_str(),
        intent.nonce,
        intent.spec_version,
        intent.transaction_version,
        &security,
    );
    Ok(Json(response))
}

async fn deactivate_did_tx_intent(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Json(payload): Json<TxIntentRequest<DeactivateDidRequest>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    enforce_tx_intent_signer_limit(
        &state,
        "did.deactivate",
        did.as_str(),
        payload.signer_account.as_str(),
    )
    .await?;

    let chain = require_chain_backend(&state.backend)?;
    let intent = chain
        .deactivate_did_tx_intent(payload.signer_account.as_str(), &did, payload.request)
        .await
        .map_err(ApiError::from)?;
    let (response, security) = tx_intent_response(&intent, state.tx_intent_ttl_seconds);
    log_tx_intent_issued(
        "did.deactivate",
        intent.did.as_str(),
        intent.signer_account.as_str(),
        intent.nonce,
        intent.spec_version,
        intent.transaction_version,
        &security,
    );
    Ok(Json(response))
}

async fn recover_did_tx_intent(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Json(payload): Json<TxIntentRequest<RecoverDidRequest>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    enforce_tx_intent_signer_limit(
        &state,
        "did.recover",
        did.as_str(),
        payload.signer_account.as_str(),
    )
    .await?;

    let chain = require_chain_backend(&state.backend)?;
    let intent = chain
        .recover_did_tx_intent(payload.signer_account.as_str(), &did, payload.request)
        .await
        .map_err(ApiError::from)?;
    let (response, security) = tx_intent_response(&intent, state.tx_intent_ttl_seconds);
    log_tx_intent_issued(
        "did.recover",
        intent.did.as_str(),
        intent.signer_account.as_str(),
        intent.nonce,
        intent.spec_version,
        intent.transaction_version,
        &security,
    );
    Ok(Json(response))
}

async fn get_tx_status(
    State(state): State<AppState>,
    Path(extrinsic_hash): Path<String>,
    Query(query): Query<TxStatusQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let chain = require_chain_backend(&state.backend)?;
    let status = chain
        .tx_status(&extrinsic_hash, query.block_hash.as_deref())
        .await
        .map_err(ApiError::from)?;
    Ok(Json(json!(status)))
}

fn require_chain_backend(backend: &ResolverBackend) -> Result<&ChainResolverEngine, ApiError> {
    match backend {
        ResolverBackend::Chain(engine) => Ok(engine),
        _ => Err(ApiError::BadRequest(
            "tx intents are supported only when RESOLVER_BACKEND=chain".to_string(),
        )),
    }
}

async fn enforce_tx_intent_signer_limit(
    state: &AppState,
    operation: &str,
    did: &str,
    signer_account: &str,
) -> Result<(), ApiError> {
    let signer_account = signer_account.trim();
    if signer_account.is_empty() {
        return Err(ApiError::BadRequest(
            "signerAccount is required for tx intent requests".to_string(),
        ));
    }

    let key = format!(
        "tx_intent_signer:{}:{}",
        operation,
        signer_account.to_ascii_lowercase()
    );
    if !state.tx_intent_signer_limiter.allow(&key).await {
        tracing::warn!(
            event = "abuse_control_decision",
            result = "rejected",
            reason = "tx_intent_signer_rate_limit_exceeded",
            scope = "tx_intent_signer",
            operation = operation,
            did = did,
            signer_account = signer_account,
            "request rejected by signer-specific tx intent limiter"
        );
        return Err(ApiError::TooManyRequests(format!(
            "rate limit exceeded for tx_intent_signer; retry in {} seconds",
            state.tx_intent_signer_limiter.window_seconds
        )));
    }
    Ok(())
}

fn tx_intent_response(
    intent: &did_chain_client::TxIntent,
    ttl_seconds: i64,
) -> (serde_json::Value, TxIntentSecurityMetadata) {
    let issued_at = Utc::now();
    let expires_at = issued_at + chrono::Duration::seconds(ttl_seconds.max(1));
    let intent_digest_sha256 = sha256_hex(&[
        intent.operation.as_bytes(),
        intent.did.as_bytes(),
        intent.signer_account.as_bytes(),
        intent.signer_payload_hex.as_bytes(),
        intent.call_data_hex.as_bytes(),
        &intent.nonce.to_le_bytes(),
        intent.genesis_hash.as_bytes(),
        &intent.spec_version.to_le_bytes(),
        &intent.transaction_version.to_le_bytes(),
    ]);
    let signer_payload_digest_sha256 = sha256_hex(&[intent.signer_payload_hex.as_bytes()]);
    let call_data_digest_sha256 = sha256_hex(&[intent.call_data_hex.as_bytes()]);
    let intent_id = format!(
        "txi-{}-{}",
        issued_at.timestamp_millis(),
        &intent_digest_sha256[2..10]
    );

    let security = TxIntentSecurityMetadata {
        intent_id,
        intent_digest_sha256,
        signer_payload_digest_sha256,
        call_data_digest_sha256,
        issued_at,
        expires_at,
    };

    let mut payload = json!(intent);
    payload["security"] = json!(security);
    (payload, security)
}

fn log_tx_intent_issued(
    operation: &str,
    did: &str,
    signer_account: &str,
    nonce: u64,
    spec_version: u32,
    transaction_version: u32,
    security: &TxIntentSecurityMetadata,
) {
    info!(
        event = "did_tx_intent_issued",
        operation = operation,
        did = did,
        signer_account = signer_account,
        nonce = nonce,
        spec_version = spec_version,
        transaction_version = transaction_version,
        intent_id = %security.intent_id,
        intent_digest_sha256 = %security.intent_digest_sha256,
        signer_payload_digest_sha256 = %security.signer_payload_digest_sha256,
        call_data_digest_sha256 = %security.call_data_digest_sha256,
        intent_issued_at = %security.issued_at.to_rfc3339(),
        intent_expires_at = %security.expires_at.to_rfc3339(),
        "wallet tx intent issued"
    );
}

fn sha256_hex(chunks: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for chunk in chunks {
        hasher.update(chunk);
    }
    format!("0x{}", hex::encode(hasher.finalize()))
}

fn mutation_response(
    record: did_core::DidRecord,
    tx_status: Option<did_resolver::MutationTxStatus>,
) -> serde_json::Value {
    let mut payload = json!({ "document": record.document, "history": record.history });
    if let Some(tx) = tx_status {
        payload["tx"] = json!(tx);
    }
    payload
}

fn rate_limit_scope(method: &axum::http::Method, path: &str) -> Option<&'static str> {
    match (method.as_str(), path) {
        (_, "/healthz") | (_, "/readyz") => None,
        ("POST", "/v1/dids") => Some("did_create"),
        ("POST", "/v1/anchors") => Some("anchor_upsert"),
        ("GET", "/v1/anchors") => Some("anchor_list"),
        ("GET", value) if value.starts_with("/v1/anchors/") => Some("anchor_get"),
        ("PATCH", value) if value.starts_with("/v1/dids/") && !value.ends_with("/history") => {
            Some("did_update")
        }
        ("POST", "/v1/tx-intents/dids") => Some("did_create_intent"),
        ("POST", value)
            if value.starts_with("/v1/tx-intents/dids/") && value.ends_with("/update") =>
        {
            Some("did_update_intent")
        }
        ("POST", value)
            if value.starts_with("/v1/tx-intents/dids/") && value.ends_with("/rotate-key") =>
        {
            Some("did_rotate_key_intent")
        }
        ("POST", value)
            if value.starts_with("/v1/tx-intents/dids/") && value.ends_with("/deactivate") =>
        {
            Some("did_deactivate_intent")
        }
        ("POST", value)
            if value.starts_with("/v1/tx-intents/dids/") && value.ends_with("/recover") =>
        {
            Some("did_recover_intent")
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
            ResolverError::Store(StoreError::InvalidQuery(message)) => {
                ApiError::BadRequest(message)
            }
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
            ResolverError::Chain(error) => map_chain_client_error(error),
        }
    }
}

fn map_chain_client_error(error: ChainClientError) -> ApiError {
    match error {
        ChainClientError::NotFound(message) => ApiError::NotFound(message),
        ChainClientError::InvalidData(message) => ApiError::BadRequest(message),
        ChainClientError::InvalidSignature(message) => ApiError::BadRequest(message),
        ChainClientError::NonceConflict(message) => ApiError::Conflict(message),
        ChainClientError::MortalityMismatch(message) => ApiError::BadRequest(message),
        ChainClientError::MetadataMismatch(message) => ApiError::BadRequest(message),
        ChainClientError::TxTimeout => {
            ApiError::Internal("transaction timed out while waiting for finalization".to_string())
        }
        ChainClientError::RequestTimeout => {
            ApiError::Internal("upstream chain request timed out".to_string())
        }
        ChainClientError::Connection(message) => {
            ApiError::Internal(format!("chain connection failed: {message}"))
        }
        ChainClientError::Rpc(message) => map_chain_rpc_error(message),
    }
}

fn map_chain_rpc_error(message: String) -> ApiError {
    let lower = message.to_ascii_lowercase();
    if lower.contains("didalreadyexists") {
        return ApiError::Conflict("did already exists".to_string());
    }
    if lower.contains("didnotfound") {
        return ApiError::NotFound("did not found".to_string());
    }
    if lower.contains("unauthorizedsigner") || lower.contains("missingcontrolleraccounts") {
        return ApiError::Forbidden(message);
    }
    if lower.contains("diddeactivated")
        || lower.contains("didnotdeactivated")
        || lower.contains("invalidauthenticationreference")
        || lower.contains("invalidassertionreference")
        || lower.contains("duplicateverificationmethod")
        || lower.contains("missingverificationmethods")
        || lower.contains("historycapacityexceeded")
    {
        return ApiError::BadRequest(message);
    }

    ApiError::Internal(message)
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
    use std::{collections::BTreeSet, fs, path::PathBuf};

    use super::*;
    use axum::http::StatusCode;
    use reqwest::Client;
    use serde_json::json;

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct DidMethodConformanceProfile {
        profile_version: String,
        did_method: String,
        did_core_baseline: String,
        lifecycle_operations: Vec<String>,
        resolver_contract: ResolverContractProfile,
        compatibility: CompatibilityProfile,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ResolverContractProfile {
        resolution_endpoint: String,
        dereference_endpoint: String,
        supported_representations: Vec<String>,
        default_representation: String,
        error_codes: Vec<String>,
        dereference_targets: Vec<String>,
        unsupported_representation: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct CompatibilityProfile {
        additive_v1_fields_default_empty: bool,
        legacy_payloads_supported: bool,
    }

    #[test]
    fn api_error_maps_invalid_query_to_bad_request() {
        let error =
            ResolverError::Store(StoreError::InvalidQuery("atBlock exceeds finalized".into()));
        let response = ApiError::from(error).into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn api_error_maps_chain_rpc_did_already_exists_to_conflict() {
        let error = ResolverError::Chain(ChainClientError::Rpc(
            "Module error: Some(\"DidAlreadyExists\")".to_string(),
        ));
        let response = ApiError::from(error).into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn api_error_maps_chain_rpc_unauthorized_signer_to_forbidden() {
        let error = ResolverError::Chain(ChainClientError::Rpc(
            "Module error: Some(\"UnauthorizedSigner\")".to_string(),
        ));
        let response = ApiError::from(error).into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn api_error_maps_chain_nonce_conflict_to_conflict() {
        let error = ResolverError::Chain(ChainClientError::NonceConflict(
            "Priority is too low: (2 vs 4)".to_string(),
        ));
        let response = ApiError::from(error).into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn tx_intent_requires_chain_backend() {
        let backend = ResolverBackend::InMemory(ResolverEngine::new(InMemoryDidStore::default()));
        let error = require_chain_backend(&backend).expect_err("non-chain backend should fail");
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn chain_mode_tx_intent_hint_includes_capabilities_endpoint() {
        let message = chain_mode_tx_intent_hint("/v1/tx-intents/dids");
        assert!(message.contains("/v1/tx-intents/dids"));
        assert!(message.contains("/v1/capabilities"));
    }

    #[test]
    fn capabilities_payload_reports_wallet_tx_intent_mode_for_chain_backend() {
        let migration = MigrationRuntimeConfig {
            stage: "full_cutover".to_string(),
            legacy_write_compatibility_enabled: false,
            compatibility_window_end_utc: None,
        };

        let payload = resolver_capabilities_payload("chain", false, &migration);
        assert_eq!(payload["writeFlow"]["mode"], json!("wallet_tx_intent_only"));
        assert_eq!(payload["writeFlow"]["txIntentRequired"], json!(true));
        assert_eq!(
            payload["writeFlow"]["directMutationEndpointsEnabled"],
            json!(false)
        );
    }

    #[tokio::test]
    async fn capabilities_endpoint_exposes_tx_intent_negotiation_contract() {
        let state = AppState {
            backend: ResolverBackend::InMemory(ResolverEngine::new(InMemoryDidStore::default())),
            runtime_min_balance: 1_000,
            rate_limiter: RateLimiter::new(60, 120),
            tx_intent_ttl_seconds: DEFAULT_TX_INTENT_TTL_SECONDS,
            tx_intent_signer_limiter: RateLimiter::new(
                DEFAULT_TX_INTENT_SIGNER_WINDOW_SECONDS,
                DEFAULT_TX_INTENT_SIGNER_MAX_REQUESTS,
            ),
            anchors: Arc::new(RwLock::new(HashMap::new())),
        };
        let (base_url, handle) = spawn_test_server(build_app(state)).await;
        let client = Client::new();

        let response = client
            .get(format!("{base_url}/v1/capabilities"))
            .send()
            .await
            .expect("capabilities request");
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = response.json().await.expect("capabilities body");
        assert_eq!(body["backend"], json!("inmemory"));
        assert_eq!(
            body["writeFlow"]["txStatusEndpoint"],
            json!("/v1/tx-status/{extrinsicHash}")
        );
        assert_eq!(
            body["writeFlow"]["txIntentEndpoints"][0],
            json!("/v1/tx-intents/dids")
        );
        assert_eq!(body["migration"]["stage"], json!(DEFAULT_MIGRATION_STAGE));

        handle.abort();
    }

    #[test]
    fn tx_intent_response_includes_security_metadata_with_digests() {
        let intent = did_chain_client::TxIntent {
            operation: "did.create".to_string(),
            did: "did:dtg:dev:alice".to_string(),
            signer_account: "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".to_string(),
            signer_payload_hex: format!("0x{}", "11".repeat(32)),
            call_data_hex: format!("0x{}", "22".repeat(16)),
            nonce: 7,
            genesis_hash: format!("0x{}", "33".repeat(32)),
            spec_version: 1,
            transaction_version: 1,
        };

        let (response, security) = tx_intent_response(&intent, 120);
        assert_eq!(response["operation"], json!("did.create"));
        assert_eq!(response["did"], json!("did:dtg:dev:alice"));
        assert_eq!(response["nonce"], json!(7));
        assert_eq!(
            response["security"]["intentDigestSha256"],
            json!(security.intent_digest_sha256)
        );
        assert_eq!(security.intent_digest_sha256.len(), 66);
        assert_eq!(security.signer_payload_digest_sha256.len(), 66);
        assert_eq!(security.call_data_digest_sha256.len(), 66);
        assert!(security.expires_at > security.issued_at);
    }

    #[tokio::test]
    async fn tx_intent_signer_limiter_rejects_repeated_requests() {
        let state = AppState {
            backend: ResolverBackend::InMemory(ResolverEngine::new(InMemoryDidStore::default())),
            runtime_min_balance: 1_000,
            rate_limiter: RateLimiter::new(60, 120),
            tx_intent_ttl_seconds: DEFAULT_TX_INTENT_TTL_SECONDS,
            tx_intent_signer_limiter: RateLimiter::new(60, 1),
            anchors: Arc::new(RwLock::new(HashMap::new())),
        };

        enforce_tx_intent_signer_limit(
            &state,
            "did.create",
            "did:dtg:dev:alice",
            "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
        )
        .await
        .expect("first request should pass");

        let error = enforce_tx_intent_signer_limit(
            &state,
            "did.create",
            "did:dtg:dev:alice",
            "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
        )
        .await
        .expect_err("second request should be rate limited");

        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn security_rate_limit_blocks_repeated_mutation_requests() {
        let state = AppState {
            backend: ResolverBackend::InMemory(ResolverEngine::new(InMemoryDidStore::default())),
            runtime_min_balance: 1_000,
            rate_limiter: RateLimiter::new(60, 1),
            tx_intent_ttl_seconds: DEFAULT_TX_INTENT_TTL_SECONDS,
            tx_intent_signer_limiter: RateLimiter::new(DEFAULT_TX_INTENT_SIGNER_WINDOW_SECONDS, 1),
            anchors: Arc::new(RwLock::new(HashMap::new())),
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

    #[tokio::test]
    async fn anchor_endpoints_upsert_and_query_records() {
        let state = AppState {
            backend: ResolverBackend::InMemory(ResolverEngine::new(InMemoryDidStore::default())),
            runtime_min_balance: 1_000,
            rate_limiter: RateLimiter::new(60, 120),
            tx_intent_ttl_seconds: DEFAULT_TX_INTENT_TTL_SECONDS,
            tx_intent_signer_limiter: RateLimiter::new(
                DEFAULT_TX_INTENT_SIGNER_WINDOW_SECONDS,
                DEFAULT_TX_INTENT_SIGNER_MAX_REQUESTS,
            ),
            anchors: Arc::new(RwLock::new(HashMap::new())),
        };
        let (base_url, handle) = spawn_test_server(build_app(state)).await;
        let client = Client::new();
        let owner = "did:dtg:dev:alice";
        let anchor_id = "anchor:did:dtg:dev:alice:vc:1";

        let upsert_response = client
            .post(format!("{base_url}/v1/anchors"))
            .json(&json!({
                "anchorId": anchor_id,
                "owner": owner,
                "artifactType": 0,
                "encryptedReference": "enc://wallet.local/credentials/alice/1",
                "contentHashHex": format!("0x{}", "11".repeat(32)),
                "status": 0
            }))
            .send()
            .await
            .expect("anchor upsert request");
        assert_eq!(upsert_response.status(), StatusCode::OK);
        let upsert_body: serde_json::Value = upsert_response.json().await.expect("upsert body");
        assert_eq!(upsert_body["anchor"]["anchorId"], json!(anchor_id));
        assert_eq!(upsert_body["anchor"]["version"], json!(1));

        let get_response = client
            .get(format!("{base_url}/v1/anchors/{anchor_id}"))
            .send()
            .await
            .expect("get anchor request");
        assert_eq!(get_response.status(), StatusCode::OK);
        let get_body: serde_json::Value = get_response.json().await.expect("get anchor body");
        assert_eq!(get_body["anchor"]["owner"], json!(owner));

        let list_response = client
            .get(format!("{base_url}/v1/anchors"))
            .query(&[("owner", owner)])
            .send()
            .await
            .expect("list anchor request");
        assert_eq!(list_response.status(), StatusCode::OK);
        let list_body: serde_json::Value = list_response.json().await.expect("list anchor body");
        assert_eq!(list_body["anchors"].as_array().map(Vec::len), Some(1));

        let update_response = client
            .post(format!("{base_url}/v1/anchors"))
            .json(&json!({
                "anchorId": anchor_id,
                "owner": owner,
                "artifactType": 0,
                "encryptedReference": "enc://wallet.local/credentials/alice/1?v=2",
                "contentHashHex": format!("0x{}", "22".repeat(32)),
                "status": 1
            }))
            .send()
            .await
            .expect("update anchor request");
        assert_eq!(update_response.status(), StatusCode::OK);
        let update_body: serde_json::Value = update_response.json().await.expect("update body");
        assert_eq!(update_body["anchor"]["version"], json!(2));
        assert_eq!(update_body["anchor"]["status"], json!(1));

        handle.abort();
    }

    #[tokio::test]
    async fn anchor_upsert_rejects_invalid_hash_length() {
        let state = AppState {
            backend: ResolverBackend::InMemory(ResolverEngine::new(InMemoryDidStore::default())),
            runtime_min_balance: 1_000,
            rate_limiter: RateLimiter::new(60, 120),
            tx_intent_ttl_seconds: DEFAULT_TX_INTENT_TTL_SECONDS,
            tx_intent_signer_limiter: RateLimiter::new(
                DEFAULT_TX_INTENT_SIGNER_WINDOW_SECONDS,
                DEFAULT_TX_INTENT_SIGNER_MAX_REQUESTS,
            ),
            anchors: Arc::new(RwLock::new(HashMap::new())),
        };
        let (base_url, handle) = spawn_test_server(build_app(state)).await;
        let client = Client::new();

        let response = client
            .post(format!("{base_url}/v1/anchors"))
            .json(&json!({
                "anchorId": "anchor:bad:1",
                "owner": "did:dtg:dev:alice",
                "artifactType": 0,
                "encryptedReference": "enc://wallet.local/credentials/alice/1",
                "contentHashHex": "0x1234",
                "status": 0
            }))
            .send()
            .await
            .expect("bad hash request");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        handle.abort();
    }

    #[test]
    fn contract_method_profile_is_well_formed_and_matches_required_baseline() {
        let profile = load_method_conformance_profile();

        assert_eq!(profile.profile_version, "1.0.0");
        assert_eq!(profile.did_method, "did:dtg");
        assert_eq!(profile.did_core_baseline, "1.0");
        assert!(profile.compatibility.additive_v1_fields_default_empty);
        assert!(profile.compatibility.legacy_payloads_supported);

        let operations: BTreeSet<_> = profile.lifecycle_operations.iter().cloned().collect();
        let expected_operations: BTreeSet<_> =
            ["create", "update", "rotate-key", "deactivate", "recover"]
                .iter()
                .map(|item| item.to_string())
                .collect();
        assert_eq!(operations, expected_operations);

        let errors: BTreeSet<_> = profile
            .resolver_contract
            .error_codes
            .iter()
            .cloned()
            .collect();
        let expected_errors: BTreeSet<_> = [
            "invalid-did",
            "invalid-did-url",
            "not-found",
            "deactivated",
            "representation-not-supported",
        ]
        .iter()
        .map(|item| item.to_string())
        .collect();
        assert_eq!(errors, expected_errors);
    }

    #[tokio::test]
    async fn contract_resolver_behavior_matches_method_profile() {
        let profile = load_method_conformance_profile();
        let state = AppState {
            backend: ResolverBackend::InMemory(ResolverEngine::new(InMemoryDidStore::default())),
            runtime_min_balance: 1_000,
            rate_limiter: RateLimiter::new(60, 120),
            tx_intent_ttl_seconds: DEFAULT_TX_INTENT_TTL_SECONDS,
            tx_intent_signer_limiter: RateLimiter::new(
                DEFAULT_TX_INTENT_SIGNER_WINDOW_SECONDS,
                DEFAULT_TX_INTENT_SIGNER_MAX_REQUESTS,
            ),
            anchors: Arc::new(RwLock::new(HashMap::new())),
        };
        let (base_url, handle) = spawn_test_server(build_app(state)).await;
        let client = Client::new();
        let did = "did:dtg:dev:contract-profile";

        assert_eq!(
            profile.resolver_contract.resolution_endpoint,
            "/v1/identifiers/{did}"
        );
        assert_eq!(
            profile.resolver_contract.dereference_endpoint,
            "/v1/dereference"
        );

        let create = client
            .post(format!("{base_url}/v1/dids"))
            .json(&create_request_payload_with_service(did))
            .send()
            .await
            .expect("create did request");
        assert_eq!(create.status(), StatusCode::OK);

        for accept in &profile.resolver_contract.supported_representations {
            let response = client
                .get(format!("{base_url}/v1/identifiers/{did}"))
                .header("accept", accept)
                .send()
                .await
                .expect("resolution request");
            assert_eq!(response.status(), StatusCode::OK);
            let body: serde_json::Value = response.json().await.expect("resolution body");
            let expected_content_type = if accept.starts_with("application/did+ld+json")
                || accept.starts_with("application/ld+json")
            {
                "application/did+ld+json"
            } else {
                profile.resolver_contract.default_representation.as_str()
            };
            assert_eq!(
                body["didResolutionMetadata"]["contentType"],
                json!(expected_content_type)
            );
        }

        let vm_dereference = client
            .get(format!("{base_url}/v1/dereference"))
            .query(&[("didUrl", format!("{did}#key-1"))])
            .send()
            .await
            .expect("verification method dereference");
        assert_eq!(vm_dereference.status(), StatusCode::OK);
        let vm_body: serde_json::Value = vm_dereference.json().await.expect("vm body");
        assert_eq!(
            vm_body["contentStream"]["id"],
            json!(format!("{did}#key-1"))
        );

        let service_dereference = client
            .get(format!("{base_url}/v1/dereference"))
            .query(&[("didUrl", format!("{did}#svc-1"))])
            .send()
            .await
            .expect("service dereference");
        assert_eq!(service_dereference.status(), StatusCode::OK);
        let service_body: serde_json::Value = service_dereference.json().await.expect("svc body");
        assert_eq!(
            service_body["contentStream"]["id"],
            json!(format!("{did}#svc-1"))
        );

        let unsupported = client
            .get(format!("{base_url}/v1/identifiers/{did}"))
            .header(
                "accept",
                profile.resolver_contract.unsupported_representation.clone(),
            )
            .send()
            .await
            .expect("unsupported representation request");
        assert_eq!(unsupported.status(), StatusCode::NOT_ACCEPTABLE);
        let unsupported_body: serde_json::Value =
            unsupported.json().await.expect("unsupported body");
        assert_eq!(
            unsupported_body["didResolutionMetadata"]["error"],
            json!("representation-not-supported")
        );

        let invalid_did = client
            .get(format!("{base_url}/v1/identifiers/not-a-did"))
            .send()
            .await
            .expect("invalid did request");
        assert_eq!(invalid_did.status(), StatusCode::BAD_REQUEST);
        let invalid_did_body: serde_json::Value = invalid_did.json().await.expect("invalid body");
        assert_eq!(
            invalid_did_body["didResolutionMetadata"]["error"],
            json!("invalid-did")
        );

        let invalid_did_url = client
            .get(format!("{base_url}/v1/dereference"))
            .query(&[("didUrl", "not-a-did#key-1")])
            .send()
            .await
            .expect("invalid didUrl request");
        assert_eq!(invalid_did_url.status(), StatusCode::BAD_REQUEST);
        let invalid_did_url_body: serde_json::Value =
            invalid_did_url.json().await.expect("invalid didUrl body");
        assert_eq!(
            invalid_did_url_body["dereferencingMetadata"]["error"],
            json!("invalid-did-url")
        );

        let not_found = client
            .get(format!(
                "{base_url}/v1/identifiers/did:dtg:dev:missing-contract"
            ))
            .send()
            .await
            .expect("not found request");
        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
        let not_found_body: serde_json::Value = not_found.json().await.expect("not found body");
        assert_eq!(
            not_found_body["didResolutionMetadata"]["error"],
            json!("not-found")
        );

        let deactivate = client
            .post(format!("{base_url}/v1/dids/{did}/deactivate"))
            .json(&json!({
                "prevVersion": 1,
                "actor": "did:dtg:actor:tester"
            }))
            .send()
            .await
            .expect("deactivate did");
        assert_eq!(deactivate.status(), StatusCode::OK);

        let deactivated = client
            .get(format!("{base_url}/v1/identifiers/{did}"))
            .send()
            .await
            .expect("deactivated request");
        assert_eq!(deactivated.status(), StatusCode::GONE);
        let deactivated_body: serde_json::Value = deactivated.json().await.expect("deactivated");
        assert_eq!(
            deactivated_body["didResolutionMetadata"]["error"],
            json!("deactivated")
        );

        for target in &profile.resolver_contract.dereference_targets {
            assert!(matches!(target.as_str(), "verificationMethod" | "service"));
        }

        handle.abort();
    }

    #[tokio::test]
    async fn legacy_clients_can_create_and_recover_without_new_relationship_fields() {
        let state = AppState {
            backend: ResolverBackend::InMemory(ResolverEngine::new(InMemoryDidStore::default())),
            runtime_min_balance: 1_000,
            rate_limiter: RateLimiter::new(60, 120),
            tx_intent_ttl_seconds: DEFAULT_TX_INTENT_TTL_SECONDS,
            tx_intent_signer_limiter: RateLimiter::new(
                DEFAULT_TX_INTENT_SIGNER_WINDOW_SECONDS,
                DEFAULT_TX_INTENT_SIGNER_MAX_REQUESTS,
            ),
            anchors: Arc::new(RwLock::new(HashMap::new())),
        };
        let (base_url, handle) = spawn_test_server(build_app(state)).await;
        let client = Client::new();
        let did = "did:dtg:dev:legacy-client";

        let create = client
            .post(format!("{base_url}/v1/dids"))
            .json(&create_request_payload(did))
            .send()
            .await
            .expect("legacy create request");
        assert_eq!(create.status(), StatusCode::OK);

        let recover = client
            .post(format!("{base_url}/v1/dids/{did}/recover"))
            .json(&recover_request_payload_legacy(did, 1))
            .send()
            .await
            .expect("legacy recover request");
        assert_eq!(recover.status(), StatusCode::OK);

        let resolve = client
            .get(format!("{base_url}/v1/dids/{did}"))
            .send()
            .await
            .expect("resolve did after legacy recover");
        assert_eq!(resolve.status(), StatusCode::OK);
        let resolve_body: serde_json::Value = resolve.json().await.expect("resolve body");
        assert_eq!(resolve_body["metadata"]["version"], json!(2));
        assert_eq!(resolve_body["document"]["keyAgreement"], json!([]));
        assert_eq!(resolve_body["document"]["capabilityInvocation"], json!([]));
        assert_eq!(resolve_body["document"]["capabilityDelegation"], json!([]));
        assert_eq!(resolve_body["document"]["alsoKnownAs"], json!([]));
        assert_eq!(resolve_body["document"]["controllers"], json!([did]));

        handle.abort();
    }

    #[tokio::test]
    async fn resolution_envelope_and_dereference_return_expected_shapes() {
        let state = AppState {
            backend: ResolverBackend::InMemory(ResolverEngine::new(InMemoryDidStore::default())),
            runtime_min_balance: 1_000,
            rate_limiter: RateLimiter::new(60, 120),
            tx_intent_ttl_seconds: DEFAULT_TX_INTENT_TTL_SECONDS,
            tx_intent_signer_limiter: RateLimiter::new(
                DEFAULT_TX_INTENT_SIGNER_WINDOW_SECONDS,
                DEFAULT_TX_INTENT_SIGNER_MAX_REQUESTS,
            ),
            anchors: Arc::new(RwLock::new(HashMap::new())),
        };
        let (base_url, handle) = spawn_test_server(build_app(state)).await;
        let client = Client::new();
        let did = "did:dtg:dev:resolver-e2e";

        let create = client
            .post(format!("{base_url}/v1/dids"))
            .json(&create_request_payload(did))
            .send()
            .await
            .expect("create did request");
        assert_eq!(create.status(), StatusCode::OK);

        let envelope = client
            .get(format!("{base_url}/v1/identifiers/{did}"))
            .send()
            .await
            .expect("resolve envelope request");
        assert_eq!(envelope.status(), StatusCode::OK);
        let envelope_body: serde_json::Value = envelope.json().await.expect("envelope body");
        assert_eq!(envelope_body["didDocument"]["id"], json!(did));
        assert_eq!(
            envelope_body["didResolutionMetadata"]["contentType"],
            json!("application/did+json")
        );
        assert_eq!(
            envelope_body["didResolutionMetadata"]["error"],
            serde_json::Value::Null
        );
        assert_eq!(
            envelope_body["didDocumentMetadata"]["versionId"],
            json!("1")
        );

        let dereference = client
            .get(format!("{base_url}/v1/dereference"))
            .query(&[("didUrl", format!("{did}#key-1"))])
            .send()
            .await
            .expect("dereference request");
        assert_eq!(dereference.status(), StatusCode::OK);
        let dereference_body: serde_json::Value = dereference.json().await.expect("dereference");
        assert_eq!(
            dereference_body["contentStream"]["id"],
            json!(format!("{did}#key-1"))
        );

        let missing_fragment = client
            .get(format!("{base_url}/v1/dereference"))
            .query(&[("didUrl", format!("{did}#missing"))])
            .send()
            .await
            .expect("missing fragment request");
        assert_eq!(missing_fragment.status(), StatusCode::NOT_FOUND);
        let missing_body: serde_json::Value = missing_fragment
            .json()
            .await
            .expect("missing fragment body");
        assert_eq!(
            missing_body["dereferencingMetadata"]["error"],
            json!("not-found")
        );

        handle.abort();
    }

    #[tokio::test]
    async fn resolution_envelope_maps_invalid_not_found_and_deactivated_errors() {
        let state = AppState {
            backend: ResolverBackend::InMemory(ResolverEngine::new(InMemoryDidStore::default())),
            runtime_min_balance: 1_000,
            rate_limiter: RateLimiter::new(60, 120),
            tx_intent_ttl_seconds: DEFAULT_TX_INTENT_TTL_SECONDS,
            tx_intent_signer_limiter: RateLimiter::new(
                DEFAULT_TX_INTENT_SIGNER_WINDOW_SECONDS,
                DEFAULT_TX_INTENT_SIGNER_MAX_REQUESTS,
            ),
            anchors: Arc::new(RwLock::new(HashMap::new())),
        };
        let (base_url, handle) = spawn_test_server(build_app(state)).await;
        let client = Client::new();

        let invalid_did = client
            .get(format!("{base_url}/v1/identifiers/not-a-did"))
            .send()
            .await
            .expect("invalid did request");
        assert_eq!(invalid_did.status(), StatusCode::BAD_REQUEST);
        let invalid_did_body: serde_json::Value = invalid_did.json().await.expect("invalid body");
        assert_eq!(
            invalid_did_body["didResolutionMetadata"]["error"],
            json!("invalid-did")
        );

        let missing_did = client
            .get(format!("{base_url}/v1/identifiers/did:dtg:dev:missing"))
            .send()
            .await
            .expect("missing did request");
        assert_eq!(missing_did.status(), StatusCode::NOT_FOUND);
        let missing_did_body: serde_json::Value = missing_did.json().await.expect("missing body");
        assert_eq!(
            missing_did_body["didResolutionMetadata"]["error"],
            json!("not-found")
        );

        let invalid_did_url = client
            .get(format!("{base_url}/v1/dereference"))
            .query(&[("didUrl", "not-a-did#key-1")])
            .send()
            .await
            .expect("invalid didUrl request");
        assert_eq!(invalid_did_url.status(), StatusCode::BAD_REQUEST);
        let invalid_did_url_body: serde_json::Value =
            invalid_did_url.json().await.expect("invalid didUrl body");
        assert_eq!(
            invalid_did_url_body["dereferencingMetadata"]["error"],
            json!("invalid-did-url")
        );

        let did = "did:dtg:dev:deactivated";
        let create = client
            .post(format!("{base_url}/v1/dids"))
            .json(&create_request_payload(did))
            .send()
            .await
            .expect("create deactivated did");
        assert_eq!(create.status(), StatusCode::OK);

        let deactivate = client
            .post(format!("{base_url}/v1/dids/{did}/deactivate"))
            .json(&json!({
                "prevVersion": 1,
                "actor": "did:dtg:actor:tester"
            }))
            .send()
            .await
            .expect("deactivate did");
        assert_eq!(deactivate.status(), StatusCode::OK);

        let deactivated_envelope = client
            .get(format!("{base_url}/v1/identifiers/{did}"))
            .send()
            .await
            .expect("deactivated envelope");
        assert_eq!(deactivated_envelope.status(), StatusCode::GONE);
        let deactivated_envelope_body: serde_json::Value = deactivated_envelope
            .json()
            .await
            .expect("deactivated envelope body");
        assert_eq!(
            deactivated_envelope_body["didResolutionMetadata"]["error"],
            json!("deactivated")
        );

        let deactivated_dereference = client
            .get(format!("{base_url}/v1/dereference"))
            .query(&[("didUrl", format!("{did}#key-1"))])
            .send()
            .await
            .expect("deactivated dereference");
        assert_eq!(deactivated_dereference.status(), StatusCode::GONE);
        let deactivated_dereference_body: serde_json::Value = deactivated_dereference
            .json()
            .await
            .expect("deactivated dereference body");
        assert_eq!(
            deactivated_dereference_body["dereferencingMetadata"]["error"],
            json!("deactivated")
        );

        handle.abort();
    }

    #[tokio::test]
    async fn representation_negotiation_supports_json_and_json_ld_and_rejects_unsupported_accept() {
        let state = AppState {
            backend: ResolverBackend::InMemory(ResolverEngine::new(InMemoryDidStore::default())),
            runtime_min_balance: 1_000,
            rate_limiter: RateLimiter::new(60, 120),
            tx_intent_ttl_seconds: DEFAULT_TX_INTENT_TTL_SECONDS,
            tx_intent_signer_limiter: RateLimiter::new(
                DEFAULT_TX_INTENT_SIGNER_WINDOW_SECONDS,
                DEFAULT_TX_INTENT_SIGNER_MAX_REQUESTS,
            ),
            anchors: Arc::new(RwLock::new(HashMap::new())),
        };
        let (base_url, handle) = spawn_test_server(build_app(state)).await;
        let client = Client::new();
        let did = "did:dtg:dev:representation";

        let create = client
            .post(format!("{base_url}/v1/dids"))
            .json(&create_request_payload(did))
            .send()
            .await
            .expect("create did request");
        assert_eq!(create.status(), StatusCode::OK);

        let default_envelope = client
            .get(format!("{base_url}/v1/identifiers/{did}"))
            .send()
            .await
            .expect("default representation request");
        assert_eq!(default_envelope.status(), StatusCode::OK);
        let default_envelope_body: serde_json::Value = default_envelope
            .json()
            .await
            .expect("default envelope body");
        assert_eq!(
            default_envelope_body["didResolutionMetadata"]["contentType"],
            json!("application/did+json")
        );
        assert!(default_envelope_body["didDocument"]["@context"].is_null());

        let json_ld_envelope = client
            .get(format!("{base_url}/v1/identifiers/{did}"))
            .header("accept", "application/did+ld+json")
            .send()
            .await
            .expect("json ld request");
        assert_eq!(json_ld_envelope.status(), StatusCode::OK);
        let json_ld_envelope_body: serde_json::Value = json_ld_envelope
            .json()
            .await
            .expect("json ld envelope body");
        assert_eq!(
            json_ld_envelope_body["didResolutionMetadata"]["contentType"],
            json!("application/did+ld+json")
        );
        assert_eq!(
            json_ld_envelope_body["didDocument"]["@context"],
            json!(["https://www.w3.org/ns/did/v1"])
        );

        let profile_json_ld_envelope = client
            .get(format!("{base_url}/v1/identifiers/{did}"))
            .header(
                "accept",
                "application/ld+json;profile=\"https://www.w3.org/ns/did/v1\"",
            )
            .send()
            .await
            .expect("profile json ld request");
        assert_eq!(profile_json_ld_envelope.status(), StatusCode::OK);
        let profile_json_ld_body: serde_json::Value = profile_json_ld_envelope
            .json()
            .await
            .expect("profile json ld envelope body");
        assert_eq!(
            profile_json_ld_body["didResolutionMetadata"]["contentType"],
            json!("application/did+ld+json")
        );
        assert_eq!(
            profile_json_ld_body["didDocument"]["@context"],
            json!(["https://www.w3.org/ns/did/v1"])
        );

        let unsupported = client
            .get(format!("{base_url}/v1/identifiers/{did}"))
            .header("accept", "application/xml")
            .send()
            .await
            .expect("unsupported request");
        assert_eq!(unsupported.status(), StatusCode::NOT_ACCEPTABLE);
        let unsupported_body: serde_json::Value =
            unsupported.json().await.expect("unsupported response body");
        assert_eq!(
            unsupported_body["didResolutionMetadata"]["error"],
            json!("representation-not-supported")
        );

        let dereference_unsupported = client
            .get(format!("{base_url}/v1/dereference"))
            .query(&[("didUrl", format!("{did}#key-1"))])
            .header("accept", "application/xml")
            .send()
            .await
            .expect("unsupported dereference request");
        assert_eq!(dereference_unsupported.status(), StatusCode::NOT_ACCEPTABLE);
        let dereference_unsupported_body: serde_json::Value = dereference_unsupported
            .json()
            .await
            .expect("unsupported dereference body");
        assert_eq!(
            dereference_unsupported_body["dereferencingMetadata"]["error"],
            json!("representation-not-supported")
        );

        handle.abort();
    }

    #[test]
    fn representation_serialization_uses_canonical_field_names_and_stable_canonical_order() {
        let document = json!({
            "id": "did:dtg:dev:canonical",
            "controller": "did:dtg:dev:canonical",
            "controllers": ["did:dtg:dev:canonical"],
            "alsoKnownAs": ["https://wallet.example/canonical"],
            "verificationMethod": [{
                "id": "did:dtg:dev:canonical#key-1",
                "controller": "did:dtg:dev:canonical",
                "keyType": "ed25519",
                "publicKeyMultibase": "z6MkoDummyPublicKeyMaterial"
            }],
            "authentication": ["did:dtg:dev:canonical#key-1"],
            "assertionMethod": ["did:dtg:dev:canonical#key-1"],
            "keyAgreement": [],
            "capabilityInvocation": [],
            "capabilityDelegation": [],
            "service": [],
            "createdAt": "2026-02-14T00:00:00Z",
            "updatedAt": "2026-02-14T00:00:00Z",
            "version": 1,
            "deactivated": false,
            "recoveryCommitment": null
        });

        let represented = representation_value(document, DidRepresentation::JsonLd);
        assert!(represented["@context"].is_array());
        assert!(represented.get("verificationMethod").is_some());
        assert!(represented.get("alsoKnownAs").is_some());
        assert!(represented.get("capabilityDelegation").is_some());

        let canonical_first = canonical_json_string(&represented);
        let reparsed: serde_json::Value =
            serde_json::from_str(&canonical_first).expect("canonical parse");
        let canonical_second = canonical_json_string(&reparsed);
        assert_eq!(canonical_first, canonical_second);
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

    fn create_request_payload_with_service(did: &str) -> serde_json::Value {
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
            "service": [{
                "id": format!("{did}#svc-1"),
                "serviceType": "OIDC",
                "serviceEndpoint": "https://wallet.example/oidc"
            }],
            "recoveryCommitment": "recovery-proof",
            "actor": "did:dtg:actor:tester"
        })
    }

    fn recover_request_payload_legacy(did: &str, prev_version: u64) -> serde_json::Value {
        json!({
            "replacementMethods": [{
                "id": format!("{did}#key-2"),
                "controller": did,
                "keyType": "ed25519",
                "publicKeyMultibase": "z6MkoDummyPublicKeyMaterial"
            }],
            "authentication": [format!("{did}#key-2")],
            "assertionMethod": [format!("{did}#key-2")],
            "prevVersion": prev_version,
            "recoveryProof": "recovery-proof",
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

    fn canonical_json_string(value: &serde_json::Value) -> String {
        canonicalize_json(value).to_string()
    }

    fn canonicalize_json(value: &serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::Object(map) => {
                let mut entries: Vec<_> = map.iter().collect();
                entries.sort_by(|(left, _), (right, _)| left.cmp(right));
                let mut canonical = serde_json::Map::new();
                for (key, value) in entries {
                    canonical.insert(key.clone(), canonicalize_json(value));
                }
                serde_json::Value::Object(canonical)
            }
            serde_json::Value::Array(values) => {
                serde_json::Value::Array(values.iter().map(canonicalize_json).collect())
            }
            _ => value.clone(),
        }
    }

    fn load_method_conformance_profile() -> DidMethodConformanceProfile {
        let profile_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/methods/did-dtg-conformance-profile.v1.json");
        let profile_raw = fs::read_to_string(&profile_path).unwrap_or_else(|error| {
            panic!(
                "read did:dtg conformance profile at {} failed: {error}",
                profile_path.display()
            )
        });
        serde_json::from_str(&profile_raw).unwrap_or_else(|error| {
            panic!(
                "parse did:dtg conformance profile at {} failed: {error}",
                profile_path.display()
            )
        })
    }
}
