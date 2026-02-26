use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::Duration as StdDuration,
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderName, Request, StatusCode, header::CONTENT_TYPE},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::Engine;
use chrono::{Duration, Utc};
use did_api_types::{
    ChallengeRequest, ChallengeResponse, ErrorResponse, Oidc4VciCreateCredentialOfferRequest,
    Oidc4VciCredentialOfferResponse, Oidc4VciCredentialRequest, Oidc4VciCredentialResponse,
    Oidc4VciIssuedCredential, Oidc4VciTxCode, Oidc4VpDirectPostJwtResponseRequest,
    Oidc4VpDirectPostResponseRequest, Oidc4VpPolicyDecision, Oidc4VpPresentationResponse,
    Oidc4VpRequestObjectRequest, Oidc4VpRequestObjectResponse, Oidc4VpSessionLogoutRequest,
    Oidc4VpSessionLogoutResponse, Oidc4VpSessionRefreshRequest, Oidc4VpSessionTokenSet,
    Oidc4VpValidateRequestObjectRequest, Oidc4VpValidateRequestObjectResponse,
    OidcAuthorizationDetail, TokenRequest, TokenResponse, VerifyRequest, VerifyResponse,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use reqwest::Client;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tower_http::{
    cors::CorsLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};
use tracing::{error, info, warn};
use url::Url;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ChallengeRecord {
    did: String,
    client_id: String,
    domain: String,
    audience: String,
    redirect_uri: Option<String>,
    state: Option<String>,
    scope: Option<String>,
    nonce: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    #[serde(default)]
    authorization_details: Option<Vec<OidcAuthorizationDetail>>,
    message: String,
    expires_at: chrono::DateTime<Utc>,
    used: bool,
    #[serde(default)]
    did_snapshot: Option<DidStateSnapshot>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuthCodeRecord {
    did: String,
    client_id: String,
    redirect_uri: Option<String>,
    state: Option<String>,
    scope: Option<String>,
    nonce: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    #[serde(default)]
    authorization_details: Option<Vec<OidcAuthorizationDetail>>,
    expires_at: chrono::DateTime<Utc>,
    #[serde(default)]
    verification_method_id: Option<String>,
    #[serde(default)]
    did_snapshot: Option<DidStateSnapshot>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Oidc4VpRequestObjectRecord {
    request_object_id: String,
    transaction_id: String,
    client_id: String,
    response_uri: String,
    response_mode: String,
    nonce: String,
    state: String,
    session_id: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    presentation_definition: Option<serde_json::Value>,
    #[serde(default)]
    dcql: Option<serde_json::Value>,
    expires_at: chrono::DateTime<Utc>,
    used: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Oidc4VciCredentialOfferRecord {
    offer_id: String,
    credential_configuration_id: String,
    credential_subject_did: String,
    pre_authorized_code: String,
    issuer_state: String,
    tx_code: Option<Oidc4VciTxCode>,
    expires_at: chrono::DateTime<Utc>,
    pre_authorized_code_redeemed: bool,
    token_client_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Oidc4VciCredentialConfiguration {
    id: String,
    format: String,
    scope: String,
    cryptographic_binding_methods_supported: Vec<String>,
    credential_signing_alg_values_supported: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Oidc4VciNonceRecord {
    session_id: String,
    c_nonce: String,
    client_id: String,
    expires_at: chrono::DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct Oidc4VciCredentialBatchItem {
    credential_configuration_id: String,
    #[serde(default)]
    credential_identifier: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Oidc4VciDeferredIssuanceRecord {
    transaction_id: String,
    format: String,
    contract_mode: Oidc4VciContractMode,
    subject_did: String,
    client_id: String,
    issuance_session_id: String,
    credential_subject: serde_json::Value,
    request_items: Vec<Oidc4VciCredentialBatchItem>,
    proof_verification_method_ids: Vec<String>,
    expires_at: chrono::DateTime<Utc>,
}

#[derive(Clone, Debug)]
struct Oidc4VpRpSessionRecord {
    session_id: String,
    request_object_id: String,
    transaction_id: String,
    subject_did: String,
    client_id: String,
    policy_roles: Vec<String>,
    policy_scopes: Vec<String>,
    policy_claim_set_hash: String,
    session_token: String,
    refresh_token: String,
    issued_at: chrono::DateTime<Utc>,
    expires_at: chrono::DateTime<Utc>,
    refresh_expires_at: chrono::DateTime<Utc>,
}

#[derive(Clone, Debug)]
struct Oidc4VpPolicyEvaluation {
    decision: Oidc4VpPolicyDecision,
    allowed: bool,
}

#[derive(Debug, Clone)]
struct VerifiedOidc4VpContext {
    holder_did: String,
    verification_method_id: String,
    vp: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct DidStateSnapshot {
    did: String,
    version: u64,
    controller: Option<String>,
    #[serde(default)]
    controllers: Vec<String>,
    deactivated: bool,
    resolved_block: u64,
    finalized_block: u64,
}

#[derive(Clone, Debug)]
struct AppRuntimeConfig {
    access_token_ttl_seconds: i64,
    id_token_ttl_seconds: i64,
    challenge_ttl_seconds: i64,
    auth_code_ttl_seconds: i64,
    oidc4vp_request_object_ttl_seconds: i64,
    oidc4vp_legacy_redirect_uri_compat: bool,
    oidc4vp_legacy_transport_json_compat: bool,
    oidc4vp_rp_session_ttl_seconds: i64,
    oidc4vp_rp_refresh_ttl_seconds: i64,
    oidc4vci_offer_ttl_seconds: i64,
    oidc4vci_c_nonce_ttl_seconds: i64,
    oidc4vci_legacy_contract_compat: bool,
    oidc4vci_deferred_legacy_compat: bool,
    oidc4vci_pre_authorized_anonymous_access_supported: bool,
    rate_limit_window_seconds: i64,
    rate_limit_max_requests: u32,
    auth_state_cleanup_interval_seconds: i64,
}

impl AppRuntimeConfig {
    fn from_env() -> Self {
        Self {
            access_token_ttl_seconds: parse_env_i64_in_range(
                "ACCESS_TOKEN_TTL_SECONDS",
                DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
                1,
                MAX_ACCESS_TOKEN_TTL_SECONDS,
            ),
            id_token_ttl_seconds: parse_env_i64_in_range(
                "ID_TOKEN_TTL_SECONDS",
                DEFAULT_ID_TOKEN_TTL_SECONDS,
                1,
                MAX_ID_TOKEN_TTL_SECONDS,
            ),
            challenge_ttl_seconds: parse_env_i64_in_range(
                "CHALLENGE_TTL_SECONDS",
                DEFAULT_CHALLENGE_TTL_SECONDS,
                1,
                MAX_CHALLENGE_TTL_SECONDS,
            ),
            auth_code_ttl_seconds: parse_env_i64_in_range(
                "AUTH_CODE_TTL_SECONDS",
                DEFAULT_AUTH_CODE_TTL_SECONDS,
                1,
                MAX_AUTH_CODE_TTL_SECONDS,
            ),
            oidc4vp_request_object_ttl_seconds: parse_env_i64_in_range(
                "OIDC4VP_REQUEST_OBJECT_TTL_SECONDS",
                DEFAULT_OIDC4VP_REQUEST_OBJECT_TTL_SECONDS,
                30,
                MAX_OIDC4VP_REQUEST_OBJECT_TTL_SECONDS,
            ),
            oidc4vp_legacy_redirect_uri_compat: parse_env_bool(
                "OIDC4VP_LEGACY_REDIRECT_URI_COMPAT",
                true,
            ),
            oidc4vp_legacy_transport_json_compat: parse_env_bool(
                "OIDC4VP_LEGACY_TRANSPORT_JSON_COMPAT",
                true,
            ),
            oidc4vp_rp_session_ttl_seconds: parse_env_i64_in_range(
                "OIDC4VP_RP_SESSION_TTL_SECONDS",
                DEFAULT_OIDC4VP_RP_SESSION_TTL_SECONDS,
                60,
                MAX_OIDC4VP_RP_SESSION_TTL_SECONDS,
            ),
            oidc4vp_rp_refresh_ttl_seconds: parse_env_i64_in_range(
                "OIDC4VP_RP_REFRESH_TTL_SECONDS",
                DEFAULT_OIDC4VP_RP_REFRESH_TTL_SECONDS,
                60,
                MAX_OIDC4VP_RP_REFRESH_TTL_SECONDS,
            ),
            oidc4vci_offer_ttl_seconds: parse_env_i64_in_range(
                "OIDC4VCI_OFFER_TTL_SECONDS",
                DEFAULT_OIDC4VCI_OFFER_TTL_SECONDS,
                30,
                MAX_OIDC4VCI_OFFER_TTL_SECONDS,
            ),
            oidc4vci_c_nonce_ttl_seconds: parse_env_i64_in_range(
                "OIDC4VCI_C_NONCE_TTL_SECONDS",
                DEFAULT_OIDC4VCI_C_NONCE_TTL_SECONDS,
                1,
                MAX_OIDC4VCI_C_NONCE_TTL_SECONDS,
            ),
            oidc4vci_legacy_contract_compat: parse_env_bool(
                "OIDC4VCI_LEGACY_CONTRACT_COMPAT",
                true,
            ),
            oidc4vci_deferred_legacy_compat: parse_env_bool(
                "OIDC4VCI_DEFERRED_LEGACY_COMPAT",
                false,
            ),
            oidc4vci_pre_authorized_anonymous_access_supported: parse_env_bool(
                "OIDC4VCI_PRE_AUTHORIZED_ANONYMOUS_ACCESS_SUPPORTED",
                true,
            ),
            rate_limit_window_seconds: parse_env_i64_in_range(
                "RATE_LIMIT_WINDOW_SECONDS",
                DEFAULT_RATE_LIMIT_WINDOW_SECONDS,
                1,
                MAX_RATE_LIMIT_WINDOW_SECONDS,
            ),
            rate_limit_max_requests: parse_env_u32_in_range(
                "RATE_LIMIT_MAX_REQUESTS",
                DEFAULT_RATE_LIMIT_MAX_REQUESTS,
                1,
                MAX_RATE_LIMIT_MAX_REQUESTS,
            ),
            auth_state_cleanup_interval_seconds: parse_env_i64_in_range(
                "OIDC_AUTH_STATE_CLEANUP_INTERVAL_SECONDS",
                DEFAULT_AUTH_STATE_CLEANUP_INTERVAL_SECONDS,
                1,
                MAX_AUTH_STATE_CLEANUP_INTERVAL_SECONDS,
            ),
        }
    }
}

#[derive(Clone, Debug, Default)]
struct ExpiredCleanupSummary {
    removed_challenges: usize,
    removed_auth_codes: usize,
}

impl ExpiredCleanupSummary {
    fn total_removed(&self) -> usize {
        self.removed_challenges + self.removed_auth_codes
    }
}

#[derive(Clone, Debug)]
struct InMemoryAuthStateStore {
    challenges: Arc<RwLock<HashMap<Uuid, ChallengeRecord>>>,
    auth_codes: Arc<RwLock<HashMap<String, AuthCodeRecord>>>,
}

impl Default for InMemoryAuthStateStore {
    fn default() -> Self {
        Self {
            challenges: Arc::new(RwLock::new(HashMap::new())),
            auth_codes: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

#[derive(Clone, Debug)]
struct SqliteAuthStateStore {
    db_path: Arc<PathBuf>,
}

#[derive(Clone, Debug)]
struct RedisAuthStateStore {
    client: redis::Client,
    key_prefix: Arc<String>,
    op_timeout: StdDuration,
    max_retries: usize,
    challenge_marker_ttl_seconds: i64,
}

#[derive(Clone, Debug)]
enum AuthStateBackend {
    Memory(InMemoryAuthStateStore),
    Sqlite(SqliteAuthStateStore),
    Redis(RedisAuthStateStore),
}

#[derive(Clone)]
struct AppState {
    auth_state_backend: AuthStateBackend,
    rate_limiter: RateLimiter,
    http: Client,
    resolver_base_url: String,
    issuer: String,
    token_signing_keys: Arc<Vec<TokenSigningKey>>,
    access_token_ttl_seconds: i64,
    id_token_ttl_seconds: i64,
    challenge_ttl_seconds: i64,
    auth_code_ttl_seconds: i64,
    oidc4vp_request_object_ttl_seconds: i64,
    oidc4vp_legacy_redirect_uri_compat: bool,
    oidc4vp_legacy_transport_json_compat: bool,
    oidc4vp_rp_session_ttl_seconds: i64,
    oidc4vp_rp_refresh_ttl_seconds: i64,
    oidc4vci_offer_ttl_seconds: i64,
    oidc4vci_c_nonce_ttl_seconds: i64,
    oidc4vci_legacy_contract_compat: bool,
    oidc4vci_deferred_legacy_compat: bool,
    oidc4vci_pre_authorized_anonymous_access_supported: bool,
    auth_state_cleanup_interval_seconds: i64,
    last_auth_state_cleanup_at: Arc<RwLock<chrono::DateTime<Utc>>>,
    oidc4vp_request_objects: Arc<RwLock<HashMap<String, Oidc4VpRequestObjectRecord>>>,
    oidc4vp_seen_submissions: Arc<RwLock<HashSet<String>>>,
    oidc4vp_rp_sessions: Arc<RwLock<HashMap<String, Oidc4VpRpSessionRecord>>>,
    oidc4vci_offers: Arc<RwLock<HashMap<String, Oidc4VciCredentialOfferRecord>>>,
    oidc4vci_nonce_store: Arc<RwLock<HashMap<String, Oidc4VciNonceRecord>>>,
    oidc4vci_deferred_issuance_store: Arc<RwLock<HashMap<String, Oidc4VciDeferredIssuanceRecord>>>,
    oidc4vci_supported_credentials: Arc<HashMap<String, Oidc4VciCredentialConfiguration>>,
}

impl SqliteAuthStateStore {
    fn new(path: impl Into<PathBuf>) -> Result<Self, String> {
        let db_path = path.into();
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|error| {
                format!(
                    "create sqlite auth-state parent directory {} failed: {error}",
                    parent.display()
                )
            })?;
        }

        let connection = Connection::open(&db_path).map_err(|error| {
            format!(
                "open sqlite auth-state database {} failed: {error}",
                db_path.display()
            )
        })?;
        configure_sqlite_connection(&connection).map_err(|error| {
            format!(
                "configure sqlite auth-state database {} failed: {error}",
                db_path.display()
            )
        })?;
        initialize_sqlite_schema(&connection).map_err(|error| {
            format!(
                "initialize sqlite auth-state schema {} failed: {error}",
                db_path.display()
            )
        })?;

        Ok(Self {
            db_path: Arc::new(db_path),
        })
    }

    async fn with_connection<T, F>(&self, operation: &'static str, op: F) -> Result<T, ApiError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, ApiError> + Send + 'static,
    {
        let db_path = (*self.db_path).clone();
        tokio::task::spawn_blocking(move || {
            let mut connection = Connection::open(&db_path).map_err(|error| {
                ApiError::ServiceUnavailable(format!(
                    "auth state store ({operation}) open failed: {error}"
                ))
            })?;
            configure_sqlite_connection(&connection).map_err(|error| {
                ApiError::ServiceUnavailable(format!(
                    "auth state store ({operation}) configure failed: {error}"
                ))
            })?;
            op(&mut connection)
        })
        .await
        .map_err(|error| {
            ApiError::ServiceUnavailable(format!(
                "auth state store ({operation}) unavailable: {error}"
            ))
        })?
    }
}

fn configure_sqlite_connection(connection: &Connection) -> rusqlite::Result<()> {
    connection.pragma_update(None, "journal_mode", "WAL")?;
    connection.pragma_update(None, "synchronous", "NORMAL")?;
    connection.pragma_update(None, "busy_timeout", 5_000)?;
    Ok(())
}

fn initialize_sqlite_schema(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS oidc_auth_challenges (
            challenge_id TEXT PRIMARY KEY NOT NULL,
            record_json TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            used INTEGER NOT NULL CHECK (used IN (0, 1))
        );
        CREATE INDEX IF NOT EXISTS idx_oidc_auth_challenges_expires_at
            ON oidc_auth_challenges (expires_at);
        CREATE INDEX IF NOT EXISTS idx_oidc_auth_challenges_used
            ON oidc_auth_challenges (used);

        CREATE TABLE IF NOT EXISTS oidc_auth_codes (
            code TEXT PRIMARY KEY NOT NULL,
            record_json TEXT NOT NULL,
            expires_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_oidc_auth_codes_expires_at
            ON oidc_auth_codes (expires_at);
        ",
    )?;
    Ok(())
}

fn timestamp_to_datetime(
    timestamp: i64,
    field_name: &str,
) -> Result<chrono::DateTime<Utc>, ApiError> {
    chrono::DateTime::from_timestamp(timestamp, 0).ok_or_else(|| {
        ApiError::Internal(format!(
            "invalid {field_name} timestamp value in auth state store"
        ))
    })
}

impl RedisAuthStateStore {
    fn new(
        redis_url: &str,
        key_prefix: String,
        timeout_ms: u64,
        max_retries: usize,
        challenge_marker_ttl_seconds: i64,
    ) -> Result<Self, String> {
        let client = redis::Client::open(redis_url)
            .map_err(|error| format!("invalid OIDC_AUTH_STATE_REDIS_URL {redis_url}: {error}"))?;

        Ok(Self {
            client,
            key_prefix: Arc::new(key_prefix),
            op_timeout: StdDuration::from_millis(timeout_ms),
            max_retries,
            challenge_marker_ttl_seconds,
        })
    }

    fn from_env() -> Result<Self, String> {
        let redis_url = std::env::var("OIDC_AUTH_STATE_REDIS_URL")
            .unwrap_or_else(|_| "redis://127.0.0.1:6379/".to_string());
        let key_prefix = std::env::var("OIDC_AUTH_STATE_REDIS_KEY_PREFIX")
            .unwrap_or_else(|_| "oidc-auth-state".to_string())
            .trim()
            .to_string();
        let timeout_ms = parse_env_u64_in_range(
            "OIDC_AUTH_STATE_REDIS_TIMEOUT_MS",
            DEFAULT_REDIS_OPERATION_TIMEOUT_MS,
            100,
            MAX_REDIS_OPERATION_TIMEOUT_MS,
        );
        let max_retries = parse_env_usize_in_range(
            "OIDC_AUTH_STATE_REDIS_MAX_RETRIES",
            DEFAULT_REDIS_OPERATION_RETRIES,
            0,
            MAX_REDIS_OPERATION_RETRIES,
        );
        let challenge_marker_ttl_seconds = parse_env_i64_in_range(
            "OIDC_AUTH_STATE_REDIS_CHALLENGE_MARKER_TTL_SECONDS",
            DEFAULT_CHALLENGE_TTL_SECONDS,
            1,
            MAX_CHALLENGE_TTL_SECONDS,
        );

        Self::new(
            &redis_url,
            key_prefix,
            timeout_ms,
            max_retries,
            challenge_marker_ttl_seconds,
        )
    }

    fn challenge_key(&self, challenge_id: Uuid) -> String {
        format!("{}:challenge:{challenge_id}:record", self.key_prefix)
    }

    fn challenge_used_key(&self, challenge_id: Uuid) -> String {
        format!("{}:challenge:{challenge_id}:used", self.key_prefix)
    }

    fn auth_code_key(&self, code: &str) -> String {
        format!("{}:auth_code:{code}", self.key_prefix)
    }

    fn auth_code_lock_key(&self, code: &str) -> String {
        format!("{}:auth_code_lock:{code}", self.key_prefix)
    }

    async fn connection(
        &self,
        operation: &'static str,
    ) -> Result<redis::aio::MultiplexedConnection, ApiError> {
        for attempt in 0..=self.max_retries {
            let connection_attempt = tokio::time::timeout(
                self.op_timeout,
                self.client.get_multiplexed_async_connection(),
            )
            .await;
            match connection_attempt {
                Ok(Ok(connection)) => return Ok(connection),
                Ok(Err(error)) => {
                    if attempt < self.max_retries {
                        warn!(
                            event = "auth_state_store_retry",
                            backend = "redis",
                            operation,
                            attempt = attempt + 1,
                            error = %error,
                            "retrying redis auth-state operation after connection error"
                        );
                        continue;
                    }
                    return Err(ApiError::ServiceUnavailable(format!(
                        "auth state store ({operation}) redis connection failed: {error}"
                    )));
                }
                Err(_) => {
                    if attempt < self.max_retries {
                        warn!(
                            event = "auth_state_store_retry",
                            backend = "redis",
                            operation,
                            attempt = attempt + 1,
                            "retrying redis auth-state operation after timeout"
                        );
                        continue;
                    }
                    return Err(ApiError::ServiceUnavailable(format!(
                        "auth state store ({operation}) redis connection timed out after {:?}",
                        self.op_timeout
                    )));
                }
            }
        }
        Err(ApiError::ServiceUnavailable(format!(
            "auth state store ({operation}) redis connection exhausted retries"
        )))
    }

    async fn query<T, F>(&self, operation: &'static str, op: F) -> Result<T, ApiError>
    where
        F: for<'a> FnOnce(
            &'a mut redis::aio::MultiplexedConnection,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = redis::RedisResult<T>> + Send + 'a>,
        >,
    {
        let mut connection = self.connection(operation).await?;
        let result = tokio::time::timeout(self.op_timeout, op(&mut connection))
            .await
            .map_err(|_| {
                ApiError::ServiceUnavailable(format!(
                    "auth state store ({operation}) redis operation timed out after {:?}",
                    self.op_timeout
                ))
            })?;

        result.map_err(|error| {
            ApiError::ServiceUnavailable(format!(
                "auth state store ({operation}) redis operation failed: {error}"
            ))
        })
    }
}

fn ttl_seconds_until(expires_at: chrono::DateTime<Utc>) -> u64 {
    let ttl = (expires_at - Utc::now()).num_seconds().max(1);
    ttl as u64
}

impl AuthStateBackend {
    fn memory() -> Self {
        Self::Memory(InMemoryAuthStateStore::default())
    }

    fn sqlite(path: impl Into<PathBuf>) -> Result<Self, String> {
        Ok(Self::Sqlite(SqliteAuthStateStore::new(path)?))
    }

    fn redis_from_env() -> Result<Self, String> {
        Ok(Self::Redis(RedisAuthStateStore::from_env()?))
    }

    fn from_env() -> Result<Self, String> {
        let backend = std::env::var("OIDC_AUTH_STATE_BACKEND")
            .unwrap_or_else(|_| "memory".to_string())
            .trim()
            .to_ascii_lowercase();

        match backend.as_str() {
            "memory" => Ok(Self::memory()),
            "sqlite" => {
                let default_path = PathBuf::from("./data/oidc-auth-state.db");
                let path = std::env::var("OIDC_AUTH_STATE_SQLITE_PATH")
                    .map(PathBuf::from)
                    .unwrap_or(default_path);
                Self::sqlite(path)
            }
            "redis" => Self::redis_from_env(),
            unknown => Err(format!(
                "unsupported OIDC_AUTH_STATE_BACKEND value: {unknown} (expected memory, sqlite, or redis)"
            )),
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Memory(_) => "memory",
            Self::Sqlite(_) => "sqlite",
            Self::Redis(_) => "redis",
        }
    }

    async fn challenge_insert(
        &self,
        challenge_id: Uuid,
        record: ChallengeRecord,
    ) -> Result<(), ApiError> {
        match self {
            Self::Memory(store) => {
                store.challenges.write().await.insert(challenge_id, record);
                Ok(())
            }
            Self::Sqlite(store) => {
                let challenge_key = challenge_id.to_string();
                store
                    .with_connection("challenge_insert", move |connection| {
                        let record_json = serde_json::to_string(&record).map_err(|error| {
                            ApiError::Internal(format!(
                                "serialize challenge record for sqlite failed: {error}"
                            ))
                        })?;
                        connection
                            .execute(
                                "INSERT INTO oidc_auth_challenges (challenge_id, record_json, expires_at, used) VALUES (?1, ?2, ?3, ?4)",
                                params![
                                    challenge_key,
                                    record_json,
                                    record.expires_at.timestamp(),
                                    if record.used { 1_i64 } else { 0_i64 }
                                ],
                            )
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "auth state store (challenge_insert) failed: {error}"
                                ))
                            })?;
                        Ok(())
                    })
                    .await
            }
            Self::Redis(store) => {
                let challenge_key = store.challenge_key(challenge_id);
                let challenge_used_key = store.challenge_used_key(challenge_id);
                let ttl_seconds = ttl_seconds_until(record.expires_at);
                let record_json = serde_json::to_string(&record).map_err(|error| {
                    ApiError::Internal(format!(
                        "serialize challenge record for redis failed: {error}"
                    ))
                })?;
                store
                    .query("challenge_insert", move |connection| {
                        Box::pin(async move {
                            let _: () = redis::cmd("SET")
                                .arg(&challenge_key)
                                .arg(record_json)
                                .arg("EX")
                                .arg(ttl_seconds)
                                .query_async(connection)
                                .await?;
                            let _: usize = redis::cmd("DEL")
                                .arg(&challenge_used_key)
                                .query_async(connection)
                                .await?;
                            Ok(())
                        })
                    })
                    .await
            }
        }
    }

    async fn challenge_get(&self, challenge_id: Uuid) -> Result<Option<ChallengeRecord>, ApiError> {
        match self {
            Self::Memory(store) => Ok(store.challenges.read().await.get(&challenge_id).cloned()),
            Self::Sqlite(store) => {
                let challenge_key = challenge_id.to_string();
                store
                    .with_connection("challenge_get", move |connection| {
                        let row = connection
                            .query_row(
                                "SELECT record_json, used, expires_at FROM oidc_auth_challenges WHERE challenge_id = ?1",
                                params![challenge_key],
                                |row| {
                                    let record_json: String = row.get(0)?;
                                    let used: i64 = row.get(1)?;
                                    let expires_at: i64 = row.get(2)?;
                                    Ok((record_json, used, expires_at))
                                },
                            )
                            .optional()
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "auth state store (challenge_get) failed: {error}"
                                ))
                            })?;

                        let Some((record_json, used, expires_at)) = row else {
                            return Ok(None);
                        };

                        let mut record: ChallengeRecord = serde_json::from_str(&record_json)
                            .map_err(|error| {
                            ApiError::Internal(format!(
                                "parse sqlite challenge record failed: {error}"
                            ))
                        })?;
                        record.used = used != 0;
                        record.expires_at = timestamp_to_datetime(expires_at, "challenge_expires_at")?;
                        Ok(Some(record))
                    })
                    .await
            }
            Self::Redis(store) => {
                let challenge_key = store.challenge_key(challenge_id);
                let challenge_used_key = store.challenge_used_key(challenge_id);
                let record_json = store
                    .query("challenge_get_record", move |connection| {
                        Box::pin(async move {
                            redis::cmd("GET")
                                .arg(&challenge_key)
                                .query_async::<Option<String>>(connection)
                                .await
                        })
                    })
                    .await?;

                let Some(record_json) = record_json else {
                    return Ok(None);
                };

                let used = store
                    .query("challenge_get_used", move |connection| {
                        Box::pin(async move {
                            redis::cmd("EXISTS")
                                .arg(&challenge_used_key)
                                .query_async::<bool>(connection)
                                .await
                        })
                    })
                    .await?;

                let mut record: ChallengeRecord =
                    serde_json::from_str(&record_json).map_err(|error| {
                        ApiError::Internal(format!("parse redis challenge record failed: {error}"))
                    })?;
                record.used = used;
                Ok(Some(record))
            }
        }
    }

    async fn challenge_mark_used(&self, challenge_id: Uuid) -> Result<bool, ApiError> {
        match self {
            Self::Memory(store) => {
                let mut challenges = store.challenges.write().await;
                let Some(challenge) = challenges.get_mut(&challenge_id) else {
                    return Ok(false);
                };
                if challenge.used {
                    return Ok(false);
                }
                challenge.used = true;
                Ok(true)
            }
            Self::Sqlite(store) => {
                let challenge_key = challenge_id.to_string();
                store
                    .with_connection("challenge_mark_used", move |connection| {
                        let updated = connection
                            .execute(
                                "UPDATE oidc_auth_challenges SET used = 1 WHERE challenge_id = ?1 AND used = 0",
                                params![challenge_key],
                            )
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "auth state store (challenge_mark_used) failed: {error}"
                                ))
                            })?;
                        Ok(updated > 0)
                    })
                    .await
            }
            Self::Redis(store) => {
                let challenge_key = store.challenge_key(challenge_id);
                let challenge_used_key = store.challenge_used_key(challenge_id);
                let challenge_exists = store
                    .query("challenge_mark_used_exists", move |connection| {
                        Box::pin(async move {
                            redis::cmd("EXISTS")
                                .arg(&challenge_key)
                                .query_async::<bool>(connection)
                                .await
                        })
                    })
                    .await?;
                if !challenge_exists {
                    return Ok(false);
                }

                let inserted = store
                    .query("challenge_mark_used_setnx", {
                        let challenge_used_key = challenge_used_key.clone();
                        move |connection| {
                            Box::pin(async move {
                                redis::cmd("SETNX")
                                    .arg(&challenge_used_key)
                                    .arg("1")
                                    .query_async::<bool>(connection)
                                    .await
                            })
                        }
                    })
                    .await?;
                if !inserted {
                    return Ok(false);
                }

                let marker_ttl = store.challenge_marker_ttl_seconds as u64;
                store
                    .query("challenge_mark_used_expire", move |connection| {
                        Box::pin(async move {
                            redis::cmd("EXPIRE")
                                .arg(&challenge_used_key)
                                .arg(marker_ttl)
                                .query_async::<bool>(connection)
                                .await
                        })
                    })
                    .await?;

                Ok(true)
            }
        }
    }

    async fn auth_code_insert(&self, code: String, record: AuthCodeRecord) -> Result<(), ApiError> {
        match self {
            Self::Memory(store) => {
                store.auth_codes.write().await.insert(code, record);
                Ok(())
            }
            Self::Sqlite(store) => {
                store
                    .with_connection("auth_code_insert", move |connection| {
                        let record_json = serde_json::to_string(&record).map_err(|error| {
                            ApiError::Internal(format!(
                                "serialize auth-code record for sqlite failed: {error}"
                            ))
                        })?;
                        connection
                            .execute(
                                "INSERT INTO oidc_auth_codes (code, record_json, expires_at) VALUES (?1, ?2, ?3)",
                                params![code, record_json, record.expires_at.timestamp()],
                            )
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "auth state store (auth_code_insert) failed: {error}"
                                ))
                            })?;
                        Ok(())
                    })
                    .await
            }
            Self::Redis(store) => {
                let auth_code_key = store.auth_code_key(&code);
                let ttl_seconds = ttl_seconds_until(record.expires_at);
                let record_json = serde_json::to_string(&record).map_err(|error| {
                    ApiError::Internal(format!(
                        "serialize auth-code record for redis failed: {error}"
                    ))
                })?;
                store
                    .query("auth_code_insert", move |connection| {
                        Box::pin(async move {
                            redis::cmd("SET")
                                .arg(&auth_code_key)
                                .arg(record_json)
                                .arg("EX")
                                .arg(ttl_seconds)
                                .query_async::<()>(connection)
                                .await
                        })
                    })
                    .await
            }
        }
    }

    async fn auth_code_get(&self, code: &str) -> Result<Option<AuthCodeRecord>, ApiError> {
        match self {
            Self::Memory(store) => Ok(store.auth_codes.read().await.get(code).cloned()),
            Self::Sqlite(store) => {
                let code = code.to_string();
                store
                    .with_connection("auth_code_get", move |connection| {
                        let row = connection
                            .query_row(
                                "SELECT record_json, expires_at FROM oidc_auth_codes WHERE code = ?1",
                                params![code],
                                |row: &rusqlite::Row<'_>| {
                                    let record_json: String = row.get(0)?;
                                    let expires_at: i64 = row.get(1)?;
                                    Ok((record_json, expires_at))
                                },
                            )
                            .optional()
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "auth state store (auth_code_get) failed: {error}"
                                ))
                            })?;

                        let Some((record_json, expires_at)) = row else {
                            return Ok(None);
                        };

                        let mut record: AuthCodeRecord = serde_json::from_str(&record_json)
                            .map_err(|error| {
                                ApiError::Internal(format!(
                                    "parse sqlite auth-code record failed: {error}"
                                ))
                            })?;
                        record.expires_at = timestamp_to_datetime(expires_at, "auth_code_expires_at")?;
                        Ok(Some(record))
                    })
                    .await
            }
            Self::Redis(store) => {
                let auth_code_key = store.auth_code_key(code);
                let record_json = store
                    .query("auth_code_get", move |connection| {
                        Box::pin(async move {
                            redis::cmd("GET")
                                .arg(&auth_code_key)
                                .query_async::<Option<String>>(connection)
                                .await
                        })
                    })
                    .await?;
                let Some(record_json) = record_json else {
                    return Ok(None);
                };
                let record: AuthCodeRecord =
                    serde_json::from_str(&record_json).map_err(|error| {
                        ApiError::Internal(format!("parse redis auth-code record failed: {error}"))
                    })?;
                Ok(Some(record))
            }
        }
    }

    async fn auth_code_take(&self, code: &str) -> Result<Option<AuthCodeRecord>, ApiError> {
        match self {
            Self::Memory(store) => Ok(store.auth_codes.write().await.remove(code)),
            Self::Sqlite(store) => {
                let code = code.to_string();
                store
                    .with_connection("auth_code_take", move |connection| {
                        let tx = connection
                            .transaction_with_behavior(TransactionBehavior::Immediate)
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "auth state store (auth_code_take) transaction start failed: {error}"
                                ))
                            })?;

                        let row = tx
                            .query_row(
                                "SELECT record_json, expires_at FROM oidc_auth_codes WHERE code = ?1",
                                params![code],
                                |row| {
                                    let record_json: String = row.get(0)?;
                                    let expires_at: i64 = row.get(1)?;
                                    Ok((record_json, expires_at))
                                },
                            )
                            .optional()
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "auth state store (auth_code_take) read failed: {error}"
                                ))
                            })?;

                        let Some((record_json, expires_at)) = row else {
                            tx.commit().map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "auth state store (auth_code_take) transaction commit failed: {error}"
                                ))
                            })?;
                            return Ok(None);
                        };

                        tx.execute("DELETE FROM oidc_auth_codes WHERE code = ?1", params![code])
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "auth state store (auth_code_take) delete failed: {error}"
                                ))
                            })?;
                        tx.commit().map_err(|error| {
                            ApiError::ServiceUnavailable(format!(
                                "auth state store (auth_code_take) transaction commit failed: {error}"
                            ))
                        })?;

                        let mut record: AuthCodeRecord = serde_json::from_str(&record_json)
                            .map_err(|error| {
                                ApiError::Internal(format!(
                                    "parse sqlite auth-code record failed: {error}"
                                ))
                            })?;
                        record.expires_at = timestamp_to_datetime(expires_at, "auth_code_expires_at")?;
                        Ok(Some(record))
                    })
                    .await
            }
            Self::Redis(store) => {
                let auth_code_key = store.auth_code_key(code);
                let lock_key = store.auth_code_lock_key(code);
                let lock_token = Uuid::new_v4().to_string();
                let lock_ttl_seconds: u64 = 5;

                let mut acquired = false;
                for attempt in 0..=store.max_retries {
                    let lock_acquired = store
                        .query("auth_code_take_lock", {
                            let lock_key = lock_key.clone();
                            let lock_token = lock_token.clone();
                            move |connection| {
                                Box::pin(async move {
                                    redis::cmd("SETNX")
                                        .arg(&lock_key)
                                        .arg(&lock_token)
                                        .query_async::<bool>(connection)
                                        .await
                                })
                            }
                        })
                        .await?;
                    if lock_acquired {
                        store
                            .query("auth_code_take_lock_expire", {
                                let lock_key = lock_key.clone();
                                move |connection| {
                                    Box::pin(async move {
                                        redis::cmd("EXPIRE")
                                            .arg(&lock_key)
                                            .arg(lock_ttl_seconds)
                                            .query_async::<bool>(connection)
                                            .await
                                    })
                                }
                            })
                            .await?;
                        acquired = true;
                        break;
                    }

                    if attempt < store.max_retries {
                        tokio::time::sleep(StdDuration::from_millis(15)).await;
                    }
                }

                if !acquired {
                    return Ok(None);
                }

                let record_json = store
                    .query("auth_code_take_get", {
                        let auth_code_key = auth_code_key.clone();
                        move |connection| {
                            Box::pin(async move {
                                redis::cmd("GET")
                                    .arg(&auth_code_key)
                                    .query_async::<Option<String>>(connection)
                                    .await
                            })
                        }
                    })
                    .await?;

                let outcome = if let Some(record_json) = record_json {
                    store
                        .query("auth_code_take_delete", {
                            let auth_code_key = auth_code_key.clone();
                            move |connection| {
                                Box::pin(async move {
                                    redis::cmd("DEL")
                                        .arg(&auth_code_key)
                                        .query_async::<usize>(connection)
                                        .await
                                })
                            }
                        })
                        .await?;
                    let record: AuthCodeRecord =
                        serde_json::from_str(&record_json).map_err(|error| {
                            ApiError::Internal(format!(
                                "parse redis auth-code record failed: {error}"
                            ))
                        })?;
                    Some(record)
                } else {
                    None
                };

                store
                    .query("auth_code_take_unlock", move |connection| {
                        Box::pin(async move {
                            redis::cmd("DEL")
                                .arg(&lock_key)
                                .query_async::<usize>(connection)
                                .await
                        })
                    })
                    .await?;

                Ok(outcome)
            }
        }
    }

    async fn auth_code_delete(&self, code: &str) -> Result<(), ApiError> {
        match self {
            Self::Memory(store) => {
                store.auth_codes.write().await.remove(code);
                Ok(())
            }
            Self::Sqlite(store) => {
                let code = code.to_string();
                store
                    .with_connection("auth_code_delete", move |connection| {
                        connection
                            .execute("DELETE FROM oidc_auth_codes WHERE code = ?1", params![code])
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "auth state store (auth_code_delete) failed: {error}"
                                ))
                            })?;
                        Ok(())
                    })
                    .await
            }
            Self::Redis(store) => {
                let auth_code_key = store.auth_code_key(code);
                store
                    .query("auth_code_delete", move |connection| {
                        Box::pin(async move {
                            redis::cmd("DEL")
                                .arg(&auth_code_key)
                                .query_async::<usize>(connection)
                                .await
                        })
                    })
                    .await?;
                Ok(())
            }
        }
    }

    async fn counts(&self) -> Result<(usize, usize), ApiError> {
        match self {
            Self::Memory(store) => {
                let challenges = store.challenges.read().await.len();
                let auth_codes = store.auth_codes.read().await.len();
                Ok((challenges, auth_codes))
            }
            Self::Sqlite(store) => {
                store
                    .with_connection("counts", move |connection| {
                        let challenge_count: i64 = connection
                            .query_row("SELECT COUNT(*) FROM oidc_auth_challenges", [], |row| {
                                row.get(0)
                            })
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "auth state store (counts challenge) failed: {error}"
                                ))
                            })?;
                        let auth_code_count: i64 = connection
                            .query_row("SELECT COUNT(*) FROM oidc_auth_codes", [], |row| row.get(0))
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "auth state store (counts auth_code) failed: {error}"
                                ))
                            })?;
                        Ok((challenge_count as usize, auth_code_count as usize))
                    })
                    .await
            }
            Self::Redis(store) => {
                let challenge_pattern = format!("{}:challenge:*:record", store.key_prefix);
                let auth_code_pattern = format!("{}:auth_code:*", store.key_prefix);
                let challenge_count = store
                    .query("counts_challenges", move |connection| {
                        Box::pin(async move {
                            redis::cmd("KEYS")
                                .arg(&challenge_pattern)
                                .query_async::<Vec<String>>(connection)
                                .await
                        })
                    })
                    .await?
                    .len();
                let auth_code_count = store
                    .query("counts_auth_codes", move |connection| {
                        Box::pin(async move {
                            redis::cmd("KEYS")
                                .arg(&auth_code_pattern)
                                .query_async::<Vec<String>>(connection)
                                .await
                        })
                    })
                    .await?
                    .len();
                Ok((challenge_count, auth_code_count))
            }
        }
    }

    async fn cleanup_expired(
        &self,
        now: chrono::DateTime<Utc>,
    ) -> Result<ExpiredCleanupSummary, ApiError> {
        match self {
            Self::Memory(store) => {
                let mut summary = ExpiredCleanupSummary::default();
                {
                    let mut challenges = store.challenges.write().await;
                    let before = challenges.len();
                    challenges.retain(|_, item| item.expires_at > now);
                    summary.removed_challenges = before.saturating_sub(challenges.len());
                }
                {
                    let mut auth_codes = store.auth_codes.write().await;
                    let before = auth_codes.len();
                    auth_codes.retain(|_, item| item.expires_at > now);
                    summary.removed_auth_codes = before.saturating_sub(auth_codes.len());
                }
                Ok(summary)
            }
            Self::Sqlite(store) => {
                let now_ts = now.timestamp();
                store
                    .with_connection("cleanup_expired", move |connection| {
                        let removed_challenges = connection
                            .execute(
                                "DELETE FROM oidc_auth_challenges WHERE expires_at <= ?1",
                                params![now_ts],
                            )
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "auth state store (cleanup_expired challenge) failed: {error}"
                                ))
                            })?;
                        let removed_auth_codes = connection
                            .execute(
                                "DELETE FROM oidc_auth_codes WHERE expires_at <= ?1",
                                params![now_ts],
                            )
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "auth state store (cleanup_expired auth_code) failed: {error}"
                                ))
                            })?;
                        Ok(ExpiredCleanupSummary {
                            removed_challenges,
                            removed_auth_codes,
                        })
                    })
                    .await
            }
            Self::Redis(_) => {
                let _ = now;
                Ok(ExpiredCleanupSummary::default())
            }
        }
    }

    #[cfg(test)]
    async fn set_challenge_expiry_for_test(
        &self,
        challenge_id: Uuid,
        expires_at: chrono::DateTime<Utc>,
    ) -> Result<(), ApiError> {
        match self {
            Self::Memory(store) => {
                let mut challenges = store.challenges.write().await;
                let challenge = challenges
                    .get_mut(&challenge_id)
                    .ok_or_else(|| ApiError::NotFound("challenge not found".to_string()))?;
                challenge.expires_at = expires_at;
                Ok(())
            }
            Self::Sqlite(store) => {
                let challenge_key = challenge_id.to_string();
                let expires_at_ts = expires_at.timestamp();
                store
                    .with_connection("set_challenge_expiry_for_test", move |connection| {
                        connection
                            .execute(
                                "UPDATE oidc_auth_challenges SET expires_at = ?1 WHERE challenge_id = ?2",
                                params![expires_at_ts, challenge_key],
                            )
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "auth state store (set_challenge_expiry_for_test) failed: {error}"
                                ))
                            })?;
                        Ok(())
                    })
                    .await
            }
            Self::Redis(store) => {
                let challenge_key = store.challenge_key(challenge_id);
                let challenge_key_for_get = challenge_key.clone();
                let challenge_json = store
                    .query("set_challenge_expiry_for_test_get", move |connection| {
                        Box::pin(async move {
                            redis::cmd("GET")
                                .arg(&challenge_key_for_get)
                                .query_async::<Option<String>>(connection)
                                .await
                        })
                    })
                    .await?;
                let Some(challenge_json) = challenge_json else {
                    return Err(ApiError::NotFound("challenge not found".to_string()));
                };

                let mut challenge: ChallengeRecord = serde_json::from_str(&challenge_json)
                    .map_err(|error| {
                        ApiError::Internal(format!(
                            "parse redis challenge record for test update failed: {error}"
                        ))
                    })?;
                challenge.expires_at = expires_at;
                let ttl_seconds = ttl_seconds_until(expires_at);
                let challenge_json = serde_json::to_string(&challenge).map_err(|error| {
                    ApiError::Internal(format!(
                        "serialize redis challenge record for test update failed: {error}"
                    ))
                })?;

                store
                    .query("set_challenge_expiry_for_test_set", move |connection| {
                        Box::pin(async move {
                            redis::cmd("SET")
                                .arg(&challenge_key)
                                .arg(challenge_json)
                                .arg("EX")
                                .arg(ttl_seconds)
                                .query_async::<()>(connection)
                                .await
                        })
                    })
                    .await
            }
        }
    }
}

impl AppState {
    #[cfg(test)]
    fn new(
        resolver_base_url: String,
        challenge_ttl_seconds: i64,
        auth_code_ttl_seconds: i64,
        rate_limit_window_seconds: i64,
        rate_limit_max_requests: u32,
    ) -> Self {
        let issuer = std::env::var("OIDC_ISSUER")
            .unwrap_or_else(|_| "http://127.0.0.1:8082".to_string())
            .trim_end_matches('/')
            .to_string();
        Self::with_token_signing(
            resolver_base_url,
            issuer,
            load_token_signing_keys(),
            AppRuntimeConfig {
                access_token_ttl_seconds: DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
                id_token_ttl_seconds: DEFAULT_ID_TOKEN_TTL_SECONDS,
                challenge_ttl_seconds,
                auth_code_ttl_seconds,
                oidc4vp_request_object_ttl_seconds: DEFAULT_OIDC4VP_REQUEST_OBJECT_TTL_SECONDS,
                oidc4vp_legacy_redirect_uri_compat: true,
                oidc4vp_legacy_transport_json_compat: true,
                oidc4vp_rp_session_ttl_seconds: DEFAULT_OIDC4VP_RP_SESSION_TTL_SECONDS,
                oidc4vp_rp_refresh_ttl_seconds: DEFAULT_OIDC4VP_RP_REFRESH_TTL_SECONDS,
                oidc4vci_offer_ttl_seconds: DEFAULT_OIDC4VCI_OFFER_TTL_SECONDS,
                oidc4vci_c_nonce_ttl_seconds: DEFAULT_OIDC4VCI_C_NONCE_TTL_SECONDS,
                oidc4vci_legacy_contract_compat: true,
                oidc4vci_deferred_legacy_compat: false,
                oidc4vci_pre_authorized_anonymous_access_supported: true,
                rate_limit_window_seconds: rate_limit_window_seconds.max(1),
                rate_limit_max_requests: rate_limit_max_requests.max(1),
                auth_state_cleanup_interval_seconds: DEFAULT_AUTH_STATE_CLEANUP_INTERVAL_SECONDS,
            },
        )
    }

    #[cfg(test)]
    fn with_token_signing(
        resolver_base_url: String,
        issuer: String,
        token_signing_keys: Vec<TokenSigningKey>,
        config: AppRuntimeConfig,
    ) -> Self {
        Self::with_token_signing_and_auth_state(
            resolver_base_url,
            issuer,
            token_signing_keys,
            config,
            AuthStateBackend::memory(),
        )
    }

    fn with_token_signing_and_auth_state(
        resolver_base_url: String,
        issuer: String,
        token_signing_keys: Vec<TokenSigningKey>,
        config: AppRuntimeConfig,
        auth_state_backend: AuthStateBackend,
    ) -> Self {
        let supported_credentials = Arc::new(load_oidc4vci_supported_credentials());
        Self {
            auth_state_backend,
            rate_limiter: RateLimiter::new(
                config.rate_limit_window_seconds,
                config.rate_limit_max_requests,
            ),
            http: Client::new(),
            resolver_base_url,
            issuer,
            token_signing_keys: Arc::new(token_signing_keys),
            access_token_ttl_seconds: config.access_token_ttl_seconds,
            id_token_ttl_seconds: config.id_token_ttl_seconds,
            challenge_ttl_seconds: config.challenge_ttl_seconds,
            auth_code_ttl_seconds: config.auth_code_ttl_seconds,
            oidc4vp_request_object_ttl_seconds: config.oidc4vp_request_object_ttl_seconds,
            oidc4vp_legacy_redirect_uri_compat: config.oidc4vp_legacy_redirect_uri_compat,
            oidc4vp_legacy_transport_json_compat: config.oidc4vp_legacy_transport_json_compat,
            oidc4vp_rp_session_ttl_seconds: config.oidc4vp_rp_session_ttl_seconds,
            oidc4vp_rp_refresh_ttl_seconds: config.oidc4vp_rp_refresh_ttl_seconds,
            oidc4vci_offer_ttl_seconds: config.oidc4vci_offer_ttl_seconds,
            oidc4vci_c_nonce_ttl_seconds: config.oidc4vci_c_nonce_ttl_seconds,
            oidc4vci_legacy_contract_compat: config.oidc4vci_legacy_contract_compat,
            oidc4vci_deferred_legacy_compat: config.oidc4vci_deferred_legacy_compat,
            oidc4vci_pre_authorized_anonymous_access_supported: config
                .oidc4vci_pre_authorized_anonymous_access_supported,
            auth_state_cleanup_interval_seconds: config.auth_state_cleanup_interval_seconds,
            last_auth_state_cleanup_at: Arc::new(RwLock::new(Utc::now())),
            oidc4vp_request_objects: Arc::new(RwLock::new(HashMap::new())),
            oidc4vp_seen_submissions: Arc::new(RwLock::new(HashSet::new())),
            oidc4vp_rp_sessions: Arc::new(RwLock::new(HashMap::new())),
            oidc4vci_offers: Arc::new(RwLock::new(HashMap::new())),
            oidc4vci_nonce_store: Arc::new(RwLock::new(HashMap::new())),
            oidc4vci_deferred_issuance_store: Arc::new(RwLock::new(HashMap::new())),
            oidc4vci_supported_credentials: supported_credentials,
        }
    }

    async fn maybe_cleanup_expired_auth_state(&self) -> Result<(), ApiError> {
        let now = Utc::now();
        {
            let last_cleanup_at = self.last_auth_state_cleanup_at.read().await;
            if (now - *last_cleanup_at).num_seconds() < self.auth_state_cleanup_interval_seconds {
                return Ok(());
            }
        }
        {
            let mut last_cleanup_at = self.last_auth_state_cleanup_at.write().await;
            if (now - *last_cleanup_at).num_seconds() < self.auth_state_cleanup_interval_seconds {
                return Ok(());
            }
            *last_cleanup_at = now;
        }

        let summary = self.auth_state_backend.cleanup_expired(now).await?;
        if summary.total_removed() > 0 {
            info!(
                event = "auth_state_cleanup",
                backend = self.auth_state_backend.name(),
                removed_challenges = summary.removed_challenges,
                removed_auth_codes = summary.removed_auth_codes,
                "removed expired auth-state records"
            );
        }

        let removed_oidc4vp = {
            let mut request_objects = self.oidc4vp_request_objects.write().await;
            let before = request_objects.len();
            request_objects.retain(|_, item| item.expires_at > now);
            before.saturating_sub(request_objects.len())
        };
        if removed_oidc4vp > 0 {
            self.oidc4vp_seen_submissions.write().await.clear();
            info!(
                event = "oidc4vp_request_object_cleanup",
                removed_request_objects = removed_oidc4vp,
                "removed expired oidc4vp request-object records"
            );
        }
        let removed_oidc4vp_sessions = {
            let mut sessions = self.oidc4vp_rp_sessions.write().await;
            let before = sessions.len();
            sessions.retain(|_, item| item.refresh_expires_at > now);
            before.saturating_sub(sessions.len())
        };
        if removed_oidc4vp_sessions > 0 {
            info!(
                event = "oidc4vp_session_cleanup",
                removed_sessions = removed_oidc4vp_sessions,
                "removed expired oidc4vp rp sessions"
            );
        }
        let removed_oidc4vci_offers = {
            let mut offers = self.oidc4vci_offers.write().await;
            let before = offers.len();
            offers.retain(|_, item| item.expires_at > now);
            before.saturating_sub(offers.len())
        };
        if removed_oidc4vci_offers > 0 {
            info!(
                event = "oidc4vci_offer_cleanup",
                removed_offers = removed_oidc4vci_offers,
                "removed expired oidc4vci credential offers"
            );
        }
        let removed_oidc4vci_nonces = {
            let mut nonce_store = self.oidc4vci_nonce_store.write().await;
            let before = nonce_store.len();
            nonce_store.retain(|_, item| item.expires_at > now);
            before.saturating_sub(nonce_store.len())
        };
        if removed_oidc4vci_nonces > 0 {
            info!(
                event = "oidc4vci_nonce_cleanup",
                removed_nonces = removed_oidc4vci_nonces,
                "removed expired oidc4vci c_nonce records"
            );
        }
        let removed_oidc4vci_deferred = {
            let mut deferred = self.oidc4vci_deferred_issuance_store.write().await;
            let before = deferred.len();
            deferred.retain(|_, item| item.expires_at > now);
            before.saturating_sub(deferred.len())
        };
        if removed_oidc4vci_deferred > 0 {
            info!(
                event = "oidc4vci_deferred_cleanup",
                removed_transactions = removed_oidc4vci_deferred,
                "removed expired oidc4vci deferred-issuance records"
            );
        }
        Ok(())
    }

    #[cfg(test)]
    async fn insert_auth_code_for_test(
        &self,
        code: impl Into<String>,
        record: AuthCodeRecord,
    ) -> Result<(), ApiError> {
        self.auth_state_backend
            .auth_code_insert(code.into(), record)
            .await
    }

    #[cfg(test)]
    async fn set_challenge_expiry_for_test(
        &self,
        challenge_id: Uuid,
        expires_at: chrono::DateTime<Utc>,
    ) -> Result<(), ApiError> {
        self.auth_state_backend
            .set_challenge_expiry_for_test(challenge_id, expires_at)
            .await
    }

    async fn issue_oidc4vci_c_nonce(
        &self,
        session_id: &str,
        client_id: &str,
    ) -> Result<(String, u64), ApiError> {
        ensure_non_empty("session_id", session_id)?;
        ensure_non_empty("client_id", client_id)?;

        let c_nonce = Uuid::new_v4().to_string();
        let expires_at = Utc::now() + Duration::seconds(self.oidc4vci_c_nonce_ttl_seconds);
        let record = Oidc4VciNonceRecord {
            session_id: session_id.to_string(),
            c_nonce: c_nonce.clone(),
            client_id: client_id.to_string(),
            expires_at,
        };
        self.oidc4vci_nonce_store
            .write()
            .await
            .insert(session_id.to_string(), record);

        Ok((c_nonce, self.oidc4vci_c_nonce_ttl_seconds as u64))
    }

    async fn rotate_oidc4vci_c_nonce(
        &self,
        session_id: &str,
        client_id: &str,
        previous_c_nonce: &str,
    ) -> Result<(String, u64), ApiError> {
        ensure_non_empty("session_id", session_id)?;
        ensure_non_empty("client_id", client_id)?;
        ensure_non_empty("c_nonce", previous_c_nonce)?;

        let previous = self
            .oidc4vci_nonce_store
            .read()
            .await
            .get(session_id)
            .cloned()
            .ok_or_else(|| ApiError::BadRequest("c_nonce session not found".to_string()))?;

        if previous.client_id != client_id {
            return Err(ApiError::BadRequest(
                "c_nonce client binding mismatch".to_string(),
            ));
        }
        if previous.c_nonce != previous_c_nonce {
            return Err(ApiError::BadRequest("invalid c_nonce".to_string()));
        }
        if Utc::now() > previous.expires_at {
            self.oidc4vci_nonce_store.write().await.remove(session_id);
            return Err(ApiError::BadRequest("c_nonce has expired".to_string()));
        }

        self.issue_oidc4vci_c_nonce(session_id, client_id).await
    }

    #[cfg(test)]
    async fn get_oidc4vci_nonce_for_test(&self, session_id: &str) -> Option<Oidc4VciNonceRecord> {
        self.oidc4vci_nonce_store
            .read()
            .await
            .get(session_id)
            .cloned()
    }

    #[cfg(test)]
    async fn set_oidc4vci_nonce_expiry_for_test(
        &self,
        session_id: &str,
        expires_at: chrono::DateTime<Utc>,
    ) {
        if let Some(record) = self.oidc4vci_nonce_store.write().await.get_mut(session_id) {
            record.expires_at = expires_at;
        }
    }

    fn active_signing_key(&self) -> Result<&TokenSigningKey, ApiError> {
        self.active_signing_key_at(Utc::now())
    }

    fn active_signing_key_at(
        &self,
        now: chrono::DateTime<Utc>,
    ) -> Result<&TokenSigningKey, ApiError> {
        self.token_signing_keys
            .iter()
            .filter(|key| key.signing_window.is_active(now))
            .max_by(|left, right| {
                left.signing_window
                    .activation_priority()
                    .cmp(&right.signing_window.activation_priority())
                    .then_with(|| right.order.cmp(&left.order))
                    .then_with(|| right.kid.cmp(&left.kid))
            })
            .ok_or_else(|| {
                ApiError::Internal(format!(
                    "no active token signing key configured at {}",
                    now.to_rfc3339()
                ))
            })
    }
}

#[derive(Clone, Debug)]
struct SigningWindow {
    active_from: Option<chrono::DateTime<Utc>>,
    active_until: Option<chrono::DateTime<Utc>>,
}

impl SigningWindow {
    #[cfg(test)]
    fn always_active() -> Self {
        Self {
            active_from: None,
            active_until: None,
        }
    }

    fn is_active(&self, now: chrono::DateTime<Utc>) -> bool {
        if self.active_from.is_some_and(|start| now < start) {
            return false;
        }
        if self.active_until.is_some_and(|end| now >= end) {
            return false;
        }
        true
    }

    fn activation_priority(&self) -> i64 {
        self.active_from
            .map(|timestamp| timestamp.timestamp())
            .unwrap_or(i64::MIN)
    }
}

#[derive(Clone, Debug)]
struct TokenSigningKey {
    kid: String,
    signing_key: SigningKey,
    jwk: JwkPublicKey,
    signing_window: SigningWindow,
    order: usize,
}

#[derive(Clone, Debug, Serialize)]
struct JwkPublicKey {
    kty: String,
    crv: String,
    x: String,
    kid: String,
    alg: String,
    #[serde(rename = "use")]
    use_field: String,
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

    fn max_requests_for_scope(&self, scope: &str) -> u32 {
        if matches!(
            scope,
            "oidc4vp_direct_post_response"
                | "oidc4vp_direct_post_jwt_response"
                | "oidc4vp_session_refresh"
                | "oidc4vp_session_logout"
                | "oidc4vci_credential_issue"
                | "oidc4vci_deferred_credential_issue"
                | "oidc4vci_nonce_issue"
        ) {
            self.max_requests
                .min(DEFAULT_HIGH_RISK_OIDC_RATE_LIMIT_MAX_REQUESTS)
        } else {
            self.max_requests
        }
    }

    async fn allow(&self, key: &str, max_requests: u32) -> bool {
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

        if entry.count >= max_requests {
            return false;
        }

        entry.count += 1;
        true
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
    controller: Option<String>,
    #[serde(default)]
    controllers: Vec<String>,
    verification_method: Vec<ResolverVerificationMethod>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolverDidMetadata {
    #[serde(default)]
    deactivated: bool,
    #[serde(default)]
    version: u64,
    #[serde(default)]
    resolved_block: Option<u64>,
    #[serde(default)]
    finalized_block: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolverVerificationMethod {
    id: String,
    #[serde(default)]
    key_type: String,
    public_key_multibase: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ResolverAnchorUpsertRequest {
    anchor_id: String,
    owner: String,
    artifact_type: u8,
    encrypted_reference: String,
    content_hash_hex: String,
    status: u8,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct ResolverAnchorRecord {
    anchor_id: String,
    encrypted_reference: String,
    content_hash_hex: String,
    version: u32,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolverAnchorEnvelope {
    anchor: ResolverAnchorRecord,
}

const REQUEST_ID_HEADER: &str = "x-request-id";
const RESOLVER_ANCHOR_ARTIFACT_VC: u8 = 0;
const RESOLVER_ANCHOR_ARTIFACT_VP: u8 = 1;
const RESOLVER_ANCHOR_STATUS_ACTIVE: u8 = 0;
const RESOLVER_ANCHOR_STATUS_VERIFIED: u8 = 2;
const PRE_AUTHORIZED_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
const OIDC4VCI_FORMAT_FINAL: &str = "dc+sd-jwt";
const OIDC4VCI_FORMAT_LEGACY: &str = "vc+sd-jwt";
const OIDC4VCI_PROOF_TYPE_JWT: &str = "jwt";
const PKCE_CODE_CHALLENGE_METHOD_S256: &str = "S256";
const OIDC4VCI_AUTHORIZATION_DETAIL_TYPE_OPENID_CREDENTIAL: &str = "openid_credential";
const PKCE_CODE_MIN_LENGTH: usize = 43;
const PKCE_CODE_MAX_LENGTH: usize = 128;
const DEFAULT_CHALLENGE_TTL_SECONDS: i64 = 300;
const DEFAULT_AUTH_CODE_TTL_SECONDS: i64 = 120;
const DEFAULT_OIDC4VP_REQUEST_OBJECT_TTL_SECONDS: i64 = 300;
const DEFAULT_OIDC4VP_RP_SESSION_TTL_SECONDS: i64 = 900;
const DEFAULT_OIDC4VP_RP_REFRESH_TTL_SECONDS: i64 = 3_600;
const DEFAULT_OIDC4VCI_OFFER_TTL_SECONDS: i64 = 300;
const DEFAULT_OIDC4VCI_C_NONCE_TTL_SECONDS: i64 = 120;
const DEFAULT_ACCESS_TOKEN_TTL_SECONDS: i64 = 3600;
const DEFAULT_ID_TOKEN_TTL_SECONDS: i64 = 600;
const DEFAULT_RATE_LIMIT_WINDOW_SECONDS: i64 = 60;
const DEFAULT_RATE_LIMIT_MAX_REQUESTS: u32 = 120;
const DEFAULT_HIGH_RISK_OIDC_RATE_LIMIT_MAX_REQUESTS: u32 = 60;
const DEFAULT_AUTH_STATE_CLEANUP_INTERVAL_SECONDS: i64 = 30;
const DEFAULT_REDIS_OPERATION_TIMEOUT_MS: u64 = 2_000;
const DEFAULT_REDIS_OPERATION_RETRIES: usize = 2;
const MAX_CHALLENGE_TTL_SECONDS: i64 = 900;
const MAX_AUTH_CODE_TTL_SECONDS: i64 = 600;
const MAX_OIDC4VP_REQUEST_OBJECT_TTL_SECONDS: i64 = 900;
const MAX_OIDC4VP_RP_SESSION_TTL_SECONDS: i64 = 86_400;
const MAX_OIDC4VP_RP_REFRESH_TTL_SECONDS: i64 = 604_800;
const MAX_OIDC4VCI_OFFER_TTL_SECONDS: i64 = 900;
const MAX_OIDC4VCI_C_NONCE_TTL_SECONDS: i64 = 900;
const MAX_ACCESS_TOKEN_TTL_SECONDS: i64 = 3600;
const MAX_ID_TOKEN_TTL_SECONDS: i64 = 900;
const MAX_RATE_LIMIT_WINDOW_SECONDS: i64 = 3600;
const MAX_RATE_LIMIT_MAX_REQUESTS: u32 = 10_000;
const MAX_AUTH_STATE_CLEANUP_INTERVAL_SECONDS: i64 = 3600;
const MAX_REDIS_OPERATION_TIMEOUT_MS: u64 = 60_000;
const MAX_REDIS_OPERATION_RETRIES: usize = 10;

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
    let issuer = std::env::var("OIDC_ISSUER")
        .unwrap_or_else(|_| "http://127.0.0.1:8082".to_string())
        .trim_end_matches('/')
        .to_string();
    let config = AppRuntimeConfig::from_env();
    let auth_state_backend = AuthStateBackend::from_env()
        .unwrap_or_else(|error| panic!("configure auth-state backend failed: {error}"));
    let token_signing_keys = load_token_signing_keys();

    let state = AppState::with_token_signing_and_auth_state(
        resolver_base_url.clone(),
        issuer.clone(),
        token_signing_keys,
        config.clone(),
        auth_state_backend.clone(),
    );
    let app = build_app(state.clone());

    let port = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(8082);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    info!(
        %addr,
        resolver_base_url = resolver_base_url,
        issuer = issuer,
        access_token_ttl_seconds = config.access_token_ttl_seconds,
        id_token_ttl_seconds = config.id_token_ttl_seconds,
        challenge_ttl_seconds = config.challenge_ttl_seconds,
        auth_code_ttl_seconds = config.auth_code_ttl_seconds,
        oidc4vp_request_object_ttl_seconds = config.oidc4vp_request_object_ttl_seconds,
        oidc4vp_legacy_redirect_uri_compat = config.oidc4vp_legacy_redirect_uri_compat,
        oidc4vp_legacy_transport_json_compat = config.oidc4vp_legacy_transport_json_compat,
        oidc4vp_rp_session_ttl_seconds = config.oidc4vp_rp_session_ttl_seconds,
        oidc4vp_rp_refresh_ttl_seconds = config.oidc4vp_rp_refresh_ttl_seconds,
        oidc4vci_offer_ttl_seconds = config.oidc4vci_offer_ttl_seconds,
        oidc4vci_c_nonce_ttl_seconds = config.oidc4vci_c_nonce_ttl_seconds,
        oidc4vci_legacy_contract_compat = config.oidc4vci_legacy_contract_compat,
        oidc4vci_deferred_legacy_compat = config.oidc4vci_deferred_legacy_compat,
        oidc4vci_pre_authorized_anonymous_access_supported = config
            .oidc4vci_pre_authorized_anonymous_access_supported,
        rate_limit_window_seconds = config.rate_limit_window_seconds,
        rate_limit_max_requests = config.rate_limit_max_requests,
        auth_state_backend = auth_state_backend.name(),
        auth_state_cleanup_interval_seconds = config.auth_state_cleanup_interval_seconds,
        "starting oidc bridge service"
    );

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind oidc bridge listener");

    axum::serve(listener, app)
        .await
        .expect("run oidc bridge service");
}

fn build_app(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route(
            "/.well-known/openid-configuration",
            get(openid_configuration),
        )
        .route(
            "/.well-known/openid-configuration/oidc4vp",
            get(oidc4vp_configuration),
        )
        .route(
            "/.well-known/openid-configuration/oidc4vci",
            get(oidc4vci_configuration),
        )
        .route(
            "/.well-known/openid-credential-issuer",
            get(oidc4vci_configuration),
        )
        .route("/jwks.json", get(jwks))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .route("/did/challenge", post(create_challenge))
        .route("/did/verify", post(verify_challenge))
        .route(
            "/oidc4vp/request-object",
            post(create_oidc4vp_request_object),
        )
        .route(
            "/oidc4vp/request-object/validate",
            post(validate_oidc4vp_request_object),
        )
        .route(
            "/oidc4vp/response/direct-post",
            post(handle_oidc4vp_direct_post_response),
        )
        .route(
            "/oidc4vp/response/direct-post.jwt",
            post(handle_oidc4vp_direct_post_jwt_response),
        )
        .route("/oidc4vp/session/refresh", post(refresh_oidc4vp_session))
        .route("/oidc4vp/session/logout", post(logout_oidc4vp_session))
        .route(
            "/oidc4vci/credential-offers",
            post(create_oidc4vci_credential_offer),
        )
        .route(
            "/oidc4vci/credential-offers/{offer_id}",
            get(get_oidc4vci_credential_offer),
        )
        .route(
            "/oidc4vci/nonce",
            get(issue_oidc4vci_nonce_get).post(issue_oidc4vci_nonce_post),
        )
        .route(
            "/oidc4vci/credentials",
            post(issue_oidc4vci_credential_endpoint),
        )
        .route(
            "/oidc4vci/deferred-credentials",
            get(issue_oidc4vci_deferred_credential_get_endpoint)
                .post(issue_oidc4vci_deferred_credential_post_endpoint),
        )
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

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({"status": "ok"}))
}

async fn readyz(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    state.maybe_cleanup_expired_auth_state().await?;
    let (challenge_count, auth_code_count) = state.auth_state_backend.counts().await?;
    let oidc4vp_request_object_count = state.oidc4vp_request_objects.read().await.len();
    let oidc4vp_session_count = state.oidc4vp_rp_sessions.read().await.len();
    let oidc4vci_offer_count = state.oidc4vci_offers.read().await.len();
    let oidc4vci_nonce_count = state.oidc4vci_nonce_store.read().await.len();
    let oidc4vci_deferred_count = state.oidc4vci_deferred_issuance_store.read().await.len();
    let mut oidc4vci_supported_credentials: Vec<String> = state
        .oidc4vci_supported_credentials
        .keys()
        .cloned()
        .collect();
    oidc4vci_supported_credentials.sort();
    let active_signing_kid = state
        .active_signing_key()
        .map(|item| item.kid.clone())
        .unwrap_or_else(|_| "unconfigured".to_string());

    Ok(Json(json!({
        "status": "ready",
        "challengeStoreSize": challenge_count,
        "authCodeStoreSize": auth_code_count,
        "oidc4vpRequestObjectStoreSize": oidc4vp_request_object_count,
        "oidc4vpSessionStoreSize": oidc4vp_session_count,
        "oidc4vciCredentialOfferStoreSize": oidc4vci_offer_count,
        "oidc4vciNonceStoreSize": oidc4vci_nonce_count,
        "oidc4vciDeferredStoreSize": oidc4vci_deferred_count,
        "authStateBackend": state.auth_state_backend.name(),
        "issuer": state.issuer,
        "activeSigningKid": active_signing_kid,
        "publishedJwksKeyCount": state.token_signing_keys.len(),
        "accessTokenTtlSeconds": state.access_token_ttl_seconds,
        "idTokenTtlSeconds": state.id_token_ttl_seconds,
        "challengeTtlSeconds": state.challenge_ttl_seconds,
        "authCodeTtlSeconds": state.auth_code_ttl_seconds,
        "oidc4vpRequestObjectTtlSeconds": state.oidc4vp_request_object_ttl_seconds,
        "oidc4vpLegacyRedirectUriCompat": state.oidc4vp_legacy_redirect_uri_compat,
        "oidc4vpLegacyTransportJsonCompat": state.oidc4vp_legacy_transport_json_compat,
        "oidc4vpRpSessionTtlSeconds": state.oidc4vp_rp_session_ttl_seconds,
        "oidc4vpRpRefreshTtlSeconds": state.oidc4vp_rp_refresh_ttl_seconds,
        "oidc4vciOfferTtlSeconds": state.oidc4vci_offer_ttl_seconds,
        "oidc4vciCNonceTtlSeconds": state.oidc4vci_c_nonce_ttl_seconds,
        "oidc4vciLegacyContractCompat": state.oidc4vci_legacy_contract_compat,
        "oidc4vciDeferredLegacyCompat": state.oidc4vci_deferred_legacy_compat,
        "oidc4vciPreAuthorizedAnonymousAccessSupported": state
            .oidc4vci_pre_authorized_anonymous_access_supported,
        "oidc4vciSupportedCredentialConfigurations": oidc4vci_supported_credentials,
        "authStateCleanupIntervalSeconds": state.auth_state_cleanup_interval_seconds,
        "rateLimitWindowSeconds": state.rate_limiter.window_seconds,
        "rateLimitMaxRequests": state.rate_limiter.max_requests,
        "rateLimitHighRiskOidcMaxRequests": state
            .rate_limiter
            .max_requests_for_scope("oidc4vci_credential_issue"),
        "rateLimitHighRiskOidcNonceMaxRequests": state
            .rate_limiter
            .max_requests_for_scope("oidc4vci_nonce_issue"),
        "rateLimitHighRiskOidcDeferredCredentialMaxRequests": state
            .rate_limiter
            .max_requests_for_scope("oidc4vci_deferred_credential_issue"),
        "resolverBaseUrl": state.resolver_base_url
    })))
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
        let request_id = request
            .headers()
            .get(REQUEST_ID_HEADER)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("missing");
        let max_requests = state.rate_limiter.max_requests_for_scope(scope);
        let key = format!("{scope}:{identity}");
        if !state.rate_limiter.allow(&key, max_requests).await {
            warn!(
                event = "abuse_control_decision",
                result = "rejected",
                reason = "rate_limit_exceeded",
                scope = scope,
                request_id = request_id,
                identity = %identity,
                method = %method,
                path = %path,
                max_requests = max_requests,
                window_seconds = state.rate_limiter.window_seconds,
                "request rejected by rate limiter"
            );
            return ApiError::TooManyRequests(format!(
                "rate limit exceeded for {scope} ({max_requests}/{}s); retry in {} seconds",
                state.rate_limiter.window_seconds, state.rate_limiter.window_seconds
            ))
            .into_response();
        }
    }

    next.run(request).await
}

async fn openid_configuration(State(state): State<AppState>) -> Json<serde_json::Value> {
    let deferred_profile = if state.oidc4vci_deferred_legacy_compat {
        "legacy_compat"
    } else {
        "strict"
    };
    Json(json!({
        "issuer": state.issuer,
        "authorization_endpoint": format!("{}/authorize", state.issuer),
        "token_endpoint": format!("{}/token", state.issuer),
        "jwks_uri": format!("{}/jwks.json", state.issuer),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query", "fragment", "form_post", "direct_post", "direct_post.jwt"],
        "authorization_encryption_alg_values_supported": [],
        "authorization_encryption_enc_values_supported": [],
        "direct_post_jwt_encryption_supported": false,
        "grant_types_supported": ["authorization_code", PRE_AUTHORIZED_CODE_GRANT_TYPE],
        "authorization_details_types_supported": [OIDC4VCI_AUTHORIZATION_DETAIL_TYPE_OPENID_CREDENTIAL],
        "code_challenge_methods_supported": [PKCE_CODE_CHALLENGE_METHOD_S256],
        "subject_types_supported": ["public"],
        "scopes_supported": ["openid", "profile", "did_auth"],
        "claims_supported": ["iss", "sub", "aud", "exp", "iat", "nonce", "did", "client_id"],
        "token_endpoint_auth_methods_supported": ["none"],
        "pre-authorized_grant_anonymous_access_supported": state
            .oidc4vci_pre_authorized_anonymous_access_supported,
        "pre-authorized_grant_client_authentication_supported": oidc4vci_pre_authorized_auth_modes(
            state.oidc4vci_pre_authorized_anonymous_access_supported
        ),
        "id_token_signing_alg_values_supported": ["EdDSA"],
        "request_object_endpoint": format!("{}/oidc4vp/request-object", state.issuer),
        "request_object_signing_alg_values_supported": ["EdDSA"],
        "client_id_schemes_supported": ["pre-registered"],
        "credential_issuer": state.issuer,
        "credential_endpoint": format!("{}/oidc4vci/credentials", state.issuer),
        "deferred_credential_endpoint": format!("{}/oidc4vci/deferred-credentials", state.issuer),
        "deferred_credential_profile": deferred_profile,
        "nonce_endpoint": format!("{}/oidc4vci/nonce", state.issuer),
        "credential_offer_endpoint": format!("{}/oidc4vci/credential-offers", state.issuer),
        "credential_issuer_metadata_endpoint": format!("{}/.well-known/openid-credential-issuer", state.issuer),
        "vp_formats_supported": {
            "jwt_vp_json": {
                "alg_values_supported": ["EdDSA"]
            }
        }
    }))
}

async fn oidc4vp_configuration(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({
        "issuer": state.issuer,
        "authorization_endpoint": format!("{}/authorize", state.issuer),
        "request_object_endpoint": format!("{}/oidc4vp/request-object", state.issuer),
        "request_object_validation_endpoint": format!("{}/oidc4vp/request-object/validate", state.issuer),
        "direct_post_endpoint": format!("{}/oidc4vp/response/direct-post", state.issuer),
        "direct_post_jwt_endpoint": format!("{}/oidc4vp/response/direct-post.jwt", state.issuer),
        "session_refresh_endpoint": format!("{}/oidc4vp/session/refresh", state.issuer),
        "session_logout_endpoint": format!("{}/oidc4vp/session/logout", state.issuer),
        "jwks_uri": format!("{}/jwks.json", state.issuer),
        "response_types_supported": ["vp_token"],
        "response_modes_supported": ["direct_post", "direct_post.jwt"],
        "authorization_encryption_alg_values_supported": [],
        "authorization_encryption_enc_values_supported": [],
        "direct_post_jwt_encryption_supported": false,
        "request_parameter_supported": true,
        "request_uri_parameter_supported": true,
        "request_object_signing_alg_values_supported": ["EdDSA"],
        "client_id_schemes_supported": ["pre-registered"],
        "subject_syntax_types_supported": ["did:dtg"],
        "vp_formats_supported": {
            "jwt_vp_json": {
                "alg_values_supported": ["EdDSA"]
            }
        }
    }))
}

fn oidc4vci_authorization_servers(state: &AppState) -> Vec<String> {
    vec![state.issuer.clone()]
}

async fn oidc4vci_configuration(State(state): State<AppState>) -> Json<serde_json::Value> {
    let authorization_servers = oidc4vci_authorization_servers(&state);
    let deferred_profile = if state.oidc4vci_deferred_legacy_compat {
        "legacy_compat"
    } else {
        "strict"
    };
    let deferred_methods = if state.oidc4vci_deferred_legacy_compat {
        json!(["GET", "POST"])
    } else {
        json!(["POST"])
    };
    let credential_configurations_supported = state
        .oidc4vci_supported_credentials
        .iter()
        .map(|(id, config)| {
            let mut formats_supported = vec![config.format.clone()];
            if state.oidc4vci_legacy_contract_compat
                && config.format.as_str() != OIDC4VCI_FORMAT_LEGACY
            {
                formats_supported.push(OIDC4VCI_FORMAT_LEGACY.to_string());
            }
            (
                id.clone(),
                json!({
                    "format": config.format,
                    "formats_supported": formats_supported,
                    "scope": config.scope,
                    "cryptographic_binding_methods_supported": config.cryptographic_binding_methods_supported,
                    "credential_signing_alg_values_supported": config.credential_signing_alg_values_supported,
                    "proof_types_supported": {
                        "jwt": {
                            "proof_signing_alg_values_supported": config.credential_signing_alg_values_supported
                        }
                    }
                }),
            )
        })
        .collect::<serde_json::Map<String, serde_json::Value>>();

    Json(json!({
        "credential_issuer": state.issuer,
        "issuer": state.issuer,
        "authorization_servers": authorization_servers,
        "authorization_endpoint": format!("{}/authorize", state.issuer),
        "token_endpoint": format!("{}/token", state.issuer),
        "jwks_uri": format!("{}/jwks.json", state.issuer),
        "credential_endpoint": format!("{}/oidc4vci/credentials", state.issuer),
        "deferred_credential_endpoint": format!("{}/oidc4vci/deferred-credentials", state.issuer),
        "deferred_credential_profile": deferred_profile,
        "deferred_credential_http_methods_supported": deferred_methods,
        "nonce_endpoint": format!("{}/oidc4vci/nonce", state.issuer),
        "credential_offer_endpoint": format!("{}/oidc4vci/credential-offers", state.issuer),
        "credential_configurations_supported": credential_configurations_supported,
        "legacy_contract_compat": state.oidc4vci_legacy_contract_compat,
        "deferred_legacy_compat": state.oidc4vci_deferred_legacy_compat,
        "grant_types_supported": ["authorization_code", PRE_AUTHORIZED_CODE_GRANT_TYPE],
        "authorization_details_types_supported": [OIDC4VCI_AUTHORIZATION_DETAIL_TYPE_OPENID_CREDENTIAL],
        "code_challenge_methods_supported": [PKCE_CODE_CHALLENGE_METHOD_S256],
        "credential_identifiers_supported": true,
        "batch_credential_issuance_supported": true,
        "deferred_credential_supported": true,
        "multi_proof_supported": true,
        "pre-authorized_grant_anonymous_access_supported": state
            .oidc4vci_pre_authorized_anonymous_access_supported,
        "pre-authorized_grant_client_authentication_supported": oidc4vci_pre_authorized_auth_modes(
            state.oidc4vci_pre_authorized_anonymous_access_supported
        ),
        "c_nonce_expires_in": state.oidc4vci_c_nonce_ttl_seconds
    }))
}

fn oidc4vci_pre_authorized_auth_modes(anonymous_access_supported: bool) -> Vec<&'static str> {
    if anonymous_access_supported {
        vec!["none", "client_id"]
    } else {
        vec!["client_id"]
    }
}

fn pre_authorized_anonymous_client_id(offer_id: &str) -> String {
    format!("urn:dtg:oidc4vci:anonymous:{offer_id}")
}

fn build_oidc4vci_credential_offer_payload(
    state: &AppState,
    record: &Oidc4VciCredentialOfferRecord,
) -> serde_json::Value {
    let mut grant_payload = json!({
        "pre-authorized_code": record.pre_authorized_code
    });
    if let Some(tx_code) = &record.tx_code
        && let Some(grant_object) = grant_payload.as_object_mut()
    {
        grant_object.insert(
            "tx_code".to_string(),
            json!({
                "input_mode": tx_code.input_mode,
                "length": tx_code.length
            }),
        );
    }

    json!({
        "credential_issuer": state.issuer,
        "credential_configuration_ids": [record.credential_configuration_id],
        "grants": {
            (PRE_AUTHORIZED_CODE_GRANT_TYPE): grant_payload
        },
        "issuer_state": record.issuer_state,
        "credential_subject": {
            "id": record.credential_subject_did
        },
        "expires_at": record.expires_at
    })
}

async fn create_oidc4vci_credential_offer(
    State(state): State<AppState>,
    Json(request): Json<Oidc4VciCreateCredentialOfferRequest>,
) -> Result<Json<Oidc4VciCredentialOfferResponse>, ApiError> {
    state.maybe_cleanup_expired_auth_state().await?;

    ensure_non_empty(
        "credential_configuration_id",
        &request.credential_configuration_id,
    )?;
    ensure_non_empty("credential_subject_did", &request.credential_subject_did)?;
    if !request.credential_subject_did.starts_with("did:") {
        return Err(ApiError::BadRequest(
            "credential_subject_did must be a did".to_string(),
        ));
    }

    let supported_config = state
        .oidc4vci_supported_credentials
        .get(&request.credential_configuration_id)
        .ok_or_else(|| {
            ApiError::BadRequest(format!(
                "unsupported credential_configuration_id: {}",
                request.credential_configuration_id
            ))
        })?;

    let ttl_seconds = request
        .expires_in_seconds
        .unwrap_or(state.oidc4vci_offer_ttl_seconds);
    if !(30..=MAX_OIDC4VCI_OFFER_TTL_SECONDS).contains(&ttl_seconds) {
        return Err(ApiError::BadRequest(format!(
            "expires_in_seconds must be between 30 and {}",
            MAX_OIDC4VCI_OFFER_TTL_SECONDS
        )));
    }

    let offer_id = Uuid::new_v4().to_string();
    let pre_authorized_code = request
        .pre_authorized_code
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    ensure_non_empty("pre_authorized_code", &pre_authorized_code)?;
    let issuer_state = request
        .issuer_state
        .unwrap_or_else(|| format!("issuer-state-{offer_id}"));
    ensure_non_empty("issuer_state", &issuer_state)?;

    let expires_at = Utc::now() + Duration::seconds(ttl_seconds);
    let record = Oidc4VciCredentialOfferRecord {
        offer_id: offer_id.clone(),
        credential_configuration_id: supported_config.id.clone(),
        credential_subject_did: request.credential_subject_did.clone(),
        pre_authorized_code: pre_authorized_code.clone(),
        issuer_state,
        tx_code: request.tx_code,
        expires_at,
        pre_authorized_code_redeemed: false,
        token_client_id: None,
    };
    state
        .oidc4vci_offers
        .write()
        .await
        .insert(offer_id.clone(), record.clone());

    let credential_offer_endpoint =
        format!("{}/oidc4vci/credential-offers/{offer_id}", state.issuer);
    let encoded_offer_endpoint: String =
        url::form_urlencoded::byte_serialize(credential_offer_endpoint.as_bytes()).collect();
    let credential_offer_uri =
        format!("openid-credential-offer://?credential_offer_uri={encoded_offer_endpoint}");
    let credential_offer = build_oidc4vci_credential_offer_payload(&state, &record);

    Ok(Json(Oidc4VciCredentialOfferResponse {
        offer_id,
        credential_offer_uri,
        credential_offer_endpoint,
        credential_offer,
        pre_authorized_code,
        expires_at,
    }))
}

async fn get_oidc4vci_credential_offer(
    State(state): State<AppState>,
    Path(offer_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.maybe_cleanup_expired_auth_state().await?;
    ensure_non_empty("offer_id", &offer_id)?;

    let record = state
        .oidc4vci_offers
        .read()
        .await
        .get(&offer_id)
        .cloned()
        .ok_or_else(|| ApiError::NotFound("credential offer not found".to_string()))?;

    if Utc::now() > record.expires_at {
        state.oidc4vci_offers.write().await.remove(&offer_id);
        return Err(ApiError::BadRequest(
            "credential offer has expired".to_string(),
        ));
    }

    Ok(Json(build_oidc4vci_credential_offer_payload(
        &state, &record,
    )))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
struct AccessTokenValidationClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    iat: i64,
    jti: String,
    client_id: String,
    scope: Option<String>,
    #[serde(default)]
    authorization_details: Option<Vec<OidcAuthorizationDetail>>,
    token_use: String,
    issuance_session_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
struct Oidc4VciProofJwtClaims {
    iss: String,
    aud: String,
    nonce: String,
    #[serde(default)]
    exp: Option<i64>,
    #[serde(default)]
    sub: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
struct Oidc4VciCredentialJwtClaims {
    iss: String,
    sub: String,
    aud: String,
    iat: i64,
    exp: i64,
    jti: String,
    vct: String,
    cnf: serde_json::Value,
    credential_subject: serde_json::Value,
    sd_alg: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
enum Oidc4VciContractMode {
    Legacy,
    Final,
}

#[derive(Debug, Clone)]
struct Oidc4VciResolvedCredentialRequest {
    contract_mode: Oidc4VciContractMode,
    format: String,
    proof_jwts: Vec<String>,
}

fn requested_oidc4vci_proof_type(request: &Oidc4VciCredentialRequest) -> String {
    if !request.proof.proof_type.trim().is_empty() {
        request.proof.proof_type.clone()
    } else if request
        .proofs
        .as_ref()
        .is_some_and(|proofs| !proofs.jwt.is_empty())
    {
        OIDC4VCI_PROOF_TYPE_JWT.to_string()
    } else {
        "none".to_string()
    }
}

fn resolve_oidc4vci_credential_request(
    request: &Oidc4VciCredentialRequest,
    legacy_contract_compat: bool,
) -> Result<Oidc4VciResolvedCredentialRequest, ApiError> {
    let format = request.format.trim();
    let legacy_proof_type = request.proof.proof_type.trim();
    let legacy_proof_jwt = request.proof.jwt.trim();
    let legacy_proof_present = !legacy_proof_type.is_empty() || !legacy_proof_jwt.is_empty();
    let proofs_jwt = request.proofs.as_ref().map(|proofs| {
        proofs
            .jwt
            .iter()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    });
    let has_final_proofs = proofs_jwt.as_ref().is_some_and(|proofs| !proofs.is_empty());

    if legacy_proof_present && has_final_proofs {
        return Err(ApiError::BadRequest(
            "proof and proofs are mutually exclusive".to_string(),
        ));
    }

    match format {
        OIDC4VCI_FORMAT_FINAL => {
            let Some(jwt_proofs) = proofs_jwt else {
                return Err(ApiError::BadRequest(
                    "proofs.jwt is required for dc+sd-jwt".to_string(),
                ));
            };
            if jwt_proofs.is_empty() {
                return Err(ApiError::BadRequest(
                    "proofs.jwt must include at least one JWT proof".to_string(),
                ));
            }
            Ok(Oidc4VciResolvedCredentialRequest {
                contract_mode: Oidc4VciContractMode::Final,
                format: OIDC4VCI_FORMAT_FINAL.to_string(),
                proof_jwts: jwt_proofs,
            })
        }
        OIDC4VCI_FORMAT_LEGACY => {
            if !legacy_contract_compat {
                return Err(ApiError::BadRequest(
                    "legacy vc+sd-jwt request contract is disabled".to_string(),
                ));
            }
            if request.proofs.is_some() {
                return Err(ApiError::BadRequest(
                    "proofs is not supported with vc+sd-jwt legacy format".to_string(),
                ));
            }
            if legacy_proof_type != OIDC4VCI_PROOF_TYPE_JWT {
                return Err(ApiError::BadRequest(
                    "unsupported proof_type, expected jwt".to_string(),
                ));
            }
            ensure_non_empty("proof.jwt", &request.proof.jwt)?;
            Ok(Oidc4VciResolvedCredentialRequest {
                contract_mode: Oidc4VciContractMode::Legacy,
                format: OIDC4VCI_FORMAT_LEGACY.to_string(),
                proof_jwts: vec![request.proof.jwt.clone()],
            })
        }
        _ if legacy_contract_compat => Err(ApiError::BadRequest(
            "unsupported format, expected dc+sd-jwt (or vc+sd-jwt in compatibility mode)"
                .to_string(),
        )),
        _ => Err(ApiError::BadRequest(
            "unsupported format, expected dc+sd-jwt".to_string(),
        )),
    }
}

fn normalize_non_empty_unique_strings(
    values: &[String],
    field_name: &str,
) -> Result<Vec<String>, ApiError> {
    let mut normalized = Vec::with_capacity(values.len());
    let mut seen = HashSet::new();
    for value in values {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(ApiError::BadRequest(format!(
                "{field_name} must not include empty values"
            )));
        }
        if !seen.insert(trimmed.to_string()) {
            return Err(ApiError::BadRequest(format!(
                "{field_name} values must be unique"
            )));
        }
        normalized.push(trimmed.to_string());
    }
    Ok(normalized)
}

fn resolve_oidc4vci_request_items(
    request: &Oidc4VciCredentialRequest,
) -> Result<Vec<Oidc4VciCredentialBatchItem>, ApiError> {
    let mut configuration_ids = match request.credential_configuration_ids.as_ref() {
        Some(values) => {
            if values.is_empty() {
                return Err(ApiError::BadRequest(
                    "credential_configuration_ids must not be empty".to_string(),
                ));
            }
            normalize_non_empty_unique_strings(values, "credential_configuration_ids")?
        }
        None => Vec::new(),
    };

    if let Some(single_configuration_id) = request
        .credential_configuration_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if configuration_ids.is_empty() {
            configuration_ids.push(single_configuration_id.to_string());
        } else if !configuration_ids
            .iter()
            .any(|value| value == single_configuration_id)
        {
            return Err(ApiError::BadRequest(
                "credential_configuration_id must be included in credential_configuration_ids when both are provided"
                    .to_string(),
            ));
        }
    }
    if configuration_ids.is_empty() {
        return Err(ApiError::BadRequest(
            "credential_configuration_id is required".to_string(),
        ));
    }

    let mut identifiers = match request.credential_identifiers.as_ref() {
        Some(values) => {
            if values.is_empty() {
                return Err(ApiError::BadRequest(
                    "credential_identifiers must not be empty".to_string(),
                ));
            }
            normalize_non_empty_unique_strings(values, "credential_identifiers")?
        }
        None => Vec::new(),
    };
    if let Some(single_identifier) = request
        .credential_identifier
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if identifiers.is_empty() {
            identifiers.push(single_identifier.to_string());
        } else if !identifiers.iter().any(|value| value == single_identifier) {
            return Err(ApiError::BadRequest(
                "credential_identifier must be included in credential_identifiers when both are provided"
                    .to_string(),
            ));
        }
    }

    if identifiers.is_empty() {
        return Ok(configuration_ids
            .into_iter()
            .map(|credential_configuration_id| Oidc4VciCredentialBatchItem {
                credential_configuration_id,
                credential_identifier: None,
            })
            .collect());
    }

    if configuration_ids.len() == 1 {
        return Ok(identifiers
            .into_iter()
            .map(|credential_identifier| Oidc4VciCredentialBatchItem {
                credential_configuration_id: configuration_ids[0].clone(),
                credential_identifier: Some(credential_identifier),
            })
            .collect());
    }

    if configuration_ids.len() == identifiers.len() {
        return Ok(configuration_ids
            .into_iter()
            .zip(identifiers)
            .map(|(credential_configuration_id, credential_identifier)| {
                Oidc4VciCredentialBatchItem {
                    credential_configuration_id,
                    credential_identifier: Some(credential_identifier),
                }
            })
            .collect());
    }

    Err(ApiError::BadRequest(
        "credential_identifiers count must match credential_configuration_ids count, or use a single credential_configuration_id"
            .to_string(),
    ))
}

fn normalize_authorization_server_location(
    field_name: &str,
    value: &str,
) -> Result<String, ApiError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ApiError::BadRequest(format!(
            "{field_name} must not be empty"
        )));
    }
    validate_redirect_uri(trimmed)?;
    Ok(trimmed.trim_end_matches('/').to_string())
}

fn normalize_authorization_details(
    authorization_details: Option<Vec<OidcAuthorizationDetail>>,
    supported_credentials: &HashMap<String, Oidc4VciCredentialConfiguration>,
    legacy_contract_compat: bool,
    authorization_servers: &[String],
) -> Result<Option<Vec<OidcAuthorizationDetail>>, ApiError> {
    let Some(authorization_details) = authorization_details else {
        return Ok(None);
    };

    if authorization_details.is_empty() {
        return Err(ApiError::BadRequest(
            "authorization_details must include at least one item".to_string(),
        ));
    }

    let allowed_authorization_servers = authorization_servers
        .iter()
        .map(|value| normalize_authorization_server_location("authorization_servers", value))
        .collect::<Result<HashSet<_>, _>>()?;

    let mut normalized = Vec::with_capacity(authorization_details.len());
    for detail in authorization_details {
        if detail.authorization_type.trim() != OIDC4VCI_AUTHORIZATION_DETAIL_TYPE_OPENID_CREDENTIAL
        {
            return Err(ApiError::BadRequest(
                "authorization_details type must be openid_credential".to_string(),
            ));
        }

        let format = detail
            .format
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToString::to_string);
        if let Some(format_value) = format.as_deref()
            && format_value != OIDC4VCI_FORMAT_FINAL
            && (format_value != OIDC4VCI_FORMAT_LEGACY || !legacy_contract_compat)
        {
            return Err(ApiError::BadRequest(format!(
                "authorization_details format must be {OIDC4VCI_FORMAT_FINAL}{}",
                if legacy_contract_compat {
                    format!(" or {OIDC4VCI_FORMAT_LEGACY}")
                } else {
                    String::new()
                }
            )));
        }

        let credential_configuration_id = detail
            .credential_configuration_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToString::to_string);
        let Some(configuration_id) = credential_configuration_id.as_deref() else {
            return Err(ApiError::BadRequest(
                "authorization_details credential_configuration_id is required".to_string(),
            ));
        };
        if !supported_credentials.contains_key(configuration_id) {
            return Err(ApiError::BadRequest(format!(
                "authorization_details includes unsupported credential_configuration_id: {configuration_id}"
            )));
        }

        let credential_identifier = detail
            .credential_identifier
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToString::to_string);
        let locations = match detail.locations {
            Some(locations) => {
                if locations.is_empty() {
                    return Err(ApiError::BadRequest(
                        "authorization_details locations must include at least one URL".to_string(),
                    ));
                }
                let mut seen_locations = HashSet::new();
                let mut normalized_locations = Vec::with_capacity(locations.len());
                for location in locations {
                    let normalized_location = normalize_authorization_server_location(
                        "authorization_details locations",
                        &location,
                    )?;
                    if !allowed_authorization_servers.contains(&normalized_location) {
                        return Err(ApiError::BadRequest(format!(
                            "authorization_details locations includes unsupported authorization server: {normalized_location}"
                        )));
                    }
                    if seen_locations.insert(normalized_location.clone()) {
                        normalized_locations.push(normalized_location);
                    }
                }
                Some(normalized_locations)
            }
            None => None,
        };

        normalized.push(OidcAuthorizationDetail {
            authorization_type: OIDC4VCI_AUTHORIZATION_DETAIL_TYPE_OPENID_CREDENTIAL.to_string(),
            format,
            locations,
            credential_configuration_id: Some(configuration_id.to_string()),
            credential_identifier,
        });
    }

    Ok(Some(normalized))
}

fn parse_authorization_details_query(
    raw_authorization_details: Option<&str>,
    supported_credentials: &HashMap<String, Oidc4VciCredentialConfiguration>,
    legacy_contract_compat: bool,
    authorization_servers: &[String],
) -> Result<Option<Vec<OidcAuthorizationDetail>>, ApiError> {
    let Some(raw_authorization_details) = raw_authorization_details else {
        return Ok(None);
    };
    let trimmed = raw_authorization_details.trim();
    if trimmed.is_empty() {
        return Err(ApiError::BadRequest(
            "authorization_details must not be empty".to_string(),
        ));
    }
    let parsed: Vec<OidcAuthorizationDetail> = serde_json::from_str(trimmed).map_err(|error| {
        ApiError::BadRequest(format!(
            "authorization_details must be valid JSON array: {error}"
        ))
    })?;
    normalize_authorization_details(
        Some(parsed),
        supported_credentials,
        legacy_contract_compat,
        authorization_servers,
    )
}

fn merge_scopes_with_authorization_details(
    existing_scope: Option<String>,
    authorization_details: Option<&[OidcAuthorizationDetail]>,
    supported_credentials: &HashMap<String, Oidc4VciCredentialConfiguration>,
) -> Option<String> {
    let mut merged = Vec::new();
    let mut seen = HashSet::new();
    if let Some(scope) = existing_scope.as_deref() {
        for item in scope
            .split_whitespace()
            .map(str::trim)
            .filter(|item| !item.is_empty())
        {
            let value = item.to_string();
            if seen.insert(value.clone()) {
                merged.push(value);
            }
        }
    }
    if let Some(authorization_details) = authorization_details {
        for detail in authorization_details {
            if let Some(configuration_id) = detail.credential_configuration_id.as_deref()
                && let Some(configuration) = supported_credentials.get(configuration_id)
            {
                let value = configuration.scope.clone();
                if seen.insert(value.clone()) {
                    merged.push(value);
                }
            }
        }
    }

    if merged.is_empty() {
        None
    } else {
        Some(merged.join(" "))
    }
}

fn validate_credential_authorization_details(
    authorization_details: Option<&[OidcAuthorizationDetail]>,
    credential_configuration_id: &str,
    credential_identifier: Option<&str>,
) -> Result<(), ApiError> {
    let Some(authorization_details) = authorization_details else {
        return Ok(());
    };
    if authorization_details.is_empty() {
        return Ok(());
    }

    let matching_details = authorization_details
        .iter()
        .filter(|detail| {
            detail
                .credential_configuration_id
                .as_deref()
                .is_some_and(|value| value == credential_configuration_id)
        })
        .collect::<Vec<_>>();
    if matching_details.is_empty() {
        return Err(ApiError::BadRequest(
            "requested credential_configuration_id is not authorized by access_token authorization_details"
                .to_string(),
        ));
    }

    if let Some(requested_identifier) = credential_identifier {
        if matching_details
            .iter()
            .any(|detail| detail.credential_identifier.is_none())
        {
            return Ok(());
        }
        if matching_details
            .iter()
            .any(|detail| detail.credential_identifier.as_deref() == Some(requested_identifier))
        {
            return Ok(());
        }
        return Err(ApiError::BadRequest(
            "credential_identifier is not authorized by access_token authorization_details"
                .to_string(),
        ));
    }

    if matching_details
        .iter()
        .any(|detail| detail.credential_identifier.is_none())
    {
        return Ok(());
    }

    Err(ApiError::BadRequest(
        "credential_identifier is required by access_token authorization_details".to_string(),
    ))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
struct Oidc4VciDeferredAcceptanceClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    iat: i64,
    jti: String,
    token_use: String,
    client_id: String,
    transaction_id: String,
}

fn resolve_oidc4vci_issuance_plan(
    request_item_count: usize,
    proof_count: usize,
) -> Result<Vec<(usize, usize)>, ApiError> {
    if request_item_count == 0 {
        return Err(ApiError::BadRequest(
            "at least one credential request item is required".to_string(),
        ));
    }
    if proof_count == 0 {
        return Err(ApiError::BadRequest(
            "at least one verified proof is required".to_string(),
        ));
    }

    if request_item_count == 1 {
        return Ok((0..proof_count)
            .map(|proof_index| (0, proof_index))
            .collect());
    }

    if proof_count == 1 {
        return Ok((0..request_item_count)
            .map(|item_index| (item_index, 0))
            .collect());
    }

    if request_item_count == proof_count {
        return Ok((0..request_item_count)
            .map(|index| (index, index))
            .collect());
    }

    Err(ApiError::BadRequest(
        "proofs.jwt count must be 1, equal to credential count, or used with a single requested credential"
            .to_string(),
    ))
}

async fn issue_oidc4vci_credentials_for_request_items(
    state: &AppState,
    input: Oidc4VciCredentialIssuanceInput<'_>,
) -> Result<(Option<String>, Option<Vec<Oidc4VciIssuedCredential>>), ApiError> {
    let Oidc4VciCredentialIssuanceInput {
        format,
        contract_mode,
        subject_did,
        client_id,
        credential_subject,
        request_items,
        proof_verification_method_ids,
    } = input;

    let plan =
        resolve_oidc4vci_issuance_plan(request_items.len(), proof_verification_method_ids.len())?;
    if contract_mode == Oidc4VciContractMode::Legacy && plan.len() != 1 {
        return Err(ApiError::BadRequest(
            "legacy vc+sd-jwt format does not support multi-proof or batch issuance".to_string(),
        ));
    }

    let mut issued_credentials = Vec::with_capacity(plan.len());
    for (item_index, proof_index) in plan {
        let request_item = request_items.get(item_index).ok_or_else(|| {
            ApiError::Internal("issue plan item index was out of bounds".to_string())
        })?;
        let proof_verification_method_id = proof_verification_method_ids
            .get(proof_index)
            .ok_or_else(|| {
                ApiError::Internal("issue plan proof index was out of bounds".to_string())
            })?;
        let now = Utc::now();
        let credential_id = format!("vc:{}", Uuid::new_v4());
        let credential_jwt = sign_jwt(
            &Oidc4VciCredentialJwtClaims {
                iss: state.issuer.clone(),
                sub: subject_did.to_string(),
                aud: client_id.to_string(),
                iat: now.timestamp(),
                exp: (now + Duration::seconds(state.access_token_ttl_seconds)).timestamp(),
                jti: credential_id.clone(),
                vct: request_item.credential_configuration_id.clone(),
                cnf: json!({
                    "kid": proof_verification_method_id
                }),
                credential_subject: credential_subject.clone(),
                sd_alg: "sha-256".to_string(),
            },
            format,
            state.active_signing_key()?,
        )?;
        let anchor_reference = format!(
            "enc://oidc4vci/{}/{}",
            request_item.credential_configuration_id, credential_id
        );
        let content_hash_hex = sha256_hex_chunks(&[credential_jwt.as_bytes()]);
        if let Some(existing_anchor) = fetch_resolver_anchor(state, credential_id.as_str()).await?
            && anchor_mismatch(&existing_anchor, &anchor_reference, &content_hash_hex)
        {
            return Err(ApiError::BadRequest(
                "credential anchor mismatch: reference/hash conflict detected".to_string(),
            ));
        }
        let anchored = upsert_resolver_anchor(
            state,
            ResolverAnchorUpsertRequest {
                anchor_id: credential_id.clone(),
                owner: subject_did.to_string(),
                artifact_type: RESOLVER_ANCHOR_ARTIFACT_VC,
                encrypted_reference: anchor_reference,
                content_hash_hex,
                status: RESOLVER_ANCHOR_STATUS_ACTIVE,
            },
        )
        .await?;
        info!(
            event = "oidc4vci_credential_issue",
            result = "success",
            reason = "credential_issued",
            credential_configuration_id = %request_item.credential_configuration_id,
            did = %subject_did,
            client_id = %client_id,
            credential_identifier = ?request_item.credential_identifier,
            anchor_id = %anchored.anchor_id,
            anchor_version = anchored.version,
            "issued oidc4vci credential"
        );
        issued_credentials.push(Oidc4VciIssuedCredential {
            format: format.to_string(),
            credential: credential_jwt,
        });
    }

    if contract_mode == Oidc4VciContractMode::Legacy {
        Ok((Some(issued_credentials.remove(0).credential), None))
    } else {
        Ok((None, Some(issued_credentials)))
    }
}

struct Oidc4VciCredentialIssuanceInput<'a> {
    format: &'a str,
    contract_mode: Oidc4VciContractMode,
    subject_did: &'a str,
    client_id: &'a str,
    credential_subject: &'a serde_json::Value,
    request_items: &'a [Oidc4VciCredentialBatchItem],
    proof_verification_method_ids: &'a [String],
}

fn extract_bearer_access_token(headers: &HeaderMap) -> Result<String, ApiError> {
    let authorization = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ApiError::BadRequest("missing Authorization bearer token".to_string()))?;
    let Some(token) = authorization.strip_prefix("Bearer ") else {
        return Err(ApiError::BadRequest(
            "Authorization header must use Bearer token".to_string(),
        ));
    };
    if token.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "Bearer token must not be empty".to_string(),
        ));
    }
    Ok(token.trim().to_string())
}

fn validate_oidc4vci_access_token(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AccessTokenValidationClaims, ApiError> {
    let access_token = extract_bearer_access_token(headers)?;
    let access_token_claims_value = decode_and_verify_jwt(state, &access_token).map_err(|_| {
        ApiError::BadRequest("access_token signature verification failed".to_string())
    })?;
    let access_token_claims: AccessTokenValidationClaims =
        serde_json::from_value(access_token_claims_value)
            .map_err(|_| ApiError::BadRequest("access_token claims are invalid".to_string()))?;
    if access_token_claims.token_use != "access" {
        return Err(ApiError::BadRequest(
            "access_token token_use must be access".to_string(),
        ));
    }
    if access_token_claims.exp < Utc::now().timestamp() {
        return Err(ApiError::BadRequest("access_token has expired".to_string()));
    }
    Ok(access_token_claims)
}

fn validate_oidc4vci_deferred_acceptance_token(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Oidc4VciDeferredAcceptanceClaims, ApiError> {
    let acceptance_token = extract_bearer_access_token(headers)?;
    let claims_value = decode_and_verify_jwt(state, &acceptance_token).map_err(|_| {
        ApiError::BadRequest("acceptance_token signature verification failed".to_string())
    })?;
    let claims: Oidc4VciDeferredAcceptanceClaims = serde_json::from_value(claims_value)
        .map_err(|_| ApiError::BadRequest("acceptance_token claims are invalid".to_string()))?;
    if claims.token_use != "deferred_acceptance" {
        return Err(ApiError::BadRequest(
            "acceptance_token token_use must be deferred_acceptance".to_string(),
        ));
    }
    if claims.iss != state.issuer {
        return Err(ApiError::BadRequest(
            "acceptance_token issuer does not match service issuer".to_string(),
        ));
    }
    if claims.aud != state.issuer {
        return Err(ApiError::BadRequest(
            "acceptance_token audience does not match service issuer".to_string(),
        ));
    }
    if claims.exp < Utc::now().timestamp() {
        return Err(ApiError::BadRequest(
            "acceptance_token has expired".to_string(),
        ));
    }
    Ok(claims)
}

async fn verify_oidc4vci_proof_jwt(
    state: &AppState,
    proof_jwt: &str,
    expected_did: &str,
    expected_nonce: &str,
) -> Result<String, ApiError> {
    let parts: Vec<&str> = proof_jwt.split('.').collect();
    if parts.len() != 3 {
        return Err(ApiError::BadRequest(
            "proof.jwt must be a compact JWT".to_string(),
        ));
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);

    let header_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| ApiError::BadRequest("proof.jwt header is invalid base64url".to_string()))?;
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| ApiError::BadRequest("proof.jwt payload is invalid base64url".to_string()))?;
    let signature_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| {
            ApiError::BadRequest("proof.jwt signature is invalid base64url".to_string())
        })?;

    let header: JwtDecodedHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| ApiError::BadRequest("proof.jwt header is invalid JSON".to_string()))?;
    if header.alg != "EdDSA" {
        return Err(ApiError::BadRequest("proof.jwt must use EdDSA".to_string()));
    }
    ensure_non_empty("proof.jwt.kid", &header.kid)?;

    let claims: Oidc4VciProofJwtClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|_| ApiError::BadRequest("proof.jwt payload is invalid JSON".to_string()))?;
    if claims.iss != expected_did {
        return Err(ApiError::BadRequest(
            "proof.jwt issuer does not match token subject".to_string(),
        ));
    }
    if claims.aud != state.issuer {
        return Err(ApiError::BadRequest(
            "proof.jwt audience does not match issuer".to_string(),
        ));
    }
    if claims.nonce != expected_nonce {
        return Err(ApiError::BadRequest(
            "proof.jwt nonce does not match c_nonce".to_string(),
        ));
    }
    if let Some(sub) = claims.sub.as_deref()
        && sub != expected_did
    {
        return Err(ApiError::BadRequest(
            "proof.jwt sub does not match token subject".to_string(),
        ));
    }
    if let Some(exp) = claims.exp
        && exp < Utc::now().timestamp()
    {
        return Err(ApiError::BadRequest("proof.jwt has expired".to_string()));
    }

    let verification_context = resolve_verification_context(state, expected_did, &header.kid)
        .await
        .map_err(|(error, _)| error)?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| ApiError::BadRequest("proof.jwt signature length is invalid".to_string()))?;
    verification_context
        .verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| ApiError::BadRequest("proof.jwt signature verification failed".to_string()))?;

    Ok(header.kid)
}

#[derive(Debug)]
struct Oidc4VciCredentialIssueResult {
    status: StatusCode,
    response: Oidc4VciCredentialResponse,
}

async fn issue_oidc4vci_credential_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<Oidc4VciCredentialRequest>,
) -> Response {
    let credential_configuration_id = request.credential_configuration_id.clone();
    let credential_configuration_ids = request.credential_configuration_ids.clone();
    let proof_type = requested_oidc4vci_proof_type(&request);
    let request_format = request.format.clone();
    let deferred = request.deferred;
    let has_authorization = headers.contains_key(axum::http::header::AUTHORIZATION);

    let result = issue_oidc4vci_credential_internal(State(state), headers, Json(request)).await;
    if let Err(error) = &result {
        warn!(
            event = "oidc4vci_credential_issue",
            result = "rejected",
            reason = %api_error_message(error),
            credential_configuration_id = ?credential_configuration_id,
            credential_configuration_ids = ?credential_configuration_ids,
            request_format = %request_format,
            proof_type = %proof_type,
            deferred = ?deferred,
            has_authorization = has_authorization,
            "oidc4vci credential issue rejected"
        );
    }
    match result {
        Ok(issued) => (issued.status, Json(issued.response)).into_response(),
        Err(error) => oidc4vci_credential_error_response(error),
    }
}

#[cfg(test)]
async fn issue_oidc4vci_credential(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<Oidc4VciCredentialRequest>,
) -> Result<Json<Oidc4VciCredentialResponse>, ApiError> {
    let issued = issue_oidc4vci_credential_internal(State(state), headers, Json(request)).await?;
    Ok(Json(issued.response))
}

async fn issue_oidc4vci_credential_internal(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<Oidc4VciCredentialRequest>,
) -> Result<Oidc4VciCredentialIssueResult, ApiError> {
    state.maybe_cleanup_expired_auth_state().await?;
    let deferred_requested = request.deferred.unwrap_or(false);
    let resolved_request =
        resolve_oidc4vci_credential_request(&request, state.oidc4vci_legacy_contract_compat)?;
    if resolved_request.contract_mode == Oidc4VciContractMode::Legacy {
        warn!(
            event = "oidc4vci_legacy_contract",
            result = "accepted",
            message = "legacy vc+sd-jwt credential request contract is deprecated; migrate to dc+sd-jwt + proofs.jwt",
            "received legacy oidc4vci credential issuance request"
        );
    }

    let request_items = resolve_oidc4vci_request_items(&request)?;
    for item in &request_items {
        if !state
            .oidc4vci_supported_credentials
            .contains_key(&item.credential_configuration_id)
        {
            return Err(ApiError::BadRequest(format!(
                "unsupported credential_configuration_id: {}",
                item.credential_configuration_id
            )));
        }
    }

    let access_token_claims = validate_oidc4vci_access_token(&state, &headers)?;
    for item in &request_items {
        validate_credential_authorization_details(
            access_token_claims.authorization_details.as_deref(),
            &item.credential_configuration_id,
            item.credential_identifier.as_deref(),
        )?;
        let expected_scope = format!("credential:{}", item.credential_configuration_id);
        if !access_token_claims.scope.as_deref().is_some_and(|scope| {
            scope
                .split_whitespace()
                .any(|scope_item| scope_item == expected_scope)
        }) {
            return Err(ApiError::BadRequest(
                "access_token scope does not allow requested credential configuration".to_string(),
            ));
        }
    }

    let session_id = access_token_claims
        .issuance_session_id
        .clone()
        .ok_or_else(|| {
            ApiError::BadRequest("access_token missing issuance session binding".to_string())
        })?;
    let nonce_record = state
        .oidc4vci_nonce_store
        .read()
        .await
        .get(&session_id)
        .cloned()
        .ok_or_else(|| {
            ApiError::BadRequest("c_nonce session not found for access_token".to_string())
        })?;
    if Utc::now() > nonce_record.expires_at {
        state.oidc4vci_nonce_store.write().await.remove(&session_id);
        return Err(ApiError::BadRequest("c_nonce has expired".to_string()));
    }

    let mut proof_verification_method_ids = Vec::with_capacity(resolved_request.proof_jwts.len());
    for proof_jwt in &resolved_request.proof_jwts {
        let verification_method_id = verify_oidc4vci_proof_jwt(
            &state,
            proof_jwt,
            &access_token_claims.sub,
            &nonce_record.c_nonce,
        )
        .await?;
        proof_verification_method_ids.push(verification_method_id);
    }

    let (next_c_nonce, next_c_nonce_expires_in) = state
        .rotate_oidc4vci_c_nonce(&session_id, &nonce_record.client_id, &nonce_record.c_nonce)
        .await?;

    let credential_subject = match request.credential_subject {
        Some(value) => {
            if !value.is_object() {
                return Err(ApiError::BadRequest(
                    "credential_subject must be a JSON object".to_string(),
                ));
            }
            value
        }
        None => json!({
            "id": access_token_claims.sub
        }),
    };

    if deferred_requested {
        let now = Utc::now();
        let expires_at = now + Duration::seconds(state.access_token_ttl_seconds);
        let transaction_id = format!("deferred-{}", Uuid::new_v4());
        let acceptance_token = if state.oidc4vci_deferred_legacy_compat {
            Some(sign_jwt(
                &Oidc4VciDeferredAcceptanceClaims {
                    iss: state.issuer.clone(),
                    sub: access_token_claims.sub.clone(),
                    aud: state.issuer.clone(),
                    exp: expires_at.timestamp(),
                    iat: now.timestamp(),
                    jti: Uuid::new_v4().to_string(),
                    token_use: "deferred_acceptance".to_string(),
                    client_id: access_token_claims.client_id.clone(),
                    transaction_id: transaction_id.clone(),
                },
                "at+jwt",
                state.active_signing_key()?,
            )?)
        } else {
            None
        };
        let deferred_record = Oidc4VciDeferredIssuanceRecord {
            transaction_id: transaction_id.clone(),
            format: resolved_request.format.clone(),
            contract_mode: resolved_request.contract_mode,
            subject_did: access_token_claims.sub.clone(),
            client_id: access_token_claims.client_id.clone(),
            issuance_session_id: session_id.clone(),
            credential_subject,
            request_items: request_items.clone(),
            proof_verification_method_ids,
            expires_at,
        };
        state
            .oidc4vci_deferred_issuance_store
            .write()
            .await
            .insert(transaction_id.clone(), deferred_record);

        info!(
            event = "oidc4vci_credential_issue",
            result = "accepted",
            reason = "deferred_issuance",
            did = %access_token_claims.sub,
            client_id = %access_token_claims.client_id,
            request_item_count = request_items.len(),
            proof_count = resolved_request.proof_jwts.len(),
            transaction_id = %transaction_id,
            c_nonce_expires_in = next_c_nonce_expires_in,
            "accepted oidc4vci deferred issuance request"
        );

        return Ok(Oidc4VciCredentialIssueResult {
            status: if state.oidc4vci_deferred_legacy_compat {
                StatusCode::OK
            } else {
                StatusCode::ACCEPTED
            },
            response: Oidc4VciCredentialResponse {
                format: resolved_request.format.clone(),
                credential: None,
                credentials: None,
                deferred: true,
                transaction_id: Some(transaction_id),
                acceptance_token,
                c_nonce: Some(next_c_nonce),
                c_nonce_expires_in: Some(next_c_nonce_expires_in),
            },
        });
    }

    let (credential, credentials) = issue_oidc4vci_credentials_for_request_items(
        &state,
        Oidc4VciCredentialIssuanceInput {
            format: &resolved_request.format,
            contract_mode: resolved_request.contract_mode,
            subject_did: &access_token_claims.sub,
            client_id: &access_token_claims.client_id,
            credential_subject: &credential_subject,
            request_items: &request_items,
            proof_verification_method_ids: &proof_verification_method_ids,
        },
    )
    .await?;

    info!(
        event = "oidc4vci_credential_issue",
        result = "success",
        reason = "credential_issued",
        did = %access_token_claims.sub,
        client_id = %access_token_claims.client_id,
        scope = ?access_token_claims.scope,
        request_item_count = request_items.len(),
        proof_count = proof_verification_method_ids.len(),
        access_token_aud = %access_token_claims.aud,
        access_token_iss = %access_token_claims.iss,
        access_token_jti = %access_token_claims.jti,
        access_token_iat = access_token_claims.iat,
        c_nonce_expires_in = next_c_nonce_expires_in,
        "issued oidc4vci credential(s)"
    );

    Ok(Oidc4VciCredentialIssueResult {
        status: StatusCode::OK,
        response: Oidc4VciCredentialResponse {
            format: resolved_request.format,
            credential,
            credentials,
            deferred: false,
            transaction_id: None,
            acceptance_token: None,
            c_nonce: Some(next_c_nonce),
            c_nonce_expires_in: Some(next_c_nonce_expires_in),
        },
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
struct Oidc4VciNonceRequest {
    #[serde(default)]
    #[serde(alias = "cNonce")]
    c_nonce: Option<String>,
}

#[derive(Debug, Serialize)]
struct Oidc4VciNonceResponse {
    c_nonce: String,
    c_nonce_expires_in: u64,
}

#[derive(Debug, Serialize)]
struct Oidc4VciNonceErrorResponse {
    error: String,
    error_description: String,
}

async fn issue_oidc4vci_nonce_get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    issue_oidc4vci_nonce_response(state, headers, None).await
}

async fn issue_oidc4vci_nonce_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Option<Json<Oidc4VciNonceRequest>>,
) -> Response {
    let requested_nonce = payload.and_then(|Json(request)| request.c_nonce);
    issue_oidc4vci_nonce_response(state, headers, requested_nonce).await
}

async fn issue_oidc4vci_nonce_response(
    state: AppState,
    headers: HeaderMap,
    requested_nonce: Option<String>,
) -> Response {
    match issue_oidc4vci_nonce_internal(&state, &headers, requested_nonce).await {
        Ok(response) => Json(response).into_response(),
        Err(error) => oidc4vci_nonce_error_response(error),
    }
}

async fn issue_oidc4vci_nonce_internal(
    state: &AppState,
    headers: &HeaderMap,
    requested_nonce: Option<String>,
) -> Result<Oidc4VciNonceResponse, ApiError> {
    state.maybe_cleanup_expired_auth_state().await?;

    let access_token_claims = validate_oidc4vci_access_token(state, headers)?;
    let session_id = access_token_claims
        .issuance_session_id
        .clone()
        .ok_or_else(|| {
            ApiError::BadRequest("access_token missing issuance session binding".to_string())
        })?;
    let nonce_record = state
        .oidc4vci_nonce_store
        .read()
        .await
        .get(&session_id)
        .cloned()
        .ok_or_else(|| {
            ApiError::BadRequest("c_nonce session not found for access_token".to_string())
        })?;
    if Utc::now() > nonce_record.expires_at {
        state.oidc4vci_nonce_store.write().await.remove(&session_id);
        return Err(ApiError::BadRequest("c_nonce has expired".to_string()));
    }

    let previous_nonce = if let Some(requested_nonce) = requested_nonce {
        ensure_non_empty("c_nonce", &requested_nonce)?;
        requested_nonce
    } else {
        nonce_record.c_nonce
    };
    let (c_nonce, c_nonce_expires_in) = state
        .rotate_oidc4vci_c_nonce(
            &session_id,
            &access_token_claims.client_id,
            previous_nonce.as_str(),
        )
        .await?;
    info!(
        event = "oidc4vci_nonce_issue",
        result = "success",
        client_id = %access_token_claims.client_id,
        did = %access_token_claims.sub,
        session_id = %session_id,
        c_nonce_expires_in = c_nonce_expires_in,
        "issued oidc4vci c_nonce from nonce endpoint"
    );
    Ok(Oidc4VciNonceResponse {
        c_nonce,
        c_nonce_expires_in,
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Oidc4VciDeferredCredentialQuery {
    #[serde(default)]
    #[serde(alias = "transaction_id")]
    transaction_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Oidc4VciDeferredCredentialRequest {
    #[serde(alias = "transaction_id")]
    transaction_id: String,
}

async fn issue_oidc4vci_deferred_credential_get_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<Oidc4VciDeferredCredentialQuery>,
) -> Response {
    match issue_oidc4vci_deferred_credential_get(State(state), headers, Query(query)).await {
        Ok(response) => response.into_response(),
        Err(error) => oidc4vci_credential_error_response(error),
    }
}

async fn issue_oidc4vci_deferred_credential_post_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<Oidc4VciDeferredCredentialQuery>,
    payload: Option<Json<Oidc4VciDeferredCredentialRequest>>,
) -> Response {
    match issue_oidc4vci_deferred_credential_post(State(state), headers, Query(query), payload)
        .await
    {
        Ok(response) => response.into_response(),
        Err(error) => oidc4vci_credential_error_response(error),
    }
}

async fn issue_oidc4vci_deferred_credential_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<Oidc4VciDeferredCredentialQuery>,
) -> Result<Json<Oidc4VciCredentialResponse>, ApiError> {
    state.maybe_cleanup_expired_auth_state().await?;
    if !state.oidc4vci_deferred_legacy_compat {
        return Err(ApiError::BadRequest(
            "GET deferred-credentials transport is disabled in strict mode; use POST with transaction_id body".to_string(),
        ));
    }
    let transaction_id = query.transaction_id.ok_or_else(|| {
        ApiError::BadRequest(
            "transaction_id is required for deferred-credentials compatibility mode".to_string(),
        )
    })?;
    ensure_non_empty("transaction_id", &transaction_id)?;

    let acceptance_claims = validate_oidc4vci_deferred_acceptance_token(&state, &headers)?;
    if acceptance_claims.transaction_id != transaction_id {
        return Err(ApiError::BadRequest(
            "transaction_id does not match acceptance_token".to_string(),
        ));
    }
    issue_oidc4vci_deferred_credential_internal(
        &state,
        transaction_id,
        &acceptance_claims.sub,
        &acceptance_claims.client_id,
        None,
    )
    .await
}

async fn issue_oidc4vci_deferred_credential_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<Oidc4VciDeferredCredentialQuery>,
    payload: Option<Json<Oidc4VciDeferredCredentialRequest>>,
) -> Result<Json<Oidc4VciCredentialResponse>, ApiError> {
    state.maybe_cleanup_expired_auth_state().await?;
    if state.oidc4vci_deferred_legacy_compat {
        let transaction_id = payload
            .map(|Json(payload)| payload.transaction_id)
            .or(query.transaction_id)
            .ok_or_else(|| {
                ApiError::BadRequest(
                    "transaction_id is required for deferred-credentials compatibility mode"
                        .to_string(),
                )
            })?;
        ensure_non_empty("transaction_id", &transaction_id)?;
        let acceptance_claims = validate_oidc4vci_deferred_acceptance_token(&state, &headers)?;
        if acceptance_claims.transaction_id != transaction_id {
            return Err(ApiError::BadRequest(
                "transaction_id does not match acceptance_token".to_string(),
            ));
        }
        return issue_oidc4vci_deferred_credential_internal(
            &state,
            transaction_id,
            &acceptance_claims.sub,
            &acceptance_claims.client_id,
            None,
        )
        .await;
    }

    let Json(payload) = payload.ok_or_else(|| {
        ApiError::BadRequest(
            "transaction_id JSON body is required for deferred-credentials strict mode".to_string(),
        )
    })?;
    ensure_non_empty("transaction_id", &payload.transaction_id)?;

    let access_token_claims = validate_oidc4vci_access_token(&state, &headers)?;
    let issuance_session_id = access_token_claims
        .issuance_session_id
        .clone()
        .ok_or_else(|| {
            ApiError::BadRequest("access_token missing issuance session binding".to_string())
        })?;
    issue_oidc4vci_deferred_credential_internal(
        &state,
        payload.transaction_id,
        &access_token_claims.sub,
        &access_token_claims.client_id,
        Some(issuance_session_id.as_str()),
    )
    .await
}

async fn issue_oidc4vci_deferred_credential_internal(
    state: &AppState,
    transaction_id: String,
    expected_subject_did: &str,
    expected_client_id: &str,
    expected_issuance_session_id: Option<&str>,
) -> Result<Json<Oidc4VciCredentialResponse>, ApiError> {
    let deferred_record = state
        .oidc4vci_deferred_issuance_store
        .read()
        .await
        .get(&transaction_id)
        .cloned()
        .ok_or_else(|| {
            ApiError::BadRequest("deferred transaction not found or already consumed".to_string())
        })?;
    if Utc::now() > deferred_record.expires_at {
        state
            .oidc4vci_deferred_issuance_store
            .write()
            .await
            .remove(&transaction_id);
        return Err(ApiError::BadRequest(
            "deferred transaction has expired".to_string(),
        ));
    }
    if deferred_record.client_id != expected_client_id
        || deferred_record.subject_did != expected_subject_did
    {
        return Err(ApiError::BadRequest(
            "deferred transaction binding does not match token subject/client".to_string(),
        ));
    }
    if let Some(expected_session_id) = expected_issuance_session_id
        && deferred_record.issuance_session_id != expected_session_id
    {
        return Err(ApiError::BadRequest(
            "deferred transaction binding does not match access_token issuance session".to_string(),
        ));
    }

    let consumed_record = state
        .oidc4vci_deferred_issuance_store
        .write()
        .await
        .remove(&transaction_id)
        .ok_or_else(|| ApiError::Conflict("deferred transaction already consumed".to_string()))?;

    let issuance_result = issue_oidc4vci_credentials_for_request_items(
        state,
        Oidc4VciCredentialIssuanceInput {
            format: &consumed_record.format,
            contract_mode: consumed_record.contract_mode,
            subject_did: &consumed_record.subject_did,
            client_id: &consumed_record.client_id,
            credential_subject: &consumed_record.credential_subject,
            request_items: &consumed_record.request_items,
            proof_verification_method_ids: &consumed_record.proof_verification_method_ids,
        },
    )
    .await;

    let (credential, credentials) = match issuance_result {
        Ok(value) => value,
        Err(error) => {
            state
                .oidc4vci_deferred_issuance_store
                .write()
                .await
                .insert(transaction_id.clone(), consumed_record);
            return Err(error);
        }
    };

    info!(
        event = "oidc4vci_deferred_credential_issue",
        result = "success",
        did = %expected_subject_did,
        client_id = %expected_client_id,
        transaction_id = %transaction_id,
        "completed oidc4vci deferred credential issuance"
    );

    Ok(Json(Oidc4VciCredentialResponse {
        format: consumed_record.format,
        credential,
        credentials,
        deferred: false,
        transaction_id: None,
        acceptance_token: None,
        c_nonce: None,
        c_nonce_expires_in: None,
    }))
}

fn oidc4vci_nonce_error_response(error: ApiError) -> Response {
    let (status, error_code, description) = match error {
        ApiError::BadRequest(message) => {
            let error_code = if message.contains("Authorization")
                || message.contains("access_token signature")
                || message.contains("access_token token_use")
                || message.contains("access_token has expired")
                || message.contains("access_token missing issuance session binding")
                || message.contains("c_nonce session not found for access_token")
            {
                "invalid_token"
            } else if message.contains("c_nonce") {
                "invalid_proof"
            } else {
                "invalid_request"
            };
            (StatusCode::BAD_REQUEST, error_code, message)
        }
        ApiError::Conflict(message) | ApiError::NotFound(message) => {
            (StatusCode::BAD_REQUEST, "invalid_request", message)
        }
        ApiError::TooManyRequests(message) => (
            StatusCode::TOO_MANY_REQUESTS,
            "slow_down",
            format!("rate limited: {message}"),
        ),
        ApiError::ServiceUnavailable(message) | ApiError::Upstream(message) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            message,
        ),
        ApiError::Internal(message) => (StatusCode::INTERNAL_SERVER_ERROR, "server_error", message),
    };

    (
        status,
        Json(Oidc4VciNonceErrorResponse {
            error: error_code.to_string(),
            error_description: description,
        }),
    )
        .into_response()
}

#[derive(Debug, Serialize)]
struct Oidc4VciCredentialErrorResponse {
    error: String,
    error_description: String,
}

fn map_oidc4vci_credential_bad_request(message: &str) -> (StatusCode, &'static str) {
    let normalized = message.to_ascii_lowercase();
    if normalized.contains("already consumed") {
        return (StatusCode::CONFLICT, "invalid_grant");
    }
    if normalized.contains("authorization")
        || normalized.contains("access_token")
        || normalized.contains("acceptance_token")
    {
        return (StatusCode::UNAUTHORIZED, "invalid_token");
    }
    if normalized.contains("unsupported credential_configuration_id")
        || normalized.contains("unsupported format")
    {
        return (StatusCode::BAD_REQUEST, "unsupported_credential_type");
    }
    if normalized.contains("proof")
        || normalized.contains("c_nonce")
        || normalized.contains("nonce")
    {
        return (StatusCode::BAD_REQUEST, "invalid_proof");
    }
    (StatusCode::BAD_REQUEST, "invalid_request")
}

fn oidc4vci_credential_error_response(error: ApiError) -> Response {
    let (status, error_code, description) = match error {
        ApiError::BadRequest(message) => {
            let (status, error_code) = map_oidc4vci_credential_bad_request(&message);
            (status, error_code, message)
        }
        ApiError::Conflict(message) => (StatusCode::CONFLICT, "invalid_grant", message),
        ApiError::NotFound(message) => (StatusCode::BAD_REQUEST, "invalid_request", message),
        ApiError::TooManyRequests(message) => (
            StatusCode::TOO_MANY_REQUESTS,
            "slow_down",
            format!("rate limited: {message}"),
        ),
        ApiError::ServiceUnavailable(message) | ApiError::Upstream(message) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            message,
        ),
        ApiError::Internal(message) => (StatusCode::INTERNAL_SERVER_ERROR, "server_error", message),
    };

    (
        status,
        Json(Oidc4VciCredentialErrorResponse {
            error: error_code.to_string(),
            error_description: description,
        }),
    )
        .into_response()
}

async fn jwks(State(state): State<AppState>) -> Json<serde_json::Value> {
    let keys: Vec<_> = state
        .token_signing_keys
        .iter()
        .map(|item| item.jwk.clone())
        .collect();
    Json(json!({
        "keys": keys
    }))
}

#[derive(Debug, Deserialize)]
struct AuthorizeQuery {
    #[serde(default = "default_response_type")]
    response_type: String,
    client_id: String,
    redirect_uri: String,
    state: Option<String>,
    scope: Option<String>,
    nonce: Option<String>,
    did: Option<String>,
    domain: Option<String>,
    authorization_details: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    code: Option<String>,
}

fn default_response_type() -> String {
    "code".to_string()
}

async fn authorize(
    State(state): State<AppState>,
    Query(query): Query<AuthorizeQuery>,
) -> Result<Response, ApiError> {
    if query.response_type != "code" {
        return Err(ApiError::BadRequest(
            "unsupported response_type, expected code".to_string(),
        ));
    }
    if query.client_id.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "client_id must not be empty".to_string(),
        ));
    }
    validate_redirect_uri(&query.redirect_uri)?;
    let pkce = normalize_pkce_params(
        query.code_challenge.as_deref(),
        query.code_challenge_method.as_deref(),
    )?;
    let authorization_servers = oidc4vci_authorization_servers(&state);
    let authorization_details = parse_authorization_details_query(
        query.authorization_details.as_deref(),
        state.oidc4vci_supported_credentials.as_ref(),
        state.oidc4vci_legacy_contract_compat,
        authorization_servers.as_slice(),
    )?;

    if let Some(code) = query.code.as_deref() {
        return authorize_with_code(state, &query, code).await;
    }

    let (did, domain) = match (&query.did, &query.domain) {
        (Some(did), Some(domain)) if !did.trim().is_empty() && !domain.trim().is_empty() => {
            (did.clone(), domain.clone())
        }
        _ => {
            return Err(ApiError::BadRequest(
                "did and domain are required to initiate DID-auth challenge".to_string(),
            ));
        }
    };

    let did_auth_request = json!({
        "did": did,
        "clientId": query.client_id,
        "domain": domain,
        "audience": query.client_id,
        "redirectUri": query.redirect_uri,
        "state": query.state,
        "scope": query.scope,
        "nonce": query.nonce,
        "authorizationDetails": authorization_details,
        "codeChallenge": pkce.as_ref().map(|item| item.code_challenge.clone()),
        "codeChallengeMethod": pkce.as_ref().map(|item| item.code_challenge_method.clone())
    });

    Ok(Json(json!({
        "status": "challenge_required",
        "responseType": query.response_type,
        "clientId": query.client_id,
        "redirectUri": query.redirect_uri,
        "state": query.state,
        "scope": query.scope,
        "nonce": query.nonce,
        "didAuthRequest": did_auth_request,
        "next": {
            "challengeEndpoint": "/did/challenge",
            "verifyEndpoint": "/did/verify",
            "tokenEndpoint": "/token"
        }
    }))
    .into_response())
}

async fn authorize_with_code(
    state: AppState,
    query: &AuthorizeQuery,
    code: &str,
) -> Result<Response, ApiError> {
    state.maybe_cleanup_expired_auth_state().await?;
    let auth_code = state
        .auth_state_backend
        .auth_code_get(code)
        .await?
        .ok_or_else(|| ApiError::BadRequest("invalid authorization code".to_string()))?;

    if Utc::now() > auth_code.expires_at {
        state.auth_state_backend.auth_code_delete(code).await?;
        return Err(ApiError::BadRequest(
            "authorization code has expired".to_string(),
        ));
    }

    if auth_code.client_id != query.client_id {
        return Err(ApiError::BadRequest(
            "client_id does not match authorization code".to_string(),
        ));
    }

    if let Some(expected_redirect_uri) = auth_code.redirect_uri.as_deref()
        && expected_redirect_uri != query.redirect_uri
    {
        return Err(ApiError::BadRequest(
            "redirect_uri does not match authorization code".to_string(),
        ));
    }

    let state_value = query.state.as_deref().or(auth_code.state.as_deref());
    let redirect_url = build_redirect_url(&query.redirect_uri, code, state_value)?;
    info!(
        event = "oidc_authorize_redirect",
        result = "success",
        reason = "authorization_code_redirect",
        client_id = %query.client_id,
        did = %auth_code.did,
        redirect_uri = %query.redirect_uri,
        "issuing authorization redirect"
    );
    Ok(Redirect::temporary(&redirect_url).into_response())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
struct Oidc4VpRequestObjectClaims {
    iss: String,
    aud: String,
    client_id: String,
    response_uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    redirect_uri: Option<String>,
    response_type: String,
    response_mode: String,
    nonce: String,
    state: String,
    session_id: String,
    transaction_id: String,
    iat: i64,
    exp: i64,
    jti: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    presentation_definition: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dcql: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct JwtDecodedHeader {
    alg: String,
    kid: String,
}

fn validate_oidc4vp_response_mode(response_mode: &str) -> Result<(), ApiError> {
    if matches!(response_mode, "direct_post" | "direct_post.jwt") {
        return Ok(());
    }
    Err(ApiError::BadRequest(
        "unsupported response_mode for OIDC4VP request object (expected direct_post or direct_post.jwt)"
            .to_string(),
    ))
}

fn ensure_non_empty(name: &str, value: &str) -> Result<(), ApiError> {
    if value.trim().is_empty() {
        return Err(ApiError::BadRequest(format!("{name} must not be empty")));
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct PkceParams {
    code_challenge: String,
    code_challenge_method: String,
}

fn normalize_pkce_params(
    code_challenge: Option<&str>,
    code_challenge_method: Option<&str>,
) -> Result<Option<PkceParams>, ApiError> {
    match (code_challenge, code_challenge_method) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err(ApiError::BadRequest(
            "code_challenge is required when code_challenge_method is provided".to_string(),
        )),
        (Some(raw_challenge), method) => {
            let challenge = raw_challenge.trim();
            if challenge.is_empty() {
                return Err(ApiError::BadRequest(
                    "code_challenge must not be empty".to_string(),
                ));
            }
            validate_pkce_value("code_challenge", challenge)?;
            let resolved_method = method.unwrap_or(PKCE_CODE_CHALLENGE_METHOD_S256).trim();
            if resolved_method != PKCE_CODE_CHALLENGE_METHOD_S256 {
                return Err(ApiError::BadRequest(
                    "unsupported code_challenge_method, expected S256".to_string(),
                ));
            }
            Ok(Some(PkceParams {
                code_challenge: challenge.to_string(),
                code_challenge_method: resolved_method.to_string(),
            }))
        }
    }
}

fn validate_pkce_value(name: &str, value: &str) -> Result<(), ApiError> {
    let length = value.chars().count();
    if !(PKCE_CODE_MIN_LENGTH..=PKCE_CODE_MAX_LENGTH).contains(&length) {
        return Err(ApiError::BadRequest(format!(
            "{name} length must be between {PKCE_CODE_MIN_LENGTH} and {PKCE_CODE_MAX_LENGTH} characters"
        )));
    }
    if !value.chars().all(|character| {
        character.is_ascii_alphanumeric() || matches!(character, '-' | '.' | '_' | '~')
    }) {
        return Err(ApiError::BadRequest(format!(
            "{name} contains unsupported characters"
        )));
    }
    Ok(())
}

fn verify_pkce_s256(code_challenge: &str, code_verifier: &str) -> bool {
    let digest = Sha256::digest(code_verifier.as_bytes());
    let derived = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    derived == code_challenge
}

fn normalize_optional_uri(
    field_name: &str,
    value: Option<&str>,
) -> Result<Option<String>, ApiError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ApiError::BadRequest(format!(
            "{field_name} must not be empty"
        )));
    }
    validate_redirect_uri(trimmed)?;
    Ok(Some(trimmed.to_string()))
}

fn resolve_oidc4vp_response_uri_binding(
    legacy_redirect_uri_compat: bool,
    response_uri: Option<&str>,
    redirect_uri: Option<&str>,
) -> Result<(String, Option<String>), ApiError> {
    let normalized_response_uri = normalize_optional_uri("response_uri", response_uri)?;
    let normalized_redirect_uri = normalize_optional_uri("redirect_uri", redirect_uri)?;

    match (&normalized_response_uri, &normalized_redirect_uri) {
        (Some(response_uri), Some(redirect_uri)) if response_uri != redirect_uri => {
            Err(ApiError::BadRequest(
                "response_uri and redirect_uri must match when both are provided".to_string(),
            ))
        }
        (Some(response_uri), _) => Ok((response_uri.clone(), normalized_redirect_uri)),
        (None, Some(redirect_uri)) if legacy_redirect_uri_compat => {
            Ok((redirect_uri.clone(), Some(redirect_uri.clone())))
        }
        (None, Some(_)) => Err(ApiError::BadRequest(
            "response_uri is required when legacy redirect_uri compatibility is disabled"
                .to_string(),
        )),
        (None, None) => Err(ApiError::BadRequest("response_uri is required".to_string())),
    }
}

fn decode_and_verify_jwt(state: &AppState, token: &str) -> Result<serde_json::Value, ApiError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(ApiError::BadRequest(
            "request_object is not a valid compact JWT".to_string(),
        ));
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);

    let header_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| {
            ApiError::BadRequest("request_object header is invalid base64url".to_string())
        })?;
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| {
            ApiError::BadRequest("request_object payload is invalid base64url".to_string())
        })?;
    let signature_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| {
            ApiError::BadRequest("request_object signature is invalid base64url".to_string())
        })?;

    let header: JwtDecodedHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| ApiError::BadRequest("request_object header is not valid JSON".to_string()))?;
    if header.alg != "EdDSA" {
        return Err(ApiError::BadRequest(
            "request_object must use EdDSA signing".to_string(),
        ));
    }
    let signing_key = state
        .token_signing_keys
        .iter()
        .find(|candidate| candidate.kid == header.kid)
        .ok_or_else(|| ApiError::BadRequest("request_object kid is unknown".to_string()))?;

    let signature = Signature::from_slice(&signature_bytes).map_err(|_| {
        ApiError::BadRequest("request_object signature has invalid length".to_string())
    })?;
    signing_key
        .signing_key
        .verifying_key()
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| {
            ApiError::BadRequest("request_object signature verification failed".to_string())
        })?;

    serde_json::from_slice(&payload_bytes)
        .map_err(|_| ApiError::BadRequest("request_object payload is not valid JSON".to_string()))
}

async fn decode_and_verify_oidc4vp_direct_post_jwt(
    state: &AppState,
    response_jwt: &str,
) -> Result<serde_json::Value, ApiError> {
    let parts: Vec<&str> = response_jwt.split('.').collect();
    if parts.len() == 5 {
        return Err(ApiError::BadRequest(
            "encrypted direct_post.jwt responses are not enabled".to_string(),
        ));
    }
    if parts.len() != 3 {
        return Err(ApiError::BadRequest(
            "direct_post.jwt is not a valid compact JWT".to_string(),
        ));
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let header_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| {
            ApiError::BadRequest("direct_post.jwt header is invalid base64url".to_string())
        })?;
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| {
            ApiError::BadRequest("direct_post.jwt payload is invalid base64url".to_string())
        })?;
    let signature_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| {
            ApiError::BadRequest("direct_post.jwt signature is invalid base64url".to_string())
        })?;

    let header: JwtDecodedHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| ApiError::BadRequest("direct_post.jwt header is invalid JSON".to_string()))?;
    if header.alg != "EdDSA" {
        return Err(ApiError::BadRequest(
            "direct_post.jwt must use EdDSA".to_string(),
        ));
    }
    ensure_non_empty("direct_post.jwt.kid", &header.kid)?;

    let signature = Signature::from_slice(&signature_bytes).map_err(|_| {
        ApiError::BadRequest("direct_post.jwt signature length is invalid".to_string())
    })?;
    if let Some(signing_key) = state
        .token_signing_keys
        .iter()
        .find(|candidate| candidate.kid == header.kid)
    {
        signing_key
            .signing_key
            .verifying_key()
            .verify(signing_input.as_bytes(), &signature)
            .map_err(|_| {
                ApiError::BadRequest("direct_post.jwt signature verification failed".to_string())
            })?;
    } else {
        let Some((did, _)) = header.kid.split_once('#') else {
            return Err(ApiError::BadRequest(
                "direct_post.jwt kid must be a DID URL with fragment".to_string(),
            ));
        };
        let verification_context = resolve_verification_context(state, did, &header.kid)
            .await
            .map_err(|(error, _)| error)?;
        verification_context
            .verifying_key
            .verify(signing_input.as_bytes(), &signature)
            .map_err(|_| {
                ApiError::BadRequest("direct_post.jwt signature verification failed".to_string())
            })?;
    }

    serde_json::from_slice(&payload_bytes)
        .map_err(|_| ApiError::BadRequest("direct_post.jwt claims are invalid JSON".to_string()))
}

async fn create_oidc4vp_request_object(
    State(state): State<AppState>,
    Json(request): Json<Oidc4VpRequestObjectRequest>,
) -> Result<Json<Oidc4VpRequestObjectResponse>, ApiError> {
    state.maybe_cleanup_expired_auth_state().await?;

    ensure_non_empty("client_id", &request.client_id)?;
    ensure_non_empty("nonce", &request.nonce)?;
    ensure_non_empty("state", &request.state)?;
    ensure_non_empty("session_id", &request.session_id)?;
    let (response_uri, legacy_redirect_uri) = resolve_oidc4vp_response_uri_binding(
        state.oidc4vp_legacy_redirect_uri_compat,
        request.response_uri.as_deref(),
        request.redirect_uri.as_deref(),
    )?;
    validate_oidc4vp_response_mode(&request.response_mode)?;
    validate_oidc4vp_query_mode(
        request.presentation_definition.as_ref(),
        request.dcql.as_ref(),
    )?;

    let ttl_seconds = request
        .expires_in_seconds
        .unwrap_or(state.oidc4vp_request_object_ttl_seconds);
    if !(30..=MAX_OIDC4VP_REQUEST_OBJECT_TTL_SECONDS).contains(&ttl_seconds) {
        return Err(ApiError::BadRequest(format!(
            "expires_in_seconds must be between 30 and {}",
            MAX_OIDC4VP_REQUEST_OBJECT_TTL_SECONDS
        )));
    }

    let now = Utc::now();
    let expires_at = now + Duration::seconds(ttl_seconds);
    let request_object_id = Uuid::new_v4().to_string();
    let transaction_id = Uuid::new_v4().to_string();
    if let Some(audience_override) = request.audience.as_deref() {
        ensure_non_empty("audience", audience_override)?;
        if audience_override != request.client_id {
            return Err(ApiError::BadRequest(
                "audience override is not supported; request_object aud is derived from client_id"
                    .to_string(),
            ));
        }
    }
    let signing_key = state.active_signing_key()?;
    let claims = Oidc4VpRequestObjectClaims {
        iss: state.issuer.clone(),
        aud: request.client_id.clone(),
        client_id: request.client_id.clone(),
        response_uri: response_uri.clone(),
        redirect_uri: legacy_redirect_uri.clone(),
        response_type: "vp_token".to_string(),
        response_mode: request.response_mode.clone(),
        nonce: request.nonce.clone(),
        state: request.state.clone(),
        session_id: request.session_id.clone(),
        transaction_id: transaction_id.clone(),
        iat: now.timestamp(),
        exp: expires_at.timestamp(),
        jti: request_object_id.clone(),
        scope: request.scope.clone(),
        presentation_definition: request.presentation_definition.clone(),
        dcql: request.dcql.clone(),
    };
    let request_object = sign_jwt(&claims, "oauth-authz-req+jwt", signing_key)?;
    let request_uri = format!("urn:ietf:params:oauth:request_uri:{request_object_id}");

    let record = Oidc4VpRequestObjectRecord {
        request_object_id: request_object_id.clone(),
        transaction_id: transaction_id.clone(),
        client_id: request.client_id.clone(),
        response_uri: response_uri.clone(),
        response_mode: request.response_mode.clone(),
        nonce: request.nonce.clone(),
        state: request.state.clone(),
        session_id: request.session_id.clone(),
        scope: request.scope.clone(),
        presentation_definition: request.presentation_definition.clone(),
        dcql: request.dcql.clone(),
        expires_at,
        used: false,
    };
    state
        .oidc4vp_request_objects
        .write()
        .await
        .insert(request_object_id.clone(), record);

    Ok(Json(Oidc4VpRequestObjectResponse {
        request_object,
        request_uri,
        request_object_id,
        transaction_id,
        response_uri,
        expires_at,
        nonce: request.nonce,
        state: request.state,
        session_id: request.session_id,
    }))
}

async fn validate_oidc4vp_request_object(
    State(state): State<AppState>,
    Json(request): Json<Oidc4VpValidateRequestObjectRequest>,
) -> Result<Json<Oidc4VpValidateRequestObjectResponse>, ApiError> {
    state.maybe_cleanup_expired_auth_state().await?;

    ensure_non_empty("request_object_id", &request.request_object_id)?;
    ensure_non_empty("request_object", &request.request_object)?;
    ensure_non_empty("client_id", &request.client_id)?;
    ensure_non_empty("nonce", &request.nonce)?;
    ensure_non_empty("state", &request.state)?;
    ensure_non_empty("session_id", &request.session_id)?;
    let (response_uri, _) = resolve_oidc4vp_response_uri_binding(
        state.oidc4vp_legacy_redirect_uri_compat,
        request.response_uri.as_deref(),
        request.redirect_uri.as_deref(),
    )?;

    let claims_value = decode_and_verify_jwt(&state, &request.request_object)?;
    let claims: Oidc4VpRequestObjectClaims = serde_json::from_value(claims_value.clone())
        .map_err(|_| ApiError::BadRequest("request_object claims are invalid".to_string()))?;
    validate_oidc4vp_query_mode(
        claims.presentation_definition.as_ref(),
        claims.dcql.as_ref(),
    )?;

    if claims.response_type != "vp_token" {
        return Err(ApiError::BadRequest(
            "request_object response_type must be vp_token".to_string(),
        ));
    }
    validate_oidc4vp_response_mode(&claims.response_mode)?;
    if claims.exp < Utc::now().timestamp() {
        return Err(ApiError::BadRequest(
            "request_object has expired".to_string(),
        ));
    }
    if claims.jti != request.request_object_id {
        return Err(ApiError::BadRequest(
            "request_object_id does not match request_object jti".to_string(),
        ));
    }
    if claims.client_id != request.client_id {
        return Err(ApiError::BadRequest(
            "client_id binding does not match request_object".to_string(),
        ));
    }
    if claims.aud != request.client_id {
        return Err(ApiError::BadRequest(
            "aud binding does not match request_object client_id".to_string(),
        ));
    }
    if claims.response_uri != response_uri {
        return Err(ApiError::BadRequest(
            "response_uri binding does not match request_object".to_string(),
        ));
    }
    if claims.nonce != request.nonce {
        return Err(ApiError::BadRequest(
            "nonce binding does not match request_object".to_string(),
        ));
    }
    if claims.state != request.state {
        return Err(ApiError::BadRequest(
            "state binding does not match request_object".to_string(),
        ));
    }
    if claims.session_id != request.session_id {
        return Err(ApiError::BadRequest(
            "session_id binding does not match request_object".to_string(),
        ));
    }

    let records = state.oidc4vp_request_objects.read().await;
    let record = records
        .get(&request.request_object_id)
        .ok_or_else(|| ApiError::BadRequest("unknown request_object_id".to_string()))?;
    if Utc::now() > record.expires_at {
        return Err(ApiError::BadRequest(
            "request_object has expired".to_string(),
        ));
    }
    if record.client_id != request.client_id
        || record.response_uri != response_uri
        || record.response_mode != claims.response_mode
        || record.nonce != request.nonce
        || record.state != request.state
        || record.session_id != request.session_id
        || record.transaction_id != claims.transaction_id
        || record.scope != claims.scope
        || record.presentation_definition != claims.presentation_definition
        || record.dcql != claims.dcql
    {
        return Err(ApiError::BadRequest(
            "request_object record binding mismatch".to_string(),
        ));
    }
    Ok(Json(Oidc4VpValidateRequestObjectResponse {
        valid: true,
        reason: None,
        claims: Some(claims_value),
    }))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
struct Oidc4VpDirectPostJwtClaims {
    #[serde(default)]
    request_object_id: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    aud: Option<JwtAudienceClaim>,
    response_uri: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    transaction_id: Option<String>,
    vp_token: String,
    presentation_submission: serde_json::Value,
    #[serde(default)]
    exp: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
struct Oidc4VpDirectPostFormRequest {
    state: String,
    vp_token: String,
    presentation_submission: String,
    #[serde(default)]
    #[serde(rename = "id_token")]
    _id_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
struct Oidc4VpDirectPostJwtFormRequest {
    #[serde(default)]
    response: Option<String>,
    #[serde(default)]
    response_jwt: Option<String>,
    #[serde(default)]
    state: Option<String>,
}

enum Oidc4VpDirectPostTransport {
    LegacyJson(Oidc4VpDirectPostResponseRequest),
    StandardForm {
        state: String,
        vp_token: String,
        presentation_submission: serde_json::Value,
    },
}

enum Oidc4VpDirectPostJwtTransport {
    LegacyJson {
        response_jwt: String,
    },
    StandardForm {
        response_jwt: String,
        state: Option<String>,
    },
}

fn normalized_content_type(headers: &HeaderMap, default: &str) -> String {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or(default)
        .trim()
        .to_ascii_lowercase()
}

fn parse_oidc4vp_direct_post_transport(
    headers: &HeaderMap,
    body: &[u8],
    legacy_json_compat: bool,
) -> Result<Oidc4VpDirectPostTransport, ApiError> {
    let content_type = normalized_content_type(headers, "application/x-www-form-urlencoded");
    if content_type.starts_with("application/json") {
        if !legacy_json_compat {
            return Err(ApiError::BadRequest(
                "legacy JSON direct_post payloads are disabled".to_string(),
            ));
        }
        return serde_json::from_slice::<Oidc4VpDirectPostResponseRequest>(body)
            .map(Oidc4VpDirectPostTransport::LegacyJson)
            .map_err(|error| {
                ApiError::BadRequest(format!("invalid JSON direct_post payload: {error}"))
            });
    }
    if content_type.is_empty() || content_type.starts_with("application/x-www-form-urlencoded") {
        let form_payload: Oidc4VpDirectPostFormRequest = serde_urlencoded::from_bytes(body)
            .map_err(|error| {
                ApiError::BadRequest(format!("invalid form direct_post payload: {error}"))
            })?;
        let presentation_submission = serde_json::from_str(&form_payload.presentation_submission)
            .map_err(|error| {
            ApiError::BadRequest(format!(
                "presentation_submission is not valid JSON: {error}"
            ))
        })?;
        return Ok(Oidc4VpDirectPostTransport::StandardForm {
            state: form_payload.state,
            vp_token: form_payload.vp_token,
            presentation_submission,
        });
    }
    Err(ApiError::BadRequest(format!(
        "unsupported content-type for direct_post endpoint: {content_type}"
    )))
}

fn parse_oidc4vp_direct_post_jwt_transport(
    headers: &HeaderMap,
    body: &[u8],
    legacy_json_compat: bool,
) -> Result<Oidc4VpDirectPostJwtTransport, ApiError> {
    let content_type = normalized_content_type(headers, "application/x-www-form-urlencoded");
    if content_type.starts_with("application/json") {
        if !legacy_json_compat {
            return Err(ApiError::BadRequest(
                "legacy JSON direct_post.jwt payloads are disabled".to_string(),
            ));
        }
        return serde_json::from_slice::<Oidc4VpDirectPostJwtResponseRequest>(body)
            .map(|payload| Oidc4VpDirectPostJwtTransport::LegacyJson {
                response_jwt: payload.response_jwt,
            })
            .map_err(|error| {
                ApiError::BadRequest(format!("invalid JSON direct_post.jwt payload: {error}"))
            });
    }
    if content_type.is_empty() || content_type.starts_with("application/x-www-form-urlencoded") {
        let form_payload: Oidc4VpDirectPostJwtFormRequest = serde_urlencoded::from_bytes(body)
            .map_err(|error| {
                ApiError::BadRequest(format!("invalid form direct_post.jwt payload: {error}"))
            })?;
        let response_jwt = if let Some(response) = form_payload.response {
            response
        } else if legacy_json_compat {
            form_payload.response_jwt.ok_or_else(|| {
                ApiError::BadRequest(
                    "response parameter is required for direct_post.jwt".to_string(),
                )
            })?
        } else {
            return Err(ApiError::BadRequest(
                "response parameter is required for direct_post.jwt".to_string(),
            ));
        };
        return Ok(Oidc4VpDirectPostJwtTransport::StandardForm {
            response_jwt,
            state: form_payload.state,
        });
    }
    Err(ApiError::BadRequest(format!(
        "unsupported content-type for direct_post.jwt endpoint: {content_type}"
    )))
}

async fn resolve_oidc4vp_record_by_state(
    state: &AppState,
    mode: &str,
    state_value: &str,
) -> Result<(String, Oidc4VpRequestObjectRecord), ApiError> {
    ensure_non_empty("state", state_value)?;
    let records = state.oidc4vp_request_objects.read().await;
    let mut matches = records
        .iter()
        .filter(|(_, record)| record.state == state_value && record.response_mode == mode)
        .map(|(request_object_id, record)| (request_object_id.clone(), record.clone()))
        .collect::<Vec<_>>();
    if matches.is_empty() {
        return Err(ApiError::BadRequest(
            "unknown state for oidc4vp response".to_string(),
        ));
    }
    if matches.len() > 1 {
        return Err(ApiError::BadRequest(
            "state matches multiple oidc4vp request objects".to_string(),
        ));
    }
    Ok(matches.remove(0))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
enum JwtAudienceClaim {
    Single(String),
    Multiple(Vec<String>),
}

impl JwtAudienceClaim {
    fn contains(&self, expected: &str) -> bool {
        match self {
            Self::Single(value) => value == expected,
            Self::Multiple(values) => values.iter().any(|value| value == expected),
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Single(value) => value.trim().is_empty(),
            Self::Multiple(values) => values.is_empty(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
struct Oidc4VpTokenClaims {
    iss: String,
    #[serde(default)]
    sub: Option<String>,
    aud: JwtAudienceClaim,
    nonce: String,
    #[serde(default)]
    exp: Option<i64>,
    #[serde(default)]
    nbf: Option<i64>,
    #[serde(default)]
    iat: Option<i64>,
    vp: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct Oidc4VpDcqlQuery {
    credentials: Vec<Oidc4VpDcqlCredentialQuery>,
}

#[derive(Debug, Deserialize)]
struct Oidc4VpDcqlCredentialQuery {
    id: String,
}

fn parse_oidc4vp_dcql_credential_ids(
    dcql: &serde_json::Value,
) -> Result<BTreeSet<String>, ApiError> {
    let dcql_query: Oidc4VpDcqlQuery = serde_json::from_value(dcql.clone()).map_err(|error| {
        ApiError::BadRequest(format!(
            "dcql must be a valid JSON object with credentials: {error}"
        ))
    })?;
    if dcql_query.credentials.is_empty() {
        return Err(ApiError::BadRequest(
            "dcql.credentials must not be empty".to_string(),
        ));
    }

    let mut ids = BTreeSet::new();
    for credential in dcql_query.credentials {
        let id = credential.id.trim();
        if id.is_empty() {
            return Err(ApiError::BadRequest(
                "dcql.credentials[*].id must not be empty".to_string(),
            ));
        }
        if !ids.insert(id.to_string()) {
            return Err(ApiError::BadRequest(
                "dcql.credentials[*].id values must be unique".to_string(),
            ));
        }
    }
    Ok(ids)
}

fn validate_oidc4vp_query_mode(
    presentation_definition: Option<&serde_json::Value>,
    dcql: Option<&serde_json::Value>,
) -> Result<(), ApiError> {
    if presentation_definition.is_some() && dcql.is_some() {
        return Err(ApiError::BadRequest(
            "presentation_definition and dcql are mutually exclusive during migration".to_string(),
        ));
    }
    if let Some(dcql) = dcql {
        let _ = parse_oidc4vp_dcql_credential_ids(dcql)?;
    }
    Ok(())
}

fn validate_dcql_presentation_submission_mapping(
    dcql: Option<&serde_json::Value>,
    presentation_submission: &serde_json::Value,
) -> Result<(), ApiError> {
    let Some(dcql) = dcql else {
        return Ok(());
    };

    let requested_ids = parse_oidc4vp_dcql_credential_ids(dcql)?;
    let descriptor_map = presentation_submission
        .get("descriptor_map")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            ApiError::BadRequest(
                "presentation_submission.descriptor_map must be an array".to_string(),
            )
        })?;
    let mut submitted_ids = BTreeSet::new();
    for descriptor in descriptor_map {
        let descriptor_id = descriptor
            .get("id")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ApiError::BadRequest(
                    "presentation_submission.descriptor_map[*].id must be present for dcql"
                        .to_string(),
                )
            })?;
        submitted_ids.insert(descriptor_id.to_string());
    }

    if let Some(missing) = requested_ids.difference(&submitted_ids).next() {
        return Err(ApiError::BadRequest(format!(
            "presentation_submission.descriptor_map is missing dcql credential id: {missing}"
        )));
    }
    if let Some(extra) = submitted_ids.difference(&requested_ids).next() {
        return Err(ApiError::BadRequest(format!(
            "presentation_submission.descriptor_map id is not requested by dcql: {extra}"
        )));
    }

    Ok(())
}

async fn verify_oidc4vp_vp_token(
    state: &AppState,
    vp_token: &str,
    expected_nonce: &str,
    expected_audience: &str,
) -> Result<VerifiedOidc4VpContext, ApiError> {
    ensure_non_empty("vp_token", vp_token)?;
    ensure_non_empty("expected_nonce", expected_nonce)?;
    ensure_non_empty("expected_audience", expected_audience)?;

    let parts: Vec<&str> = vp_token.split('.').collect();
    if parts.len() != 3 {
        return Err(ApiError::BadRequest(
            "vp_token must be a compact JWT".to_string(),
        ));
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let header_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| ApiError::BadRequest("vp_token header is invalid base64url".to_string()))?;
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| ApiError::BadRequest("vp_token payload is invalid base64url".to_string()))?;
    let signature_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| ApiError::BadRequest("vp_token signature is invalid base64url".to_string()))?;

    let header: JwtDecodedHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| ApiError::BadRequest("vp_token header is invalid JSON".to_string()))?;
    if header.alg != "EdDSA" {
        return Err(ApiError::BadRequest(
            "vp_token must use EdDSA signing".to_string(),
        ));
    }
    ensure_non_empty("vp_token.kid", &header.kid)?;

    let claims: Oidc4VpTokenClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|_| ApiError::BadRequest("vp_token payload is invalid JSON".to_string()))?;
    ensure_non_empty("vp_token.iss", &claims.iss)?;
    if claims.aud.is_empty() {
        return Err(ApiError::BadRequest(
            "vp_token audience must not be empty".to_string(),
        ));
    }
    if !claims.aud.contains(expected_audience) {
        return Err(ApiError::BadRequest(
            "vp_token audience does not match request object".to_string(),
        ));
    }
    if claims.nonce != expected_nonce {
        return Err(ApiError::BadRequest(
            "vp_token nonce does not match request object".to_string(),
        ));
    }
    if let Some(sub) = claims.sub.as_deref()
        && sub != claims.iss
    {
        return Err(ApiError::BadRequest(
            "vp_token subject does not match issuer".to_string(),
        ));
    }

    let now = Utc::now().timestamp();
    if let Some(exp) = claims.exp
        && exp < now
    {
        return Err(ApiError::BadRequest("vp_token has expired".to_string()));
    }
    if let Some(nbf) = claims.nbf
        && nbf > now + 60
    {
        return Err(ApiError::BadRequest(
            "vp_token is not yet valid".to_string(),
        ));
    }
    if let Some(iat) = claims.iat
        && iat > now + 60
    {
        return Err(ApiError::BadRequest(
            "vp_token issued-at time is in the future".to_string(),
        ));
    }

    let vp_object = claims
        .vp
        .as_object()
        .ok_or_else(|| ApiError::BadRequest("vp_token.vp must be a JSON object".to_string()))?;
    if let Some(holder) = vp_object.get("holder").and_then(serde_json::Value::as_str)
        && holder != claims.iss
    {
        return Err(ApiError::BadRequest(
            "vp_token holder does not match issuer".to_string(),
        ));
    }

    let Some((signer_did, _)) = header.kid.split_once('#') else {
        return Err(ApiError::BadRequest(
            "vp_token kid must be a DID URL with fragment".to_string(),
        ));
    };
    if signer_did != claims.iss {
        return Err(ApiError::BadRequest(
            "vp_token kid does not match issuer DID".to_string(),
        ));
    }

    let verification_context = resolve_verification_context(state, &claims.iss, &header.kid)
        .await
        .map_err(|(error, _)| error)?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| ApiError::BadRequest("vp_token signature length is invalid".to_string()))?;
    verification_context
        .verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| ApiError::BadRequest("vp_token signature verification failed".to_string()))?;

    Ok(VerifiedOidc4VpContext {
        holder_did: claims.iss,
        verification_method_id: header.kid,
        vp: claims.vp,
    })
}

fn canonicalize_json(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut normalized = BTreeMap::new();
            for (key, nested_value) in map {
                normalized.insert(key.clone(), canonicalize_json(nested_value));
            }
            serde_json::Value::Object(normalized.into_iter().collect())
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json).collect())
        }
        _ => value.clone(),
    }
}

fn split_scope_items(scope: Option<&str>) -> Vec<String> {
    let mut items = BTreeSet::new();
    if let Some(scope) = scope {
        for item in scope.split_whitespace() {
            let normalized = item.trim().to_ascii_lowercase();
            if !normalized.is_empty() {
                items.insert(normalized);
            }
        }
    }
    items.into_iter().collect()
}

fn extend_string_claims(
    target: &mut BTreeSet<String>,
    value: Option<&serde_json::Value>,
    normalize: fn(&str) -> String,
) {
    let Some(value) = value else {
        return;
    };
    match value {
        serde_json::Value::String(item) => {
            let normalized = normalize(item);
            if !normalized.is_empty() {
                target.insert(normalized);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                if let Some(item) = item.as_str() {
                    let normalized = normalize(item);
                    if !normalized.is_empty() {
                        target.insert(normalized);
                    }
                }
            }
        }
        _ => {}
    }
}

fn extract_claim_roles(vp: &serde_json::Value) -> Vec<String> {
    let mut roles = BTreeSet::new();
    let normalize = |value: &str| value.trim().to_ascii_lowercase();

    if let Some(credential_subject) = vp.get("credentialSubject") {
        extend_string_claims(&mut roles, credential_subject.get("role"), normalize);
        extend_string_claims(&mut roles, credential_subject.get("roles"), normalize);
    }
    extend_string_claims(&mut roles, vp.get("role"), normalize);
    extend_string_claims(&mut roles, vp.get("roles"), normalize);

    if let Some(verifiable_credentials) = vp
        .get("verifiableCredential")
        .and_then(serde_json::Value::as_array)
    {
        for credential in verifiable_credentials {
            if let Some(credential_subject) = credential.get("credentialSubject") {
                extend_string_claims(&mut roles, credential_subject.get("role"), normalize);
                extend_string_claims(&mut roles, credential_subject.get("roles"), normalize);
            }
        }
    }

    roles.into_iter().collect()
}

fn allowed_rp_scopes_for_roles(roles: &[String]) -> BTreeSet<String> {
    let mut scopes = BTreeSet::new();
    for role in roles {
        match role.as_str() {
            "member" => {
                scopes.insert("rp:basic".to_string());
            }
            "admin" => {
                scopes.insert("rp:basic".to_string());
                scopes.insert("rp:admin".to_string());
            }
            "auditor" => {
                scopes.insert("rp:basic".to_string());
                scopes.insert("rp:audit".to_string());
            }
            _ => {}
        }
    }
    scopes
}

fn evaluate_oidc4vp_policy(
    verified_context: &VerifiedOidc4VpContext,
    requested_scope: Option<&str>,
) -> Oidc4VpPolicyEvaluation {
    let roles = extract_claim_roles(&verified_context.vp);
    let requested_scopes = split_scope_items(requested_scope);
    let requested_scope_set: BTreeSet<String> = requested_scopes.into_iter().collect();
    let requested_rp_scopes: BTreeSet<String> = requested_scope_set
        .iter()
        .filter(|scope| scope.starts_with("rp:"))
        .cloned()
        .collect();
    let mut granted_scopes: BTreeSet<String> = requested_scope_set
        .iter()
        .filter(|scope| !scope.starts_with("rp:"))
        .cloned()
        .collect();
    let allowed_rp_scopes = allowed_rp_scopes_for_roles(&roles);
    let denied_rp_scopes: Vec<String> = requested_rp_scopes
        .difference(&allowed_rp_scopes)
        .cloned()
        .collect();

    for scope in requested_rp_scopes.intersection(&allowed_rp_scopes) {
        granted_scopes.insert(scope.clone());
    }

    let canonical_claims = canonicalize_json(&json!({
        "holderDid": verified_context.holder_did.clone(),
        "verificationMethodId": verified_context.verification_method_id.clone(),
        "requestedScope": requested_scope_set.iter().cloned().collect::<Vec<_>>(),
        "roles": roles.clone(),
        "vp": verified_context.vp.clone()
    }));
    let serialized = serde_json::to_vec(&canonical_claims).unwrap_or_default();
    let claim_set_hash = sha256_hex_chunks(&[serialized.as_slice()]);
    let denied_reason = if denied_rp_scopes.is_empty() {
        None
    } else {
        Some(format!(
            "requested rp scopes are not authorized by verified claims: {}",
            denied_rp_scopes.join(", ")
        ))
    };
    let allowed = denied_reason.is_none();
    let decision = Oidc4VpPolicyDecision {
        decision: if allowed {
            "allow".to_string()
        } else {
            "deny".to_string()
        },
        roles,
        scopes: granted_scopes.into_iter().collect(),
        claim_set_hash,
        reason: denied_reason.clone(),
    };

    Oidc4VpPolicyEvaluation { decision, allowed }
}

fn build_oidc4vp_session_token_set(
    session_record: &Oidc4VpRpSessionRecord,
    now: chrono::DateTime<Utc>,
) -> Oidc4VpSessionTokenSet {
    let expires_in = session_record
        .expires_at
        .signed_duration_since(now)
        .num_seconds()
        .max(0) as u64;
    let refresh_expires_in = session_record
        .refresh_expires_at
        .signed_duration_since(now)
        .num_seconds()
        .max(0) as u64;
    Oidc4VpSessionTokenSet {
        session_id: session_record.session_id.clone(),
        session_token: session_record.session_token.clone(),
        refresh_token: session_record.refresh_token.clone(),
        token_type: "Bearer".to_string(),
        expires_in,
        refresh_expires_in,
        expires_at: session_record.expires_at,
        refresh_expires_at: session_record.refresh_expires_at,
        subject_did: session_record.subject_did.clone(),
        client_id: session_record.client_id.clone(),
    }
}

fn validate_presentation_submission_semantics(
    presentation_submission: &serde_json::Value,
) -> Result<(), ApiError> {
    let Some(submission) = presentation_submission.as_object() else {
        return Err(ApiError::BadRequest(
            "presentation_submission must be a JSON object".to_string(),
        ));
    };
    if submission
        .get("id")
        .and_then(serde_json::Value::as_str)
        .is_none_or(str::is_empty)
    {
        return Err(ApiError::BadRequest(
            "presentation_submission.id must be present".to_string(),
        ));
    }
    let Some(descriptor_map) = submission
        .get("descriptor_map")
        .and_then(serde_json::Value::as_array)
    else {
        return Err(ApiError::BadRequest(
            "presentation_submission.descriptor_map must be an array".to_string(),
        ));
    };
    if descriptor_map.is_empty() {
        return Err(ApiError::BadRequest(
            "presentation_submission.descriptor_map must not be empty".to_string(),
        ));
    }
    Ok(())
}

async fn process_oidc4vp_submission(
    state: &AppState,
    mode: &str,
    binding: &Oidc4VpSubmissionBinding<'_>,
) -> Result<Oidc4VpPresentationResponse, ApiError> {
    ensure_non_empty("request_object_id", binding.request_object_id)?;
    ensure_non_empty("client_id", binding.client_id)?;
    ensure_non_empty("nonce", binding.nonce)?;
    ensure_non_empty("state", binding.state_value)?;
    ensure_non_empty("session_id", binding.session_id)?;
    ensure_non_empty("transaction_id", binding.transaction_id)?;
    let (response_uri, _) = resolve_oidc4vp_response_uri_binding(
        state.oidc4vp_legacy_redirect_uri_compat,
        binding.response_uri,
        binding.redirect_uri,
    )?;
    validate_presentation_submission_semantics(binding.presentation_submission)?;

    let now = Utc::now();
    let records = state.oidc4vp_request_objects.read().await;
    let record = records
        .get(binding.request_object_id)
        .ok_or_else(|| ApiError::BadRequest("unknown request_object_id".to_string()))?;
    if record.used {
        return Err(ApiError::Conflict(
            "oidc4vp response already consumed for request_object_id".to_string(),
        ));
    }
    if now > record.expires_at {
        return Err(ApiError::BadRequest(
            "request_object has expired for oidc4vp response".to_string(),
        ));
    }
    if record.response_mode != mode {
        return Err(ApiError::BadRequest(
            "response_mode does not match request_object".to_string(),
        ));
    }
    if record.client_id != binding.client_id {
        return Err(ApiError::BadRequest(
            "client_id binding does not match request_object".to_string(),
        ));
    }
    if record.response_uri != response_uri {
        return Err(ApiError::BadRequest(
            "response_uri binding does not match request_object".to_string(),
        ));
    }
    if record.nonce != binding.nonce {
        return Err(ApiError::BadRequest(
            "nonce binding does not match request_object".to_string(),
        ));
    }
    if record.state != binding.state_value {
        return Err(ApiError::BadRequest(
            "state binding does not match request_object".to_string(),
        ));
    }
    if record.session_id != binding.session_id {
        return Err(ApiError::BadRequest(
            "session_id binding does not match request_object".to_string(),
        ));
    }
    if record.transaction_id != binding.transaction_id {
        return Err(ApiError::BadRequest(
            "transaction_id binding does not match request_object".to_string(),
        ));
    }
    validate_dcql_presentation_submission_mapping(
        record.dcql.as_ref(),
        binding.presentation_submission,
    )?;
    let expected_audience = record.client_id.clone();
    let requested_scope = record.scope.clone();
    drop(records);

    let verified_context =
        verify_oidc4vp_vp_token(state, binding.vp_token, binding.nonce, &expected_audience).await?;
    let policy_evaluation = evaluate_oidc4vp_policy(&verified_context, requested_scope.as_deref());
    if !policy_evaluation.allowed {
        return Err(ApiError::BadRequest(
            policy_evaluation
                .decision
                .reason
                .clone()
                .unwrap_or_else(|| "presentation claims are not authorized".to_string()),
        ));
    }
    info!(
        event = "oidc4vp_vp_token_verification",
        result = "accepted",
        request_object_id = %binding.request_object_id,
        transaction_id = %binding.transaction_id,
        holder_did = %verified_context.holder_did,
        verification_method_id = %verified_context.verification_method_id,
        audience = %expected_audience,
        "oidc4vp vp_token cryptographic verification succeeded"
    );

    let replay_key = format!(
        "{}:{}:{}",
        binding.request_object_id, binding.transaction_id, binding.vp_token
    );
    {
        let mut seen_submissions = state.oidc4vp_seen_submissions.write().await;
        if !seen_submissions.insert(replay_key.clone()) {
            return Err(ApiError::Conflict(
                "oidc4vp response replay detected".to_string(),
            ));
        }
    }

    let presentation_submission = serde_json::to_vec(binding.presentation_submission)
        .map_err(|_| ApiError::BadRequest("presentation_submission is invalid JSON".to_string()))?;
    let anchor_id = format!("vp:{}", binding.transaction_id);
    let anchor_reference = format!(
        "enc://oidc4vp/{}/{}",
        binding.request_object_id, binding.transaction_id
    );
    let content_hash_hex =
        sha256_hex_chunks(&[binding.vp_token.as_bytes(), &presentation_submission]);

    if let Some(existing_anchor) = fetch_resolver_anchor(state, anchor_id.as_str()).await?
        && anchor_mismatch(&existing_anchor, &anchor_reference, &content_hash_hex)
    {
        state
            .oidc4vp_seen_submissions
            .write()
            .await
            .remove(&replay_key);
        return Err(ApiError::BadRequest(
            "vp anchor mismatch: reference/hash conflict detected".to_string(),
        ));
    }

    let anchor_result = upsert_resolver_anchor(
        state,
        ResolverAnchorUpsertRequest {
            anchor_id: anchor_id.clone(),
            owner: binding.session_id.to_string(),
            artifact_type: RESOLVER_ANCHOR_ARTIFACT_VP,
            encrypted_reference: anchor_reference.clone(),
            content_hash_hex,
            status: RESOLVER_ANCHOR_STATUS_VERIFIED,
        },
    )
    .await;
    if let Err(error) = anchor_result {
        state
            .oidc4vp_seen_submissions
            .write()
            .await
            .remove(&replay_key);
        return Err(error);
    }

    let mut records = state.oidc4vp_request_objects.write().await;
    let record = records
        .get_mut(binding.request_object_id)
        .ok_or_else(|| ApiError::BadRequest("unknown request_object_id".to_string()))?;
    if record.used {
        state
            .oidc4vp_seen_submissions
            .write()
            .await
            .remove(&replay_key);
        return Err(ApiError::Conflict(
            "oidc4vp response already consumed for request_object_id".to_string(),
        ));
    }
    record.used = true;

    let issued_at = Utc::now();
    let refresh_ttl_seconds = state
        .oidc4vp_rp_refresh_ttl_seconds
        .max(state.oidc4vp_rp_session_ttl_seconds);
    let session_record = Oidc4VpRpSessionRecord {
        session_id: binding.session_id.to_string(),
        request_object_id: binding.request_object_id.to_string(),
        transaction_id: binding.transaction_id.to_string(),
        subject_did: verified_context.holder_did.clone(),
        client_id: binding.client_id.to_string(),
        policy_roles: policy_evaluation.decision.roles.clone(),
        policy_scopes: policy_evaluation.decision.scopes.clone(),
        policy_claim_set_hash: policy_evaluation.decision.claim_set_hash.clone(),
        session_token: format!("st_{}", Uuid::new_v4().simple()),
        refresh_token: format!("rt_{}", Uuid::new_v4().simple()),
        issued_at,
        expires_at: issued_at + Duration::seconds(state.oidc4vp_rp_session_ttl_seconds),
        refresh_expires_at: issued_at + Duration::seconds(refresh_ttl_seconds),
    };
    state
        .oidc4vp_rp_sessions
        .write()
        .await
        .insert(session_record.session_id.clone(), session_record.clone());
    info!(
        event = "oidc4vp_session_issue",
        session_id = %session_record.session_id,
        request_object_id = %session_record.request_object_id,
        transaction_id = %session_record.transaction_id,
        client_id = %session_record.client_id,
        holder_did = %session_record.subject_did,
        policy_claim_set_hash = %session_record.policy_claim_set_hash,
        policy_roles = ?session_record.policy_roles,
        policy_scopes = ?session_record.policy_scopes,
        "issued oidc4vp rp session tokens"
    );
    let session_tokens = build_oidc4vp_session_token_set(&session_record, issued_at);

    Ok(Oidc4VpPresentationResponse {
        accepted: true,
        mode: mode.to_string(),
        request_object_id: binding.request_object_id.to_string(),
        transaction_id: binding.transaction_id.to_string(),
        verification_result: "accepted".to_string(),
        reason: None,
        policy: Some(policy_evaluation.decision),
        session: Some(session_tokens),
    })
}

struct Oidc4VpSubmissionBinding<'a> {
    request_object_id: &'a str,
    client_id: &'a str,
    response_uri: Option<&'a str>,
    redirect_uri: Option<&'a str>,
    nonce: &'a str,
    state_value: &'a str,
    session_id: &'a str,
    transaction_id: &'a str,
    vp_token: &'a str,
    presentation_submission: &'a serde_json::Value,
}

async fn handle_oidc4vp_direct_post_response(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Oidc4VpPresentationResponse>, ApiError> {
    state.maybe_cleanup_expired_auth_state().await?;

    let transport = parse_oidc4vp_direct_post_transport(
        &headers,
        body.as_ref(),
        state.oidc4vp_legacy_transport_json_compat,
    )?;
    let (
        request_object_id,
        client_id,
        response_uri,
        redirect_uri,
        nonce,
        state_value,
        session_id,
        transaction_id,
        vp_token,
        presentation_submission,
    ) = match transport {
        Oidc4VpDirectPostTransport::LegacyJson(request) => (
            request.request_object_id,
            request.client_id,
            request.response_uri,
            request.redirect_uri,
            request.nonce,
            request.state,
            request.session_id,
            request.transaction_id,
            request.vp_token,
            request.presentation_submission,
        ),
        Oidc4VpDirectPostTransport::StandardForm {
            state: request_state,
            vp_token,
            presentation_submission,
        } => {
            let (resolved_request_object_id, record) =
                resolve_oidc4vp_record_by_state(&state, "direct_post", &request_state).await?;
            (
                resolved_request_object_id,
                record.client_id,
                Some(record.response_uri),
                None,
                record.nonce,
                record.state,
                record.session_id,
                record.transaction_id,
                vp_token,
                presentation_submission,
            )
        }
    };
    let binding = Oidc4VpSubmissionBinding {
        request_object_id: request_object_id.as_str(),
        client_id: client_id.as_str(),
        response_uri: response_uri.as_deref(),
        redirect_uri: redirect_uri.as_deref(),
        nonce: nonce.as_str(),
        state_value: state_value.as_str(),
        session_id: session_id.as_str(),
        transaction_id: transaction_id.as_str(),
        vp_token: vp_token.as_str(),
        presentation_submission: &presentation_submission,
    };
    let result = process_oidc4vp_submission(&state, "direct_post", &binding).await;
    match result {
        Ok(response) => {
            info!(
                event = "oidc4vp_submission",
                result = "accepted",
                mode = "direct_post",
                request_object_id = %response.request_object_id,
                transaction_id = %response.transaction_id,
                client_id = %client_id,
                session_id = %session_id,
                "oidc4vp submission accepted"
            );
            Ok(Json(response))
        }
        Err(error) => {
            warn!(
                event = "oidc4vp_submission",
                result = "rejected",
                mode = "direct_post",
                request_object_id = %request_object_id,
                transaction_id = %transaction_id,
                client_id = %client_id,
                session_id = %session_id,
                reason = %api_error_message(&error),
                "oidc4vp submission rejected"
            );
            Err(error)
        }
    }
}

async fn handle_oidc4vp_direct_post_jwt_response(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Oidc4VpPresentationResponse>, ApiError> {
    state.maybe_cleanup_expired_auth_state().await?;
    let transport = parse_oidc4vp_direct_post_jwt_transport(
        &headers,
        body.as_ref(),
        state.oidc4vp_legacy_transport_json_compat,
    )?;
    let (response_jwt, state_hint) = match transport {
        Oidc4VpDirectPostJwtTransport::LegacyJson { response_jwt } => (response_jwt, None),
        Oidc4VpDirectPostJwtTransport::StandardForm {
            response_jwt,
            state,
        } => (response_jwt, state),
    };
    ensure_non_empty("response_jwt", &response_jwt)?;

    let claims_value = decode_and_verify_oidc4vp_direct_post_jwt(&state, &response_jwt)
        .await
        .inspect_err(|error| {
            warn!(
                event = "oidc4vp_submission",
                result = "rejected",
                mode = "direct_post.jwt",
                request_object_id = "unknown",
                transaction_id = "unknown",
                client_id = "unknown",
                session_id = "unknown",
                reason = %api_error_message(error),
                "oidc4vp direct_post.jwt rejected before claims decode"
            );
        })?;
    let claims: Oidc4VpDirectPostJwtClaims =
        serde_json::from_value(claims_value).map_err(|_| {
            let error = ApiError::BadRequest("direct_post.jwt claims are invalid".to_string());
            warn!(
                event = "oidc4vp_submission",
                result = "rejected",
                mode = "direct_post.jwt",
                request_object_id = "unknown",
                transaction_id = "unknown",
                client_id = "unknown",
                session_id = "unknown",
                reason = %api_error_message(&error),
                "oidc4vp direct_post.jwt claims are invalid"
            );
            error
        })?;
    if let Some(exp) = claims.exp
        && exp < Utc::now().timestamp()
    {
        warn!(
            event = "oidc4vp_submission",
            result = "rejected",
            mode = "direct_post.jwt",
            request_object_id = %claims.request_object_id.as_deref().unwrap_or("unknown"),
            transaction_id = %claims.transaction_id.as_deref().unwrap_or("unknown"),
            client_id = %claims.client_id.as_deref().unwrap_or("unknown"),
            session_id = %claims.session_id.as_deref().unwrap_or("unknown"),
            reason = "direct_post.jwt has expired",
            "oidc4vp direct_post.jwt has expired"
        );
        return Err(ApiError::BadRequest(
            "direct_post.jwt has expired".to_string(),
        ));
    }

    if let (Some(claim_state), Some(hint_state)) = (claims.state.as_deref(), state_hint.as_deref())
        && claim_state != hint_state
    {
        return Err(ApiError::BadRequest(
            "state does not match direct_post.jwt payload".to_string(),
        ));
    }

    let state_value = claims.state.clone().or(state_hint);
    let mut request_object_id = claims.request_object_id.clone();
    let mut client_id = claims.client_id.clone();
    let mut response_uri = claims.response_uri.clone();
    let mut redirect_uri = claims.redirect_uri.clone();
    let mut nonce = claims.nonce.clone();
    let mut session_id = claims.session_id.clone();
    let mut transaction_id = claims.transaction_id.clone();

    let explicit_binding_fields_present = [
        request_object_id.as_ref(),
        client_id.as_ref(),
        nonce.as_ref(),
        session_id.as_ref(),
        transaction_id.as_ref(),
    ]
    .iter()
    .filter(|field| field.is_some())
    .count();
    if explicit_binding_fields_present > 0 && explicit_binding_fields_present < 5 {
        return Err(ApiError::BadRequest(
            "direct_post.jwt claims are missing required binding fields".to_string(),
        ));
    }
    if explicit_binding_fields_present == 0 {
        let Some(request_state) = state_value.as_deref() else {
            return Err(ApiError::BadRequest(
                "state is required for direct_post.jwt response".to_string(),
            ));
        };
        let (resolved_request_object_id, record) =
            resolve_oidc4vp_record_by_state(&state, "direct_post.jwt", request_state).await?;
        request_object_id = Some(resolved_request_object_id);
        client_id = Some(record.client_id);
        response_uri = Some(record.response_uri);
        redirect_uri = None;
        nonce = Some(record.nonce);
        session_id = Some(record.session_id);
        transaction_id = Some(record.transaction_id);
    }

    let request_object_id = request_object_id
        .ok_or_else(|| ApiError::BadRequest("request_object_id is required".to_string()))?;
    let client_id =
        client_id.ok_or_else(|| ApiError::BadRequest("client_id is required".to_string()))?;
    let Some(aud_claim) = claims.aud.as_ref() else {
        return Err(ApiError::BadRequest(
            "aud is required for direct_post.jwt response".to_string(),
        ));
    };
    if aud_claim.is_empty() {
        return Err(ApiError::BadRequest(
            "direct_post.jwt aud must not be empty".to_string(),
        ));
    }
    if !aud_claim.contains(&client_id) {
        return Err(ApiError::BadRequest(
            "direct_post.jwt aud does not match client_id".to_string(),
        ));
    }
    let nonce = nonce.ok_or_else(|| ApiError::BadRequest("nonce is required".to_string()))?;
    let state_value =
        state_value.ok_or_else(|| ApiError::BadRequest("state is required".to_string()))?;
    let session_id =
        session_id.ok_or_else(|| ApiError::BadRequest("session_id is required".to_string()))?;
    let transaction_id = transaction_id
        .ok_or_else(|| ApiError::BadRequest("transaction_id is required".to_string()))?;
    let binding = Oidc4VpSubmissionBinding {
        request_object_id: request_object_id.as_str(),
        client_id: client_id.as_str(),
        response_uri: response_uri.as_deref(),
        redirect_uri: redirect_uri.as_deref(),
        nonce: nonce.as_str(),
        state_value: state_value.as_str(),
        session_id: session_id.as_str(),
        transaction_id: transaction_id.as_str(),
        vp_token: &claims.vp_token,
        presentation_submission: &claims.presentation_submission,
    };
    let result = process_oidc4vp_submission(&state, "direct_post.jwt", &binding).await;
    match result {
        Ok(response) => {
            info!(
                event = "oidc4vp_submission",
                result = "accepted",
                mode = "direct_post.jwt",
                request_object_id = %response.request_object_id,
                transaction_id = %response.transaction_id,
                client_id = %client_id,
                session_id = %session_id,
                "oidc4vp submission accepted"
            );
            Ok(Json(response))
        }
        Err(error) => {
            warn!(
                event = "oidc4vp_submission",
                result = "rejected",
                mode = "direct_post.jwt",
                request_object_id = %request_object_id,
                transaction_id = %transaction_id,
                client_id = %client_id,
                session_id = %session_id,
                reason = %api_error_message(&error),
                "oidc4vp submission rejected"
            );
            Err(error)
        }
    }
}

async fn refresh_oidc4vp_session(
    State(state): State<AppState>,
    Json(request): Json<Oidc4VpSessionRefreshRequest>,
) -> Result<Json<Oidc4VpSessionTokenSet>, ApiError> {
    state.maybe_cleanup_expired_auth_state().await?;
    ensure_non_empty("refresh_token", &request.refresh_token)?;

    let now = Utc::now();
    let mut sessions = state.oidc4vp_rp_sessions.write().await;
    let Some(session_id) = sessions
        .iter()
        .find(|(_, session)| session.refresh_token == request.refresh_token)
        .map(|(session_id, _)| session_id.clone())
    else {
        return Err(ApiError::BadRequest(
            "refresh_token is invalid or revoked".to_string(),
        ));
    };
    let Some(session) = sessions.get_mut(&session_id) else {
        return Err(ApiError::BadRequest(
            "refresh_token is invalid or revoked".to_string(),
        ));
    };
    if session.refresh_expires_at <= now {
        sessions.remove(&session_id);
        return Err(ApiError::BadRequest(
            "refresh_token has expired".to_string(),
        ));
    }

    let refresh_ttl_seconds = state
        .oidc4vp_rp_refresh_ttl_seconds
        .max(state.oidc4vp_rp_session_ttl_seconds);
    session.session_token = format!("st_{}", Uuid::new_v4().simple());
    session.refresh_token = format!("rt_{}", Uuid::new_v4().simple());
    session.issued_at = now;
    session.expires_at = now + Duration::seconds(state.oidc4vp_rp_session_ttl_seconds);
    session.refresh_expires_at = now + Duration::seconds(refresh_ttl_seconds);
    info!(
        event = "oidc4vp_session_refresh",
        session_id = %session.session_id,
        request_object_id = %session.request_object_id,
        transaction_id = %session.transaction_id,
        client_id = %session.client_id,
        holder_did = %session.subject_did,
        policy_claim_set_hash = %session.policy_claim_set_hash,
        policy_roles = ?session.policy_roles,
        policy_scopes = ?session.policy_scopes,
        "refreshed oidc4vp rp session tokens"
    );

    Ok(Json(build_oidc4vp_session_token_set(session, now)))
}

async fn logout_oidc4vp_session(
    State(state): State<AppState>,
    Json(request): Json<Oidc4VpSessionLogoutRequest>,
) -> Result<Json<Oidc4VpSessionLogoutResponse>, ApiError> {
    state.maybe_cleanup_expired_auth_state().await?;
    if request.session_token.is_none() && request.refresh_token.is_none() {
        return Err(ApiError::BadRequest(
            "session_token or refresh_token must be provided".to_string(),
        ));
    }

    let mut sessions = state.oidc4vp_rp_sessions.write().await;
    let session_id_from_session_token = request.session_token.as_deref().and_then(|token| {
        sessions
            .iter()
            .find(|(_, session)| session.session_token == token)
            .map(|(session_id, _)| session_id.clone())
    });
    let session_id_from_refresh_token = request.refresh_token.as_deref().and_then(|token| {
        sessions
            .iter()
            .find(|(_, session)| session.refresh_token == token)
            .map(|(session_id, _)| session_id.clone())
    });

    let target_session_id = match (session_id_from_session_token, session_id_from_refresh_token) {
        (Some(left), Some(right)) if left != right => {
            return Err(ApiError::BadRequest(
                "session_token and refresh_token do not reference the same session".to_string(),
            ));
        }
        (Some(session_id), _) | (_, Some(session_id)) => session_id,
        (None, None) => {
            return Ok(Json(Oidc4VpSessionLogoutResponse {
                revoked: false,
                session_id: None,
                revoked_at: None,
                reason: Some("session not found".to_string()),
            }));
        }
    };

    if let Some(session) = sessions.remove(&target_session_id) {
        info!(
            event = "oidc4vp_session_logout",
            session_id = %session.session_id,
            request_object_id = %session.request_object_id,
            transaction_id = %session.transaction_id,
            client_id = %session.client_id,
            holder_did = %session.subject_did,
            policy_claim_set_hash = %session.policy_claim_set_hash,
            policy_roles = ?session.policy_roles,
            policy_scopes = ?session.policy_scopes,
            "revoked oidc4vp rp session"
        );
    }
    Ok(Json(Oidc4VpSessionLogoutResponse {
        revoked: true,
        session_id: Some(target_session_id),
        revoked_at: Some(Utc::now()),
        reason: None,
    }))
}

async fn create_challenge(
    State(state): State<AppState>,
    Json(request): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, ApiError> {
    state.maybe_cleanup_expired_auth_state().await?;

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

    if let Some(redirect_uri) = request.redirect_uri.as_deref() {
        validate_redirect_uri(redirect_uri)?;
    }
    let pkce = normalize_pkce_params(
        request.code_challenge.as_deref(),
        request.code_challenge_method.as_deref(),
    )?;
    let authorization_servers = oidc4vci_authorization_servers(&state);
    let authorization_details = normalize_authorization_details(
        request.authorization_details.clone(),
        state.oidc4vci_supported_credentials.as_ref(),
        state.oidc4vci_legacy_contract_compat,
        authorization_servers.as_slice(),
    )?;

    if request
        .scope
        .as_deref()
        .is_some_and(|scope| scope.trim().is_empty())
    {
        return Err(ApiError::BadRequest("scope must not be empty".to_string()));
    }
    if request
        .nonce
        .as_deref()
        .is_some_and(|nonce| nonce.trim().is_empty())
    {
        return Err(ApiError::BadRequest("nonce must not be empty".to_string()));
    }
    if request
        .state
        .as_deref()
        .is_some_and(|state| state.trim().is_empty())
    {
        return Err(ApiError::BadRequest("state must not be empty".to_string()));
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

    let did_state = match resolve_did_state_snapshot(&state, &request.did).await {
        Ok(snapshot) => snapshot,
        Err((error, reason)) => {
            warn!(
                event = "did_auth_challenge",
                result = "rejected",
                reason = reason,
                did = %request.did,
                "challenge rejected before issuance"
            );
            return Err(error);
        }
    };
    if did_state.deactivated {
        return Err(ApiError::BadRequest("did is deactivated".to_string()));
    }

    let challenge_id = Uuid::new_v4();
    let nonce = Uuid::new_v4().to_string();
    let expires_at = Utc::now() + Duration::seconds(state.challenge_ttl_seconds);

    let mut message_lines = vec![
        "did-auth".to_string(),
        format!("did={}", request.did),
        format!("nonce={nonce}"),
        format!("audience={audience}"),
        format!("client_id={}", request.client_id),
        format!("domain={}", request.domain),
    ];
    if let Some(redirect_uri) = request.redirect_uri.as_deref() {
        message_lines.push(format!("redirect_uri={redirect_uri}"));
    }
    if let Some(scope) = request.scope.as_deref() {
        message_lines.push(format!("scope={scope}"));
    }
    if let Some(oidc_nonce) = request.nonce.as_deref() {
        message_lines.push(format!("oidc_nonce={oidc_nonce}"));
    }
    if let Some(details) = authorization_details.as_ref() {
        let serialized = serde_json::to_string(details).map_err(|error| {
            ApiError::Internal(format!("serialize authorization_details failed: {error}"))
        })?;
        message_lines.push(format!("authorization_details={serialized}"));
    }
    message_lines.push(format!("exp={}", expires_at.timestamp()));
    let message = message_lines.join("\n");

    let record = ChallengeRecord {
        did: request.did.clone(),
        client_id: request.client_id.clone(),
        domain: request.domain.clone(),
        audience: audience.clone(),
        redirect_uri: request.redirect_uri.clone(),
        state: request.state.clone(),
        scope: request.scope.clone(),
        nonce: request.nonce.clone(),
        code_challenge: pkce.as_ref().map(|item| item.code_challenge.clone()),
        code_challenge_method: pkce.as_ref().map(|item| item.code_challenge_method.clone()),
        authorization_details,
        message: message.clone(),
        expires_at,
        used: false,
        did_snapshot: Some(did_state.clone()),
    };

    state
        .auth_state_backend
        .challenge_insert(challenge_id, record)
        .await?;
    info!(
        event = "did_auth_challenge",
        result = "issued",
        reason = "challenge_created",
        did = %request.did,
        audience = %audience,
        challenge_id = %challenge_id,
        did_version = did_state.version,
        finalized_block = did_state.finalized_block,
        auth_state_backend = state.auth_state_backend.name(),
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
    state.maybe_cleanup_expired_auth_state().await?;
    let challenge = state
        .auth_state_backend
        .challenge_get(request.challenge_id)
        .await?;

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

    let Some(challenge_snapshot) = challenge.did_snapshot.clone() else {
        log_auth_decision(
            "rejected",
            "challenge_snapshot_missing",
            &request.did,
            request.challenge_id,
        );
        return Err(ApiError::BadRequest(
            "challenge is stale; restart authorization flow".to_string(),
        ));
    };

    let verification_context =
        match resolve_verification_context(&state, &request.did, &request.verification_method_id)
            .await
        {
            Ok(context) => context,
            Err((error, reason)) => {
                log_auth_decision("rejected", reason, &request.did, request.challenge_id);
                return Err(error);
            }
        };

    if did_state_changed(&challenge_snapshot, &verification_context.did_snapshot) {
        log_auth_decision(
            "rejected",
            "did_state_changed_since_challenge",
            &request.did,
            request.challenge_id,
        );
        return Err(ApiError::BadRequest(
            "challenge is stale; DID state changed, restart authorization flow".to_string(),
        ));
    }

    let is_valid = match verify_signature(
        challenge.message.as_bytes(),
        &request.signature_base64,
        &verification_context.verifying_key,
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

    let marked_used = state
        .auth_state_backend
        .challenge_mark_used(request.challenge_id)
        .await?;
    if !marked_used {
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

    let authorization_code = Uuid::new_v4().to_string();
    let auth_code_expires_at = Utc::now() + Duration::seconds(state.auth_code_ttl_seconds);
    state
        .auth_state_backend
        .auth_code_insert(
            authorization_code.clone(),
            AuthCodeRecord {
                did: challenge.did.clone(),
                client_id: challenge.client_id.clone(),
                redirect_uri: challenge.redirect_uri.clone(),
                state: challenge.state.clone(),
                scope: challenge.scope.clone(),
                nonce: challenge.nonce.clone(),
                code_challenge: challenge.code_challenge.clone(),
                code_challenge_method: challenge.code_challenge_method.clone(),
                authorization_details: challenge.authorization_details.clone(),
                expires_at: auth_code_expires_at,
                verification_method_id: Some(request.verification_method_id.clone()),
                did_snapshot: Some(verification_context.did_snapshot.clone()),
            },
        )
        .await?;

    log_auth_decision("success", "verified", &request.did, request.challenge_id);
    info!(
        event = "did_auth_verify",
        did = %request.did,
        client_id = %challenge.client_id,
        audience = %challenge.audience,
        domain = %challenge.domain,
        verification_method_id = %request.verification_method_id,
        auth_code_expires_at = %auth_code_expires_at,
        auth_state_backend = state.auth_state_backend.name(),
        "did auth verification succeeded"
    );
    Ok(Json(VerifyResponse {
        valid: true,
        authorization_code: Some(authorization_code),
    }))
}

async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let (request, response_format) = parse_token_request(&headers, &body)?;
    let token = match token_exchange(state, request).await {
        Ok(token) => token,
        Err(error) => {
            if response_format == TokenResponseFormat::OidcSnakeCase {
                return Ok(oidc_token_error_response(error));
            }
            return Err(error);
        }
    };
    Ok(match response_format {
        TokenResponseFormat::CamelCaseJson => Json(token).into_response(),
        TokenResponseFormat::OidcSnakeCase => Json(OidcTokenResponse {
            access_token: token.access_token,
            id_token: token.id_token,
            token_type: token.token_type,
            expires_in: token.expires_in,
            c_nonce: token.c_nonce,
            c_nonce_expires_in: token.c_nonce_expires_in,
        })
        .into_response(),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenResponseFormat {
    CamelCaseJson,
    OidcSnakeCase,
}

#[derive(Debug, Serialize)]
struct OidcTokenResponse {
    access_token: String,
    id_token: String,
    token_type: String,
    expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    c_nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    c_nonce_expires_in: Option<u64>,
}

#[derive(Debug, Serialize)]
struct OidcTokenErrorResponse {
    error: String,
    error_description: String,
}

fn oidc_token_error_response(error: ApiError) -> Response {
    let (status, error_code, description) = match error {
        ApiError::BadRequest(message) => {
            let error_code = if message.contains("unsupported grant_type") {
                "unsupported_grant_type"
            } else if message.contains("client_secret authentication is not supported") {
                "unauthorized_client"
            } else if message.contains("client_id must not be empty for authorization_code grant")
                || message.contains("client_id is required for pre-authorized grant")
                || message.contains("client_id is required for this pre-authorized code")
            {
                "invalid_request"
            } else if message.contains("c_nonce") {
                "invalid_proof"
            } else {
                "invalid_grant"
            };
            (StatusCode::BAD_REQUEST, error_code, message)
        }
        ApiError::Conflict(message) => (StatusCode::BAD_REQUEST, "invalid_grant", message),
        ApiError::TooManyRequests(message) => (
            StatusCode::TOO_MANY_REQUESTS,
            "slow_down",
            format!("rate limited: {message}"),
        ),
        ApiError::ServiceUnavailable(message) | ApiError::Upstream(message) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            message,
        ),
        ApiError::NotFound(message) => (StatusCode::BAD_REQUEST, "invalid_grant", message),
        ApiError::Internal(message) => (StatusCode::INTERNAL_SERVER_ERROR, "server_error", message),
    };

    (
        status,
        Json(OidcTokenErrorResponse {
            error: error_code.to_string(),
            error_description: description,
        }),
    )
        .into_response()
}

#[derive(Debug)]
struct TokenBuildInput {
    did: String,
    client_id: String,
    nonce: Option<String>,
    scope: Option<String>,
    authorization_details: Option<Vec<OidcAuthorizationDetail>>,
    verification_method_id: Option<String>,
    did_snapshot: Option<DidStateSnapshot>,
    issuance_session_id: Option<String>,
}

fn build_token_controller(snapshot: Option<&DidStateSnapshot>) -> Option<Vec<String>> {
    let snapshot = snapshot?;
    if snapshot.controllers.is_empty() {
        snapshot
            .controller
            .clone()
            .map(|controller| vec![controller])
    } else {
        Some(snapshot.controllers.clone())
    }
}

fn issue_signed_tokens(
    state: &AppState,
    input: TokenBuildInput,
) -> Result<(String, String, String), ApiError> {
    let signing_key = state.active_signing_key()?;
    let now = Utc::now();
    let iat = now.timestamp();
    let id_token_exp = (now + Duration::seconds(state.id_token_ttl_seconds)).timestamp();
    let access_token_exp = (now + Duration::seconds(state.access_token_ttl_seconds)).timestamp();
    let token_controller = build_token_controller(input.did_snapshot.as_ref());
    let did_version = input.did_snapshot.as_ref().map(|snapshot| snapshot.version);
    let did_verified_block = input
        .did_snapshot
        .as_ref()
        .map(|snapshot| snapshot.finalized_block);
    let access_token_jti = Uuid::new_v4().to_string();

    let id_token = sign_jwt(
        &IdTokenClaims {
            iss: state.issuer.clone(),
            sub: input.did.clone(),
            aud: input.client_id.clone(),
            iat,
            exp: id_token_exp,
            nonce: input.nonce,
            did: input.did.clone(),
            client_id: input.client_id.clone(),
            did_version,
            did_controller: token_controller.clone(),
            did_verified_block,
            did_verification_method: input.verification_method_id,
        },
        "JWT",
        signing_key,
    )?;

    let access_token = sign_jwt(
        &AccessTokenClaims {
            iss: state.issuer.clone(),
            sub: input.did,
            aud: input.client_id.clone(),
            iat,
            exp: access_token_exp,
            jti: access_token_jti.clone(),
            client_id: input.client_id,
            scope: input.scope,
            authorization_details: input.authorization_details,
            token_use: "access".to_string(),
            did_version,
            did_controller: token_controller,
            did_verified_block,
            issuance_session_id: input.issuance_session_id,
        },
        "at+jwt",
        signing_key,
    )?;

    Ok((id_token, access_token, access_token_jti))
}

fn parse_token_request(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(TokenRequest, TokenResponseFormat), ApiError> {
    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("application/x-www-form-urlencoded")
        .trim()
        .to_ascii_lowercase();

    if content_type.starts_with("application/json") {
        return serde_json::from_slice(body)
            .map(|request| (request, TokenResponseFormat::CamelCaseJson))
            .map_err(|error| {
                ApiError::BadRequest(format!("invalid JSON token request payload: {error}"))
            });
    }

    if content_type.is_empty() || content_type.starts_with("application/x-www-form-urlencoded") {
        return serde_urlencoded::from_bytes(body)
            .map(|request| (request, TokenResponseFormat::OidcSnakeCase))
            .map_err(|error| {
                ApiError::BadRequest(format!(
                    "invalid form-urlencoded token request payload: {error}"
                ))
            });
    }

    Err(ApiError::BadRequest(format!(
        "unsupported content-type for token endpoint: {content_type}"
    )))
}

fn token_request_client_label(request: &TokenRequest) -> &str {
    let trimmed = request.client_id.trim();
    if trimmed.is_empty() {
        "anonymous"
    } else {
        trimmed
    }
}

async fn token_exchange(state: AppState, request: TokenRequest) -> Result<TokenResponse, ApiError> {
    state.maybe_cleanup_expired_auth_state().await?;

    if request
        .client_secret
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty())
    {
        return Err(ApiError::BadRequest(
            "client_secret authentication is not supported".to_string(),
        ));
    }
    if let Some(redirect_uri) = request.redirect_uri.as_deref() {
        validate_redirect_uri(redirect_uri)?;
    }

    match request.grant_type.as_str() {
        "authorization_code" => {
            if request.client_id.trim().is_empty() {
                return Err(ApiError::BadRequest(
                    "client_id must not be empty for authorization_code grant".to_string(),
                ));
            }
            let code = request
                .code
                .as_deref()
                .ok_or_else(|| ApiError::BadRequest("code must not be empty".to_string()))?;
            if code.trim().is_empty() {
                return Err(ApiError::BadRequest("code must not be empty".to_string()));
            }
            token_exchange_authorization_code(&state, &request, code).await
        }
        PRE_AUTHORIZED_CODE_GRANT_TYPE => {
            let pre_authorized_code = request.pre_authorized_code.as_deref().ok_or_else(|| {
                ApiError::BadRequest("pre_authorized_code must not be empty".to_string())
            })?;
            if pre_authorized_code.trim().is_empty() {
                return Err(ApiError::BadRequest(
                    "pre_authorized_code must not be empty".to_string(),
                ));
            }
            token_exchange_pre_authorized_code(&state, &request, pre_authorized_code).await
        }
        _ => {
            log_token_decision(
                "rejected",
                "unsupported_grant_type",
                token_request_client_label(&request),
                None,
            );
            Err(ApiError::BadRequest(
                "unsupported grant_type, expected authorization_code or urn:ietf:params:oauth:grant-type:pre-authorized_code".to_string(),
            ))
        }
    }
}

async fn token_exchange_authorization_code(
    state: &AppState,
    request: &TokenRequest,
    code: &str,
) -> Result<TokenResponse, ApiError> {
    let code_record = state
        .auth_state_backend
        .auth_code_take(code)
        .await?
        .ok_or_else(|| ApiError::BadRequest("invalid authorization code".to_string()))?;

    if Utc::now() > code_record.expires_at {
        log_token_decision(
            "rejected",
            "authorization_code_expired",
            &request.client_id,
            Some(&code_record.did),
        );
        return Err(ApiError::BadRequest(
            "authorization code has expired".to_string(),
        ));
    }

    if code_record.client_id != request.client_id {
        log_token_decision(
            "rejected",
            "client_id_mismatch",
            &request.client_id,
            Some(&code_record.did),
        );
        return Err(ApiError::BadRequest(
            "client_id does not match authorization code".to_string(),
        ));
    }

    if let Some(expected_redirect_uri) = code_record.redirect_uri.as_deref()
        && request.redirect_uri.as_deref() != Some(expected_redirect_uri)
    {
        log_token_decision(
            "rejected",
            "redirect_uri_mismatch",
            &request.client_id,
            Some(&code_record.did),
        );
        return Err(ApiError::BadRequest(
            "redirect_uri does not match authorization code".to_string(),
        ));
    }

    if let Some(code_challenge) = code_record.code_challenge.as_deref() {
        let code_verifier = request.code_verifier.as_deref().ok_or_else(|| {
            log_token_decision(
                "rejected",
                "pkce_verifier_missing",
                &request.client_id,
                Some(&code_record.did),
            );
            ApiError::BadRequest(
                "code_verifier is required for this authorization code".to_string(),
            )
        })?;
        validate_pkce_value("code_verifier", code_verifier)?;
        let challenge_method = code_record
            .code_challenge_method
            .as_deref()
            .unwrap_or(PKCE_CODE_CHALLENGE_METHOD_S256);
        if challenge_method != PKCE_CODE_CHALLENGE_METHOD_S256 {
            log_token_decision(
                "rejected",
                "pkce_method_unsupported",
                &request.client_id,
                Some(&code_record.did),
            );
            return Err(ApiError::BadRequest(
                "authorization code uses unsupported PKCE method".to_string(),
            ));
        }
        if !verify_pkce_s256(code_challenge, code_verifier) {
            log_token_decision(
                "rejected",
                "pkce_verifier_mismatch",
                &request.client_id,
                Some(&code_record.did),
            );
            return Err(ApiError::BadRequest(
                "code_verifier does not match code_challenge".to_string(),
            ));
        }
    }

    let Some(code_snapshot) = code_record.did_snapshot.clone() else {
        log_token_decision(
            "rejected",
            "authorization_code_snapshot_missing",
            &request.client_id,
            Some(&code_record.did),
        );
        return Err(ApiError::BadRequest(
            "authorization code is stale; restart authorization flow".to_string(),
        ));
    };

    let Some(verification_method_id) = code_record.verification_method_id.as_deref() else {
        log_token_decision(
            "rejected",
            "authorization_code_snapshot_missing",
            &request.client_id,
            Some(&code_record.did),
        );
        return Err(ApiError::BadRequest(
            "authorization code is stale; restart authorization flow".to_string(),
        ));
    };

    let current_context =
        resolve_verification_context(state, &code_record.did, verification_method_id)
            .await
            .map_err(|(error, _)| error)?;
    if did_state_changed(&code_snapshot, &current_context.did_snapshot) {
        log_token_decision(
            "rejected",
            "did_state_changed_since_verify",
            &request.client_id,
            Some(&code_record.did),
        );
        return Err(ApiError::BadRequest(
            "authorization code is stale; DID state changed, restart authorization flow"
                .to_string(),
        ));
    }

    let effective_scope = merge_scopes_with_authorization_details(
        code_record.scope.clone(),
        code_record.authorization_details.as_deref(),
        state.oidc4vci_supported_credentials.as_ref(),
    );
    let session_id = format!("authorization_code:{}", Uuid::new_v4());
    let (id_token, access_token, _) = issue_signed_tokens(
        state,
        TokenBuildInput {
            did: code_record.did.clone(),
            client_id: request.client_id.clone(),
            nonce: code_record.nonce.clone(),
            scope: effective_scope.clone(),
            authorization_details: code_record.authorization_details.clone(),
            verification_method_id: code_record.verification_method_id.clone(),
            did_snapshot: Some(code_snapshot.clone()),
            issuance_session_id: Some(session_id.clone()),
        },
    )?;

    let (c_nonce, c_nonce_expires_in) = state
        .issue_oidc4vci_c_nonce(&session_id, &request.client_id)
        .await?;

    let token = TokenResponse {
        access_token,
        id_token,
        token_type: "Bearer".to_string(),
        expires_in: state.access_token_ttl_seconds as u64,
        c_nonce: Some(c_nonce),
        c_nonce_expires_in: Some(c_nonce_expires_in),
    };

    info!(
        event = "oidc_token_exchange",
        result = "success",
        reason = "authorization_code_exchanged",
        client_id = %request.client_id,
        did = %code_record.did,
        scope = ?effective_scope,
        nonce = ?code_record.nonce,
        did_version = code_snapshot.version,
        did_verified_block = code_snapshot.finalized_block,
        c_nonce_expires_in = c_nonce_expires_in,
        auth_state_backend = state.auth_state_backend.name(),
        "token exchange succeeded"
    );
    log_token_decision(
        "success",
        "authorization_code_exchanged",
        &request.client_id,
        Some(&code_record.did),
    );
    Ok(token)
}

fn validate_oidc4vci_tx_code(
    tx_code_policy: Option<&Oidc4VciTxCode>,
    provided_tx_code: Option<&str>,
) -> Result<(), ApiError> {
    let Some(tx_code_policy) = tx_code_policy else {
        return Ok(());
    };
    let provided_tx_code = provided_tx_code.ok_or_else(|| {
        ApiError::BadRequest("tx_code is required for this credential offer".to_string())
    })?;
    if provided_tx_code.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "tx_code must not be empty".to_string(),
        ));
    }
    if tx_code_policy.input_mode == "numeric"
        && !provided_tx_code.chars().all(|char| char.is_ascii_digit())
    {
        return Err(ApiError::BadRequest(
            "tx_code must be numeric for this credential offer".to_string(),
        ));
    }
    if provided_tx_code.chars().count() != tx_code_policy.length as usize {
        return Err(ApiError::BadRequest(format!(
            "tx_code must be {} characters long",
            tx_code_policy.length
        )));
    }
    Ok(())
}

async fn token_exchange_pre_authorized_code(
    state: &AppState,
    request: &TokenRequest,
    pre_authorized_code: &str,
) -> Result<TokenResponse, ApiError> {
    let now = Utc::now();
    let (offer_id, did, scope, rotate_from_nonce, effective_client_id) = {
        let mut offers = state.oidc4vci_offers.write().await;
        let Some(offer_id) = offers.iter().find_map(|(offer_id, offer)| {
            if offer.pre_authorized_code == pre_authorized_code {
                Some(offer_id.clone())
            } else {
                None
            }
        }) else {
            log_token_decision(
                "rejected",
                "pre_authorized_code_invalid",
                token_request_client_label(request),
                None,
            );
            return Err(ApiError::BadRequest(
                "invalid pre-authorized code".to_string(),
            ));
        };

        let Some(offer_snapshot) = offers.get(&offer_id).cloned() else {
            log_token_decision(
                "rejected",
                "pre_authorized_code_invalid",
                token_request_client_label(request),
                None,
            );
            return Err(ApiError::BadRequest(
                "invalid pre-authorized code".to_string(),
            ));
        };

        if now > offer_snapshot.expires_at {
            offers.remove(&offer_id);
            log_token_decision(
                "rejected",
                "pre_authorized_code_expired",
                token_request_client_label(request),
                Some(&offer_snapshot.credential_subject_did),
            );
            return Err(ApiError::BadRequest(
                "pre-authorized code has expired".to_string(),
            ));
        }

        let Some(offer) = offers.get_mut(&offer_id) else {
            log_token_decision(
                "rejected",
                "pre_authorized_code_invalid",
                token_request_client_label(request),
                None,
            );
            return Err(ApiError::BadRequest(
                "invalid pre-authorized code".to_string(),
            ));
        };
        let requested_client_id = request.client_id.trim();
        let requested_client_id = if requested_client_id.is_empty() {
            None
        } else {
            Some(requested_client_id.to_string())
        };
        let anonymous_client_id = pre_authorized_anonymous_client_id(&offer.offer_id);

        if offer.pre_authorized_code_redeemed {
            if request.c_nonce.is_none() {
                log_token_decision(
                    "rejected",
                    "pre_authorized_code_replay",
                    token_request_client_label(request),
                    Some(&offer.credential_subject_did),
                );
                return Err(ApiError::Conflict(
                    "pre-authorized code has already been used".to_string(),
                ));
            }
            let Some(bound_client_id) = offer.token_client_id.clone() else {
                log_token_decision(
                    "rejected",
                    "pre_authorized_code_client_binding_missing",
                    token_request_client_label(request),
                    Some(&offer.credential_subject_did),
                );
                return Err(ApiError::BadRequest(
                    "pre-authorized grant client binding is missing".to_string(),
                ));
            };
            let effective_client_id = match requested_client_id {
                Some(requested_client_id) if requested_client_id == bound_client_id => {
                    requested_client_id
                }
                Some(_) => {
                    log_token_decision(
                        "rejected",
                        "pre_authorized_client_id_mismatch",
                        token_request_client_label(request),
                        Some(&offer.credential_subject_did),
                    );
                    return Err(ApiError::BadRequest(
                        "client_id does not match pre-authorized grant session".to_string(),
                    ));
                }
                None if bound_client_id == anonymous_client_id => bound_client_id,
                None => {
                    log_token_decision(
                        "rejected",
                        "pre_authorized_client_id_required",
                        token_request_client_label(request),
                        Some(&offer.credential_subject_did),
                    );
                    return Err(ApiError::BadRequest(
                        "client_id is required for this pre-authorized code".to_string(),
                    ));
                }
            };

            (
                offer.offer_id.clone(),
                offer.credential_subject_did.clone(),
                Some(format!("credential:{}", offer.credential_configuration_id)),
                request.c_nonce.clone(),
                effective_client_id,
            )
        } else {
            validate_oidc4vci_tx_code(offer.tx_code.as_ref(), request.tx_code.as_deref())?;
            let effective_client_id = if let Some(client_id) = requested_client_id {
                client_id
            } else if state.oidc4vci_pre_authorized_anonymous_access_supported {
                anonymous_client_id
            } else {
                log_token_decision(
                    "rejected",
                    "pre_authorized_client_id_required",
                    token_request_client_label(request),
                    Some(&offer.credential_subject_did),
                );
                return Err(ApiError::BadRequest(
                    "client_id is required for pre-authorized grant".to_string(),
                ));
            };

            offer.pre_authorized_code_redeemed = true;
            offer.token_client_id = Some(effective_client_id.clone());
            (
                offer.offer_id.clone(),
                offer.credential_subject_did.clone(),
                Some(format!("credential:{}", offer.credential_configuration_id)),
                None,
                effective_client_id,
            )
        }
    };

    let (id_token, access_token, _) = issue_signed_tokens(
        state,
        TokenBuildInput {
            did: did.clone(),
            client_id: effective_client_id.clone(),
            nonce: None,
            scope: scope.clone(),
            authorization_details: None,
            verification_method_id: None,
            did_snapshot: None,
            issuance_session_id: Some(format!("credential_offer:{offer_id}")),
        },
    )?;

    let session_id = format!("credential_offer:{offer_id}");
    let (c_nonce, c_nonce_expires_in, exchange_reason) =
        if let Some(previous_c_nonce) = rotate_from_nonce {
            let (rotated_c_nonce, rotated_ttl_seconds) = state
                .rotate_oidc4vci_c_nonce(&session_id, &effective_client_id, &previous_c_nonce)
                .await?;
            (
                rotated_c_nonce,
                rotated_ttl_seconds,
                "pre_authorized_code_c_nonce_rotated",
            )
        } else {
            let (issued_c_nonce, issued_ttl_seconds) = state
                .issue_oidc4vci_c_nonce(&session_id, &effective_client_id)
                .await?;
            (
                issued_c_nonce,
                issued_ttl_seconds,
                "pre_authorized_code_exchanged",
            )
        };

    info!(
        event = "oidc_token_exchange",
        result = "success",
        reason = exchange_reason,
        client_id = %effective_client_id,
        did = %did,
        scope = ?scope,
        c_nonce_expires_in = c_nonce_expires_in,
        "pre-authorized token exchange succeeded"
    );
    log_token_decision("success", exchange_reason, &effective_client_id, Some(&did));

    Ok(TokenResponse {
        access_token,
        id_token,
        token_type: "Bearer".to_string(),
        expires_in: state.access_token_ttl_seconds as u64,
        c_nonce: Some(c_nonce),
        c_nonce_expires_in: Some(c_nonce_expires_in),
    })
}

#[derive(Debug)]
struct DidVerificationContext {
    did_snapshot: DidStateSnapshot,
    verifying_key: VerifyingKey,
}

#[derive(Debug)]
struct ResolvedDidDocument {
    document: ResolverDidDocument,
    did_snapshot: DidStateSnapshot,
}

async fn resolve_did_state_snapshot(
    state: &AppState,
    did: &str,
) -> Result<DidStateSnapshot, (ApiError, &'static str)> {
    let resolved = fetch_resolved_did(state, did).await?;
    Ok(resolved.did_snapshot)
}

async fn resolve_verification_context(
    state: &AppState,
    did: &str,
    verification_method_id: &str,
) -> Result<DidVerificationContext, (ApiError, &'static str)> {
    let resolved = fetch_resolved_did(state, did).await?;
    if resolved.did_snapshot.deactivated {
        return Err((
            ApiError::BadRequest("did is deactivated".to_string()),
            "did_deactivated",
        ));
    }

    let method = resolved
        .document
        .verification_method
        .iter()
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

    let verifying_key = VerifyingKey::from_bytes(&public_key).map_err(|_| {
        (
            ApiError::BadRequest("public key format is invalid".to_string()),
            "invalid_verification_key_material",
        )
    })?;

    Ok(DidVerificationContext {
        did_snapshot: resolved.did_snapshot,
        verifying_key,
    })
}

async fn fetch_resolved_did(
    state: &AppState,
    did: &str,
) -> Result<ResolvedDidDocument, (ApiError, &'static str)> {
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
    let finalized_block = payload.metadata.finalized_block.ok_or_else(|| {
        (
            ApiError::Upstream("resolver did not provide finalizedBlock metadata".to_string()),
            "resolver_missing_finalized_metadata",
        )
    })?;
    let resolved_block = payload.metadata.resolved_block.ok_or_else(|| {
        (
            ApiError::Upstream("resolver did not provide resolvedBlock metadata".to_string()),
            "resolver_missing_finalized_metadata",
        )
    })?;
    if resolved_block != finalized_block {
        return Err((
            ApiError::Upstream(
                "resolver returned non-finalized DID state; retry challenge flow".to_string(),
            ),
            "resolver_non_finalized_state",
        ));
    }
    if payload.metadata.version == 0 {
        return Err((
            ApiError::Upstream("resolver returned invalid DID version metadata".to_string()),
            "resolver_invalid_metadata",
        ));
    }

    Ok(ResolvedDidDocument {
        did_snapshot: DidStateSnapshot {
            did: did.to_string(),
            version: payload.metadata.version,
            controller: payload.document.controller.clone(),
            controllers: normalize_controllers(
                payload.document.controller.as_deref(),
                &payload.document.controllers,
            ),
            deactivated: payload.metadata.deactivated,
            resolved_block,
            finalized_block,
        },
        document: payload.document,
    })
}

fn sha256_hex_chunks(chunks: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for chunk in chunks {
        hasher.update(chunk);
    }
    format!("0x{}", hex::encode(hasher.finalize()))
}

fn normalize_hex_hash(value: &str) -> String {
    format!(
        "0x{}",
        value
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X")
            .to_ascii_lowercase()
    )
}

fn anchor_mismatch(
    anchor: &ResolverAnchorRecord,
    expected_reference: &str,
    expected_hash_hex: &str,
) -> bool {
    anchor.encrypted_reference != expected_reference
        || normalize_hex_hash(&anchor.content_hash_hex) != normalize_hex_hash(expected_hash_hex)
}

async fn fetch_resolver_anchor(
    state: &AppState,
    anchor_id: &str,
) -> Result<Option<ResolverAnchorRecord>, ApiError> {
    let endpoint = format!("{}/v1/anchors/{anchor_id}", state.resolver_base_url);
    let response = state
        .http
        .get(&endpoint)
        .timeout(StdDuration::from_secs(3))
        .send()
        .await
        .map_err(|error| ApiError::Upstream(format!("resolver anchor request failed: {error}")))?;

    if response.status() == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !response.status().is_success() {
        return Err(ApiError::Upstream(format!(
            "resolver anchor query failed with status {}",
            response.status()
        )));
    }

    let payload: ResolverAnchorEnvelope = response
        .json()
        .await
        .map_err(|error| ApiError::Upstream(format!("resolver anchor parse failed: {error}")))?;
    Ok(Some(payload.anchor))
}

async fn upsert_resolver_anchor(
    state: &AppState,
    request: ResolverAnchorUpsertRequest,
) -> Result<ResolverAnchorRecord, ApiError> {
    let endpoint = format!("{}/v1/anchors", state.resolver_base_url);
    let response = state
        .http
        .post(&endpoint)
        .timeout(StdDuration::from_secs(5))
        .json(&request)
        .send()
        .await
        .map_err(|error| ApiError::Upstream(format!("resolver anchor upsert failed: {error}")))?;

    if !response.status().is_success() {
        return Err(ApiError::Upstream(format!(
            "resolver anchor upsert returned status {}",
            response.status()
        )));
    }
    let payload: ResolverAnchorEnvelope = response
        .json()
        .await
        .map_err(|error| ApiError::Upstream(format!("resolver anchor parse failed: {error}")))?;
    Ok(payload.anchor)
}

fn did_state_changed(previous: &DidStateSnapshot, current: &DidStateSnapshot) -> bool {
    previous.version != current.version
        || previous.deactivated != current.deactivated
        || previous.controller != current.controller
        || previous.controllers != current.controllers
}

fn normalize_controllers(controller: Option<&str>, controllers: &[String]) -> Vec<String> {
    let mut normalized: Vec<String> = controllers
        .iter()
        .map(|entry| entry.trim().to_string())
        .filter(|entry| !entry.is_empty())
        .collect();

    if let Some(controller) = controller.map(str::trim).filter(|entry| !entry.is_empty()) {
        normalized.push(controller.to_string());
    }

    normalized.sort();
    normalized.dedup();
    normalized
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

#[derive(Debug, Serialize)]
struct JwtHeader {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
struct IdTokenClaims {
    iss: String,
    sub: String,
    aud: String,
    iat: i64,
    exp: i64,
    nonce: Option<String>,
    did: String,
    client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    did_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    did_controller: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    did_verified_block: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    did_verification_method: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
struct AccessTokenClaims {
    iss: String,
    sub: String,
    aud: String,
    iat: i64,
    exp: i64,
    jti: String,
    client_id: String,
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization_details: Option<Vec<OidcAuthorizationDetail>>,
    token_use: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    did_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    did_controller: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    did_verified_block: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuance_session_id: Option<String>,
}

fn sign_jwt<T: Serialize>(
    payload: &T,
    typ: &str,
    signing_key: &TokenSigningKey,
) -> Result<String, ApiError> {
    let header = JwtHeader {
        alg: "EdDSA".to_string(),
        typ: typ.to_string(),
        kid: signing_key.kid.clone(),
    };

    let header_segment = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&header).map_err(|error| {
            ApiError::Internal(format!("serialize JWT header failed: {error}"))
        })?);
    let payload_segment = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(payload).map_err(|error| {
            ApiError::Internal(format!("serialize JWT payload failed: {error}"))
        })?,
    );
    let signing_input = format!("{header_segment}.{payload_segment}");
    let signature = signing_key.signing_key.sign(signing_input.as_bytes());
    let signature_segment =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes());
    Ok(format!("{signing_input}.{signature_segment}"))
}

fn load_token_signing_keys() -> Vec<TokenSigningKey> {
    let primary_kid =
        std::env::var("OIDC_SIGNING_KID").unwrap_or_else(|_| "dtg-signing-key-1".to_string());
    let primary_window = parse_signing_window(
        "OIDC_PRIMARY_SIGNING_ACTIVE_FROM",
        "OIDC_PRIMARY_SIGNING_ACTIVE_UNTIL",
    );
    let primary_material = std::env::var("OIDC_SIGNING_KEY_MULTIBASE").ok();
    let primary_signing_key = match primary_material {
        Some(value) => match decode_signing_key_material(&value) {
            Ok(key) => key,
            Err(error) => panic!("invalid OIDC_SIGNING_KEY_MULTIBASE: {error}"),
        },
        None => {
            warn!(
                "OIDC_SIGNING_KEY_MULTIBASE not set; using deterministic development signing key"
            );
            SigningKey::from_bytes(&[41u8; 32])
        }
    };
    let primary_verifying_key = primary_signing_key.verifying_key();
    let mut keys = vec![TokenSigningKey {
        kid: primary_kid.clone(),
        signing_key: primary_signing_key,
        jwk: JwkPublicKey {
            kty: "OKP".to_string(),
            crv: "Ed25519".to_string(),
            x: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(primary_verifying_key.to_bytes()),
            kid: primary_kid,
            alg: "EdDSA".to_string(),
            use_field: "sig".to_string(),
        },
        signing_window: primary_window,
        order: 0,
    }];

    if let Ok(next_material) = std::env::var("OIDC_NEXT_SIGNING_KEY_MULTIBASE") {
        let next_kid = std::env::var("OIDC_NEXT_SIGNING_KID")
            .unwrap_or_else(|_| "dtg-signing-key-2".to_string());
        let next_window = parse_signing_window(
            "OIDC_NEXT_SIGNING_ACTIVE_FROM",
            "OIDC_NEXT_SIGNING_ACTIVE_UNTIL",
        );
        let next_signing_key = match decode_signing_key_material(&next_material) {
            Ok(key) => key,
            Err(error) => panic!("invalid OIDC_NEXT_SIGNING_KEY_MULTIBASE: {error}"),
        };
        let next_verifying_key = next_signing_key.verifying_key();
        keys.push(TokenSigningKey {
            kid: next_kid.clone(),
            signing_key: next_signing_key,
            jwk: JwkPublicKey {
                kty: "OKP".to_string(),
                crv: "Ed25519".to_string(),
                x: base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(next_verifying_key.to_bytes()),
                kid: next_kid,
                alg: "EdDSA".to_string(),
                use_field: "sig".to_string(),
            },
            signing_window: next_window,
            order: 1,
        });
    }

    keys
}

fn decode_signing_key_material(material: &str) -> Result<SigningKey, String> {
    let decoded = if let Some(raw_base64) = material.strip_prefix("base64:") {
        base64::engine::general_purpose::STANDARD
            .decode(raw_base64)
            .map_err(|_| "key base64 is invalid".to_string())?
    } else {
        multibase::decode(material)
            .map(|(_, bytes)| bytes)
            .map_err(|_| "key multibase is invalid".to_string())?
    };
    let key_bytes: [u8; 32] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| "ed25519 signing key must be 32 bytes".to_string())?;
    Ok(SigningKey::from_bytes(&key_bytes))
}

fn parse_signing_window(from_key: &str, until_key: &str) -> SigningWindow {
    let active_from = parse_optional_timestamp_env(from_key);
    let active_until = parse_optional_timestamp_env(until_key);

    if let (Some(start), Some(end)) = (active_from, active_until)
        && start >= end
    {
        panic!("{from_key} must be before {until_key}");
    }

    SigningWindow {
        active_from,
        active_until,
    }
}

fn parse_optional_timestamp_env(key: &str) -> Option<chrono::DateTime<Utc>> {
    let Ok(raw_value) = std::env::var(key) else {
        return None;
    };
    let trimmed = raw_value.trim();
    if trimmed.is_empty() {
        panic!("{key} must not be empty");
    }

    if let Ok(unix_seconds) = trimmed.parse::<i64>() {
        let Some(timestamp) = chrono::DateTime::from_timestamp(unix_seconds, 0) else {
            panic!("{key} is not a valid unix timestamp");
        };
        return Some(timestamp);
    }

    let parsed = chrono::DateTime::parse_from_rfc3339(trimmed)
        .unwrap_or_else(|_| panic!("{key} must be unix seconds or RFC3339"));
    Some(parsed.with_timezone(&Utc))
}

fn parse_env_bool(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(raw_value) => match raw_value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => panic!("{key} must be a valid boolean (true/false)"),
        },
        Err(_) => default,
    }
}

fn parse_env_i64_in_range(key: &str, default: i64, min: i64, max: i64) -> i64 {
    let value = match std::env::var(key) {
        Ok(raw_value) => raw_value
            .trim()
            .parse::<i64>()
            .unwrap_or_else(|_| panic!("{key} must be a valid integer")),
        Err(_) => default,
    };
    if !(min..=max).contains(&value) {
        panic!("{key} must be between {min} and {max}");
    }
    value
}

fn parse_env_u32_in_range(key: &str, default: u32, min: u32, max: u32) -> u32 {
    let value = match std::env::var(key) {
        Ok(raw_value) => raw_value
            .trim()
            .parse::<u32>()
            .unwrap_or_else(|_| panic!("{key} must be a valid unsigned integer")),
        Err(_) => default,
    };
    if !(min..=max).contains(&value) {
        panic!("{key} must be between {min} and {max}");
    }
    value
}

fn parse_env_u64_in_range(key: &str, default: u64, min: u64, max: u64) -> u64 {
    let value = match std::env::var(key) {
        Ok(raw_value) => raw_value
            .trim()
            .parse::<u64>()
            .unwrap_or_else(|_| panic!("{key} must be a valid unsigned integer")),
        Err(_) => default,
    };
    if !(min..=max).contains(&value) {
        panic!("{key} must be between {min} and {max}");
    }
    value
}

fn parse_env_usize_in_range(key: &str, default: usize, min: usize, max: usize) -> usize {
    let value = match std::env::var(key) {
        Ok(raw_value) => raw_value
            .trim()
            .parse::<usize>()
            .unwrap_or_else(|_| panic!("{key} must be a valid unsigned integer")),
        Err(_) => default,
    };
    if !(min..=max).contains(&value) {
        panic!("{key} must be between {min} and {max}");
    }
    value
}

fn load_oidc4vci_supported_credentials() -> HashMap<String, Oidc4VciCredentialConfiguration> {
    let configured = std::env::var("OIDC4VCI_SUPPORTED_CREDENTIAL_CONFIGS")
        .unwrap_or_else(|_| "IdentityCredential".to_string());

    configured
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|id| {
            (
                id.to_string(),
                Oidc4VciCredentialConfiguration {
                    id: id.to_string(),
                    format: OIDC4VCI_FORMAT_FINAL.to_string(),
                    scope: format!("credential:{id}"),
                    cryptographic_binding_methods_supported: vec!["did:dtg".to_string()],
                    credential_signing_alg_values_supported: vec!["EdDSA".to_string()],
                },
            )
        })
        .collect()
}

fn validate_redirect_uri(redirect_uri: &str) -> Result<(), ApiError> {
    let parsed = Url::parse(redirect_uri)
        .map_err(|_| ApiError::BadRequest("redirect_uri is invalid".to_string()))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ApiError::BadRequest(
            "redirect_uri must use http or https scheme".to_string(),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(ApiError::BadRequest(
            "redirect_uri must include host".to_string(),
        ));
    }
    Ok(())
}

fn build_redirect_url(
    redirect_uri: &str,
    code: &str,
    state: Option<&str>,
) -> Result<String, ApiError> {
    let mut parsed = Url::parse(redirect_uri)
        .map_err(|_| ApiError::BadRequest("redirect_uri is invalid".to_string()))?;
    {
        let mut query = parsed.query_pairs_mut();
        query.append_pair("code", code);
        if let Some(state) = state {
            query.append_pair("state", state);
        }
    }
    Ok(parsed.to_string())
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

fn log_token_decision(result: &str, reason: &str, client_id: &str, did: Option<&str>) {
    if result == "success" {
        info!(
            event = "oidc_token_decision",
            result = result,
            reason = reason,
            client_id = client_id,
            did = did.unwrap_or("unknown"),
            "token decision"
        );
    } else {
        warn!(
            event = "oidc_token_decision",
            result = result,
            reason = reason,
            client_id = client_id,
            did = did.unwrap_or("unknown"),
            "token decision"
        );
    }
}

fn api_error_message(error: &ApiError) -> &str {
    match error {
        ApiError::BadRequest(message)
        | ApiError::NotFound(message)
        | ApiError::Conflict(message)
        | ApiError::TooManyRequests(message)
        | ApiError::ServiceUnavailable(message)
        | ApiError::Upstream(message)
        | ApiError::Internal(message) => message.as_str(),
    }
}

fn rate_limit_scope(method: &axum::http::Method, path: &str) -> Option<&'static str> {
    if method == axum::http::Method::GET && path.starts_with("/oidc4vci/credential-offers/") {
        return Some("oidc4vci_credential_offer_get");
    }

    match (method.as_str(), path) {
        (_, "/healthz")
        | (_, "/readyz")
        | (_, "/.well-known/openid-configuration")
        | (_, "/.well-known/openid-configuration/oidc4vp")
        | (_, "/.well-known/openid-configuration/oidc4vci")
        | (_, "/.well-known/openid-credential-issuer")
        | (_, "/jwks.json") => None,
        ("GET", "/authorize") => Some("authorize"),
        ("POST", "/token") => Some("token_exchange"),
        ("POST", "/did/challenge") => Some("did_challenge"),
        ("POST", "/did/verify") => Some("did_verify"),
        ("POST", "/oidc4vp/request-object") => Some("oidc4vp_request_object_create"),
        ("POST", "/oidc4vp/request-object/validate") => Some("oidc4vp_request_object_validate"),
        ("POST", "/oidc4vp/response/direct-post") => Some("oidc4vp_direct_post_response"),
        ("POST", "/oidc4vp/response/direct-post.jwt") => Some("oidc4vp_direct_post_jwt_response"),
        ("POST", "/oidc4vp/session/refresh") => Some("oidc4vp_session_refresh"),
        ("POST", "/oidc4vp/session/logout") => Some("oidc4vp_session_logout"),
        ("POST", "/oidc4vci/credential-offers") => Some("oidc4vci_credential_offer_create"),
        ("GET", "/oidc4vci/nonce") | ("POST", "/oidc4vci/nonce") => Some("oidc4vci_nonce_issue"),
        ("POST", "/oidc4vci/credentials") => Some("oidc4vci_credential_issue"),
        ("GET", "/oidc4vci/deferred-credentials") | ("POST", "/oidc4vci/deferred-credentials") => {
            Some("oidc4vci_deferred_credential_issue")
        }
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
    TooManyRequests(String),
    ServiceUnavailable(String),
    Upstream(String),
    Internal(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            ApiError::BadRequest(message) => (StatusCode::BAD_REQUEST, message),
            ApiError::NotFound(message) => (StatusCode::NOT_FOUND, message),
            ApiError::Conflict(message) => (StatusCode::CONFLICT, message),
            ApiError::TooManyRequests(message) => (StatusCode::TOO_MANY_REQUESTS, message),
            ApiError::ServiceUnavailable(message) => (StatusCode::SERVICE_UNAVAILABLE, message),
            ApiError::Upstream(message) => (StatusCode::BAD_GATEWAY, message),
            ApiError::Internal(message) => (StatusCode::INTERNAL_SERVER_ERROR, message),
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
    use axum::{
        body::to_bytes,
        extract::Path,
        http::{HeaderValue, StatusCode},
        routing::get,
    };
    use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
    use openidconnect::{
        AuthorizationCode, ClientId, IssuerUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge,
        RedirectUrl, TokenResponse,
        core::{CoreClient, CoreProviderMetadata},
        reqwest,
    };

    fn json_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers
    }

    fn form_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        headers
    }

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
    async fn authorize_rejects_unsupported_response_type() {
        let state = AppState::new("http://127.0.0.1:1".to_string(), 300, 120, 60, 120);
        let error = authorize(
            State(state),
            Query(AuthorizeQuery {
                response_type: "token".to_string(),
                client_id: "wallet-ui".to_string(),
                redirect_uri: "http://localhost:3000/callback".to_string(),
                state: None,
                scope: None,
                nonce: None,
                did: Some("did:dtg:dev:alice".to_string()),
                domain: Some("wallet.local".to_string()),
                code_challenge: None,
                code_challenge_method: None,
                authorization_details: None,
                code: None,
            }),
        )
        .await
        .expect_err("unsupported response_type should fail");

        match error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("response_type"), "{message}");
            }
            _ => panic!("expected bad request"),
        }
    }

    #[tokio::test]
    async fn authorize_rejects_unsupported_pkce_method() {
        let state = AppState::new("http://127.0.0.1:1".to_string(), 300, 120, 60, 120);
        let error = authorize(
            State(state),
            Query(AuthorizeQuery {
                response_type: "code".to_string(),
                client_id: "wallet-ui".to_string(),
                redirect_uri: "http://localhost:3000/callback".to_string(),
                state: Some("state-1".to_string()),
                scope: Some("openid did_auth".to_string()),
                nonce: Some("nonce-1".to_string()),
                did: Some("did:dtg:dev:alice".to_string()),
                domain: Some("wallet.local".to_string()),
                code_challenge: Some("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_string()),
                code_challenge_method: Some("plain".to_string()),
                authorization_details: None,
                code: None,
            }),
        )
        .await
        .expect_err("unsupported pkce method should fail");

        match error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("code_challenge_method"), "{message}");
            }
            _ => panic!("expected bad request"),
        }
    }

    #[tokio::test]
    async fn authorize_bootstrap_includes_pkce_binding_for_challenge() {
        let state = AppState::new("http://127.0.0.1:1".to_string(), 300, 120, 60, 120);
        let response = authorize(
            State(state),
            Query(AuthorizeQuery {
                response_type: "code".to_string(),
                client_id: "wallet-ui".to_string(),
                redirect_uri: "http://localhost:3000/callback".to_string(),
                state: Some("state-1".to_string()),
                scope: Some("openid did_auth".to_string()),
                nonce: Some("nonce-1".to_string()),
                did: Some("did:dtg:dev:alice".to_string()),
                domain: Some("wallet.local".to_string()),
                code_challenge: Some("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_string()),
                code_challenge_method: Some("S256".to_string()),
                authorization_details: None,
                code: None,
            }),
        )
        .await
        .expect("authorize bootstrap should succeed");

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read authorize response body");
        let payload: serde_json::Value =
            serde_json::from_slice(&body).expect("parse authorize response json");
        assert_eq!(
            payload["didAuthRequest"]["codeChallenge"],
            json!("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        );
        assert_eq!(
            payload["didAuthRequest"]["codeChallengeMethod"],
            json!("S256")
        );
    }

    #[tokio::test]
    async fn authorize_rejects_invalid_authorization_details_query_json() {
        let state = AppState::new("http://127.0.0.1:1".to_string(), 300, 120, 60, 120);
        let error = authorize(
            State(state),
            Query(AuthorizeQuery {
                response_type: "code".to_string(),
                client_id: "wallet-ui".to_string(),
                redirect_uri: "http://localhost:3000/callback".to_string(),
                state: Some("state-1".to_string()),
                scope: Some("openid".to_string()),
                nonce: Some("nonce-1".to_string()),
                did: Some("did:dtg:dev:alice".to_string()),
                domain: Some("wallet.local".to_string()),
                authorization_details: Some("{invalid".to_string()),
                code_challenge: None,
                code_challenge_method: None,
                code: None,
            }),
        )
        .await
        .expect_err("invalid authorization_details query should fail");

        match error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("authorization_details"), "{message}");
            }
            _ => panic!("expected bad request"),
        }
    }

    #[tokio::test]
    async fn create_challenge_rejects_unsupported_authorization_details_configuration() {
        let state = AppState::new("http://127.0.0.1:1".to_string(), 300, 120, 60, 120);
        let error = create_challenge(
            State(state),
            Json(ChallengeRequest {
                did: "did:dtg:dev:alice".to_string(),
                client_id: "wallet-ui".to_string(),
                domain: "wallet.local".to_string(),
                audience: Some("wallet-ui".to_string()),
                redirect_uri: Some("http://localhost:3000/callback".to_string()),
                state: Some("state-1".to_string()),
                scope: Some("openid".to_string()),
                nonce: Some("nonce-1".to_string()),
                code_challenge: None,
                code_challenge_method: None,
                authorization_details: Some(vec![OidcAuthorizationDetail {
                    authorization_type: OIDC4VCI_AUTHORIZATION_DETAIL_TYPE_OPENID_CREDENTIAL
                        .to_string(),
                    format: Some(OIDC4VCI_FORMAT_FINAL.to_string()),
                    locations: None,
                    credential_configuration_id: Some("UnknownCredential".to_string()),
                    credential_identifier: None,
                }]),
            }),
        )
        .await
        .expect_err("unsupported authorization_details credential should fail");

        match error {
            ApiError::BadRequest(message) => {
                assert!(
                    message.contains(
                        "authorization_details includes unsupported credential_configuration_id"
                    ),
                    "{message}"
                );
            }
            _ => panic!("expected bad request"),
        }
    }

    #[tokio::test]
    async fn create_challenge_accepts_authorization_details_locations_for_known_authorization_server()
     {
        let did = "did:dtg:dev:locations-ok";
        let verification_method_id = format!("{did}#key-1");
        let resolver_signing_key = SigningKey::from_bytes(&[11u8; 32]);
        let resolver_public_key = multibase::encode(
            multibase::Base::Base58Btc,
            resolver_signing_key.verifying_key().to_bytes(),
        );
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            resolver_public_key,
            resolver_metadata(1, 10, false),
        ))
        .await;
        let state = AppState::new(resolver_base_url, 300, 120, 60, 120);
        let response = create_challenge(
            State(state.clone()),
            Json(ChallengeRequest {
                did: did.to_string(),
                client_id: "wallet-ui".to_string(),
                domain: "wallet.local".to_string(),
                audience: Some("wallet-ui".to_string()),
                redirect_uri: Some("http://localhost:3000/callback".to_string()),
                state: Some("state-locations-ok".to_string()),
                scope: Some("openid".to_string()),
                nonce: Some("nonce-locations-ok".to_string()),
                code_challenge: None,
                code_challenge_method: None,
                authorization_details: Some(vec![OidcAuthorizationDetail {
                    authorization_type: OIDC4VCI_AUTHORIZATION_DETAIL_TYPE_OPENID_CREDENTIAL
                        .to_string(),
                    format: Some(OIDC4VCI_FORMAT_FINAL.to_string()),
                    locations: Some(vec![state.issuer.clone()]),
                    credential_configuration_id: Some("IdentityCredential".to_string()),
                    credential_identifier: Some("IdentityCredential:alice".to_string()),
                }]),
            }),
        )
        .await
        .expect("authorization_details locations matching authorization_servers should succeed")
        .0;

        assert!(!response.challenge_id.to_string().is_empty());
        assert!(!response.message.is_empty());
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn create_challenge_rejects_authorization_details_location_mismatch() {
        let state = AppState::new("http://127.0.0.1:1".to_string(), 300, 120, 60, 120);
        let error = create_challenge(
            State(state),
            Json(ChallengeRequest {
                did: "did:dtg:dev:alice".to_string(),
                client_id: "wallet-ui".to_string(),
                domain: "wallet.local".to_string(),
                audience: Some("wallet-ui".to_string()),
                redirect_uri: Some("http://localhost:3000/callback".to_string()),
                state: Some("state-locations-mismatch".to_string()),
                scope: Some("openid".to_string()),
                nonce: Some("nonce-locations-mismatch".to_string()),
                code_challenge: None,
                code_challenge_method: None,
                authorization_details: Some(vec![OidcAuthorizationDetail {
                    authorization_type: OIDC4VCI_AUTHORIZATION_DETAIL_TYPE_OPENID_CREDENTIAL
                        .to_string(),
                    format: Some(OIDC4VCI_FORMAT_FINAL.to_string()),
                    locations: Some(vec!["https://auth.other.example".to_string()]),
                    credential_configuration_id: Some("IdentityCredential".to_string()),
                    credential_identifier: Some("IdentityCredential:alice".to_string()),
                }]),
            }),
        )
        .await
        .expect_err("mismatched authorization_details locations should fail");

        match error {
            ApiError::BadRequest(message) => {
                assert!(
                    message.contains("unsupported authorization server"),
                    "{message}"
                );
            }
            _ => panic!("expected bad request"),
        }
    }

    #[tokio::test]
    async fn authorize_redirects_with_code_and_state() {
        let state = AppState::new("http://127.0.0.1:1".to_string(), 300, 120, 60, 120);
        let code = "auth-code-123";
        state
            .insert_auth_code_for_test(
                code,
                AuthCodeRecord {
                    did: "did:dtg:dev:alice".to_string(),
                    client_id: "wallet-ui".to_string(),
                    redirect_uri: Some("http://localhost:3000/callback".to_string()),
                    state: Some("xyz".to_string()),
                    scope: Some("openid did_auth".to_string()),
                    nonce: Some("nonce-1".to_string()),
                    code_challenge: None,
                    code_challenge_method: None,
                    authorization_details: None,
                    expires_at: Utc::now() + Duration::seconds(60),
                    verification_method_id: Some("did:dtg:dev:alice#key-1".to_string()),
                    did_snapshot: Some(test_did_snapshot("did:dtg:dev:alice")),
                },
            )
            .await
            .expect("auth code should insert for test");

        let response = authorize(
            State(state),
            Query(AuthorizeQuery {
                response_type: "code".to_string(),
                client_id: "wallet-ui".to_string(),
                redirect_uri: "http://localhost:3000/callback".to_string(),
                state: Some("xyz".to_string()),
                scope: Some("openid did_auth".to_string()),
                nonce: Some("nonce-1".to_string()),
                did: Some("did:dtg:dev:alice".to_string()),
                domain: Some("wallet.local".to_string()),
                code_challenge: None,
                code_challenge_method: None,
                authorization_details: None,
                code: Some(code.to_string()),
            }),
        )
        .await
        .expect("redirect should be produced");

        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = response
            .headers()
            .get("location")
            .expect("location header")
            .to_str()
            .expect("location utf8");
        assert!(location.contains("code=auth-code-123"), "{location}");
        assert!(location.contains("state=xyz"), "{location}");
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
                "controller": did,
                "controllers": [did],
                "verificationMethod": [{
                    "id": verification_method_id,
                    "keyType": "ed25519",
                    "publicKeyMultibase": public_key_multibase
                }]
            },
            "metadata": {
                "deactivated": false,
                "version": 1,
                "resolvedBlock": 100,
                "finalizedBlock": 100
            }
        });

        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload).await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            120,
            60,
            120,
        );

        let challenge_response = create_challenge(
            State(state.clone()),
            Json(ChallengeRequest {
                did: did.to_string(),
                client_id: "wallet-ui".to_string(),
                domain: "wallet.local".to_string(),
                audience: Some("wallet-audience".to_string()),
                redirect_uri: Some("http://localhost:3000/callback".to_string()),
                state: Some("state-1".to_string()),
                scope: Some("openid did_auth".to_string()),
                nonce: Some("nonce-oidc".to_string()),
                code_challenge: None,
                code_challenge_method: None,
                authorization_details: None,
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

        let token_response = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: "authorization_code".to_string(),
                code: Some(auth_code),
                pre_authorized_code: None,
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: Some("http://localhost:3000/callback".to_string()),
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect("token exchange should succeed");

        assert_eq!(token_response.token_type, "Bearer");

        let replay_error = verify_challenge(State(state.clone()), Json(verify_request))
            .await
            .expect_err("replay must be rejected");
        assert!(matches!(replay_error, ApiError::Conflict(_)));

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn verify_challenge_rejects_key_rotation_race_after_challenge() {
        let did = "did:dtg:dev:rotate-race";
        let verification_method_id = format!("{did}#key-1");
        let signing_key = SigningKey::from_bytes(&[41u8; 32]);
        let rotated_signing_key = SigningKey::from_bytes(&[42u8; 32]);

        let (resolver_base_url, resolver_payload_state, resolver_handle) =
            spawn_stateful_resolver_stub(resolver_payload(
                did,
                &verification_method_id,
                multibase::encode(
                    multibase::Base::Base58Btc,
                    signing_key.verifying_key().to_bytes(),
                ),
                resolver_metadata(1, 100, false),
            ))
            .await;

        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            120,
            60,
            120,
        );
        let challenge_response = create_challenge(
            State(state.clone()),
            Json(ChallengeRequest {
                did: did.to_string(),
                client_id: "wallet-ui".to_string(),
                domain: "wallet.local".to_string(),
                audience: None,
                redirect_uri: Some("http://localhost:3000/callback".to_string()),
                state: None,
                scope: Some("openid did_auth".to_string()),
                nonce: Some("nonce-123".to_string()),
                code_challenge: None,
                code_challenge_method: None,
                authorization_details: None,
            }),
        )
        .await
        .expect("challenge should be created")
        .0;

        *resolver_payload_state.write().await = resolver_payload(
            did,
            &verification_method_id,
            multibase::encode(
                multibase::Base::Base58Btc,
                rotated_signing_key.verifying_key().to_bytes(),
            ),
            resolver_metadata(2, 101, false),
        );

        let signature = signing_key.sign(challenge_response.message.as_bytes());
        let signature_base64 =
            base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
        let verify_error = verify_challenge(
            State(state),
            Json(VerifyRequest {
                challenge_id: challenge_response.challenge_id,
                did: did.to_string(),
                signature_base64,
                verification_method_id,
            }),
        )
        .await
        .expect_err("rotation race should reject challenge");

        match verify_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("stale"), "{message}");
            }
            _ => panic!("expected bad request for stale challenge"),
        }

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn verify_challenge_rejects_controller_change_race_after_challenge() {
        let did = "did:dtg:dev:controller-race";
        let verification_method_id = format!("{did}#key-1");
        let signing_key = SigningKey::from_bytes(&[57u8; 32]);

        let (resolver_base_url, resolver_payload_state, resolver_handle) =
            spawn_stateful_resolver_stub(resolver_payload_with_controller_set(
                did,
                &verification_method_id,
                multibase::encode(
                    multibase::Base::Base58Btc,
                    signing_key.verifying_key().to_bytes(),
                ),
                resolver_metadata(1, 100, false),
                Some(did),
                &[did],
            ))
            .await;

        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            120,
            60,
            120,
        );

        let challenge_response = create_challenge(
            State(state.clone()),
            Json(ChallengeRequest {
                did: did.to_string(),
                client_id: "wallet-ui".to_string(),
                domain: "wallet.local".to_string(),
                audience: None,
                redirect_uri: None,
                state: None,
                scope: Some("openid did_auth".to_string()),
                nonce: Some("nonce-controller".to_string()),
                code_challenge: None,
                code_challenge_method: None,
                authorization_details: None,
            }),
        )
        .await
        .expect("challenge should be created")
        .0;

        *resolver_payload_state.write().await = resolver_payload_with_controller_set(
            did,
            &verification_method_id,
            multibase::encode(
                multibase::Base::Base58Btc,
                signing_key.verifying_key().to_bytes(),
            ),
            resolver_metadata(1, 100, false),
            Some("did:dtg:dev:guardian"),
            &[did, "did:dtg:dev:guardian"],
        );

        let signature = signing_key.sign(challenge_response.message.as_bytes());
        let signature_base64 =
            base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
        let verify_error = verify_challenge(
            State(state),
            Json(VerifyRequest {
                challenge_id: challenge_response.challenge_id,
                did: did.to_string(),
                signature_base64,
                verification_method_id,
            }),
        )
        .await
        .expect_err("controller change race should reject challenge");

        match verify_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("stale"), "{message}");
            }
            _ => panic!("expected bad request for stale challenge"),
        }

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn verify_challenge_rejects_deactivation_race_after_challenge() {
        let did = "did:dtg:dev:deactivate-race";
        let verification_method_id = format!("{did}#key-1");
        let signing_key = SigningKey::from_bytes(&[43u8; 32]);

        let (resolver_base_url, resolver_payload_state, resolver_handle) =
            spawn_stateful_resolver_stub(resolver_payload(
                did,
                &verification_method_id,
                multibase::encode(
                    multibase::Base::Base58Btc,
                    signing_key.verifying_key().to_bytes(),
                ),
                resolver_metadata(1, 100, false),
            ))
            .await;

        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            120,
            60,
            120,
        );
        let challenge_response = create_challenge(
            State(state.clone()),
            Json(ChallengeRequest {
                did: did.to_string(),
                client_id: "wallet-ui".to_string(),
                domain: "wallet.local".to_string(),
                audience: None,
                redirect_uri: None,
                state: None,
                scope: None,
                nonce: None,
                code_challenge: None,
                code_challenge_method: None,
                authorization_details: None,
            }),
        )
        .await
        .expect("challenge should be created")
        .0;

        *resolver_payload_state.write().await = resolver_payload(
            did,
            &verification_method_id,
            multibase::encode(
                multibase::Base::Base58Btc,
                signing_key.verifying_key().to_bytes(),
            ),
            resolver_metadata(2, 101, true),
        );

        let signature = signing_key.sign(challenge_response.message.as_bytes());
        let signature_base64 =
            base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
        let verify_error = verify_challenge(
            State(state),
            Json(VerifyRequest {
                challenge_id: challenge_response.challenge_id,
                did: did.to_string(),
                signature_base64,
                verification_method_id,
            }),
        )
        .await
        .expect_err("deactivation race should reject challenge");

        match verify_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("deactivated"), "{message}");
            }
            _ => panic!("expected bad request for deactivated did"),
        }

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn token_exchange_rejects_stale_code_after_key_rotation() {
        let did = "did:dtg:dev:code-race";
        let verification_method_id = format!("{did}#key-1");
        let signing_key = SigningKey::from_bytes(&[44u8; 32]);
        let rotated_signing_key = SigningKey::from_bytes(&[45u8; 32]);

        let (resolver_base_url, resolver_payload_state, resolver_handle) =
            spawn_stateful_resolver_stub(resolver_payload(
                did,
                &verification_method_id,
                multibase::encode(
                    multibase::Base::Base58Btc,
                    signing_key.verifying_key().to_bytes(),
                ),
                resolver_metadata(1, 120, false),
            ))
            .await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            120,
            60,
            120,
        );

        let challenge_response = create_challenge(
            State(state.clone()),
            Json(ChallengeRequest {
                did: did.to_string(),
                client_id: "wallet-ui".to_string(),
                domain: "wallet.local".to_string(),
                audience: None,
                redirect_uri: Some("http://localhost:3000/callback".to_string()),
                state: None,
                scope: Some("openid did_auth".to_string()),
                nonce: Some("nonce-abc".to_string()),
                code_challenge: None,
                code_challenge_method: None,
                authorization_details: None,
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
        let authorization_code = verify_response
            .authorization_code
            .expect("authorization code expected");

        *resolver_payload_state.write().await = resolver_payload(
            did,
            &verification_method_id,
            multibase::encode(
                multibase::Base::Base58Btc,
                rotated_signing_key.verifying_key().to_bytes(),
            ),
            resolver_metadata(2, 121, false),
        );

        let token_error = token_exchange(
            state,
            TokenRequest {
                grant_type: "authorization_code".to_string(),
                code: Some(authorization_code),
                pre_authorized_code: None,
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: Some("http://localhost:3000/callback".to_string()),
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect_err("token exchange must reject stale code");

        match token_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("stale"), "{message}");
            }
            _ => panic!("expected bad request for stale authorization code"),
        }

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn token_exchange_rejects_stale_code_after_controller_change() {
        let did = "did:dtg:dev:code-controller-race";
        let verification_method_id = format!("{did}#key-1");
        let signing_key = SigningKey::from_bytes(&[58u8; 32]);

        let (resolver_base_url, resolver_payload_state, resolver_handle) =
            spawn_stateful_resolver_stub(resolver_payload_with_controller_set(
                did,
                &verification_method_id,
                multibase::encode(
                    multibase::Base::Base58Btc,
                    signing_key.verifying_key().to_bytes(),
                ),
                resolver_metadata(1, 120, false),
                Some(did),
                &[did],
            ))
            .await;

        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            120,
            60,
            120,
        );

        let challenge_response = create_challenge(
            State(state.clone()),
            Json(ChallengeRequest {
                did: did.to_string(),
                client_id: "wallet-ui".to_string(),
                domain: "wallet.local".to_string(),
                audience: None,
                redirect_uri: Some("http://localhost:3000/callback".to_string()),
                state: None,
                scope: Some("openid did_auth".to_string()),
                nonce: Some("nonce-controller-token".to_string()),
                code_challenge: None,
                code_challenge_method: None,
                authorization_details: None,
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
        let authorization_code = verify_response
            .authorization_code
            .expect("authorization code expected");

        *resolver_payload_state.write().await = resolver_payload_with_controller_set(
            did,
            &verification_method_id,
            multibase::encode(
                multibase::Base::Base58Btc,
                signing_key.verifying_key().to_bytes(),
            ),
            resolver_metadata(1, 120, false),
            Some("did:dtg:dev:guardian"),
            &[did, "did:dtg:dev:guardian"],
        );

        let token_error = token_exchange(
            state,
            TokenRequest {
                grant_type: "authorization_code".to_string(),
                code: Some(authorization_code),
                pre_authorized_code: None,
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: Some("http://localhost:3000/callback".to_string()),
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect_err("token exchange must reject stale authorization code");

        match token_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("stale"), "{message}");
            }
            _ => panic!("expected bad request for stale authorization code"),
        }

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn verify_challenge_rejects_expired_and_mismatched_did() {
        let did = "did:dtg:dev:bob";
        let verification_method_id = format!("{did}#key-1");
        let signing_key = SigningKey::from_bytes(&[31u8; 32]);
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            multibase::encode(
                multibase::Base::Base58Btc,
                signing_key.verifying_key().to_bytes(),
            ),
            resolver_metadata(1, 100, false),
        ))
        .await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            120,
            60,
            120,
        );

        let challenge_response = create_challenge(
            State(state.clone()),
            Json(ChallengeRequest {
                did: did.to_string(),
                client_id: "wallet-ui".to_string(),
                domain: "wallet.local".to_string(),
                audience: None,
                redirect_uri: None,
                state: None,
                scope: None,
                nonce: None,
                code_challenge: None,
                code_challenge_method: None,
                authorization_details: None,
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

        state
            .set_challenge_expiry_for_test(
                challenge_response.challenge_id,
                Utc::now() - Duration::seconds(1),
            )
            .await
            .expect("challenge expiry override should succeed");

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
        resolver_handle.abort();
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
                "controller": did,
                "controllers": [did],
                "verificationMethod": [{
                    "id": verification_method_id,
                    "keyType": "ed25519",
                    "publicKeyMultibase": public_key_multibase
                }]
            },
            "metadata": {
                "deactivated": false,
                "version": 1,
                "resolvedBlock": 100,
                "finalizedBlock": 100
            }
        });

        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload).await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            120,
            60,
            120,
        );

        let challenge_response = create_challenge(
            State(state.clone()),
            Json(ChallengeRequest {
                did: did.to_string(),
                client_id: "trusted-rp".to_string(),
                domain: "trusted.example".to_string(),
                audience: Some("trusted-rp".to_string()),
                redirect_uri: Some("http://localhost:3000/callback".to_string()),
                state: None,
                scope: None,
                nonce: None,
                code_challenge: None,
                code_challenge_method: None,
                authorization_details: None,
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
        let token_error = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: "authorization_code".to_string(),
                code: Some(code),
                pre_authorized_code: None,
                tx_code: None,
                client_id: "untrusted-rp".to_string(),
                client_secret: None,
                redirect_uri: Some("http://localhost:3000/callback".to_string()),
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect_err("client mismatch should fail");

        assert!(matches!(token_error, ApiError::BadRequest(_)));
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn token_exchange_rejects_expired_authorization_code() {
        let state = AppState::new("http://127.0.0.1:1".to_string(), 300, 120, 60, 120);
        state
            .insert_auth_code_for_test(
                "expired-code",
                AuthCodeRecord {
                    did: "did:dtg:dev:expired".to_string(),
                    client_id: "wallet-ui".to_string(),
                    redirect_uri: Some("http://localhost:3000/callback".to_string()),
                    state: Some("abc".to_string()),
                    scope: Some("openid did_auth".to_string()),
                    nonce: Some("nonce-1".to_string()),
                    code_challenge: None,
                    code_challenge_method: None,
                    authorization_details: None,
                    expires_at: Utc::now() - Duration::seconds(1),
                    verification_method_id: Some("did:dtg:dev:expired#key-1".to_string()),
                    did_snapshot: Some(test_did_snapshot("did:dtg:dev:expired")),
                },
            )
            .await
            .expect("expired auth code should insert for test");

        let token_error = token_exchange(
            state,
            TokenRequest {
                grant_type: "authorization_code".to_string(),
                code: Some("expired-code".to_string()),
                pre_authorized_code: None,
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: Some("http://localhost:3000/callback".to_string()),
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect_err("expired code should fail");

        match token_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("expired"), "{message}");
            }
            _ => panic!("expected bad request"),
        }
    }

    #[tokio::test]
    async fn token_exchange_rejects_missing_code_verifier_for_pkce_code() {
        let state = AppState::new("http://127.0.0.1:1".to_string(), 300, 120, 60, 120);
        state
            .insert_auth_code_for_test(
                "pkce-code-missing-verifier",
                AuthCodeRecord {
                    did: "did:dtg:dev:pkce".to_string(),
                    client_id: "wallet-ui".to_string(),
                    redirect_uri: Some("http://localhost:3000/callback".to_string()),
                    state: Some("state-pkce".to_string()),
                    scope: Some("openid did_auth".to_string()),
                    nonce: Some("nonce-pkce".to_string()),
                    code_challenge: Some("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_string()),
                    code_challenge_method: Some(PKCE_CODE_CHALLENGE_METHOD_S256.to_string()),
                    authorization_details: None,
                    expires_at: Utc::now() + Duration::seconds(60),
                    verification_method_id: None,
                    did_snapshot: None,
                },
            )
            .await
            .expect("pkce auth code should insert for test");

        let token_error = token_exchange(
            state,
            TokenRequest {
                grant_type: "authorization_code".to_string(),
                code: Some("pkce-code-missing-verifier".to_string()),
                pre_authorized_code: None,
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: Some("http://localhost:3000/callback".to_string()),
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect_err("missing pkce verifier should fail");

        match token_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("code_verifier is required"), "{message}");
            }
            _ => panic!("expected bad request for missing code_verifier"),
        }
    }

    #[tokio::test]
    async fn token_exchange_rejects_mismatched_code_verifier_for_pkce_code() {
        let state = AppState::new("http://127.0.0.1:1".to_string(), 300, 120, 60, 120);
        state
            .insert_auth_code_for_test(
                "pkce-code-mismatch",
                AuthCodeRecord {
                    did: "did:dtg:dev:pkce".to_string(),
                    client_id: "wallet-ui".to_string(),
                    redirect_uri: Some("http://localhost:3000/callback".to_string()),
                    state: Some("state-pkce".to_string()),
                    scope: Some("openid did_auth".to_string()),
                    nonce: Some("nonce-pkce".to_string()),
                    code_challenge: Some("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_string()),
                    code_challenge_method: Some(PKCE_CODE_CHALLENGE_METHOD_S256.to_string()),
                    authorization_details: None,
                    expires_at: Utc::now() + Duration::seconds(60),
                    verification_method_id: None,
                    did_snapshot: None,
                },
            )
            .await
            .expect("pkce auth code should insert for test");

        let token_error = token_exchange(
            state,
            TokenRequest {
                grant_type: "authorization_code".to_string(),
                code: Some("pkce-code-mismatch".to_string()),
                pre_authorized_code: None,
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: Some("http://localhost:3000/callback".to_string()),
                code_verifier: Some("M25T3fT7M5Q0YFJjrf9vJJ7sqyxT81uJ6hM0Dx8BGns".to_string()),
                c_nonce: None,
            },
        )
        .await
        .expect_err("mismatched pkce verifier should fail");

        match token_error {
            ApiError::BadRequest(message) => {
                assert!(
                    message.contains("does not match code_challenge"),
                    "{message}"
                );
            }
            _ => panic!("expected bad request for mismatched code_verifier"),
        }
    }

    #[tokio::test]
    async fn security_signature_substitution_is_rejected() {
        let did = "did:dtg:dev:substitute";
        let verification_method_id = format!("{did}#key-1");
        let resolver_signing_key = SigningKey::from_bytes(&[3u8; 32]);
        let attacker_signing_key = SigningKey::from_bytes(&[4u8; 32]);

        let resolver_payload = json!({
            "document": {
                "id": did,
                "controller": did,
                "controllers": [did],
                "verificationMethod": [{
                    "id": verification_method_id,
                    "keyType": "ed25519",
                    "publicKeyMultibase": multibase::encode(
                        multibase::Base::Base58Btc,
                        resolver_signing_key.verifying_key().to_bytes()
                    )
                }]
            },
            "metadata": {
                "deactivated": false,
                "version": 1,
                "resolvedBlock": 100,
                "finalizedBlock": 100
            }
        });

        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload).await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            120,
            60,
            120,
        );

        let challenge = create_challenge(
            State(state.clone()),
            Json(ChallengeRequest {
                did: did.to_string(),
                client_id: "wallet-ui".to_string(),
                domain: "wallet.local".to_string(),
                audience: None,
                redirect_uri: None,
                state: None,
                scope: None,
                nonce: None,
                code_challenge: None,
                code_challenge_method: None,
                authorization_details: None,
            }),
        )
        .await
        .expect("challenge creation")
        .0;

        let attacker_signature = attacker_signing_key.sign(challenge.message.as_bytes());
        let signature_base64 =
            base64::engine::general_purpose::STANDARD.encode(attacker_signature.to_bytes());
        let verify_response = verify_challenge(
            State(state),
            Json(VerifyRequest {
                challenge_id: challenge.challenge_id,
                did: did.to_string(),
                signature_base64,
                verification_method_id,
            }),
        )
        .await
        .expect("verification should return result")
        .0;

        assert!(!verify_response.valid);
        assert!(verify_response.authorization_code.is_none());
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn security_nonce_replay_is_rejected() {
        let did = "did:dtg:dev:replay";
        let verification_method_id = format!("{did}#key-1");
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let resolver_payload = json!({
            "document": {
                "id": did,
                "controller": did,
                "controllers": [did],
                "verificationMethod": [{
                    "id": verification_method_id,
                    "keyType": "ed25519",
                    "publicKeyMultibase": multibase::encode(
                        multibase::Base::Base58Btc,
                        signing_key.verifying_key().to_bytes()
                    )
                }]
            },
            "metadata": {
                "deactivated": false,
                "version": 1,
                "resolvedBlock": 100,
                "finalizedBlock": 100
            }
        });

        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload).await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            120,
            60,
            120,
        );

        let challenge = create_challenge(
            State(state.clone()),
            Json(ChallengeRequest {
                did: did.to_string(),
                client_id: "wallet-ui".to_string(),
                domain: "wallet.local".to_string(),
                audience: None,
                redirect_uri: None,
                state: None,
                scope: None,
                nonce: None,
                code_challenge: None,
                code_challenge_method: None,
                authorization_details: None,
            }),
        )
        .await
        .expect("challenge creation")
        .0;

        let signature = signing_key.sign(challenge.message.as_bytes());
        let signature_base64 =
            base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
        let request = VerifyRequest {
            challenge_id: challenge.challenge_id,
            did: did.to_string(),
            signature_base64,
            verification_method_id,
        };

        let first = verify_challenge(State(state.clone()), Json(request.clone()))
            .await
            .expect("first verification succeeds")
            .0;
        assert!(first.valid);

        let replay = verify_challenge(State(state), Json(request))
            .await
            .expect_err("replay must be rejected");
        assert!(matches!(replay, ApiError::Conflict(_)));
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn security_rate_limit_blocks_repeated_challenge_requests() {
        let did = "did:dtg:dev:limited";
        let verification_method_id = format!("{did}#key-1");
        let signing_key = SigningKey::from_bytes(&[33u8; 32]);
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            multibase::encode(
                multibase::Base::Base58Btc,
                signing_key.verifying_key().to_bytes(),
            ),
            resolver_metadata(1, 100, false),
        ))
        .await;
        let state = AppState::new(resolver_base_url, 300, 120, 60, 1);
        let (base_url, handle) = spawn_test_server(build_app(state)).await;
        let client = Client::new();
        let payload = ChallengeRequest {
            did: did.to_string(),
            client_id: "wallet-ui".to_string(),
            domain: "wallet.local".to_string(),
            audience: None,
            redirect_uri: None,
            state: None,
            scope: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            authorization_details: None,
        };

        let first = client
            .post(format!("{base_url}/did/challenge"))
            .header("x-forwarded-for", "203.0.113.5")
            .json(&payload)
            .send()
            .await
            .expect("first request");
        assert_eq!(first.status(), StatusCode::OK);

        let second = client
            .post(format!("{base_url}/did/challenge"))
            .header("x-forwarded-for", "203.0.113.5")
            .json(&payload)
            .send()
            .await
            .expect("second request");
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        let body: ErrorResponse = second.json().await.expect("rate limit body");
        assert_eq!(body.code, "429");

        handle.abort();
        resolver_handle.abort();
    }

    #[test]
    fn security_oidc4_high_risk_scopes_use_tighter_rate_limit_cap() {
        let limiter = RateLimiter::new(60, 120);
        assert_eq!(
            limiter.max_requests_for_scope("oidc4vci_credential_issue"),
            60
        );
        assert_eq!(limiter.max_requests_for_scope("oidc4vci_nonce_issue"), 60);
        assert_eq!(
            limiter.max_requests_for_scope("oidc4vp_direct_post_response"),
            60
        );
        assert_eq!(
            limiter.max_requests_for_scope("oidc4vp_direct_post_jwt_response"),
            60
        );
        assert_eq!(
            limiter.max_requests_for_scope("oidc4vp_session_refresh"),
            60
        );
        assert_eq!(limiter.max_requests_for_scope("oidc4vp_session_logout"), 60);
        assert_eq!(limiter.max_requests_for_scope("did_challenge"), 120);
    }

    #[tokio::test]
    async fn security_oidc4vp_rate_limit_blocks_repeated_request_object_creation() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            1,
        );
        let (base_url, handle) = spawn_test_server(build_app(state)).await;
        let client = Client::new();
        let payload = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: Some("http://localhost:3000/callback".to_string()),
            response_mode: "direct_post".to_string(),
            nonce: "nonce-rl".to_string(),
            state: "state-rl".to_string(),
            session_id: "session-rl".to_string(),
            scope: Some("openid".to_string()),
            audience: Some("wallet-ui".to_string()),
            presentation_definition: Some(json!({
                "id": "pd-rate-limit",
                "input_descriptors": []
            })),
            dcql: None,
            expires_in_seconds: Some(120),
        };

        let first = client
            .post(format!("{base_url}/oidc4vp/request-object"))
            .header("x-forwarded-for", "198.51.100.7")
            .json(&payload)
            .send()
            .await
            .expect("first request-object request");
        assert_eq!(first.status(), StatusCode::OK);

        let second = client
            .post(format!("{base_url}/oidc4vp/request-object"))
            .header("x-forwarded-for", "198.51.100.7")
            .json(&payload)
            .send()
            .await
            .expect("second request-object request");
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        let body: ErrorResponse = second.json().await.expect("rate limit body");
        assert_eq!(body.code, "429");
        assert!(body.message.contains("oidc4vp_request_object_create"));

        handle.abort();
    }

    #[tokio::test]
    async fn security_oidc4vp_binding_substitution_is_rejected() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let create_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: Some("http://localhost:3000/callback".to_string()),
            response_mode: "direct_post".to_string(),
            nonce: "nonce-sub".to_string(),
            state: "state-sub".to_string(),
            session_id: "session-sub".to_string(),
            scope: Some("openid".to_string()),
            audience: Some("wallet-ui".to_string()),
            presentation_definition: Some(json!({
                "id": "pd-substitution",
                "input_descriptors": []
            })),
            dcql: None,
            expires_in_seconds: Some(120),
        };
        let created =
            create_oidc4vp_request_object(State(state.clone()), Json(create_request.clone()))
                .await
                .expect("create request-object")
                .0;

        let substitution_request = Oidc4VpDirectPostResponseRequest {
            request_object_id: created.request_object_id,
            client_id: "attacker-ui".to_string(),
            response_uri: create_request.response_uri,
            redirect_uri: create_request.redirect_uri,
            nonce: create_request.nonce,
            state: create_request.state,
            session_id: create_request.session_id,
            transaction_id: created.transaction_id,
            vp_token: "a.b.c".to_string(),
            presentation_submission: json!({
                "id": "submission-sub",
                "descriptor_map": [{
                    "id": "input-1",
                    "path": "$.vp_token",
                    "format": "jwt_vp_json"
                }]
            }),
        };
        let substitution = handle_oidc4vp_direct_post_response(
            State(state),
            json_headers(),
            Bytes::from(
                serde_json::to_vec(&substitution_request)
                    .expect("serialize direct_post substitution request"),
            ),
        )
        .await
        .expect_err("binding substitution should fail");
        match substitution {
            ApiError::BadRequest(message) => {
                assert!(message.contains("binding"), "{message}");
            }
            _ => panic!("expected bad request for binding substitution"),
        }
    }

    #[tokio::test]
    async fn security_oidc4vci_subject_substitution_is_rejected() {
        let did = "did:dtg:dev:issuer-flow-substitution";
        let verification_method_id = format!("{did}#key-1");
        let did_signing_key = SigningKey::from_bytes(&[112u8; 32]);
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            multibase::encode(
                multibase::Base::Base58Btc,
                did_signing_key.verifying_key().to_bytes(),
            ),
            resolver_metadata(1, 230, false),
        ))
        .await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );

        let _offer = create_oidc4vci_credential_offer(
            State(state.clone()),
            Json(Oidc4VciCreateCredentialOfferRequest {
                credential_configuration_id: "IdentityCredential".to_string(),
                credential_subject_did: did.to_string(),
                pre_authorized_code: Some("pre-auth-substitution-1".to_string()),
                issuer_state: Some("issuer-state-substitution-1".to_string()),
                tx_code: None,
                expires_in_seconds: Some(120),
            }),
        )
        .await
        .expect("offer should be created")
        .0;

        let token = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: PRE_AUTHORIZED_CODE_GRANT_TYPE.to_string(),
                code: None,
                pre_authorized_code: Some("pre-auth-substitution-1".to_string()),
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: None,
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect("pre-authorized token should be issued");
        let current_nonce = token.c_nonce.clone().expect("token should carry c_nonce");

        let substituted_proof = sign_compact_jwt_with_did_key(
            &did_signing_key,
            &verification_method_id,
            "openid4vci-proof+jwt",
            json!({
                "iss": "did:dtg:dev:attacker",
                "sub": "did:dtg:dev:attacker",
                "aud": state.issuer,
                "nonce": current_nonce,
                "exp": (Utc::now() + Duration::seconds(120)).timestamp()
            }),
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", token.access_token))
                .expect("authorization header"),
        );
        let error = issue_oidc4vci_credential(
            State(state),
            headers,
            Json(Oidc4VciCredentialRequest {
                format: "vc+sd-jwt".to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof {
                    proof_type: "jwt".to_string(),
                    jwt: substituted_proof,
                },
                proofs: None,
                credential_subject: None,
                deferred: None,
            }),
        )
        .await
        .expect_err("subject substitution must be rejected");
        match error {
            ApiError::BadRequest(message) => {
                assert!(
                    message.contains("issuer does not match token subject"),
                    "{message}"
                );
            }
            _ => panic!("expected bad request for proof subject substitution"),
        }

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn token_and_jwks_use_primary_signing_key_with_valid_claims() {
        let did = "did:dtg:dev:token-user";
        let verification_method_id = format!("{did}#key-1");
        let did_signing_key = SigningKey::from_bytes(&[63u8; 32]);
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            multibase::encode(
                multibase::Base::Base58Btc,
                did_signing_key.verifying_key().to_bytes(),
            ),
            resolver_metadata(1, 111, false),
        ))
        .await;

        let primary = test_signing_key("kid-primary", [61u8; 32]);
        let primary_verifier = primary.signing_key.verifying_key();
        let primary_x = primary.jwk.x.clone();
        let secondary = test_signing_key("kid-secondary", [62u8; 32]);
        let issuer = "https://issuer.wallet.example".to_string();

        let state = AppState::with_token_signing(
            resolver_base_url,
            issuer.clone(),
            vec![primary, secondary],
            AppRuntimeConfig {
                access_token_ttl_seconds: 900,
                id_token_ttl_seconds: 300,
                challenge_ttl_seconds: 300,
                auth_code_ttl_seconds: 120,
                oidc4vp_request_object_ttl_seconds: DEFAULT_OIDC4VP_REQUEST_OBJECT_TTL_SECONDS,
                oidc4vp_legacy_redirect_uri_compat: true,
                oidc4vp_legacy_transport_json_compat: true,
                oidc4vp_rp_session_ttl_seconds: DEFAULT_OIDC4VP_RP_SESSION_TTL_SECONDS,
                oidc4vp_rp_refresh_ttl_seconds: DEFAULT_OIDC4VP_RP_REFRESH_TTL_SECONDS,
                oidc4vci_offer_ttl_seconds: DEFAULT_OIDC4VCI_OFFER_TTL_SECONDS,
                oidc4vci_c_nonce_ttl_seconds: DEFAULT_OIDC4VCI_C_NONCE_TTL_SECONDS,
                oidc4vci_legacy_contract_compat: true,
                oidc4vci_deferred_legacy_compat: false,
                oidc4vci_pre_authorized_anonymous_access_supported: true,
                rate_limit_window_seconds: 60,
                rate_limit_max_requests: 120,
                auth_state_cleanup_interval_seconds: DEFAULT_AUTH_STATE_CLEANUP_INTERVAL_SECONDS,
            },
        );
        state
            .insert_auth_code_for_test(
                "valid-code",
                AuthCodeRecord {
                    did: did.to_string(),
                    client_id: "wallet-ui".to_string(),
                    redirect_uri: Some("http://localhost:3000/callback".to_string()),
                    state: Some("state-1".to_string()),
                    scope: Some("openid did_auth".to_string()),
                    nonce: Some("nonce-123".to_string()),
                    code_challenge: None,
                    code_challenge_method: None,
                    authorization_details: None,
                    expires_at: Utc::now() + Duration::seconds(60),
                    verification_method_id: Some(verification_method_id.clone()),
                    did_snapshot: Some(DidStateSnapshot {
                        did: did.to_string(),
                        version: 1,
                        controller: Some(did.to_string()),
                        controllers: vec![did.to_string()],
                        deactivated: false,
                        resolved_block: 111,
                        finalized_block: 111,
                    }),
                },
            )
            .await
            .expect("valid auth code should insert for test");

        let token_response = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: "authorization_code".to_string(),
                code: Some("valid-code".to_string()),
                pre_authorized_code: None,
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: Some("http://localhost:3000/callback".to_string()),
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect("token exchange should succeed");

        assert_eq!(token_response.token_type, "Bearer");
        assert_eq!(token_response.expires_in, 900);

        let (id_header, id_claims, id_signing_input, id_signature) =
            decode_jwt(&token_response.id_token);
        assert_eq!(id_header["alg"], json!("EdDSA"));
        assert_eq!(id_header["kid"], json!("kid-primary"));
        assert_eq!(id_header["typ"], json!("JWT"));
        assert_eq!(id_claims["iss"], json!(issuer));
        assert_eq!(id_claims["sub"], json!("did:dtg:dev:token-user"));
        assert_eq!(id_claims["aud"], json!("wallet-ui"));
        assert_eq!(id_claims["did"], json!("did:dtg:dev:token-user"));
        assert_eq!(id_claims["client_id"], json!("wallet-ui"));
        assert_eq!(id_claims["nonce"], json!("nonce-123"));
        assert_eq!(id_claims["did_version"], json!(1));
        assert_eq!(
            id_claims["did_controller"],
            json!(["did:dtg:dev:token-user"])
        );
        assert_eq!(id_claims["did_verified_block"], json!(111));
        assert_eq!(
            id_claims["did_verification_method"],
            json!("did:dtg:dev:token-user#key-1")
        );
        assert!(
            id_claims["exp"].as_i64().unwrap_or_default()
                > id_claims["iat"].as_i64().unwrap_or_default()
        );
        let id_sig = Signature::from_slice(&id_signature).expect("id token signature length");
        assert!(
            primary_verifier
                .verify(id_signing_input.as_bytes(), &id_sig)
                .is_ok()
        );

        let (access_header, access_claims, access_signing_input, access_signature) =
            decode_jwt(&token_response.access_token);
        assert_eq!(access_header["alg"], json!("EdDSA"));
        assert_eq!(access_header["kid"], json!("kid-primary"));
        assert_eq!(access_header["typ"], json!("at+jwt"));
        assert_eq!(access_claims["iss"], json!(issuer));
        assert_eq!(access_claims["sub"], json!("did:dtg:dev:token-user"));
        assert_eq!(access_claims["aud"], json!("wallet-ui"));
        assert_eq!(access_claims["client_id"], json!("wallet-ui"));
        assert_eq!(access_claims["scope"], json!("openid did_auth"));
        assert_eq!(access_claims["token_use"], json!("access"));
        assert_eq!(access_claims["did_version"], json!(1));
        assert_eq!(
            access_claims["did_controller"],
            json!(["did:dtg:dev:token-user"])
        );
        assert_eq!(access_claims["did_verified_block"], json!(111));
        assert!(
            access_claims["exp"].as_i64().unwrap_or_default()
                > access_claims["iat"].as_i64().unwrap_or_default()
        );
        assert!(
            access_claims["jti"]
                .as_str()
                .is_some_and(|value| !value.is_empty())
        );
        let access_sig =
            Signature::from_slice(&access_signature).expect("access token signature length");
        assert!(
            primary_verifier
                .verify(access_signing_input.as_bytes(), &access_sig)
                .is_ok()
        );

        let jwks_payload = jwks(State(state.clone())).await.0;
        let keys = jwks_payload["keys"].as_array().expect("jwks keys array");
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0]["kid"], json!("kid-primary"));
        assert_eq!(keys[0]["x"], json!(primary_x));
        assert_eq!(keys[1]["kid"], json!("kid-secondary"));

        let metadata = openid_configuration(State(state.clone())).await.0;
        assert_eq!(metadata["issuer"], json!("https://issuer.wallet.example"));
        assert_eq!(
            metadata["authorization_endpoint"],
            json!("https://issuer.wallet.example/authorize")
        );
        assert_eq!(
            metadata["token_endpoint"],
            json!("https://issuer.wallet.example/token")
        );
        assert_eq!(
            metadata["jwks_uri"],
            json!("https://issuer.wallet.example/jwks.json")
        );
        assert_eq!(
            metadata["nonce_endpoint"],
            json!("https://issuer.wallet.example/oidc4vci/nonce")
        );
        assert_eq!(metadata["deferred_credential_profile"], json!("strict"));
        assert_eq!(
            metadata["authorization_encryption_alg_values_supported"],
            json!([])
        );
        assert_eq!(
            metadata["authorization_encryption_enc_values_supported"],
            json!([])
        );
        assert_eq!(
            metadata["direct_post_jwt_encryption_supported"],
            json!(false)
        );
        assert_eq!(
            metadata["token_endpoint_auth_methods_supported"],
            json!(["none"])
        );
        assert_eq!(
            metadata["authorization_details_types_supported"],
            json!([OIDC4VCI_AUTHORIZATION_DETAIL_TYPE_OPENID_CREDENTIAL])
        );
        assert_eq!(
            metadata["pre-authorized_grant_anonymous_access_supported"],
            json!(true)
        );
        assert_eq!(
            metadata["pre-authorized_grant_client_authentication_supported"],
            json!(["none", "client_id"])
        );
        assert_eq!(
            metadata["code_challenge_methods_supported"],
            json!([PKCE_CODE_CHALLENGE_METHOD_S256])
        );

        let oidc4vp_metadata = oidc4vp_configuration(State(state.clone())).await.0;
        assert_eq!(
            oidc4vp_metadata["issuer"],
            json!("https://issuer.wallet.example")
        );
        assert_eq!(
            oidc4vp_metadata["request_object_endpoint"],
            json!("https://issuer.wallet.example/oidc4vp/request-object")
        );
        assert_eq!(
            oidc4vp_metadata["response_modes_supported"],
            json!(["direct_post", "direct_post.jwt"])
        );
        assert_eq!(
            oidc4vp_metadata["authorization_encryption_alg_values_supported"],
            json!([])
        );
        assert_eq!(
            oidc4vp_metadata["authorization_encryption_enc_values_supported"],
            json!([])
        );
        assert_eq!(
            oidc4vp_metadata["direct_post_jwt_encryption_supported"],
            json!(false)
        );
        assert_eq!(
            oidc4vp_metadata["response_types_supported"],
            json!(["vp_token"])
        );
        let oidc4vci_metadata = oidc4vci_configuration(State(state)).await.0;
        assert_eq!(
            oidc4vci_metadata["credential_issuer"],
            json!("https://issuer.wallet.example")
        );
        assert_eq!(
            oidc4vci_metadata["credential_endpoint"],
            json!("https://issuer.wallet.example/oidc4vci/credentials")
        );
        assert_eq!(
            oidc4vci_metadata["deferred_credential_endpoint"],
            json!("https://issuer.wallet.example/oidc4vci/deferred-credentials")
        );
        assert_eq!(
            oidc4vci_metadata["deferred_credential_profile"],
            json!("strict")
        );
        assert_eq!(
            oidc4vci_metadata["deferred_credential_http_methods_supported"],
            json!(["POST"])
        );
        assert_eq!(
            oidc4vci_metadata["nonce_endpoint"],
            json!("https://issuer.wallet.example/oidc4vci/nonce")
        );
        assert_eq!(
            oidc4vci_metadata["credential_offer_endpoint"],
            json!("https://issuer.wallet.example/oidc4vci/credential-offers")
        );
        assert_eq!(
            oidc4vci_metadata["code_challenge_methods_supported"],
            json!([PKCE_CODE_CHALLENGE_METHOD_S256])
        );
        assert_eq!(
            oidc4vci_metadata["batch_credential_issuance_supported"],
            json!(true)
        );
        assert_eq!(
            oidc4vci_metadata["deferred_credential_supported"],
            json!(true)
        );
        assert_eq!(oidc4vci_metadata["multi_proof_supported"], json!(true));
        assert_eq!(
            oidc4vci_metadata["authorization_details_types_supported"],
            json!([OIDC4VCI_AUTHORIZATION_DETAIL_TYPE_OPENID_CREDENTIAL])
        );
        assert_eq!(
            oidc4vci_metadata["credential_identifiers_supported"],
            json!(true)
        );
        assert_eq!(
            oidc4vci_metadata["pre-authorized_grant_anonymous_access_supported"],
            json!(true)
        );
        assert_eq!(
            oidc4vci_metadata["pre-authorized_grant_client_authentication_supported"],
            json!(["none", "client_id"])
        );
        assert!(
            oidc4vci_metadata["credential_configurations_supported"]["IdentityCredential"]
                .is_object()
        );
        assert_eq!(
            oidc4vci_metadata["credential_configurations_supported"]["IdentityCredential"]["format"],
            json!("dc+sd-jwt")
        );
        assert_eq!(
            oidc4vci_metadata["credential_configurations_supported"]["IdentityCredential"]["proof_types_supported"]
                ["jwt"]["proof_signing_alg_values_supported"],
            json!(["EdDSA"])
        );
        assert_eq!(oidc4vci_metadata["legacy_contract_compat"], json!(true));
        assert_eq!(oidc4vci_metadata["deferred_legacy_compat"], json!(false));
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn oidc4vci_auth_code_flow_binds_authorization_details_and_enforces_identifier_policy() {
        let did = "did:dtg:dev:authz-details";
        let verification_method_id = format!("{did}#key-1");
        let did_signing_key = SigningKey::from_bytes(&[117u8; 32]);
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            multibase::encode(
                multibase::Base::Base58Btc,
                did_signing_key.verifying_key().to_bytes(),
            ),
            resolver_metadata(1, 240, false),
        ))
        .await;
        let mut state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let mut supported_credentials = state.oidc4vci_supported_credentials.as_ref().clone();
        supported_credentials.insert(
            "AnotherCredential".to_string(),
            Oidc4VciCredentialConfiguration {
                id: "AnotherCredential".to_string(),
                format: OIDC4VCI_FORMAT_FINAL.to_string(),
                scope: "credential:AnotherCredential".to_string(),
                cryptographic_binding_methods_supported: vec!["did:dtg".to_string()],
                credential_signing_alg_values_supported: vec!["EdDSA".to_string()],
            },
        );
        state.oidc4vci_supported_credentials = Arc::new(supported_credentials);

        let auth_code = "auth-code-authz-details-1";
        state
            .insert_auth_code_for_test(
                auth_code,
                AuthCodeRecord {
                    did: did.to_string(),
                    client_id: "wallet-ui".to_string(),
                    redirect_uri: Some("http://localhost:3000/callback".to_string()),
                    state: Some("state-1".to_string()),
                    scope: Some("openid".to_string()),
                    nonce: Some("nonce-authz-details".to_string()),
                    code_challenge: None,
                    code_challenge_method: None,
                    authorization_details: Some(vec![OidcAuthorizationDetail {
                        authorization_type: OIDC4VCI_AUTHORIZATION_DETAIL_TYPE_OPENID_CREDENTIAL
                            .to_string(),
                        format: Some(OIDC4VCI_FORMAT_FINAL.to_string()),
                        locations: Some(vec![state.issuer.clone()]),
                        credential_configuration_id: Some("IdentityCredential".to_string()),
                        credential_identifier: Some("IdentityCredential:alice".to_string()),
                    }]),
                    expires_at: Utc::now() + Duration::seconds(120),
                    verification_method_id: Some(verification_method_id.clone()),
                    did_snapshot: Some(DidStateSnapshot {
                        did: did.to_string(),
                        version: 1,
                        controller: Some(did.to_string()),
                        controllers: vec![did.to_string()],
                        deactivated: false,
                        resolved_block: 240,
                        finalized_block: 240,
                    }),
                },
            )
            .await
            .expect("auth code insert");

        let token = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: "authorization_code".to_string(),
                code: Some(auth_code.to_string()),
                pre_authorized_code: None,
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: Some("http://localhost:3000/callback".to_string()),
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect("authorization-code token exchange should succeed");
        let (_, access_claims, _, _) = decode_jwt(&token.access_token);
        assert!(
            access_claims["scope"].as_str().is_some_and(|scope| {
                scope
                    .split_whitespace()
                    .any(|item| item == "credential:IdentityCredential")
            }),
            "access token scope should include authorized credential scope"
        );
        assert_eq!(
            access_claims["authorization_details"][0]["type"],
            json!(OIDC4VCI_AUTHORIZATION_DETAIL_TYPE_OPENID_CREDENTIAL)
        );
        assert_eq!(
            access_claims["authorization_details"][0]["credentialConfigurationId"],
            json!("IdentityCredential")
        );
        assert_eq!(
            access_claims["authorization_details"][0]["credentialIdentifier"],
            json!("IdentityCredential:alice")
        );
        assert_eq!(
            access_claims["authorization_details"][0]["locations"],
            json!([state.issuer.clone()])
        );

        let c_nonce = token.c_nonce.clone().expect("token should include c_nonce");
        let proof_jwt = sign_compact_jwt_with_did_key(
            &did_signing_key,
            &verification_method_id,
            "openid4vci-proof+jwt",
            json!({
                "iss": did,
                "sub": did,
                "aud": state.issuer,
                "nonce": c_nonce,
                "exp": (Utc::now() + Duration::seconds(120)).timestamp()
            }),
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", token.access_token))
                .expect("authorization header"),
        );

        let missing_identifier = issue_oidc4vci_credential(
            State(state.clone()),
            headers.clone(),
            Json(Oidc4VciCredentialRequest {
                format: OIDC4VCI_FORMAT_LEGACY.to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof {
                    proof_type: OIDC4VCI_PROOF_TYPE_JWT.to_string(),
                    jwt: proof_jwt.clone(),
                },
                proofs: None,
                credential_subject: Some(json!({ "id": did })),
                deferred: None,
            }),
        )
        .await
        .expect_err("missing credential_identifier should be rejected");
        match missing_identifier {
            ApiError::BadRequest(message) => {
                assert!(
                    message.contains("credential_identifier is required"),
                    "{message}"
                );
            }
            _ => panic!("expected bad request for missing credential_identifier"),
        }

        let mismatched_identifier = issue_oidc4vci_credential(
            State(state.clone()),
            headers.clone(),
            Json(Oidc4VciCredentialRequest {
                format: OIDC4VCI_FORMAT_LEGACY.to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: Some("IdentityCredential:bob".to_string()),
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof {
                    proof_type: OIDC4VCI_PROOF_TYPE_JWT.to_string(),
                    jwt: proof_jwt.clone(),
                },
                proofs: None,
                credential_subject: Some(json!({ "id": did })),
                deferred: None,
            }),
        )
        .await
        .expect_err("mismatched credential_identifier should be rejected");
        match mismatched_identifier {
            ApiError::BadRequest(message) => {
                assert!(
                    message.contains("credential_identifier is not authorized"),
                    "{message}"
                );
            }
            _ => panic!("expected bad request for mismatched credential_identifier"),
        }

        let overprivileged_configuration = issue_oidc4vci_credential(
            State(state.clone()),
            headers.clone(),
            Json(Oidc4VciCredentialRequest {
                format: OIDC4VCI_FORMAT_LEGACY.to_string(),
                credential_configuration_id: Some("AnotherCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof {
                    proof_type: OIDC4VCI_PROOF_TYPE_JWT.to_string(),
                    jwt: proof_jwt.clone(),
                },
                proofs: None,
                credential_subject: Some(json!({ "id": did })),
                deferred: None,
            }),
        )
        .await
        .expect_err("overprivileged credential configuration should be rejected");
        match overprivileged_configuration {
            ApiError::BadRequest(message) => {
                assert!(
                    message.contains("requested credential_configuration_id is not authorized"),
                    "{message}"
                );
            }
            _ => panic!("expected bad request for overprivileged credential configuration"),
        }

        let issued = issue_oidc4vci_credential(
            State(state),
            headers,
            Json(Oidc4VciCredentialRequest {
                format: OIDC4VCI_FORMAT_LEGACY.to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: Some("IdentityCredential:alice".to_string()),
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof {
                    proof_type: OIDC4VCI_PROOF_TYPE_JWT.to_string(),
                    jwt: proof_jwt,
                },
                proofs: None,
                credential_subject: Some(json!({ "id": did, "givenName": "Alice" })),
                deferred: None,
            }),
        )
        .await
        .expect("authorized credential issuance should succeed")
        .0;
        assert_eq!(issued.format, OIDC4VCI_FORMAT_LEGACY);
        assert!(issued.credential.is_some());
        assert!(issued.c_nonce.is_some());

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn oidc4vp_request_object_roundtrip_validates_binding_without_consuming() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );

        let create_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: None,
            response_mode: "direct_post".to_string(),
            nonce: "nonce-oidc4vp".to_string(),
            state: "state-oidc4vp".to_string(),
            session_id: "session-123".to_string(),
            scope: Some("openid".to_string()),
            audience: Some("wallet-ui".to_string()),
            presentation_definition: Some(json!({
                "id": "pd-1",
                "input_descriptors": []
            })),
            dcql: None,
            expires_in_seconds: Some(120),
        };

        let created =
            create_oidc4vp_request_object(State(state.clone()), Json(create_request.clone()))
                .await
                .expect("request_object creation should succeed")
                .0;
        assert!(
            created
                .request_uri
                .starts_with("urn:ietf:params:oauth:request_uri:")
        );
        assert_eq!(created.nonce, "nonce-oidc4vp");
        assert_eq!(created.state, "state-oidc4vp");
        assert_eq!(created.session_id, "session-123");

        let validate_request = Oidc4VpValidateRequestObjectRequest {
            request_object: created.request_object.clone(),
            request_object_id: created.request_object_id.clone(),
            client_id: create_request.client_id.clone(),
            response_uri: create_request.response_uri.clone(),
            redirect_uri: create_request.redirect_uri.clone(),
            nonce: create_request.nonce.clone(),
            state: create_request.state.clone(),
            session_id: create_request.session_id.clone(),
        };

        let validated =
            validate_oidc4vp_request_object(State(state.clone()), Json(validate_request.clone()))
                .await
                .expect("request_object validation should succeed")
                .0;
        assert!(validated.valid);
        assert_eq!(validated.reason, None);
        let claims = validated.claims.expect("claims should be returned");
        assert_eq!(claims["response_type"], json!("vp_token"));
        assert_eq!(claims["session_id"], json!("session-123"));
        assert_eq!(claims["nonce"], json!("nonce-oidc4vp"));

        let revalidated = validate_oidc4vp_request_object(State(state), Json(validate_request))
            .await
            .expect("re-validation should not consume request object")
            .0;
        assert!(revalidated.valid);
    }

    #[tokio::test]
    async fn oidc4vp_request_object_rejects_custom_audience_override() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );

        let error = create_oidc4vp_request_object(
            State(state),
            Json(Oidc4VpRequestObjectRequest {
                client_id: "wallet-ui".to_string(),
                response_uri: Some("http://localhost:3000/callback".to_string()),
                redirect_uri: None,
                response_mode: "direct_post".to_string(),
                nonce: "nonce-oidc4vp-aud".to_string(),
                state: "state-oidc4vp-aud".to_string(),
                session_id: "session-oidc4vp-aud".to_string(),
                scope: Some("openid".to_string()),
                audience: Some("wallet-audience".to_string()),
                presentation_definition: Some(json!({
                    "id": "pd-1",
                    "input_descriptors": []
                })),
                dcql: None,
                expires_in_seconds: Some(120),
            }),
        )
        .await
        .expect_err("custom audience override should be rejected");

        match error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("audience override"), "{message}");
            }
            _ => panic!("expected bad request for custom audience override"),
        }
    }

    #[tokio::test]
    async fn oidc4vp_request_object_validation_rejects_aud_client_id_mismatch() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let create_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: None,
            response_mode: "direct_post".to_string(),
            nonce: "nonce-oidc4vp-aud-mismatch".to_string(),
            state: "state-oidc4vp-aud-mismatch".to_string(),
            session_id: "session-aud-mismatch".to_string(),
            scope: Some("openid".to_string()),
            audience: None,
            presentation_definition: Some(json!({
                "id": "pd-1",
                "input_descriptors": []
            })),
            dcql: None,
            expires_in_seconds: Some(120),
        };
        let created =
            create_oidc4vp_request_object(State(state.clone()), Json(create_request.clone()))
                .await
                .expect("request_object creation should succeed")
                .0;

        let mut tampered_claims: Oidc4VpRequestObjectClaims = serde_json::from_value(
            decode_and_verify_jwt(&state, &created.request_object)
                .expect("decode created request object"),
        )
        .expect("parse request-object claims");
        tampered_claims.aud = "attacker-client".to_string();
        let tampered_request_object = sign_jwt(
            &tampered_claims,
            "oauth-authz-req+jwt",
            state.active_signing_key().expect("active signing key"),
        )
        .expect("sign tampered request-object");

        let error = validate_oidc4vp_request_object(
            State(state),
            Json(Oidc4VpValidateRequestObjectRequest {
                request_object: tampered_request_object,
                request_object_id: created.request_object_id,
                client_id: create_request.client_id,
                response_uri: create_request.response_uri,
                redirect_uri: create_request.redirect_uri,
                nonce: create_request.nonce,
                state: create_request.state,
                session_id: create_request.session_id,
            }),
        )
        .await
        .expect_err("aud/client_id mismatch must fail validation");

        match error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("aud binding"), "{message}");
            }
            _ => panic!("expected bad request for aud/client_id mismatch"),
        }
    }

    #[tokio::test]
    async fn oidc4vp_request_object_supports_dcql_and_rejects_coexistence_with_presentation_definition()
     {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );

        let dcql_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: None,
            response_mode: "direct_post".to_string(),
            nonce: "nonce-dcql".to_string(),
            state: "state-dcql".to_string(),
            session_id: "session-dcql".to_string(),
            scope: Some("openid".to_string()),
            audience: Some("wallet-ui".to_string()),
            presentation_definition: None,
            dcql: Some(json!({
                "credentials": [{
                    "id": "cred-1"
                }]
            })),
            expires_in_seconds: Some(120),
        };
        let created =
            create_oidc4vp_request_object(State(state.clone()), Json(dcql_request.clone()))
                .await
                .expect("dcql request-object creation should succeed")
                .0;
        let claims =
            decode_and_verify_jwt(&state, &created.request_object).expect("decode dcql request");
        assert_eq!(claims["dcql"]["credentials"][0]["id"], json!("cred-1"));
        assert!(claims["presentation_definition"].is_null());

        let coexistence_error = create_oidc4vp_request_object(
            State(state.clone()),
            Json(Oidc4VpRequestObjectRequest {
                client_id: "wallet-ui".to_string(),
                response_uri: Some("http://localhost:3000/callback".to_string()),
                redirect_uri: None,
                response_mode: "direct_post".to_string(),
                nonce: "nonce-dcql-coexist".to_string(),
                state: "state-dcql-coexist".to_string(),
                session_id: "session-dcql-coexist".to_string(),
                scope: Some("openid".to_string()),
                audience: Some("wallet-ui".to_string()),
                presentation_definition: Some(json!({
                    "id": "pd-1",
                    "input_descriptors": []
                })),
                dcql: Some(json!({
                    "credentials": [{
                        "id": "cred-1"
                    }]
                })),
                expires_in_seconds: Some(120),
            }),
        )
        .await
        .expect_err("coexisting presentation_definition and dcql should fail");
        match coexistence_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("mutually exclusive"), "{message}");
            }
            _ => panic!("expected bad request for query coexistence"),
        }
    }

    #[tokio::test]
    async fn oidc4vp_request_object_rejects_tampered_signature_and_binding_mismatch() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let create_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: Some("http://localhost:3000/callback".to_string()),
            response_mode: "direct_post.jwt".to_string(),
            nonce: "nonce-oidc4vp".to_string(),
            state: "state-oidc4vp".to_string(),
            session_id: "session-123".to_string(),
            scope: None,
            audience: None,
            presentation_definition: None,
            dcql: None,
            expires_in_seconds: Some(120),
        };
        let created =
            create_oidc4vp_request_object(State(state.clone()), Json(create_request.clone()))
                .await
                .expect("request_object creation should succeed")
                .0;

        let mut tampered_request_object = created.request_object.clone();
        tampered_request_object.push('x');
        let tampered_validation = Oidc4VpValidateRequestObjectRequest {
            request_object: tampered_request_object,
            request_object_id: created.request_object_id.clone(),
            client_id: create_request.client_id.clone(),
            response_uri: create_request.response_uri.clone(),
            redirect_uri: create_request.redirect_uri.clone(),
            nonce: create_request.nonce.clone(),
            state: create_request.state.clone(),
            session_id: create_request.session_id.clone(),
        };
        let tampered_error =
            validate_oidc4vp_request_object(State(state.clone()), Json(tampered_validation))
                .await
                .expect_err("tampered request_object must fail");
        match tampered_error {
            ApiError::BadRequest(message) => {
                assert!(
                    message.contains("request_object signature")
                        || message.contains("request_object is not a valid compact JWT"),
                    "{message}"
                );
            }
            _ => panic!("expected bad request for tampered request object"),
        }

        let mismatch_validation = Oidc4VpValidateRequestObjectRequest {
            request_object: created.request_object,
            request_object_id: created.request_object_id,
            client_id: create_request.client_id,
            response_uri: create_request.response_uri,
            redirect_uri: create_request.redirect_uri,
            nonce: "wrong-nonce".to_string(),
            state: create_request.state,
            session_id: create_request.session_id,
        };
        let mismatch_error =
            validate_oidc4vp_request_object(State(state), Json(mismatch_validation))
                .await
                .expect_err("binding mismatch must fail");
        match mismatch_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("nonce binding"), "{message}");
            }
            _ => panic!("expected bad request for binding mismatch"),
        }
    }

    #[tokio::test]
    async fn oidc4vp_request_object_rejects_response_uri_binding_mismatch() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let create_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: None,
            response_mode: "direct_post".to_string(),
            nonce: "nonce-response-uri".to_string(),
            state: "state-response-uri".to_string(),
            session_id: "session-response-uri".to_string(),
            scope: None,
            audience: None,
            presentation_definition: None,
            dcql: None,
            expires_in_seconds: Some(120),
        };
        let created =
            create_oidc4vp_request_object(State(state.clone()), Json(create_request.clone()))
                .await
                .expect("request_object creation should succeed")
                .0;

        let mismatch_validation = Oidc4VpValidateRequestObjectRequest {
            request_object: created.request_object,
            request_object_id: created.request_object_id,
            client_id: create_request.client_id,
            response_uri: Some("http://localhost:3000/attacker-callback".to_string()),
            redirect_uri: None,
            nonce: create_request.nonce,
            state: create_request.state,
            session_id: create_request.session_id,
        };

        let mismatch_error =
            validate_oidc4vp_request_object(State(state), Json(mismatch_validation))
                .await
                .expect_err("response_uri mismatch must fail");
        match mismatch_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("response_uri binding"), "{message}");
            }
            _ => panic!("expected bad request for response_uri binding mismatch"),
        }
    }

    #[tokio::test]
    async fn oidc4vp_request_object_legacy_redirect_uri_compat_can_be_toggled() {
        let redirect_uri = "http://localhost:3000/callback".to_string();
        let compat_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: None,
            redirect_uri: Some(redirect_uri.clone()),
            response_mode: "direct_post".to_string(),
            nonce: "nonce-legacy-compat".to_string(),
            state: "state-legacy-compat".to_string(),
            session_id: "session-legacy-compat".to_string(),
            scope: Some("openid".to_string()),
            audience: Some("wallet-ui".to_string()),
            presentation_definition: Some(json!({
                "id": "pd-legacy-compat",
                "input_descriptors": []
            })),
            dcql: None,
            expires_in_seconds: Some(120),
        };

        let compat_state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let compat_created =
            create_oidc4vp_request_object(State(compat_state), Json(compat_request.clone()))
                .await
                .expect("legacy compat mode should allow redirect_uri-only payload")
                .0;
        assert_eq!(compat_created.response_uri, redirect_uri);

        let mut strict_state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        strict_state.oidc4vp_legacy_redirect_uri_compat = false;

        let strict_error = create_oidc4vp_request_object(State(strict_state), Json(compat_request))
            .await
            .expect_err("strict mode should reject redirect_uri-only payload");
        match strict_error {
            ApiError::BadRequest(message) => {
                assert!(
                    message.contains(
                        "response_uri is required when legacy redirect_uri compatibility is disabled"
                    ),
                    "{message}"
                );
            }
            _ => panic!("expected bad request for strict response_uri enforcement"),
        }
    }

    #[tokio::test]
    async fn oidc4vp_direct_post_response_accepts_valid_and_rejects_replay() {
        let did = "did:dtg:dev:oidc4vp-anchor";
        let verification_method_id = format!("{did}#key-1");
        let resolver_signing_key = SigningKey::from_bytes(&[3u8; 32]);
        let resolver_public_key = multibase::encode(
            multibase::Base::Base58Btc,
            resolver_signing_key.verifying_key().to_bytes(),
        );
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            resolver_public_key,
            resolver_metadata(1, 10, false),
        ))
        .await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let create_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: None,
            response_mode: "direct_post".to_string(),
            nonce: "nonce-dp".to_string(),
            state: "state-dp".to_string(),
            session_id: "session-dp".to_string(),
            scope: Some("openid".to_string()),
            audience: Some("wallet-ui".to_string()),
            presentation_definition: Some(json!({
                "id": "pd-direct-post",
                "input_descriptors": []
            })),
            dcql: None,
            expires_in_seconds: Some(120),
        };
        let created =
            create_oidc4vp_request_object(State(state.clone()), Json(create_request.clone()))
                .await
                .expect("create request-object")
                .0;
        let validated = validate_oidc4vp_request_object(
            State(state.clone()),
            Json(Oidc4VpValidateRequestObjectRequest {
                request_object: created.request_object.clone(),
                request_object_id: created.request_object_id.clone(),
                client_id: create_request.client_id.clone(),
                response_uri: create_request.response_uri.clone(),
                redirect_uri: create_request.redirect_uri.clone(),
                nonce: create_request.nonce.clone(),
                state: create_request.state.clone(),
                session_id: create_request.session_id.clone(),
            }),
        )
        .await
        .expect("validate before direct_post should succeed")
        .0;
        assert!(validated.valid);
        let vp_token = sign_test_vp_token(
            &resolver_signing_key,
            &verification_method_id,
            did,
            &create_request.client_id,
            &create_request.nonce,
            (Utc::now() + Duration::seconds(120)).timestamp(),
        );

        let direct_post_request = Oidc4VpDirectPostResponseRequest {
            request_object_id: created.request_object_id.clone(),
            client_id: create_request.client_id.clone(),
            response_uri: create_request.response_uri.clone(),
            redirect_uri: create_request.redirect_uri.clone(),
            nonce: create_request.nonce.clone(),
            state: create_request.state.clone(),
            session_id: create_request.session_id.clone(),
            transaction_id: created.transaction_id.clone(),
            vp_token,
            presentation_submission: json!({
                "id": "submission-1",
                "descriptor_map": [{
                    "id": "input-1",
                    "path": "$.vp_token",
                    "format": "jwt_vp_json"
                }]
            }),
        };
        let accepted = handle_oidc4vp_direct_post_response(
            State(state.clone()),
            json_headers(),
            Bytes::from(
                serde_json::to_vec(&direct_post_request)
                    .expect("serialize direct_post acceptance request"),
            ),
        )
        .await
        .expect("direct_post should be accepted")
        .0;
        assert!(accepted.accepted);
        assert_eq!(accepted.mode, "direct_post");
        assert_eq!(accepted.transaction_id, created.transaction_id);

        let replay = handle_oidc4vp_direct_post_response(
            State(state),
            json_headers(),
            Bytes::from(
                serde_json::to_vec(&direct_post_request)
                    .expect("serialize direct_post replay request"),
            ),
        )
        .await
        .expect_err("replayed direct_post response should be rejected");
        match replay {
            ApiError::Conflict(message) => {
                assert!(
                    message.contains("already consumed") || message.contains("replay detected"),
                    "{message}"
                );
            }
            _ => panic!("expected conflict for replayed direct_post"),
        }

        resolver_handle.abort();
    }

    #[test]
    fn oidc4vp_policy_mapping_is_deterministic_and_denies_unmapped_rp_scopes() {
        let context = VerifiedOidc4VpContext {
            holder_did: "did:dtg:dev:policy-user".to_string(),
            verification_method_id: "did:dtg:dev:policy-user#key-1".to_string(),
            vp: json!({
                "holder": "did:dtg:dev:policy-user",
                "credentialSubject": {
                    "roles": ["member"]
                }
            }),
        };

        let first = evaluate_oidc4vp_policy(&context, Some("openid rp:basic"));
        let second = evaluate_oidc4vp_policy(&context, Some("openid rp:basic"));
        assert!(first.allowed);
        assert!(second.allowed);
        assert_eq!(first.decision, second.decision);
        assert_eq!(first.decision.decision, "allow");
        assert!(
            first
                .decision
                .scopes
                .iter()
                .any(|scope| scope == "rp:basic")
        );

        let denied = evaluate_oidc4vp_policy(&context, Some("openid rp:admin"));
        assert!(!denied.allowed);
        assert_eq!(denied.decision.decision, "deny");
        assert!(
            denied
                .decision
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("rp:admin"))
        );
    }

    #[tokio::test]
    async fn oidc4vp_session_tokens_refresh_and_logout_follow_lifecycle() {
        let did = "did:dtg:dev:oidc4vp-session-lifecycle";
        let (
            state,
            create_request,
            created,
            verification_method_id,
            resolver_signing_key,
            resolver_handle,
        ) = setup_oidc4vp_direct_post_fixture(
            did,
            [88u8; 32],
            "nonce-session",
            "state-session",
            "session-session",
        )
        .await;
        {
            let mut records = state.oidc4vp_request_objects.write().await;
            let record = records
                .get_mut(&created.request_object_id)
                .expect("request object record should exist");
            record.scope = Some("openid rp:basic".to_string());
        }

        let vp_token = sign_compact_jwt_with_did_key(
            &resolver_signing_key,
            &verification_method_id,
            "vp+jwt",
            json!({
                "iss": did,
                "sub": did,
                "aud": create_request.client_id,
                "nonce": create_request.nonce,
                "iat": Utc::now().timestamp(),
                "exp": (Utc::now() + Duration::seconds(120)).timestamp(),
                "vp": {
                    "@context": ["https://www.w3.org/2018/credentials/v1"],
                    "type": ["VerifiablePresentation"],
                    "holder": did,
                    "credentialSubject": {
                        "roles": ["member"]
                    },
                    "verifiableCredential": []
                }
            }),
        );
        let accepted = handle_oidc4vp_direct_post_response(
            State(state.clone()),
            json_headers(),
            Bytes::from(
                serde_json::to_vec(&Oidc4VpDirectPostResponseRequest {
                    request_object_id: created.request_object_id.clone(),
                    client_id: create_request.client_id.clone(),
                    response_uri: create_request.response_uri.clone(),
                    redirect_uri: create_request.redirect_uri.clone(),
                    nonce: create_request.nonce.clone(),
                    state: create_request.state.clone(),
                    session_id: create_request.session_id.clone(),
                    transaction_id: created.transaction_id.clone(),
                    vp_token,
                    presentation_submission: json!({
                        "id": "submission-session-lifecycle",
                        "descriptor_map": [{
                            "id": "input-1",
                            "path": "$.vp_token",
                            "format": "jwt_vp_json"
                        }]
                    }),
                })
                .expect("serialize direct_post lifecycle request"),
            ),
        )
        .await
        .expect("direct_post lifecycle should succeed")
        .0;

        let policy = accepted.policy.expect("policy decision should be returned");
        assert_eq!(policy.decision, "allow");
        assert!(policy.scopes.iter().any(|scope| scope == "rp:basic"));

        let initial_session = accepted
            .session
            .expect("session token set should be returned");
        let refreshed = refresh_oidc4vp_session(
            State(state.clone()),
            Json(Oidc4VpSessionRefreshRequest {
                refresh_token: initial_session.refresh_token.clone(),
            }),
        )
        .await
        .expect("session refresh should succeed")
        .0;
        assert_eq!(refreshed.session_id, initial_session.session_id);
        assert_ne!(refreshed.session_token, initial_session.session_token);
        assert_ne!(refreshed.refresh_token, initial_session.refresh_token);

        let logout = logout_oidc4vp_session(
            State(state.clone()),
            Json(Oidc4VpSessionLogoutRequest {
                session_token: Some(refreshed.session_token.clone()),
                refresh_token: None,
            }),
        )
        .await
        .expect("session logout should succeed")
        .0;
        assert!(logout.revoked);
        assert_eq!(
            logout.session_id.as_deref(),
            Some(refreshed.session_id.as_str())
        );

        let refresh_after_logout = refresh_oidc4vp_session(
            State(state),
            Json(Oidc4VpSessionRefreshRequest {
                refresh_token: refreshed.refresh_token,
            }),
        )
        .await
        .expect_err("refresh after logout must fail");
        match refresh_after_logout {
            ApiError::BadRequest(message) => {
                assert!(
                    message.contains("invalid or revoked") || message.contains("expired"),
                    "{message}"
                );
            }
            _ => panic!("expected bad request after logout"),
        }

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn security_oidc4vp_rejects_tampered_vp_token_signature() {
        let did = "did:dtg:dev:oidc4vp-tampered-signature";
        let (
            state,
            create_request,
            created,
            verification_method_id,
            resolver_signing_key,
            resolver_handle,
        ) = setup_oidc4vp_direct_post_fixture(
            did,
            [41u8; 32],
            "nonce-dp-tampered",
            "state-dp-tampered",
            "session-dp-tampered",
        )
        .await;
        let mut vp_token = sign_test_vp_token(
            &resolver_signing_key,
            &verification_method_id,
            did,
            &create_request.client_id,
            &create_request.nonce,
            (Utc::now() + Duration::seconds(120)).timestamp(),
        );
        let replacement = if vp_token.ends_with('A') { 'B' } else { 'A' };
        vp_token.pop();
        vp_token.push(replacement);

        let error = handle_oidc4vp_direct_post_response(
            State(state),
            json_headers(),
            Bytes::from(
                serde_json::to_vec(&Oidc4VpDirectPostResponseRequest {
                    request_object_id: created.request_object_id,
                    client_id: create_request.client_id,
                    response_uri: create_request.response_uri,
                    redirect_uri: create_request.redirect_uri,
                    nonce: create_request.nonce,
                    state: create_request.state,
                    session_id: create_request.session_id,
                    transaction_id: created.transaction_id,
                    vp_token,
                    presentation_submission: json!({
                        "id": "submission-tampered",
                        "descriptor_map": [{
                            "id": "input-1",
                            "path": "$.vp_token",
                            "format": "jwt_vp_json"
                        }]
                    }),
                })
                .expect("serialize tampered vp token request"),
            ),
        )
        .await
        .expect_err("tampered vp_token must be rejected");
        match error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("signature"), "{message}");
            }
            _ => panic!("expected bad request for tampered vp_token"),
        }

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn security_oidc4vp_rejects_wrong_vp_signing_key() {
        let did = "did:dtg:dev:oidc4vp-wrong-key";
        let (
            state,
            create_request,
            created,
            verification_method_id,
            _resolver_signing_key,
            resolver_handle,
        ) = setup_oidc4vp_direct_post_fixture(
            did,
            [42u8; 32],
            "nonce-dp-wrong-key",
            "state-dp-wrong-key",
            "session-dp-wrong-key",
        )
        .await;
        let attacker_signing_key = SigningKey::from_bytes(&[99u8; 32]);
        let vp_token = sign_test_vp_token(
            &attacker_signing_key,
            &verification_method_id,
            did,
            &create_request.client_id,
            &create_request.nonce,
            (Utc::now() + Duration::seconds(120)).timestamp(),
        );

        let error = handle_oidc4vp_direct_post_response(
            State(state),
            json_headers(),
            Bytes::from(
                serde_json::to_vec(&Oidc4VpDirectPostResponseRequest {
                    request_object_id: created.request_object_id,
                    client_id: create_request.client_id,
                    response_uri: create_request.response_uri,
                    redirect_uri: create_request.redirect_uri,
                    nonce: create_request.nonce,
                    state: create_request.state,
                    session_id: create_request.session_id,
                    transaction_id: created.transaction_id,
                    vp_token,
                    presentation_submission: json!({
                        "id": "submission-wrong-key",
                        "descriptor_map": [{
                            "id": "input-1",
                            "path": "$.vp_token",
                            "format": "jwt_vp_json"
                        }]
                    }),
                })
                .expect("serialize wrong-key vp token request"),
            ),
        )
        .await
        .expect_err("vp_token signed by wrong key must be rejected");
        match error {
            ApiError::BadRequest(message) => {
                assert!(
                    message.contains("signature verification failed"),
                    "{message}"
                );
            }
            _ => panic!("expected bad request for wrong vp signing key"),
        }

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn security_oidc4vp_rejects_wrong_vp_audience() {
        let did = "did:dtg:dev:oidc4vp-wrong-audience";
        let (
            state,
            create_request,
            created,
            verification_method_id,
            resolver_signing_key,
            resolver_handle,
        ) = setup_oidc4vp_direct_post_fixture(
            did,
            [43u8; 32],
            "nonce-dp-wrong-aud",
            "state-dp-wrong-aud",
            "session-dp-wrong-aud",
        )
        .await;
        let vp_token = sign_test_vp_token(
            &resolver_signing_key,
            &verification_method_id,
            did,
            "untrusted-rp",
            &create_request.nonce,
            (Utc::now() + Duration::seconds(120)).timestamp(),
        );

        let error = handle_oidc4vp_direct_post_response(
            State(state),
            json_headers(),
            Bytes::from(
                serde_json::to_vec(&Oidc4VpDirectPostResponseRequest {
                    request_object_id: created.request_object_id,
                    client_id: create_request.client_id,
                    response_uri: create_request.response_uri,
                    redirect_uri: create_request.redirect_uri,
                    nonce: create_request.nonce,
                    state: create_request.state,
                    session_id: create_request.session_id,
                    transaction_id: created.transaction_id,
                    vp_token,
                    presentation_submission: json!({
                        "id": "submission-wrong-audience",
                        "descriptor_map": [{
                            "id": "input-1",
                            "path": "$.vp_token",
                            "format": "jwt_vp_json"
                        }]
                    }),
                })
                .expect("serialize wrong-audience vp token request"),
            ),
        )
        .await
        .expect_err("vp_token with wrong audience must be rejected");
        match error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("audience"), "{message}");
            }
            _ => panic!("expected bad request for wrong vp audience"),
        }

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn security_oidc4vp_rejects_stale_vp_token() {
        let did = "did:dtg:dev:oidc4vp-stale-proof";
        let (
            state,
            create_request,
            created,
            verification_method_id,
            resolver_signing_key,
            resolver_handle,
        ) = setup_oidc4vp_direct_post_fixture(
            did,
            [44u8; 32],
            "nonce-dp-stale",
            "state-dp-stale",
            "session-dp-stale",
        )
        .await;
        let vp_token = sign_test_vp_token(
            &resolver_signing_key,
            &verification_method_id,
            did,
            &create_request.client_id,
            &create_request.nonce,
            (Utc::now() - Duration::seconds(1)).timestamp(),
        );

        let error = handle_oidc4vp_direct_post_response(
            State(state),
            json_headers(),
            Bytes::from(
                serde_json::to_vec(&Oidc4VpDirectPostResponseRequest {
                    request_object_id: created.request_object_id,
                    client_id: create_request.client_id,
                    response_uri: create_request.response_uri,
                    redirect_uri: create_request.redirect_uri,
                    nonce: create_request.nonce,
                    state: create_request.state,
                    session_id: create_request.session_id,
                    transaction_id: created.transaction_id,
                    vp_token,
                    presentation_submission: json!({
                        "id": "submission-stale",
                        "descriptor_map": [{
                            "id": "input-1",
                            "path": "$.vp_token",
                            "format": "jwt_vp_json"
                        }]
                    }),
                })
                .expect("serialize stale vp token request"),
            ),
        )
        .await
        .expect_err("stale vp_token must be rejected");
        match error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("expired"), "{message}");
            }
            _ => panic!("expected bad request for stale vp token"),
        }

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn oidc4vp_direct_post_form_payload_accepts_standard_transport() {
        let did = "did:dtg:dev:oidc4vp-anchor-form";
        let verification_method_id = format!("{did}#key-1");
        let resolver_signing_key = SigningKey::from_bytes(&[6u8; 32]);
        let resolver_public_key = multibase::encode(
            multibase::Base::Base58Btc,
            resolver_signing_key.verifying_key().to_bytes(),
        );
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            resolver_public_key,
            resolver_metadata(1, 10, false),
        ))
        .await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let create_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: None,
            response_mode: "direct_post".to_string(),
            nonce: "nonce-dp-form".to_string(),
            state: "state-dp-form".to_string(),
            session_id: "session-dp-form".to_string(),
            scope: Some("openid".to_string()),
            audience: Some("wallet-ui".to_string()),
            presentation_definition: Some(json!({
                "id": "pd-direct-post-form",
                "input_descriptors": []
            })),
            dcql: None,
            expires_in_seconds: Some(120),
        };
        let created =
            create_oidc4vp_request_object(State(state.clone()), Json(create_request.clone()))
                .await
                .expect("create request-object")
                .0;
        let validated = validate_oidc4vp_request_object(
            State(state.clone()),
            Json(Oidc4VpValidateRequestObjectRequest {
                request_object: created.request_object.clone(),
                request_object_id: created.request_object_id.clone(),
                client_id: create_request.client_id.clone(),
                response_uri: create_request.response_uri.clone(),
                redirect_uri: create_request.redirect_uri.clone(),
                nonce: create_request.nonce.clone(),
                state: create_request.state.clone(),
                session_id: create_request.session_id.clone(),
            }),
        )
        .await
        .expect("validate before direct_post.jwt should succeed")
        .0;
        assert!(validated.valid);
        let vp_token = sign_test_vp_token(
            &resolver_signing_key,
            &verification_method_id,
            did,
            &create_request.client_id,
            &create_request.nonce,
            (Utc::now() + Duration::seconds(120)).timestamp(),
        );
        let presentation_submission = json!({
            "id": "submission-form",
            "descriptor_map": [{
                "id": "input-1",
                "path": "$.vp_token",
                "format": "jwt_vp_json"
            }]
        });
        let presentation_submission_json =
            serde_json::to_string(&presentation_submission).expect("serialize submission");
        let form_payload = serde_urlencoded::to_string([
            ("state", create_request.state.as_str()),
            ("vp_token", vp_token.as_str()),
            (
                "presentation_submission",
                presentation_submission_json.as_str(),
            ),
        ])
        .expect("encode form direct_post payload");
        let accepted = handle_oidc4vp_direct_post_response(
            State(state),
            form_headers(),
            Bytes::from(form_payload),
        )
        .await
        .expect("form direct_post should be accepted")
        .0;
        assert!(accepted.accepted);
        assert_eq!(accepted.mode, "direct_post");
        assert_eq!(accepted.request_object_id, created.request_object_id);
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn oidc4vp_direct_post_enforces_dcql_descriptor_mapping() {
        let did = "did:dtg:dev:oidc4vp-dcql";
        let verification_method_id = format!("{did}#key-1");
        let resolver_signing_key = SigningKey::from_bytes(&[23u8; 32]);
        let resolver_public_key = multibase::encode(
            multibase::Base::Base58Btc,
            resolver_signing_key.verifying_key().to_bytes(),
        );
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            resolver_public_key,
            resolver_metadata(1, 10, false),
        ))
        .await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );

        let create_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: None,
            response_mode: "direct_post".to_string(),
            nonce: "nonce-dcql-direct-post".to_string(),
            state: "state-dcql-direct-post".to_string(),
            session_id: "session-dcql-direct-post".to_string(),
            scope: Some("openid".to_string()),
            audience: Some("wallet-ui".to_string()),
            presentation_definition: None,
            dcql: Some(json!({
                "credentials": [{
                    "id": "cred-1"
                }]
            })),
            expires_in_seconds: Some(120),
        };
        let _created =
            create_oidc4vp_request_object(State(state.clone()), Json(create_request.clone()))
                .await
                .expect("create dcql request-object")
                .0;

        let vp_token = sign_test_vp_token(
            &resolver_signing_key,
            &verification_method_id,
            did,
            &create_request.client_id,
            &create_request.nonce,
            (Utc::now() + Duration::seconds(120)).timestamp(),
        );
        let accepted_submission = json!({
            "id": "submission-dcql-1",
            "descriptor_map": [{
                "id": "cred-1",
                "path": "$.vp_token",
                "format": "jwt_vp_json"
            }]
        });
        let accepted_submission_json =
            serde_json::to_string(&accepted_submission).expect("serialize accepted submission");
        let accepted_form = serde_urlencoded::to_string([
            ("state", create_request.state.as_str()),
            ("vp_token", vp_token.as_str()),
            ("presentation_submission", accepted_submission_json.as_str()),
        ])
        .expect("encode accepted dcql payload");
        let accepted = handle_oidc4vp_direct_post_response(
            State(state.clone()),
            form_headers(),
            Bytes::from(accepted_form),
        )
        .await
        .expect("dcql mapping match should be accepted")
        .0;
        assert!(accepted.accepted);

        let mismatch_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: None,
            response_mode: "direct_post".to_string(),
            nonce: "nonce-dcql-direct-post-mismatch".to_string(),
            state: "state-dcql-direct-post-mismatch".to_string(),
            session_id: "session-dcql-direct-post-mismatch".to_string(),
            scope: Some("openid".to_string()),
            audience: Some("wallet-ui".to_string()),
            presentation_definition: None,
            dcql: Some(json!({
                "credentials": [{
                    "id": "cred-1"
                }]
            })),
            expires_in_seconds: Some(120),
        };
        let _mismatch_created =
            create_oidc4vp_request_object(State(state.clone()), Json(mismatch_request.clone()))
                .await
                .expect("create mismatch dcql request-object")
                .0;
        let mismatch_vp_token = sign_test_vp_token(
            &resolver_signing_key,
            &verification_method_id,
            did,
            &mismatch_request.client_id,
            &mismatch_request.nonce,
            (Utc::now() + Duration::seconds(120)).timestamp(),
        );
        let mismatched_submission = json!({
            "id": "submission-dcql-2",
            "descriptor_map": [{
                "id": "unexpected-cred",
                "path": "$.vp_token",
                "format": "jwt_vp_json"
            }]
        });
        let mismatched_submission_json =
            serde_json::to_string(&mismatched_submission).expect("serialize mismatched submission");
        let mismatch_form = serde_urlencoded::to_string([
            ("state", mismatch_request.state.as_str()),
            ("vp_token", mismatch_vp_token.as_str()),
            (
                "presentation_submission",
                mismatched_submission_json.as_str(),
            ),
        ])
        .expect("encode mismatched dcql payload");
        let mismatch_error = handle_oidc4vp_direct_post_response(
            State(state),
            form_headers(),
            Bytes::from(mismatch_form),
        )
        .await
        .expect_err("mismatched dcql descriptor map should be rejected");
        match mismatch_error {
            ApiError::BadRequest(message) => {
                assert!(
                    message.contains("not requested by dcql")
                        || message.contains("missing dcql credential id"),
                    "{message}"
                );
            }
            _ => panic!("expected bad request for dcql descriptor mismatch"),
        }

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn oidc4vp_direct_post_form_rejects_invalid_presentation_submission_json() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let create_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: None,
            response_mode: "direct_post".to_string(),
            nonce: "nonce-dp-form-invalid".to_string(),
            state: "state-dp-form-invalid".to_string(),
            session_id: "session-dp-form-invalid".to_string(),
            scope: Some("openid".to_string()),
            audience: Some("wallet-ui".to_string()),
            presentation_definition: Some(json!({
                "id": "pd-direct-post-form-invalid",
                "input_descriptors": []
            })),
            dcql: None,
            expires_in_seconds: Some(120),
        };
        let _created =
            create_oidc4vp_request_object(State(state.clone()), Json(create_request.clone()))
                .await
                .expect("create request-object")
                .0;
        let form_payload = serde_urlencoded::to_string([
            ("state", create_request.state.as_str()),
            ("vp_token", "a.b.c"),
            ("presentation_submission", "{invalid-json"),
        ])
        .expect("encode malformed form payload");
        let error = handle_oidc4vp_direct_post_response(
            State(state),
            form_headers(),
            Bytes::from(form_payload),
        )
        .await
        .expect_err("malformed presentation_submission should fail");
        match error {
            ApiError::BadRequest(message) => {
                assert!(
                    message.contains("presentation_submission is not valid JSON"),
                    "{message}"
                );
            }
            _ => panic!("expected bad request for malformed presentation_submission"),
        }
    }

    #[tokio::test]
    async fn oidc4vp_direct_post_legacy_json_payload_rejected_when_compat_disabled() {
        let mut state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        state.oidc4vp_legacy_transport_json_compat = false;
        let create_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: None,
            response_mode: "direct_post".to_string(),
            nonce: "nonce-json-compat-off".to_string(),
            state: "state-json-compat-off".to_string(),
            session_id: "session-json-compat-off".to_string(),
            scope: Some("openid".to_string()),
            audience: Some("wallet-ui".to_string()),
            presentation_definition: Some(json!({
                "id": "pd-json-compat-off",
                "input_descriptors": []
            })),
            dcql: None,
            expires_in_seconds: Some(120),
        };
        let created =
            create_oidc4vp_request_object(State(state.clone()), Json(create_request.clone()))
                .await
                .expect("create request-object")
                .0;
        let legacy_payload = Oidc4VpDirectPostResponseRequest {
            request_object_id: created.request_object_id,
            client_id: create_request.client_id,
            response_uri: create_request.response_uri,
            redirect_uri: create_request.redirect_uri,
            nonce: create_request.nonce,
            state: create_request.state,
            session_id: create_request.session_id,
            transaction_id: created.transaction_id,
            vp_token: "a.b.c".to_string(),
            presentation_submission: json!({
                "id": "submission-compat-off",
                "descriptor_map": [{
                    "id": "input-1",
                    "path": "$.vp_token",
                    "format": "jwt_vp_json"
                }]
            }),
        };
        let error = handle_oidc4vp_direct_post_response(
            State(state),
            json_headers(),
            Bytes::from(
                serde_json::to_vec(&legacy_payload).expect("serialize legacy direct_post payload"),
            ),
        )
        .await
        .expect_err("legacy JSON direct_post should be rejected when compat is disabled");
        match error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("legacy JSON direct_post payloads are disabled"));
            }
            _ => panic!("expected bad request for legacy JSON direct_post payload"),
        }
    }

    #[tokio::test]
    async fn oidc4vp_direct_post_rejects_anchor_mismatch() {
        let did = "did:dtg:dev:oidc4vp-anchor-mismatch";
        let verification_method_id = format!("{did}#key-1");
        let resolver_signing_key = SigningKey::from_bytes(&[5u8; 32]);
        let resolver_public_key = multibase::encode(
            multibase::Base::Base58Btc,
            resolver_signing_key.verifying_key().to_bytes(),
        );
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            resolver_public_key,
            resolver_metadata(1, 10, false),
        ))
        .await;
        let state = AppState::new(
            resolver_base_url.clone(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let create_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: Some("http://localhost:3000/callback".to_string()),
            response_mode: "direct_post".to_string(),
            nonce: "nonce-dp-mm".to_string(),
            state: "state-dp-mm".to_string(),
            session_id: "session-dp-mm".to_string(),
            scope: Some("openid".to_string()),
            audience: Some("wallet-ui".to_string()),
            presentation_definition: Some(json!({
                "id": "pd-direct-post-mm",
                "input_descriptors": []
            })),
            dcql: None,
            expires_in_seconds: Some(120),
        };
        let created =
            create_oidc4vp_request_object(State(state.clone()), Json(create_request.clone()))
                .await
                .expect("create request-object")
                .0;
        let anchor_id = format!("vp:{}", created.transaction_id);
        let anchor_seed = state
            .http
            .post(format!("{resolver_base_url}/v1/anchors"))
            .json(&json!({
                "anchorId": anchor_id,
                "owner": create_request.session_id,
                "artifactType": 1,
                "encryptedReference": format!("enc://oidc4vp/{}/{}", created.request_object_id, created.transaction_id),
                "contentHashHex": format!("0x{}", "99".repeat(32)),
                "status": 2
            }))
            .send()
            .await
            .expect("seed mismatched anchor");
        assert_eq!(anchor_seed.status(), StatusCode::OK);

        let direct_post_request = Oidc4VpDirectPostResponseRequest {
            request_object_id: created.request_object_id,
            client_id: create_request.client_id,
            response_uri: create_request.response_uri,
            redirect_uri: create_request.redirect_uri,
            nonce: create_request.nonce,
            state: create_request.state,
            session_id: create_request.session_id,
            transaction_id: created.transaction_id,
            vp_token: sign_test_vp_token(
                &resolver_signing_key,
                &verification_method_id,
                did,
                "wallet-ui",
                "nonce-dp-mm",
                (Utc::now() + Duration::seconds(120)).timestamp(),
            ),
            presentation_submission: json!({
                "id": "submission-mm",
                "descriptor_map": [{
                    "id": "input-1",
                    "path": "$.vp_token",
                    "format": "jwt_vp_json"
                }]
            }),
        };
        let mismatch = handle_oidc4vp_direct_post_response(
            State(state),
            json_headers(),
            Bytes::from(
                serde_json::to_vec(&direct_post_request)
                    .expect("serialize direct_post mismatch request"),
            ),
        )
        .await
        .expect_err("anchor mismatch should be rejected");
        match mismatch {
            ApiError::BadRequest(message) => {
                assert!(message.contains("anchor mismatch"), "{message}");
            }
            _ => panic!("expected bad request for anchor mismatch"),
        }

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn oidc4vp_direct_post_jwt_response_accepts_valid_and_rejects_tampered() {
        let did = "did:dtg:dev:oidc4vp-anchor-jwt";
        let verification_method_id = format!("{did}#key-1");
        let resolver_signing_key = SigningKey::from_bytes(&[4u8; 32]);
        let resolver_public_key = multibase::encode(
            multibase::Base::Base58Btc,
            resolver_signing_key.verifying_key().to_bytes(),
        );
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            resolver_public_key,
            resolver_metadata(1, 10, false),
        ))
        .await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let create_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: None,
            response_mode: "direct_post.jwt".to_string(),
            nonce: "nonce-dpjwt".to_string(),
            state: "state-dpjwt".to_string(),
            session_id: "session-dpjwt".to_string(),
            scope: Some("openid".to_string()),
            audience: Some("wallet-ui".to_string()),
            presentation_definition: Some(json!({
                "id": "pd-direct-post-jwt",
                "input_descriptors": []
            })),
            dcql: None,
            expires_in_seconds: Some(120),
        };
        let created =
            create_oidc4vp_request_object(State(state.clone()), Json(create_request.clone()))
                .await
                .expect("create request-object")
                .0;
        let vp_token = sign_test_vp_token(
            &resolver_signing_key,
            &verification_method_id,
            did,
            &create_request.client_id,
            &create_request.nonce,
            (Utc::now() + Duration::seconds(120)).timestamp(),
        );
        let direct_post_claims = |audience: &str, exp: i64| {
            json!({
                "request_object_id": created.request_object_id.clone(),
                "client_id": create_request.client_id.clone(),
                "aud": audience,
                "response_uri": create_request.response_uri.clone(),
                "redirect_uri": create_request.redirect_uri.clone(),
                "nonce": create_request.nonce.clone(),
                "state": create_request.state.clone(),
                "session_id": create_request.session_id.clone(),
                "transaction_id": created.transaction_id.clone(),
                "vp_token": vp_token.clone(),
                "presentation_submission": {
                    "id": "submission-jwt-1",
                    "descriptor_map": [{
                        "id": "input-jwt-1",
                        "path": "$.vp_token",
                        "format": "jwt_vp_json"
                    }]
                },
                "exp": exp
            })
        };
        let response_jwt = sign_compact_jwt_with_did_key(
            &resolver_signing_key,
            &verification_method_id,
            "vp_token+jwt",
            direct_post_claims(
                &create_request.client_id,
                (Utc::now() + Duration::seconds(120)).timestamp(),
            ),
        );
        let accepted = handle_oidc4vp_direct_post_jwt_response(
            State(state.clone()),
            json_headers(),
            Bytes::from(
                serde_json::to_vec(&Oidc4VpDirectPostJwtResponseRequest {
                    response_jwt: response_jwt.clone(),
                })
                .expect("serialize direct_post.jwt acceptance request"),
            ),
        )
        .await
        .expect("direct_post.jwt should be accepted")
        .0;
        assert!(accepted.accepted);
        assert_eq!(accepted.mode, "direct_post.jwt");

        let mut tampered_jwt = response_jwt;
        tampered_jwt.push('x');
        let tampered = handle_oidc4vp_direct_post_jwt_response(
            State(state.clone()),
            json_headers(),
            Bytes::from(
                serde_json::to_vec(&Oidc4VpDirectPostJwtResponseRequest {
                    response_jwt: tampered_jwt,
                })
                .expect("serialize direct_post.jwt tampered request"),
            ),
        )
        .await
        .expect_err("tampered direct_post.jwt must be rejected");
        match tampered {
            ApiError::BadRequest(message) => {
                assert!(message.contains("signature"), "{message}");
            }
            _ => panic!("expected bad request for tampered direct_post.jwt"),
        }

        let wrong_signing_key = SigningKey::from_bytes(&[18u8; 32]);
        let wrong_key_jwt = sign_compact_jwt_with_did_key(
            &wrong_signing_key,
            &verification_method_id,
            "vp_token+jwt",
            direct_post_claims(
                &create_request.client_id,
                (Utc::now() + Duration::seconds(120)).timestamp(),
            ),
        );
        let wrong_key = handle_oidc4vp_direct_post_jwt_response(
            State(state.clone()),
            json_headers(),
            Bytes::from(
                serde_json::to_vec(&Oidc4VpDirectPostJwtResponseRequest {
                    response_jwt: wrong_key_jwt,
                })
                .expect("serialize wrong key direct_post.jwt request"),
            ),
        )
        .await
        .expect_err("wrong signing key direct_post.jwt must be rejected");
        match wrong_key {
            ApiError::BadRequest(message) => {
                assert!(message.contains("signature"), "{message}");
            }
            _ => panic!("expected bad request for wrong signing key"),
        }

        let expired_jwt = sign_compact_jwt_with_did_key(
            &resolver_signing_key,
            &verification_method_id,
            "vp_token+jwt",
            direct_post_claims(
                &create_request.client_id,
                (Utc::now() - Duration::seconds(5)).timestamp(),
            ),
        );
        let expired = handle_oidc4vp_direct_post_jwt_response(
            State(state.clone()),
            json_headers(),
            Bytes::from(
                serde_json::to_vec(&Oidc4VpDirectPostJwtResponseRequest {
                    response_jwt: expired_jwt,
                })
                .expect("serialize expired direct_post.jwt request"),
            ),
        )
        .await
        .expect_err("expired direct_post.jwt must be rejected");
        match expired {
            ApiError::BadRequest(message) => {
                assert!(message.contains("expired"), "{message}");
            }
            _ => panic!("expected bad request for expired direct_post.jwt"),
        }

        let wrong_audience_jwt = sign_compact_jwt_with_did_key(
            &resolver_signing_key,
            &verification_method_id,
            "vp_token+jwt",
            direct_post_claims(
                "unexpected-client-id",
                (Utc::now() + Duration::seconds(120)).timestamp(),
            ),
        );
        let wrong_audience = handle_oidc4vp_direct_post_jwt_response(
            State(state),
            json_headers(),
            Bytes::from(
                serde_json::to_vec(&Oidc4VpDirectPostJwtResponseRequest {
                    response_jwt: wrong_audience_jwt,
                })
                .expect("serialize wrong aud direct_post.jwt request"),
            ),
        )
        .await
        .expect_err("wrong audience direct_post.jwt must be rejected");
        match wrong_audience {
            ApiError::BadRequest(message) => {
                assert!(message.contains("aud"), "{message}");
            }
            _ => panic!("expected bad request for wrong audience"),
        }

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn oidc4vp_direct_post_jwt_form_payload_accepts_standard_transport() {
        let did = "did:dtg:dev:oidc4vp-anchor-jwt-form";
        let verification_method_id = format!("{did}#key-1");
        let resolver_signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let resolver_public_key = multibase::encode(
            multibase::Base::Base58Btc,
            resolver_signing_key.verifying_key().to_bytes(),
        );
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            resolver_public_key,
            resolver_metadata(1, 10, false),
        ))
        .await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let create_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: None,
            response_mode: "direct_post.jwt".to_string(),
            nonce: "nonce-dpjwt-form".to_string(),
            state: "state-dpjwt-form".to_string(),
            session_id: "session-dpjwt-form".to_string(),
            scope: Some("openid".to_string()),
            audience: Some("wallet-ui".to_string()),
            presentation_definition: Some(json!({
                "id": "pd-direct-post-jwt-form",
                "input_descriptors": []
            })),
            dcql: None,
            expires_in_seconds: Some(120),
        };
        let created =
            create_oidc4vp_request_object(State(state.clone()), Json(create_request.clone()))
                .await
                .expect("create request-object")
                .0;
        let vp_token = sign_test_vp_token(
            &resolver_signing_key,
            &verification_method_id,
            did,
            &create_request.client_id,
            &create_request.nonce,
            (Utc::now() + Duration::seconds(120)).timestamp(),
        );
        let response_jwt = sign_compact_jwt_with_did_key(
            &resolver_signing_key,
            &verification_method_id,
            "vp_token+jwt",
            json!({
                "state": create_request.state.clone(),
                "aud": create_request.client_id.clone(),
                "vp_token": vp_token.clone(),
                "presentation_submission": {
                    "id": "submission-jwt-form",
                    "descriptor_map": [{
                        "id": "input-1",
                        "path": "$.vp_token",
                        "format": "jwt_vp_json"
                    }]
                },
                "exp": (Utc::now() + Duration::seconds(120)).timestamp()
            }),
        );
        let form_payload = serde_urlencoded::to_string([
            ("response", response_jwt.as_str()),
            ("state", create_request.state.as_str()),
        ])
        .expect("encode direct_post.jwt form payload");
        let accepted = handle_oidc4vp_direct_post_jwt_response(
            State(state),
            form_headers(),
            Bytes::from(form_payload),
        )
        .await
        .expect("form direct_post.jwt should be accepted")
        .0;
        assert!(accepted.accepted);
        assert_eq!(accepted.mode, "direct_post.jwt");
        assert_eq!(accepted.request_object_id, created.request_object_id);
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn oidc4vp_direct_post_jwt_rejects_nonce_binding_mismatch() {
        let did = "did:dtg:dev:oidc4vp-anchor-jwt-nonce-mismatch";
        let verification_method_id = format!("{did}#key-1");
        let resolver_signing_key = SigningKey::from_bytes(&[27u8; 32]);
        let resolver_public_key = multibase::encode(
            multibase::Base::Base58Btc,
            resolver_signing_key.verifying_key().to_bytes(),
        );
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            resolver_public_key,
            resolver_metadata(1, 10, false),
        ))
        .await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let create_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: None,
            response_mode: "direct_post.jwt".to_string(),
            nonce: "nonce-dpjwt-mismatch".to_string(),
            state: "state-dpjwt-mismatch".to_string(),
            session_id: "session-dpjwt-mismatch".to_string(),
            scope: Some("openid".to_string()),
            audience: Some("wallet-ui".to_string()),
            presentation_definition: Some(json!({
                "id": "pd-direct-post-jwt-mismatch",
                "input_descriptors": []
            })),
            dcql: None,
            expires_in_seconds: Some(120),
        };
        let created =
            create_oidc4vp_request_object(State(state.clone()), Json(create_request.clone()))
                .await
                .expect("create request-object")
                .0;
        let vp_token = sign_test_vp_token(
            &resolver_signing_key,
            &verification_method_id,
            did,
            &create_request.client_id,
            &create_request.nonce,
            (Utc::now() + Duration::seconds(120)).timestamp(),
        );
        let mismatched_response_jwt = sign_compact_jwt_with_did_key(
            &resolver_signing_key,
            &verification_method_id,
            "vp_token+jwt",
            json!({
                "request_object_id": created.request_object_id,
                "client_id": create_request.client_id,
                "aud": "wallet-ui",
                "response_uri": create_request.response_uri,
                "nonce": "wrong-nonce",
                "state": create_request.state,
                "session_id": create_request.session_id,
                "transaction_id": created.transaction_id,
                "vp_token": vp_token,
                "presentation_submission": {
                    "id": "submission-jwt-mismatch",
                    "descriptor_map": [{
                        "id": "input-jwt-mismatch",
                        "path": "$.vp_token",
                        "format": "jwt_vp_json"
                    }]
                },
                "exp": (Utc::now() + Duration::seconds(120)).timestamp()
            }),
        );
        let mismatch_error = handle_oidc4vp_direct_post_jwt_response(
            State(state),
            json_headers(),
            Bytes::from(
                serde_json::to_vec(&Oidc4VpDirectPostJwtResponseRequest {
                    response_jwt: mismatched_response_jwt,
                })
                .expect("serialize nonce mismatch direct_post.jwt request"),
            ),
        )
        .await
        .expect_err("nonce binding mismatch must be rejected");
        match mismatch_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("nonce binding"), "{message}");
            }
            _ => panic!("expected bad request for nonce binding mismatch"),
        }

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn oidc4vp_direct_post_jwt_legacy_json_payload_rejected_when_compat_disabled() {
        let mut state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        state.oidc4vp_legacy_transport_json_compat = false;
        let error = handle_oidc4vp_direct_post_jwt_response(
            State(state),
            json_headers(),
            Bytes::from(
                serde_json::to_vec(&Oidc4VpDirectPostJwtResponseRequest {
                    response_jwt: "a.b.c".to_string(),
                })
                .expect("serialize legacy direct_post.jwt payload"),
            ),
        )
        .await
        .expect_err("legacy JSON direct_post.jwt should be rejected when compat is disabled");
        match error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("legacy JSON direct_post.jwt payloads are disabled"));
            }
            _ => panic!("expected bad request for legacy JSON direct_post.jwt payload"),
        }
    }

    #[tokio::test]
    async fn oidc4vp_direct_post_jwt_rejects_encrypted_payload_when_not_enabled() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let form_payload = serde_urlencoded::to_string([
            ("response", "a.b.c.d.e"),
            ("state", "state-encrypted-jwt"),
        ])
        .expect("encode encrypted direct_post.jwt form payload");

        let error = handle_oidc4vp_direct_post_jwt_response(
            State(state),
            form_headers(),
            Bytes::from(form_payload),
        )
        .await
        .expect_err("encrypted direct_post.jwt should be rejected when not enabled");
        match error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("encrypted direct_post.jwt"), "{message}");
            }
            _ => panic!("expected bad request for encrypted direct_post.jwt payload"),
        }
    }

    #[tokio::test]
    async fn oidc4vci_credential_offer_roundtrip_and_expiry_are_enforced() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );

        let created = create_oidc4vci_credential_offer(
            State(state.clone()),
            Json(Oidc4VciCreateCredentialOfferRequest {
                credential_configuration_id: "IdentityCredential".to_string(),
                credential_subject_did: "did:dtg:dev:alice".to_string(),
                pre_authorized_code: Some("pre-auth-code-1".to_string()),
                issuer_state: Some("issuer-state-1".to_string()),
                tx_code: Some(Oidc4VciTxCode {
                    input_mode: "numeric".to_string(),
                    length: 6,
                }),
                expires_in_seconds: Some(120),
            }),
        )
        .await
        .expect("create offer should succeed")
        .0;

        assert!(
            created
                .credential_offer_uri
                .starts_with("openid-credential-offer://?credential_offer_uri=")
        );
        assert_eq!(created.pre_authorized_code, "pre-auth-code-1");
        assert_eq!(
            created.credential_offer["credential_configuration_ids"],
            json!(["IdentityCredential"])
        );
        assert_eq!(
            created.credential_offer["grants"]["urn:ietf:params:oauth:grant-type:pre-authorized_code"]
                ["pre-authorized_code"],
            json!("pre-auth-code-1")
        );

        let fetched =
            get_oidc4vci_credential_offer(State(state.clone()), Path(created.offer_id.clone()))
                .await
                .expect("fetching created offer should succeed")
                .0;
        assert_eq!(fetched["credential_issuer"], json!("http://127.0.0.1:8082"));
        assert_eq!(
            fetched["credential_subject"]["id"],
            json!("did:dtg:dev:alice")
        );

        {
            let mut offers = state.oidc4vci_offers.write().await;
            let record = offers
                .get_mut(&created.offer_id)
                .expect("created offer should exist");
            record.expires_at = Utc::now() - Duration::seconds(1);
        }

        let expired = get_oidc4vci_credential_offer(State(state.clone()), Path(created.offer_id))
            .await
            .expect_err("expired offer should fail");
        match expired {
            ApiError::BadRequest(message) => {
                assert!(message.contains("expired"), "{message}");
            }
            _ => panic!("expected bad request for expired offer"),
        }

        let missing =
            get_oidc4vci_credential_offer(State(state), Path("offer-does-not-exist".to_string()))
                .await
                .expect_err("unknown offer should fail");
        assert!(matches!(missing, ApiError::NotFound(_)));
    }

    #[tokio::test]
    async fn oidc4vci_credential_offer_rejects_unsupported_configuration() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let error = create_oidc4vci_credential_offer(
            State(state),
            Json(Oidc4VciCreateCredentialOfferRequest {
                credential_configuration_id: "UnknownCredential".to_string(),
                credential_subject_did: "did:dtg:dev:alice".to_string(),
                pre_authorized_code: None,
                issuer_state: None,
                tx_code: None,
                expires_in_seconds: None,
            }),
        )
        .await
        .expect_err("unsupported credential config should be rejected");

        match error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("unsupported credential_configuration_id"));
            }
            _ => panic!("expected bad request for unsupported credential config"),
        }
    }

    #[tokio::test]
    async fn oidc4vci_pre_authorized_token_exchange_issues_c_nonce_and_rejects_replay() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let created = create_oidc4vci_credential_offer(
            State(state.clone()),
            Json(Oidc4VciCreateCredentialOfferRequest {
                credential_configuration_id: "IdentityCredential".to_string(),
                credential_subject_did: "did:dtg:dev:alice".to_string(),
                pre_authorized_code: Some("pre-auth-token-1".to_string()),
                issuer_state: Some("issuer-state-token-1".to_string()),
                tx_code: Some(Oidc4VciTxCode {
                    input_mode: "numeric".to_string(),
                    length: 6,
                }),
                expires_in_seconds: Some(120),
            }),
        )
        .await
        .expect("create offer should succeed")
        .0;

        let token = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: PRE_AUTHORIZED_CODE_GRANT_TYPE.to_string(),
                code: None,
                pre_authorized_code: Some("pre-auth-token-1".to_string()),
                tx_code: Some("123456".to_string()),
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: None,
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect("pre-authorized token exchange should succeed");
        assert_eq!(token.token_type, "Bearer");
        assert_eq!(
            token.c_nonce_expires_in,
            Some(state.oidc4vci_c_nonce_ttl_seconds as u64)
        );
        let first_c_nonce = token
            .c_nonce
            .clone()
            .expect("c_nonce should be present for pre-authorized exchange");
        assert!(!first_c_nonce.is_empty());

        let nonce_session_id = format!("credential_offer:{}", created.offer_id);
        let nonce_record = state
            .get_oidc4vci_nonce_for_test(&nonce_session_id)
            .await
            .expect("nonce record should exist");
        assert_eq!(nonce_record.client_id, "wallet-ui");

        let rotated = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: PRE_AUTHORIZED_CODE_GRANT_TYPE.to_string(),
                code: None,
                pre_authorized_code: Some("pre-auth-token-1".to_string()),
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: None,
                code_verifier: None,
                c_nonce: Some(first_c_nonce.clone()),
            },
        )
        .await
        .expect("pre-authorized c_nonce rotation should succeed");
        assert!(
            rotated
                .c_nonce
                .as_deref()
                .is_some_and(|value| !value.is_empty() && value != first_c_nonce)
        );

        let offer_record = state
            .oidc4vci_offers
            .read()
            .await
            .get(&created.offer_id)
            .cloned()
            .expect("offer record should exist");
        assert!(offer_record.pre_authorized_code_redeemed);
        assert_eq!(offer_record.token_client_id.as_deref(), Some("wallet-ui"));

        let replay = token_exchange(
            state,
            TokenRequest {
                grant_type: PRE_AUTHORIZED_CODE_GRANT_TYPE.to_string(),
                code: None,
                pre_authorized_code: Some("pre-auth-token-1".to_string()),
                tx_code: Some("123456".to_string()),
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: None,
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect_err("pre-authorized code replay must fail");
        assert!(matches!(replay, ApiError::Conflict(_)));
    }

    #[tokio::test]
    async fn oidc4vci_pre_authorized_token_exchange_supports_anonymous_mode_when_enabled() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let created = create_oidc4vci_credential_offer(
            State(state.clone()),
            Json(Oidc4VciCreateCredentialOfferRequest {
                credential_configuration_id: "IdentityCredential".to_string(),
                credential_subject_did: "did:dtg:dev:alice".to_string(),
                pre_authorized_code: Some("pre-auth-token-anon".to_string()),
                issuer_state: Some("issuer-state-token-anon".to_string()),
                tx_code: None,
                expires_in_seconds: Some(120),
            }),
        )
        .await
        .expect("create anonymous-mode offer should succeed")
        .0;

        let token = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: PRE_AUTHORIZED_CODE_GRANT_TYPE.to_string(),
                code: None,
                pre_authorized_code: Some("pre-auth-token-anon".to_string()),
                tx_code: None,
                client_id: String::new(),
                client_secret: None,
                redirect_uri: None,
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect("anonymous pre-authorized token exchange should succeed");
        let first_c_nonce = token
            .c_nonce
            .clone()
            .expect("anonymous flow should still return c_nonce");
        assert!(
            !first_c_nonce.is_empty(),
            "anonymous pre-authorized flow must return nonce"
        );

        let offer_record = state
            .oidc4vci_offers
            .read()
            .await
            .get(&created.offer_id)
            .cloned()
            .expect("offer record should exist");
        assert_eq!(
            offer_record.token_client_id.as_deref(),
            Some(pre_authorized_anonymous_client_id(&created.offer_id).as_str())
        );

        let rotated = token_exchange(
            state,
            TokenRequest {
                grant_type: PRE_AUTHORIZED_CODE_GRANT_TYPE.to_string(),
                code: None,
                pre_authorized_code: Some("pre-auth-token-anon".to_string()),
                tx_code: None,
                client_id: String::new(),
                client_secret: None,
                redirect_uri: None,
                code_verifier: None,
                c_nonce: Some(first_c_nonce.clone()),
            },
        )
        .await
        .expect("anonymous c_nonce rotation should succeed");
        assert!(
            rotated
                .c_nonce
                .as_deref()
                .is_some_and(|value| !value.is_empty() && value != first_c_nonce)
        );
    }

    #[tokio::test]
    async fn oidc4vci_pre_authorized_token_exchange_enforces_client_id_policy_modes() {
        let mut state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        state.oidc4vci_pre_authorized_anonymous_access_supported = false;
        let _created = create_oidc4vci_credential_offer(
            State(state.clone()),
            Json(Oidc4VciCreateCredentialOfferRequest {
                credential_configuration_id: "IdentityCredential".to_string(),
                credential_subject_did: "did:dtg:dev:alice".to_string(),
                pre_authorized_code: Some("pre-auth-token-policy".to_string()),
                issuer_state: Some("issuer-state-token-policy".to_string()),
                tx_code: None,
                expires_in_seconds: Some(120),
            }),
        )
        .await
        .expect("create policy offer should succeed")
        .0;

        let missing_client_id = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: PRE_AUTHORIZED_CODE_GRANT_TYPE.to_string(),
                code: None,
                pre_authorized_code: Some("pre-auth-token-policy".to_string()),
                tx_code: None,
                client_id: String::new(),
                client_secret: None,
                redirect_uri: None,
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect_err("client_id should be required when anonymous mode is disabled");
        match missing_client_id {
            ApiError::BadRequest(message) => {
                assert!(message.contains("client_id is required for pre-authorized grant"));
            }
            _ => panic!("expected bad request when client_id is missing"),
        }

        let first = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: PRE_AUTHORIZED_CODE_GRANT_TYPE.to_string(),
                code: None,
                pre_authorized_code: Some("pre-auth-token-policy".to_string()),
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: None,
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect("identified pre-authorized exchange should succeed");
        let c_nonce = first
            .c_nonce
            .clone()
            .expect("identified pre-authorized flow should return c_nonce");

        let mismatch = token_exchange(
            state,
            TokenRequest {
                grant_type: PRE_AUTHORIZED_CODE_GRANT_TYPE.to_string(),
                code: None,
                pre_authorized_code: Some("pre-auth-token-policy".to_string()),
                tx_code: None,
                client_id: "attacker-ui".to_string(),
                client_secret: None,
                redirect_uri: None,
                code_verifier: None,
                c_nonce: Some(c_nonce),
            },
        )
        .await
        .expect_err("client_id mismatch should be rejected");
        match mismatch {
            ApiError::BadRequest(message) => {
                assert!(message.contains("client_id does not match pre-authorized grant session"));
            }
            _ => panic!("expected bad request for client_id mismatch"),
        }
    }

    #[tokio::test]
    async fn oidc4vci_c_nonce_rotation_and_expiry_are_enforced() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let (first_nonce, ttl_seconds) = state
            .issue_oidc4vci_c_nonce("session-1", "wallet-ui")
            .await
            .expect("issue c_nonce should succeed");
        assert_eq!(ttl_seconds, state.oidc4vci_c_nonce_ttl_seconds as u64);

        let (rotated_nonce, _) = state
            .rotate_oidc4vci_c_nonce("session-1", "wallet-ui", &first_nonce)
            .await
            .expect("rotate c_nonce should succeed");
        assert_ne!(first_nonce, rotated_nonce);

        let client_mismatch = state
            .rotate_oidc4vci_c_nonce("session-1", "other-client", &rotated_nonce)
            .await
            .expect_err("client mismatch should fail");
        match client_mismatch {
            ApiError::BadRequest(message) => {
                assert!(message.contains("binding mismatch"), "{message}");
            }
            _ => panic!("expected bad request for client mismatch"),
        }

        state
            .set_oidc4vci_nonce_expiry_for_test("session-1", Utc::now() - Duration::seconds(1))
            .await;
        let expired = state
            .rotate_oidc4vci_c_nonce("session-1", "wallet-ui", &rotated_nonce)
            .await
            .expect_err("expired c_nonce should fail");
        match expired {
            ApiError::BadRequest(message) => {
                assert!(message.contains("expired"), "{message}");
            }
            _ => panic!("expected bad request for expired c_nonce"),
        }
    }

    #[tokio::test]
    async fn oidc4vci_nonce_endpoint_rotates_nonce_and_matches_metadata_ttl() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let offer = create_oidc4vci_credential_offer(
            State(state.clone()),
            Json(Oidc4VciCreateCredentialOfferRequest {
                credential_configuration_id: "IdentityCredential".to_string(),
                credential_subject_did: "did:dtg:dev:nonce-endpoint".to_string(),
                pre_authorized_code: Some("pre-auth-nonce-endpoint".to_string()),
                issuer_state: None,
                tx_code: None,
                expires_in_seconds: Some(120),
            }),
        )
        .await
        .expect("create nonce-endpoint offer")
        .0;
        let token = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: PRE_AUTHORIZED_CODE_GRANT_TYPE.to_string(),
                code: None,
                pre_authorized_code: Some("pre-auth-nonce-endpoint".to_string()),
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: None,
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect("pre-authorized token should be issued");
        let initial_nonce = token.c_nonce.clone().expect("token should include c_nonce");

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", token.access_token))
                .expect("authorization header"),
        );
        let response = issue_oidc4vci_nonce_get(State(state.clone()), headers).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("nonce endpoint response body");
        let payload: serde_json::Value =
            serde_json::from_slice(&body).expect("parse nonce endpoint response");
        let rotated_nonce = payload["c_nonce"]
            .as_str()
            .expect("response should include c_nonce");
        assert!(!rotated_nonce.is_empty());
        assert_ne!(rotated_nonce, initial_nonce);
        assert_eq!(
            payload["c_nonce_expires_in"],
            json!(state.oidc4vci_c_nonce_ttl_seconds as u64)
        );

        let session_id = format!("credential_offer:{}", offer.offer_id);
        let stored = state
            .get_oidc4vci_nonce_for_test(&session_id)
            .await
            .expect("rotated nonce record should be persisted");
        assert_eq!(stored.c_nonce, rotated_nonce);
        assert_eq!(stored.client_id, "wallet-ui");

        let metadata = oidc4vci_configuration(State(state)).await.0;
        assert_eq!(
            metadata["nonce_endpoint"],
            json!("http://127.0.0.1:8082/oidc4vci/nonce")
        );
        assert_eq!(
            metadata["c_nonce_expires_in"],
            json!(DEFAULT_OIDC4VCI_C_NONCE_TTL_SECONDS)
        );
    }

    #[tokio::test]
    async fn oidc4vci_nonce_endpoint_maps_nonce_errors_deterministically() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let offer = create_oidc4vci_credential_offer(
            State(state.clone()),
            Json(Oidc4VciCreateCredentialOfferRequest {
                credential_configuration_id: "IdentityCredential".to_string(),
                credential_subject_did: "did:dtg:dev:nonce-endpoint-errors".to_string(),
                pre_authorized_code: Some("pre-auth-nonce-errors".to_string()),
                issuer_state: None,
                tx_code: None,
                expires_in_seconds: Some(120),
            }),
        )
        .await
        .expect("create nonce endpoint error offer")
        .0;
        let token = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: PRE_AUTHORIZED_CODE_GRANT_TYPE.to_string(),
                code: None,
                pre_authorized_code: Some("pre-auth-nonce-errors".to_string()),
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: None,
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect("pre-authorized token should be issued");
        let initial_nonce = token.c_nonce.clone().expect("token should include c_nonce");
        let session_id = format!("credential_offer:{}", offer.offer_id);

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", token.access_token))
                .expect("authorization header"),
        );

        let mismatch_response = issue_oidc4vci_nonce_post(
            State(state.clone()),
            headers.clone(),
            Some(Json(Oidc4VciNonceRequest {
                c_nonce: Some("wrong-c-nonce".to_string()),
            })),
        )
        .await;
        assert_eq!(mismatch_response.status(), StatusCode::BAD_REQUEST);
        let mismatch_body = to_bytes(mismatch_response.into_body(), usize::MAX)
            .await
            .expect("nonce mismatch body");
        let mismatch_payload: serde_json::Value =
            serde_json::from_slice(&mismatch_body).expect("parse mismatch nonce payload");
        assert_eq!(mismatch_payload["error"], json!("invalid_proof"));
        assert!(
            mismatch_payload["error_description"]
                .as_str()
                .is_some_and(|value| value.contains("invalid c_nonce"))
        );

        state
            .set_oidc4vci_nonce_expiry_for_test(&session_id, Utc::now() - Duration::seconds(1))
            .await;
        let expired_response = issue_oidc4vci_nonce_post(
            State(state.clone()),
            headers.clone(),
            Some(Json(Oidc4VciNonceRequest {
                c_nonce: Some(initial_nonce),
            })),
        )
        .await;
        assert_eq!(expired_response.status(), StatusCode::BAD_REQUEST);
        let expired_body = to_bytes(expired_response.into_body(), usize::MAX)
            .await
            .expect("nonce expired body");
        let expired_payload: serde_json::Value =
            serde_json::from_slice(&expired_body).expect("parse expired nonce payload");
        assert_eq!(expired_payload["error"], json!("invalid_proof"));
        assert!(
            expired_payload["error_description"]
                .as_str()
                .is_some_and(|value| value.contains("expired"))
        );

        let missing_response = issue_oidc4vci_nonce_get(State(state), headers).await;
        assert_eq!(missing_response.status(), StatusCode::BAD_REQUEST);
        let missing_body = to_bytes(missing_response.into_body(), usize::MAX)
            .await
            .expect("nonce missing body");
        let missing_payload: serde_json::Value =
            serde_json::from_slice(&missing_body).expect("parse missing nonce payload");
        assert_eq!(missing_payload["error"], json!("invalid_token"));
        assert!(
            missing_payload["error_description"]
                .as_str()
                .is_some_and(|value| value.contains("session not found"))
        );
    }

    #[tokio::test]
    async fn oidc4vci_credential_error_mapping_is_deterministic() {
        let scenarios = vec![
            (
                ApiError::BadRequest("proof.jwt nonce does not match c_nonce".to_string()),
                StatusCode::BAD_REQUEST,
                "invalid_proof",
            ),
            (
                ApiError::BadRequest(
                    "Authorization header with Bearer token is required".to_string(),
                ),
                StatusCode::UNAUTHORIZED,
                "invalid_token",
            ),
            (
                ApiError::BadRequest(
                    "unsupported credential_configuration_id: UnknownCredential".to_string(),
                ),
                StatusCode::BAD_REQUEST,
                "unsupported_credential_type",
            ),
            (
                ApiError::BadRequest(
                    "deferred transaction not found or already consumed".to_string(),
                ),
                StatusCode::CONFLICT,
                "invalid_grant",
            ),
            (
                ApiError::BadRequest("credential_subject must be a JSON object".to_string()),
                StatusCode::BAD_REQUEST,
                "invalid_request",
            ),
            (
                ApiError::Conflict("deferred transaction already consumed".to_string()),
                StatusCode::CONFLICT,
                "invalid_grant",
            ),
        ];

        for (error, expected_status, expected_code) in scenarios {
            let response = oidc4vci_credential_error_response(error);
            assert_eq!(response.status(), expected_status);
            let body = to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("credential error response body");
            let payload: serde_json::Value =
                serde_json::from_slice(body.as_ref()).expect("credential error payload json");
            assert_eq!(payload["error"], json!(expected_code));
            assert!(
                payload["error_description"]
                    .as_str()
                    .is_some_and(|value| !value.trim().is_empty()),
                "error_description must be a non-empty string"
            );
        }
    }

    #[tokio::test]
    async fn token_endpoint_form_errors_use_oidc_error_shape() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let app = build_app(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind token test listener");
        let addr = listener.local_addr().expect("token test local addr");
        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("token test server should run");
        });

        let response = reqwest::Client::new()
            .post(format!("http://{addr}/token"))
            .form(&[
                ("grant_type", PRE_AUTHORIZED_CODE_GRANT_TYPE),
                ("pre_authorized_code", "missing-offer"),
                ("client_id", "wallet-ui"),
            ])
            .send()
            .await
            .expect("token request should return response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body: serde_json::Value = response.json().await.expect("token error body");
        assert_eq!(body["error"], json!("invalid_grant"));
        assert!(
            body["error_description"]
                .as_str()
                .is_some_and(|value| value.contains("invalid pre-authorized code"))
        );

        handle.abort();
    }

    #[tokio::test]
    async fn token_endpoint_accepts_hyphenated_pre_authorized_code_parameter() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let app = build_app(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind hyphenated-token test listener");
        let addr = listener
            .local_addr()
            .expect("hyphenated-token test local addr");
        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("hyphenated-token test server should run");
        });

        let response = reqwest::Client::new()
            .post(format!("http://{addr}/token"))
            .form(&[
                ("grant_type", PRE_AUTHORIZED_CODE_GRANT_TYPE),
                ("pre-authorized_code", "missing-offer"),
                ("client_id", "wallet-ui"),
            ])
            .send()
            .await
            .expect("token request should return response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body: serde_json::Value = response.json().await.expect("token error body");
        assert_eq!(body["error"], json!("invalid_grant"));
        assert!(
            body["error_description"]
                .as_str()
                .is_some_and(|value| value.contains("invalid pre-authorized code"))
        );

        handle.abort();
    }

    #[tokio::test]
    async fn token_endpoint_rejects_client_secret_auth_mode_for_pre_authorized_grant() {
        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let app = build_app(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind client-secret test listener");
        let addr = listener
            .local_addr()
            .expect("client-secret test local addr");
        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("client-secret test server should run");
        });

        let response = reqwest::Client::new()
            .post(format!("http://{addr}/token"))
            .form(&[
                ("grant_type", PRE_AUTHORIZED_CODE_GRANT_TYPE),
                ("pre_authorized_code", "irrelevant"),
                ("client_id", "wallet-ui"),
                ("client_secret", "not-supported"),
            ])
            .send()
            .await
            .expect("token request should return response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body: serde_json::Value = response.json().await.expect("token error body");
        assert_eq!(body["error"], json!("unauthorized_client"));
        assert!(
            body["error_description"].as_str().is_some_and(
                |value| value.contains("client_secret authentication is not supported")
            )
        );

        handle.abort();
    }

    #[tokio::test]
    async fn oidc4vci_credential_issue_succeeds_with_valid_proof_and_rotates_nonce() {
        let did = "did:dtg:dev:issuer-flow";
        let verification_method_id = format!("{did}#key-1");
        let did_signing_key = SigningKey::from_bytes(&[75u8; 32]);
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            multibase::encode(
                multibase::Base::Base58Btc,
                did_signing_key.verifying_key().to_bytes(),
            ),
            resolver_metadata(1, 222, false),
        ))
        .await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );

        let offer = create_oidc4vci_credential_offer(
            State(state.clone()),
            Json(Oidc4VciCreateCredentialOfferRequest {
                credential_configuration_id: "IdentityCredential".to_string(),
                credential_subject_did: did.to_string(),
                pre_authorized_code: Some("pre-auth-issue-1".to_string()),
                issuer_state: Some("issuer-state-issue-1".to_string()),
                tx_code: None,
                expires_in_seconds: Some(120),
            }),
        )
        .await
        .expect("offer should be created")
        .0;

        let token = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: PRE_AUTHORIZED_CODE_GRANT_TYPE.to_string(),
                code: None,
                pre_authorized_code: Some("pre-auth-issue-1".to_string()),
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: None,
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect("pre-authorized token should be issued");
        let current_nonce = token.c_nonce.clone().expect("token should carry c_nonce");
        let proof_jwt = sign_compact_jwt_with_did_key(
            &did_signing_key,
            &verification_method_id,
            "openid4vci-proof+jwt",
            json!({
                "iss": did,
                "sub": did,
                "aud": state.issuer,
                "nonce": current_nonce,
                "exp": (Utc::now() + Duration::seconds(120)).timestamp()
            }),
        );

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", token.access_token))
                .expect("authorization header"),
        );
        let issued = issue_oidc4vci_credential(
            State(state.clone()),
            headers,
            Json(Oidc4VciCredentialRequest {
                format: "vc+sd-jwt".to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof {
                    proof_type: "jwt".to_string(),
                    jwt: proof_jwt,
                },
                proofs: None,
                credential_subject: Some(json!({
                    "id": did,
                    "givenName": "Alice"
                })),
                deferred: None,
            }),
        )
        .await
        .expect("credential issuance should succeed")
        .0;

        assert_eq!(issued.format, "vc+sd-jwt");
        assert!(!issued.deferred);
        let credential_jwt = issued
            .credential
            .expect("credential jwt should be returned");
        let (_, claims, _, _) = decode_jwt(&credential_jwt);
        assert_eq!(claims["vct"], json!("IdentityCredential"));
        assert_eq!(claims["credential_subject"]["givenName"], json!("Alice"));
        assert_eq!(claims["cnf"]["kid"], json!(verification_method_id));
        assert!(
            issued
                .c_nonce
                .as_deref()
                .is_some_and(|value| !value.is_empty() && value != current_nonce)
        );
        assert_eq!(
            issued.c_nonce_expires_in,
            Some(state.oidc4vci_c_nonce_ttl_seconds as u64)
        );
        let credential_id = claims["jti"]
            .as_str()
            .expect("credential should include jti anchor id");
        let anchor_response = state
            .http
            .get(format!(
                "{}/v1/anchors/{credential_id}",
                state.resolver_base_url
            ))
            .send()
            .await
            .expect("resolver anchor query");
        assert_eq!(anchor_response.status(), StatusCode::OK);
        let anchor_payload: serde_json::Value =
            anchor_response.json().await.expect("resolver anchor body");
        assert_eq!(anchor_payload["anchor"]["owner"], json!(did));
        assert_eq!(
            anchor_payload["anchor"]["contentHashHex"],
            json!(sha256_hex_chunks(&[credential_jwt.as_bytes()]))
        );

        let nonce_record = state
            .get_oidc4vci_nonce_for_test(&format!("credential_offer:{}", offer.offer_id))
            .await
            .expect("nonce record should remain for rotation");
        assert_eq!(nonce_record.client_id, "wallet-ui");

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn oidc4vci_credential_issue_succeeds_with_final_contract_shape() {
        let did = "did:dtg:dev:issuer-flow-final";
        let verification_method_id = format!("{did}#key-1");
        let did_signing_key = SigningKey::from_bytes(&[78u8; 32]);
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            multibase::encode(
                multibase::Base::Base58Btc,
                did_signing_key.verifying_key().to_bytes(),
            ),
            resolver_metadata(1, 224, false),
        ))
        .await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );

        let _offer = create_oidc4vci_credential_offer(
            State(state.clone()),
            Json(Oidc4VciCreateCredentialOfferRequest {
                credential_configuration_id: "IdentityCredential".to_string(),
                credential_subject_did: did.to_string(),
                pre_authorized_code: Some("pre-auth-issue-final".to_string()),
                issuer_state: Some("issuer-state-issue-final".to_string()),
                tx_code: None,
                expires_in_seconds: Some(120),
            }),
        )
        .await
        .expect("offer should be created");

        let token = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: PRE_AUTHORIZED_CODE_GRANT_TYPE.to_string(),
                code: None,
                pre_authorized_code: Some("pre-auth-issue-final".to_string()),
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: None,
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect("pre-authorized token should be issued");
        let current_nonce = token.c_nonce.clone().expect("token should carry c_nonce");
        let proof_jwt = sign_compact_jwt_with_did_key(
            &did_signing_key,
            &verification_method_id,
            "openid4vci-proof+jwt",
            json!({
                "iss": did,
                "sub": did,
                "aud": state.issuer,
                "nonce": current_nonce,
                "exp": (Utc::now() + Duration::seconds(120)).timestamp()
            }),
        );

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", token.access_token))
                .expect("authorization header"),
        );
        let issued = issue_oidc4vci_credential(
            State(state),
            headers,
            Json(Oidc4VciCredentialRequest {
                format: "dc+sd-jwt".to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof::default(),
                proofs: Some(did_api_types::Oidc4VciCredentialProofSet {
                    jwt: vec![proof_jwt],
                }),
                credential_subject: Some(json!({
                    "id": did,
                    "givenName": "Alice"
                })),
                deferred: None,
            }),
        )
        .await
        .expect("final contract credential issuance should succeed")
        .0;

        assert_eq!(issued.format, "dc+sd-jwt");
        assert!(issued.credential.is_none());
        let credentials = issued
            .credentials
            .expect("final response should include credentials[]");
        assert_eq!(credentials.len(), 1);
        assert_eq!(credentials[0].format, "dc+sd-jwt");
        let (_, claims, _, _) = decode_jwt(&credentials[0].credential);
        assert_eq!(claims["vct"], json!("IdentityCredential"));
        assert_eq!(claims["credential_subject"]["givenName"], json!("Alice"));

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn oidc4vci_credential_contract_validation_enforces_migration_rules() {
        let mut strict_state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        strict_state.oidc4vci_legacy_contract_compat = false;
        let legacy_disabled_error = issue_oidc4vci_credential(
            State(strict_state),
            HeaderMap::new(),
            Json(Oidc4VciCredentialRequest {
                format: "vc+sd-jwt".to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof {
                    proof_type: "jwt".to_string(),
                    jwt: "a.b.c".to_string(),
                },
                proofs: None,
                credential_subject: None,
                deferred: None,
            }),
        )
        .await
        .expect_err("legacy contract must be rejected when compatibility is disabled");
        match legacy_disabled_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("legacy vc+sd-jwt"), "{message}");
            }
            _ => panic!("expected bad request for legacy contract disablement"),
        }

        let state = AppState::new(
            "http://127.0.0.1:1".to_string(),
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let missing_proofs_error = issue_oidc4vci_credential(
            State(state.clone()),
            HeaderMap::new(),
            Json(Oidc4VciCredentialRequest {
                format: "dc+sd-jwt".to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof::default(),
                proofs: None,
                credential_subject: None,
                deferred: None,
            }),
        )
        .await
        .expect_err("final contract without proofs must be rejected");
        match missing_proofs_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("proofs.jwt"), "{message}");
            }
            _ => panic!("expected bad request for missing final proofs"),
        }

        let mixed_proof_shape_error = issue_oidc4vci_credential(
            State(state.clone()),
            HeaderMap::new(),
            Json(Oidc4VciCredentialRequest {
                format: "dc+sd-jwt".to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof {
                    proof_type: "jwt".to_string(),
                    jwt: "legacy-proof".to_string(),
                },
                proofs: Some(did_api_types::Oidc4VciCredentialProofSet {
                    jwt: vec!["proof-1".to_string()],
                }),
                credential_subject: None,
                deferred: None,
            }),
        )
        .await
        .expect_err("proof and proofs together must be rejected");
        match mixed_proof_shape_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("mutually exclusive"), "{message}");
            }
            _ => panic!("expected bad request for mixed proof shapes"),
        }

        let legacy_proofs_error = issue_oidc4vci_credential(
            State(state.clone()),
            HeaderMap::new(),
            Json(Oidc4VciCredentialRequest {
                format: "vc+sd-jwt".to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof::default(),
                proofs: Some(did_api_types::Oidc4VciCredentialProofSet {
                    jwt: vec!["proof-1".to_string()],
                }),
                credential_subject: None,
                deferred: None,
            }),
        )
        .await
        .expect_err("legacy format with proofs.jwt should be rejected");
        match legacy_proofs_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("proofs is not supported"), "{message}");
            }
            _ => panic!("expected bad request for legacy proofs shape"),
        }

        let malformed_batch_error = issue_oidc4vci_credential(
            State(state),
            HeaderMap::new(),
            Json(Oidc4VciCredentialRequest {
                format: "dc+sd-jwt".to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: Some(vec![
                    "IdentityCredential".to_string(),
                    "IdentityCredential2".to_string(),
                ]),
                credential_identifier: None,
                credential_identifiers: Some(vec!["id-1".to_string()]),
                proof: did_api_types::Oidc4VciCredentialProof::default(),
                proofs: Some(did_api_types::Oidc4VciCredentialProofSet {
                    jwt: vec!["proof-1".to_string()],
                }),
                credential_subject: None,
                deferred: None,
            }),
        )
        .await
        .expect_err("malformed batch shapes must be rejected");
        match malformed_batch_error {
            ApiError::BadRequest(message) => {
                assert!(
                    message.contains("credential_identifiers count"),
                    "{message}"
                );
            }
            _ => panic!("expected bad request for malformed batch request"),
        }
    }

    #[tokio::test]
    async fn oidc4vci_credential_issue_rejects_invalid_proof_or_grant() {
        let did = "did:dtg:dev:issuer-flow-invalid";
        let verification_method_id = format!("{did}#key-1");
        let did_signing_key = SigningKey::from_bytes(&[76u8; 32]);
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            multibase::encode(
                multibase::Base::Base58Btc,
                did_signing_key.verifying_key().to_bytes(),
            ),
            resolver_metadata(1, 223, false),
        ))
        .await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );

        let _ = create_oidc4vci_credential_offer(
            State(state.clone()),
            Json(Oidc4VciCreateCredentialOfferRequest {
                credential_configuration_id: "IdentityCredential".to_string(),
                credential_subject_did: did.to_string(),
                pre_authorized_code: Some("pre-auth-issue-invalid".to_string()),
                issuer_state: Some("issuer-state-issue-invalid".to_string()),
                tx_code: None,
                expires_in_seconds: Some(120),
            }),
        )
        .await
        .expect("offer should be created");

        let token = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: PRE_AUTHORIZED_CODE_GRANT_TYPE.to_string(),
                code: None,
                pre_authorized_code: Some("pre-auth-issue-invalid".to_string()),
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: None,
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect("pre-authorized token should be issued");

        let invalid_nonce_proof = sign_compact_jwt_with_did_key(
            &did_signing_key,
            &verification_method_id,
            "openid4vci-proof+jwt",
            json!({
                "iss": did,
                "sub": did,
                "aud": state.issuer,
                "nonce": "wrong-nonce",
                "exp": (Utc::now() + Duration::seconds(120)).timestamp()
            }),
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", token.access_token))
                .expect("authorization header"),
        );
        let invalid_nonce_error = issue_oidc4vci_credential(
            State(state.clone()),
            headers.clone(),
            Json(Oidc4VciCredentialRequest {
                format: "vc+sd-jwt".to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof {
                    proof_type: "jwt".to_string(),
                    jwt: invalid_nonce_proof,
                },
                proofs: None,
                credential_subject: None,
                deferred: None,
            }),
        )
        .await
        .expect_err("nonce mismatch should be rejected");
        match invalid_nonce_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("nonce"), "{message}");
            }
            _ => panic!("expected bad request for nonce mismatch"),
        }

        let invalid_nonce_endpoint_response = issue_oidc4vci_credential_endpoint(
            State(state.clone()),
            headers.clone(),
            Json(Oidc4VciCredentialRequest {
                format: "vc+sd-jwt".to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof {
                    proof_type: "jwt".to_string(),
                    jwt: sign_compact_jwt_with_did_key(
                        &did_signing_key,
                        &verification_method_id,
                        "openid4vci-proof+jwt",
                        json!({
                            "iss": did,
                            "sub": did,
                            "aud": state.issuer,
                            "nonce": "another-wrong-nonce",
                            "exp": (Utc::now() + Duration::seconds(120)).timestamp()
                        }),
                    ),
                },
                proofs: None,
                credential_subject: None,
                deferred: None,
            }),
        )
        .await;
        assert_eq!(
            invalid_nonce_endpoint_response.status(),
            StatusCode::BAD_REQUEST
        );
        let invalid_nonce_endpoint_body =
            to_bytes(invalid_nonce_endpoint_response.into_body(), usize::MAX)
                .await
                .expect("invalid nonce endpoint body");
        let invalid_nonce_endpoint_payload: serde_json::Value =
            serde_json::from_slice(invalid_nonce_endpoint_body.as_ref())
                .expect("invalid nonce endpoint payload");
        assert_eq!(
            invalid_nonce_endpoint_payload["error"],
            json!("invalid_proof")
        );

        let missing_grant_error = issue_oidc4vci_credential(
            State(state.clone()),
            HeaderMap::new(),
            Json(Oidc4VciCredentialRequest {
                format: "vc+sd-jwt".to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof {
                    proof_type: "jwt".to_string(),
                    jwt: "a.b.c".to_string(),
                },
                proofs: None,
                credential_subject: None,
                deferred: None,
            }),
        )
        .await
        .expect_err("missing bearer token should be rejected");
        match missing_grant_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("Authorization"), "{message}");
            }
            _ => panic!("expected bad request for missing bearer token"),
        }

        let missing_grant_endpoint_response = issue_oidc4vci_credential_endpoint(
            State(state.clone()),
            HeaderMap::new(),
            Json(Oidc4VciCredentialRequest {
                format: "vc+sd-jwt".to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof {
                    proof_type: "jwt".to_string(),
                    jwt: "a.b.c".to_string(),
                },
                proofs: None,
                credential_subject: None,
                deferred: None,
            }),
        )
        .await;
        assert_eq!(
            missing_grant_endpoint_response.status(),
            StatusCode::UNAUTHORIZED
        );
        let missing_grant_endpoint_body =
            to_bytes(missing_grant_endpoint_response.into_body(), usize::MAX)
                .await
                .expect("missing grant endpoint body");
        let missing_grant_endpoint_payload: serde_json::Value =
            serde_json::from_slice(missing_grant_endpoint_body.as_ref())
                .expect("missing grant endpoint payload");
        assert_eq!(
            missing_grant_endpoint_payload["error"],
            json!("invalid_token")
        );

        let unsupported_config_endpoint_response = issue_oidc4vci_credential_endpoint(
            State(state.clone()),
            headers,
            Json(Oidc4VciCredentialRequest {
                format: "vc+sd-jwt".to_string(),
                credential_configuration_id: Some("UnsupportedCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof {
                    proof_type: "jwt".to_string(),
                    jwt: "a.b.c".to_string(),
                },
                proofs: None,
                credential_subject: None,
                deferred: None,
            }),
        )
        .await;
        assert_eq!(
            unsupported_config_endpoint_response.status(),
            StatusCode::BAD_REQUEST
        );
        let unsupported_config_body =
            to_bytes(unsupported_config_endpoint_response.into_body(), usize::MAX)
                .await
                .expect("unsupported credential endpoint body");
        let unsupported_config_payload: serde_json::Value =
            serde_json::from_slice(unsupported_config_body.as_ref())
                .expect("unsupported credential endpoint payload");
        assert_eq!(
            unsupported_config_payload["error"],
            json!("unsupported_credential_type")
        );

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn oidc4vci_credential_issue_supports_multi_proof_for_single_request_item() {
        let did = "did:dtg:dev:issuer-flow-multi-proof";
        let verification_method_id = format!("{did}#key-1");
        let did_signing_key = SigningKey::from_bytes(&[87u8; 32]);
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            multibase::encode(
                multibase::Base::Base58Btc,
                did_signing_key.verifying_key().to_bytes(),
            ),
            resolver_metadata(1, 225, false),
        ))
        .await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );

        let _offer = create_oidc4vci_credential_offer(
            State(state.clone()),
            Json(Oidc4VciCreateCredentialOfferRequest {
                credential_configuration_id: "IdentityCredential".to_string(),
                credential_subject_did: did.to_string(),
                pre_authorized_code: Some("pre-auth-multi-proof".to_string()),
                issuer_state: Some("issuer-state-multi-proof".to_string()),
                tx_code: None,
                expires_in_seconds: Some(120),
            }),
        )
        .await
        .expect("offer should be created");
        let token = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: PRE_AUTHORIZED_CODE_GRANT_TYPE.to_string(),
                code: None,
                pre_authorized_code: Some("pre-auth-multi-proof".to_string()),
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: None,
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect("pre-authorized token should be issued");
        let c_nonce = token.c_nonce.expect("token should include c_nonce");
        let proof_1 = sign_compact_jwt_with_did_key(
            &did_signing_key,
            &verification_method_id,
            "openid4vci-proof+jwt",
            json!({
                "iss": did,
                "sub": did,
                "aud": state.issuer,
                "nonce": c_nonce,
                "exp": (Utc::now() + Duration::seconds(120)).timestamp()
            }),
        );
        let proof_2 = sign_compact_jwt_with_did_key(
            &did_signing_key,
            &verification_method_id,
            "openid4vci-proof+jwt",
            json!({
                "iss": did,
                "sub": did,
                "aud": state.issuer,
                "nonce": c_nonce,
                "exp": (Utc::now() + Duration::seconds(120)).timestamp()
            }),
        );

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", token.access_token))
                .expect("authorization header"),
        );
        let issued = issue_oidc4vci_credential(
            State(state),
            headers,
            Json(Oidc4VciCredentialRequest {
                format: "dc+sd-jwt".to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof::default(),
                proofs: Some(did_api_types::Oidc4VciCredentialProofSet {
                    jwt: vec![proof_1, proof_2],
                }),
                credential_subject: Some(json!({ "id": did })),
                deferred: Some(false),
            }),
        )
        .await
        .expect("multi-proof request should succeed")
        .0;

        assert_eq!(issued.format, "dc+sd-jwt");
        assert!(issued.credential.is_none());
        let credentials = issued
            .credentials
            .expect("final response should include credentials[]");
        assert_eq!(credentials.len(), 2);
        for credential in credentials {
            let (_, claims, _, _) = decode_jwt(&credential.credential);
            assert_eq!(claims["vct"], json!("IdentityCredential"));
            assert_eq!(claims["cnf"]["kid"], json!(verification_method_id));
        }

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn oidc4vci_credential_issue_supports_deferred_batch_in_strict_mode_and_rejects_replay() {
        let did = "did:dtg:dev:issuer-flow-deferred-batch";
        let verification_method_id = format!("{did}#key-1");
        let did_signing_key = SigningKey::from_bytes(&[88u8; 32]);
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            multibase::encode(
                multibase::Base::Base58Btc,
                did_signing_key.verifying_key().to_bytes(),
            ),
            resolver_metadata(1, 226, false),
        ))
        .await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );

        let _offer = create_oidc4vci_credential_offer(
            State(state.clone()),
            Json(Oidc4VciCreateCredentialOfferRequest {
                credential_configuration_id: "IdentityCredential".to_string(),
                credential_subject_did: did.to_string(),
                pre_authorized_code: Some("pre-auth-deferred-batch".to_string()),
                issuer_state: Some("issuer-state-deferred-batch".to_string()),
                tx_code: None,
                expires_in_seconds: Some(120),
            }),
        )
        .await
        .expect("offer should be created");
        let token = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: PRE_AUTHORIZED_CODE_GRANT_TYPE.to_string(),
                code: None,
                pre_authorized_code: Some("pre-auth-deferred-batch".to_string()),
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: None,
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect("pre-authorized token should be issued");
        let c_nonce = token.c_nonce.clone().expect("token should include c_nonce");
        let proof_1 = sign_compact_jwt_with_did_key(
            &did_signing_key,
            &verification_method_id,
            "openid4vci-proof+jwt",
            json!({
                "iss": did,
                "sub": did,
                "aud": state.issuer,
                "nonce": c_nonce,
                "exp": (Utc::now() + Duration::seconds(120)).timestamp()
            }),
        );
        let proof_2 = sign_compact_jwt_with_did_key(
            &did_signing_key,
            &verification_method_id,
            "openid4vci-proof+jwt",
            json!({
                "iss": did,
                "sub": did,
                "aud": state.issuer,
                "nonce": c_nonce,
                "exp": (Utc::now() + Duration::seconds(120)).timestamp()
            }),
        );

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", token.access_token))
                .expect("authorization header"),
        );
        let deferred_response = issue_oidc4vci_credential_endpoint(
            State(state.clone()),
            headers,
            Json(Oidc4VciCredentialRequest {
                format: "dc+sd-jwt".to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: Some(vec![
                    "IdentityCredential:alice:1".to_string(),
                    "IdentityCredential:alice:2".to_string(),
                ]),
                proof: did_api_types::Oidc4VciCredentialProof::default(),
                proofs: Some(did_api_types::Oidc4VciCredentialProofSet {
                    jwt: vec![proof_1, proof_2],
                }),
                credential_subject: Some(json!({
                    "id": did,
                    "givenName": "Alice"
                })),
                deferred: Some(true),
            }),
        )
        .await;
        assert_eq!(deferred_response.status(), StatusCode::ACCEPTED);
        let deferred_bytes = to_bytes(deferred_response.into_body(), usize::MAX)
            .await
            .expect("deferred response bytes");
        let deferred: Oidc4VciCredentialResponse =
            serde_json::from_slice(deferred_bytes.as_ref()).expect("deferred response body");

        assert!(deferred.deferred);
        let transaction_id = deferred
            .transaction_id
            .expect("deferred response should include transaction_id");
        assert!(
            deferred.acceptance_token.is_none(),
            "strict mode must not issue acceptance_token"
        );

        let mut strict_access_headers = HeaderMap::new();
        strict_access_headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", token.access_token))
                .expect("strict access-token authorization header"),
        );

        let get_disabled_error = issue_oidc4vci_deferred_credential_get(
            State(state.clone()),
            strict_access_headers.clone(),
            Query(Oidc4VciDeferredCredentialQuery {
                transaction_id: Some(transaction_id.clone()),
            }),
        )
        .await
        .expect_err("strict mode must reject GET deferred completion");
        match get_disabled_error {
            ApiError::BadRequest(message) => {
                assert!(message.contains("strict mode"), "{message}");
            }
            _ => panic!("expected bad request for strict-mode GET deferred completion"),
        }

        let mismatch_error = issue_oidc4vci_deferred_credential_post(
            State(state.clone()),
            strict_access_headers.clone(),
            Query(Oidc4VciDeferredCredentialQuery {
                transaction_id: None,
            }),
            Some(Json(Oidc4VciDeferredCredentialRequest {
                transaction_id: "wrong-transaction-id".to_string(),
            })),
        )
        .await
        .expect_err("mismatched transaction id should be rejected");
        match mismatch_error {
            ApiError::BadRequest(message) => {
                assert!(
                    message.contains("transaction_id") || message.contains("not found"),
                    "{message}"
                );
            }
            _ => panic!("expected bad request for deferred transaction mismatch"),
        }

        let completed = issue_oidc4vci_deferred_credential_post(
            State(state.clone()),
            strict_access_headers.clone(),
            Query(Oidc4VciDeferredCredentialQuery {
                transaction_id: None,
            }),
            Some(Json(Oidc4VciDeferredCredentialRequest {
                transaction_id: transaction_id.clone(),
            })),
        )
        .await
        .expect("deferred issuance should complete")
        .0;
        assert!(!completed.deferred);
        let credentials = completed
            .credentials
            .expect("completed deferred response should include credentials[]");
        assert_eq!(credentials.len(), 2);
        for credential in credentials {
            let (_, claims, _, _) = decode_jwt(&credential.credential);
            assert_eq!(claims["vct"], json!("IdentityCredential"));
            assert_eq!(claims["credential_subject"]["givenName"], json!("Alice"));
        }

        let replay_error = issue_oidc4vci_deferred_credential_post(
            State(state),
            strict_access_headers,
            Query(Oidc4VciDeferredCredentialQuery {
                transaction_id: None,
            }),
            Some(Json(Oidc4VciDeferredCredentialRequest { transaction_id })),
        )
        .await
        .expect_err("replay of deferred transaction must be rejected");
        match replay_error {
            ApiError::BadRequest(message) | ApiError::Conflict(message) => {
                assert!(
                    message.contains("consumed") || message.contains("not found"),
                    "{message}"
                );
            }
            _ => panic!("expected deterministic rejection for deferred replay"),
        }

        resolver_handle.abort();
    }

    #[tokio::test]
    async fn oidc4vci_deferred_credential_legacy_compat_mode_accepts_acceptance_token_transport() {
        let did = "did:dtg:dev:issuer-flow-deferred-legacy-compat";
        let verification_method_id = format!("{did}#key-1");
        let did_signing_key = SigningKey::from_bytes(&[90u8; 32]);
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            multibase::encode(
                multibase::Base::Base58Btc,
                did_signing_key.verifying_key().to_bytes(),
            ),
            resolver_metadata(1, 228, false),
        ))
        .await;
        let mut state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        state.oidc4vci_deferred_legacy_compat = true;
        let metadata = oidc4vci_configuration(State(state.clone())).await.0;
        assert_eq!(
            metadata["deferred_credential_profile"],
            json!("legacy_compat")
        );
        assert_eq!(
            metadata["deferred_credential_http_methods_supported"],
            json!(["GET", "POST"])
        );
        assert_eq!(metadata["deferred_legacy_compat"], json!(true));

        let _offer = create_oidc4vci_credential_offer(
            State(state.clone()),
            Json(Oidc4VciCreateCredentialOfferRequest {
                credential_configuration_id: "IdentityCredential".to_string(),
                credential_subject_did: did.to_string(),
                pre_authorized_code: Some("pre-auth-deferred-legacy".to_string()),
                issuer_state: Some("issuer-state-deferred-legacy".to_string()),
                tx_code: None,
                expires_in_seconds: Some(120),
            }),
        )
        .await
        .expect("offer should be created");
        let token = token_exchange(
            state.clone(),
            TokenRequest {
                grant_type: PRE_AUTHORIZED_CODE_GRANT_TYPE.to_string(),
                code: None,
                pre_authorized_code: Some("pre-auth-deferred-legacy".to_string()),
                tx_code: None,
                client_id: "wallet-ui".to_string(),
                client_secret: None,
                redirect_uri: None,
                code_verifier: None,
                c_nonce: None,
            },
        )
        .await
        .expect("pre-authorized token should be issued");
        let c_nonce = token.c_nonce.clone().expect("token should include c_nonce");
        let proof = sign_compact_jwt_with_did_key(
            &did_signing_key,
            &verification_method_id,
            "openid4vci-proof+jwt",
            json!({
                "iss": did,
                "sub": did,
                "aud": state.issuer,
                "nonce": c_nonce,
                "exp": (Utc::now() + Duration::seconds(120)).timestamp()
            }),
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", token.access_token))
                .expect("authorization header"),
        );
        let deferred_response = issue_oidc4vci_credential_endpoint(
            State(state.clone()),
            headers,
            Json(Oidc4VciCredentialRequest {
                format: "dc+sd-jwt".to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: None,
                proof: did_api_types::Oidc4VciCredentialProof::default(),
                proofs: Some(did_api_types::Oidc4VciCredentialProofSet { jwt: vec![proof] }),
                credential_subject: Some(json!({ "id": did })),
                deferred: Some(true),
            }),
        )
        .await;
        assert_eq!(deferred_response.status(), StatusCode::OK);
        let deferred_bytes = to_bytes(deferred_response.into_body(), usize::MAX)
            .await
            .expect("legacy-compat deferred response bytes");
        let deferred: Oidc4VciCredentialResponse =
            serde_json::from_slice(deferred_bytes.as_ref()).expect("legacy-compat deferred body");
        let transaction_id = deferred
            .transaction_id
            .expect("legacy-compat deferred response should include transaction_id");
        let acceptance_token = deferred
            .acceptance_token
            .expect("legacy-compat deferred response should include acceptance_token");

        let mut acceptance_headers = HeaderMap::new();
        acceptance_headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {acceptance_token}"))
                .expect("acceptance-token authorization header"),
        );
        let completed = issue_oidc4vci_deferred_credential_get(
            State(state),
            acceptance_headers,
            Query(Oidc4VciDeferredCredentialQuery {
                transaction_id: Some(transaction_id),
            }),
        )
        .await
        .expect("legacy-compat deferred completion should succeed")
        .0;
        assert!(!completed.deferred);
        assert!(
            completed
                .credentials
                .as_ref()
                .is_some_and(|credentials| !credentials.is_empty())
        );

        resolver_handle.abort();
    }

    #[test]
    fn signing_key_rotation_window_switches_active_signing_key() {
        let now = Utc::now();
        let mut primary = test_signing_key("kid-primary", [71u8; 32]);
        primary.order = 0;
        primary.signing_window = SigningWindow {
            active_from: None,
            active_until: Some(now + Duration::minutes(30)),
        };

        let mut next = test_signing_key("kid-next", [72u8; 32]);
        next.order = 1;
        next.signing_window = SigningWindow {
            active_from: Some(now + Duration::minutes(10)),
            active_until: None,
        };

        let state = AppState::with_token_signing(
            "http://127.0.0.1:1".to_string(),
            "https://issuer.wallet.example".to_string(),
            vec![primary, next],
            AppRuntimeConfig {
                access_token_ttl_seconds: 900,
                id_token_ttl_seconds: 300,
                challenge_ttl_seconds: 300,
                auth_code_ttl_seconds: 120,
                oidc4vp_request_object_ttl_seconds: DEFAULT_OIDC4VP_REQUEST_OBJECT_TTL_SECONDS,
                oidc4vp_legacy_redirect_uri_compat: true,
                oidc4vp_legacy_transport_json_compat: true,
                oidc4vp_rp_session_ttl_seconds: DEFAULT_OIDC4VP_RP_SESSION_TTL_SECONDS,
                oidc4vp_rp_refresh_ttl_seconds: DEFAULT_OIDC4VP_RP_REFRESH_TTL_SECONDS,
                oidc4vci_offer_ttl_seconds: DEFAULT_OIDC4VCI_OFFER_TTL_SECONDS,
                oidc4vci_c_nonce_ttl_seconds: DEFAULT_OIDC4VCI_C_NONCE_TTL_SECONDS,
                oidc4vci_legacy_contract_compat: true,
                oidc4vci_deferred_legacy_compat: false,
                oidc4vci_pre_authorized_anonymous_access_supported: true,
                rate_limit_window_seconds: 60,
                rate_limit_max_requests: 120,
                auth_state_cleanup_interval_seconds: DEFAULT_AUTH_STATE_CLEANUP_INTERVAL_SECONDS,
            },
        );

        let active_now = state
            .active_signing_key_at(now)
            .expect("active key should be available");
        assert_eq!(active_now.kid, "kid-primary");

        let active_after_cutover = state
            .active_signing_key_at(now + Duration::minutes(15))
            .expect("next key should be active after cutover");
        assert_eq!(active_after_cutover.kid, "kid-next");
    }

    #[tokio::test]
    async fn interoperability_openidconnect_rp_can_exchange_and_verify_id_token() {
        let did = "did:dtg:dev:interop";
        let verification_method_id = format!("{did}#key-1");
        let did_signing_key = SigningKey::from_bytes(&[74u8; 32]);
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            multibase::encode(
                multibase::Base::Base58Btc,
                did_signing_key.verifying_key().to_bytes(),
            ),
            resolver_metadata(1, 211, false),
        ))
        .await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind interop test server");
        let addr = listener.local_addr().expect("interop server local addr");
        let issuer = format!("http://{addr}");

        let state = AppState::with_token_signing(
            resolver_base_url,
            issuer.clone(),
            vec![test_signing_key("kid-primary", [73u8; 32])],
            AppRuntimeConfig {
                access_token_ttl_seconds: 900,
                id_token_ttl_seconds: 300,
                challenge_ttl_seconds: 300,
                auth_code_ttl_seconds: 120,
                oidc4vp_request_object_ttl_seconds: DEFAULT_OIDC4VP_REQUEST_OBJECT_TTL_SECONDS,
                oidc4vp_legacy_redirect_uri_compat: true,
                oidc4vp_legacy_transport_json_compat: true,
                oidc4vp_rp_session_ttl_seconds: DEFAULT_OIDC4VP_RP_SESSION_TTL_SECONDS,
                oidc4vp_rp_refresh_ttl_seconds: DEFAULT_OIDC4VP_RP_REFRESH_TTL_SECONDS,
                oidc4vci_offer_ttl_seconds: DEFAULT_OIDC4VCI_OFFER_TTL_SECONDS,
                oidc4vci_c_nonce_ttl_seconds: DEFAULT_OIDC4VCI_C_NONCE_TTL_SECONDS,
                oidc4vci_legacy_contract_compat: true,
                oidc4vci_deferred_legacy_compat: false,
                oidc4vci_pre_authorized_anonymous_access_supported: true,
                rate_limit_window_seconds: 60,
                rate_limit_max_requests: 120,
                auth_state_cleanup_interval_seconds: DEFAULT_AUTH_STATE_CLEANUP_INTERVAL_SECONDS,
            },
        );
        let app = build_app(state.clone());
        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("interop test server should run");
        });
        let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
        let nonce = Nonce::new("interop-nonce".to_string());
        let auth_code = "interop-code".to_string();
        let redirect_uri = "http://localhost:3000/callback".to_string();

        state
            .insert_auth_code_for_test(
                auth_code.clone(),
                AuthCodeRecord {
                    did: did.to_string(),
                    client_id: "wallet-ui".to_string(),
                    redirect_uri: Some(redirect_uri.clone()),
                    state: Some("state-1".to_string()),
                    scope: Some("openid did_auth".to_string()),
                    nonce: Some(nonce.secret().to_string()),
                    code_challenge: Some(pkce_challenge.as_str().to_string()),
                    code_challenge_method: Some(PKCE_CODE_CHALLENGE_METHOD_S256.to_string()),
                    authorization_details: None,
                    expires_at: Utc::now() + Duration::seconds(120),
                    verification_method_id: Some(verification_method_id),
                    did_snapshot: Some(DidStateSnapshot {
                        did: did.to_string(),
                        version: 1,
                        controller: Some(did.to_string()),
                        controllers: vec![did.to_string()],
                        deactivated: false,
                        resolved_block: 211,
                        finalized_block: 211,
                    }),
                },
            )
            .await
            .expect("interop auth code should insert for test");

        let http_client = reqwest::ClientBuilder::new()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("http client should build");

        let provider_metadata = CoreProviderMetadata::discover_async(
            IssuerUrl::new(issuer.clone()).expect("issuer url"),
            &http_client,
        )
        .await
        .expect("provider metadata should resolve");

        let client = CoreClient::from_provider_metadata(
            provider_metadata,
            ClientId::new("wallet-ui".to_string()),
            None,
        )
        .set_redirect_uri(RedirectUrl::new(redirect_uri).expect("redirect uri"));

        let token_response = client
            .exchange_code(AuthorizationCode::new(auth_code))
            .expect("token exchange request should build")
            .set_pkce_verifier(pkce_verifier)
            .request_async(&http_client)
            .await
            .expect("token exchange should succeed");

        let id_token = token_response
            .id_token()
            .expect("id token should be returned");
        let claims = id_token
            .claims(&client.id_token_verifier(), &nonce)
            .expect("id token should verify via RP library");

        assert_eq!(claims.subject().as_str(), "did:dtg:dev:interop");
        assert!(token_response.access_token().secret().len() > 20);

        handle.abort();
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn sqlite_auth_state_enforces_one_time_use_across_replicas() {
        let db_path = unique_sqlite_test_path("auth-state-one-time");
        let backend_a = AuthStateBackend::sqlite(db_path.clone()).expect("sqlite backend a");
        let backend_b = AuthStateBackend::sqlite(db_path.clone()).expect("sqlite backend b");

        let challenge_id = Uuid::new_v4();
        backend_a
            .challenge_insert(
                challenge_id,
                ChallengeRecord {
                    did: "did:dtg:dev:shared".to_string(),
                    client_id: "wallet-ui".to_string(),
                    domain: "wallet.local".to_string(),
                    audience: "wallet-ui".to_string(),
                    redirect_uri: Some("http://localhost:3000/callback".to_string()),
                    state: Some("state-1".to_string()),
                    scope: Some("openid did_auth".to_string()),
                    nonce: Some("nonce-1".to_string()),
                    code_challenge: None,
                    code_challenge_method: None,
                    authorization_details: None,
                    message: "did-auth\nnonce=nonce-1".to_string(),
                    expires_at: Utc::now() + Duration::seconds(120),
                    used: false,
                    did_snapshot: Some(test_did_snapshot("did:dtg:dev:shared")),
                },
            )
            .await
            .expect("challenge insert");

        let (left, right) = tokio::join!(
            backend_a.challenge_mark_used(challenge_id),
            backend_b.challenge_mark_used(challenge_id)
        );
        let mut outcomes = vec![
            left.expect("left challenge_mark_used"),
            right.expect("right challenge_mark_used"),
        ];
        outcomes.sort();
        assert_eq!(outcomes, vec![false, true]);

        let code = "shared-auth-code".to_string();
        backend_a
            .auth_code_insert(
                code.clone(),
                AuthCodeRecord {
                    did: "did:dtg:dev:shared".to_string(),
                    client_id: "wallet-ui".to_string(),
                    redirect_uri: Some("http://localhost:3000/callback".to_string()),
                    state: Some("state-1".to_string()),
                    scope: Some("openid did_auth".to_string()),
                    nonce: Some("nonce-1".to_string()),
                    code_challenge: None,
                    code_challenge_method: None,
                    authorization_details: None,
                    expires_at: Utc::now() + Duration::seconds(120),
                    verification_method_id: Some("did:dtg:dev:shared#key-1".to_string()),
                    did_snapshot: Some(test_did_snapshot("did:dtg:dev:shared")),
                },
            )
            .await
            .expect("auth code insert");

        let (take_left, take_right) = tokio::join!(
            backend_a.auth_code_take(&code),
            backend_b.auth_code_take(&code)
        );
        let successful_takes = [
            take_left.expect("left auth_code_take"),
            take_right.expect("right auth_code_take"),
        ]
        .into_iter()
        .filter(|entry| entry.is_some())
        .count();
        assert_eq!(successful_takes, 1);

        let _ = fs::remove_file(db_path);
    }

    #[tokio::test]
    async fn sqlite_auth_state_store_outage_fails_closed() {
        let db_path = unique_sqlite_test_path("auth-state-outage");
        let backend = AuthStateBackend::sqlite(db_path.clone()).expect("sqlite backend");

        let connection = Connection::open(&db_path).expect("open sqlite for schema tamper");
        connection
            .execute_batch("DROP TABLE oidc_auth_codes;")
            .expect("drop table");

        let error = backend
            .auth_code_get("any")
            .await
            .expect_err("store outage should fail closed");
        assert!(matches!(error, ApiError::ServiceUnavailable(_)));

        let _ = fs::remove_file(db_path);
    }

    #[tokio::test]
    async fn redis_auth_state_enforces_one_time_use_across_replicas() {
        let Some(redis_url) = test_redis_url() else {
            eprintln!("skipping redis auth-state replica test; TEST_REDIS_URL is not set");
            return;
        };

        let prefix = unique_redis_test_prefix("oidc-auth-state");
        purge_redis_prefix(&redis_url, &prefix).await;

        let backend_a = AuthStateBackend::Redis(
            RedisAuthStateStore::new(&redis_url, prefix.clone(), 1_000, 1, 300)
                .expect("redis backend a"),
        );
        let backend_b = AuthStateBackend::Redis(
            RedisAuthStateStore::new(&redis_url, prefix.clone(), 1_000, 1, 300)
                .expect("redis backend b"),
        );

        let challenge_id = Uuid::new_v4();
        backend_a
            .challenge_insert(
                challenge_id,
                ChallengeRecord {
                    did: "did:dtg:dev:shared-redis".to_string(),
                    client_id: "wallet-ui".to_string(),
                    domain: "wallet.local".to_string(),
                    audience: "wallet-ui".to_string(),
                    redirect_uri: Some("http://localhost:3000/callback".to_string()),
                    state: Some("state-1".to_string()),
                    scope: Some("openid did_auth".to_string()),
                    nonce: Some("nonce-1".to_string()),
                    code_challenge: None,
                    code_challenge_method: None,
                    authorization_details: None,
                    message: "did-auth\nnonce=nonce-1".to_string(),
                    expires_at: Utc::now() + Duration::seconds(120),
                    used: false,
                    did_snapshot: Some(test_did_snapshot("did:dtg:dev:shared-redis")),
                },
            )
            .await
            .expect("redis challenge insert");

        let (left, right) = tokio::join!(
            backend_a.challenge_mark_used(challenge_id),
            backend_b.challenge_mark_used(challenge_id)
        );
        let mut outcomes = vec![
            left.expect("left challenge_mark_used"),
            right.expect("right challenge_mark_used"),
        ];
        outcomes.sort();
        assert_eq!(outcomes, vec![false, true]);

        let code = "shared-auth-code-redis".to_string();
        backend_a
            .auth_code_insert(
                code.clone(),
                AuthCodeRecord {
                    did: "did:dtg:dev:shared-redis".to_string(),
                    client_id: "wallet-ui".to_string(),
                    redirect_uri: Some("http://localhost:3000/callback".to_string()),
                    state: Some("state-1".to_string()),
                    scope: Some("openid did_auth".to_string()),
                    nonce: Some("nonce-1".to_string()),
                    code_challenge: None,
                    code_challenge_method: None,
                    authorization_details: None,
                    expires_at: Utc::now() + Duration::seconds(120),
                    verification_method_id: Some("did:dtg:dev:shared-redis#key-1".to_string()),
                    did_snapshot: Some(test_did_snapshot("did:dtg:dev:shared-redis")),
                },
            )
            .await
            .expect("redis auth code insert");

        let (take_left, take_right) = tokio::join!(
            backend_a.auth_code_take(&code),
            backend_b.auth_code_take(&code)
        );
        let successful_takes = [
            take_left.expect("left auth_code_take"),
            take_right.expect("right auth_code_take"),
        ]
        .into_iter()
        .filter(|entry| entry.is_some())
        .count();
        assert_eq!(successful_takes, 1);

        purge_redis_prefix(&redis_url, &prefix).await;
    }

    #[tokio::test]
    async fn redis_auth_state_store_outage_fails_closed() {
        let prefix = unique_redis_test_prefix("oidc-auth-outage");
        let backend = AuthStateBackend::Redis(
            RedisAuthStateStore::new("redis://127.0.0.1:1/", prefix, 100, 0, 30)
                .expect("redis backend"),
        );

        let error = backend
            .auth_code_get("any")
            .await
            .expect_err("redis outage should fail closed");
        assert!(matches!(error, ApiError::ServiceUnavailable(_)));
    }

    fn test_did_snapshot(did: &str) -> DidStateSnapshot {
        DidStateSnapshot {
            did: did.to_string(),
            version: 1,
            controller: Some(did.to_string()),
            controllers: vec![did.to_string()],
            deactivated: false,
            resolved_block: 10,
            finalized_block: 10,
        }
    }

    fn test_signing_key(kid: &str, seed: [u8; 32]) -> TokenSigningKey {
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        TokenSigningKey {
            kid: kid.to_string(),
            signing_key,
            jwk: JwkPublicKey {
                kty: "OKP".to_string(),
                crv: "Ed25519".to_string(),
                x: base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(verifying_key.to_bytes()),
                kid: kid.to_string(),
                alg: "EdDSA".to_string(),
                use_field: "sig".to_string(),
            },
            signing_window: SigningWindow::always_active(),
            order: 0,
        }
    }

    fn decode_jwt(token: &str) -> (serde_json::Value, serde_json::Value, String, Vec<u8>) {
        let segments: Vec<&str> = token.split('.').collect();
        assert_eq!(segments.len(), 3, "jwt must contain 3 segments");
        let header_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(segments[0])
            .expect("decode header segment");
        let claims_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(segments[1])
            .expect("decode claim segment");
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(segments[2])
            .expect("decode signature segment");
        let header: serde_json::Value =
            serde_json::from_slice(&header_bytes).expect("parse header json");
        let claims: serde_json::Value =
            serde_json::from_slice(&claims_bytes).expect("parse claims json");
        let signing_input = format!("{}.{}", segments[0], segments[1]);
        (header, claims, signing_input, signature)
    }

    fn sign_compact_jwt_with_did_key(
        signing_key: &SigningKey,
        kid: &str,
        typ: &str,
        claims: serde_json::Value,
    ) -> String {
        let header = json!({
            "alg": "EdDSA",
            "kid": kid,
            "typ": typ
        });
        let header_segment = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&header).expect("serialize proof header"));
        let payload_segment = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&claims).expect("serialize proof claims"));
        let signing_input = format!("{header_segment}.{payload_segment}");
        let signature = signing_key.sign(signing_input.as_bytes());
        let signature_segment =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes());
        format!("{signing_input}.{signature_segment}")
    }

    fn sign_test_vp_token(
        signing_key: &SigningKey,
        verification_method_id: &str,
        holder_did: &str,
        audience: &str,
        nonce: &str,
        exp: i64,
    ) -> String {
        let now = Utc::now().timestamp();
        sign_compact_jwt_with_did_key(
            signing_key,
            verification_method_id,
            "vp+jwt",
            json!({
                "iss": holder_did,
                "sub": holder_did,
                "aud": audience,
                "nonce": nonce,
                "iat": now,
                "exp": exp,
                "vp": {
                    "@context": ["https://www.w3.org/2018/credentials/v1"],
                    "type": ["VerifiablePresentation"],
                    "holder": holder_did,
                    "verifiableCredential": []
                }
            }),
        )
    }

    async fn setup_oidc4vp_direct_post_fixture(
        did: &str,
        resolver_signing_seed: [u8; 32],
        nonce: &str,
        state_value: &str,
        session_id: &str,
    ) -> (
        AppState,
        Oidc4VpRequestObjectRequest,
        Oidc4VpRequestObjectResponse,
        String,
        SigningKey,
        tokio::task::JoinHandle<()>,
    ) {
        let verification_method_id = format!("{did}#key-1");
        let resolver_signing_key = SigningKey::from_bytes(&resolver_signing_seed);
        let resolver_public_key = multibase::encode(
            multibase::Base::Base58Btc,
            resolver_signing_key.verifying_key().to_bytes(),
        );
        let (resolver_base_url, resolver_handle) = spawn_resolver_stub(resolver_payload(
            did,
            &verification_method_id,
            resolver_public_key,
            resolver_metadata(1, 10, false),
        ))
        .await;
        let state = AppState::new(
            resolver_base_url,
            DEFAULT_CHALLENGE_TTL_SECONDS,
            DEFAULT_AUTH_CODE_TTL_SECONDS,
            60,
            120,
        );
        let create_request = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: None,
            response_mode: "direct_post".to_string(),
            nonce: nonce.to_string(),
            state: state_value.to_string(),
            session_id: session_id.to_string(),
            scope: Some("openid".to_string()),
            audience: Some("wallet-ui".to_string()),
            presentation_definition: Some(json!({
                "id": "pd-direct-post-fixture",
                "input_descriptors": []
            })),
            dcql: None,
            expires_in_seconds: Some(120),
        };
        let created =
            create_oidc4vp_request_object(State(state.clone()), Json(create_request.clone()))
                .await
                .expect("create request-object fixture")
                .0;
        (
            state,
            create_request,
            created,
            verification_method_id,
            resolver_signing_key,
            resolver_handle,
        )
    }

    async fn spawn_resolver_stub(
        response_payload: serde_json::Value,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let payload = Arc::new(response_payload);
        let anchors = Arc::new(RwLock::new(HashMap::<String, serde_json::Value>::new()));
        let app = Router::new()
            .route(
                "/v1/dids/{did}",
                get({
                    let payload = Arc::clone(&payload);
                    move |Path(_did): Path<String>| {
                        let payload = Arc::clone(&payload);
                        async move { (StatusCode::OK, Json((*payload).clone())) }
                    }
                }),
            )
            .route(
                "/v1/anchors",
                post({
                    let anchors = Arc::clone(&anchors);
                    move |Json(request): Json<serde_json::Value>| {
                        let anchors = Arc::clone(&anchors);
                        async move {
                            let Some(anchor_id) = request.get("anchorId").and_then(serde_json::Value::as_str) else {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({"code": "400", "message": "anchorId is required"})),
                                );
                            };
                            let Some(owner) = request.get("owner").and_then(serde_json::Value::as_str) else {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({"code": "400", "message": "owner is required"})),
                                );
                            };
                            let Some(artifact_type) = request.get("artifactType").and_then(serde_json::Value::as_u64) else {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({"code": "400", "message": "artifactType is required"})),
                                );
                            };
                            let Some(encrypted_reference) = request.get("encryptedReference").and_then(serde_json::Value::as_str) else {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({"code": "400", "message": "encryptedReference is required"})),
                                );
                            };
                            let Some(content_hash_hex) = request.get("contentHashHex").and_then(serde_json::Value::as_str) else {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({"code": "400", "message": "contentHashHex is required"})),
                                );
                            };
                            let Some(status) = request.get("status").and_then(serde_json::Value::as_u64) else {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({"code": "400", "message": "status is required"})),
                                );
                            };

                            let mut anchors = anchors.write().await;
                            let version = anchors
                                .get(anchor_id)
                                .and_then(|existing| existing.get("version"))
                                .and_then(serde_json::Value::as_u64)
                                .unwrap_or(0)
                                .saturating_add(1);
                            let anchor = json!({
                                "anchorId": anchor_id,
                                "owner": owner,
                                "artifactType": artifact_type,
                                "encryptedReference": encrypted_reference,
                                "contentHashHex": content_hash_hex,
                                "status": status,
                                "version": version,
                                "createdBlock": 1,
                                "updatedBlock": version
                            });
                            anchors.insert(anchor_id.to_string(), anchor.clone());
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "anchor": anchor,
                                    "tx": {
                                        "state": "simulated",
                                        "finalized": false
                                    }
                                })),
                            )
                        }
                    }
                }),
            )
            .route(
                "/v1/anchors/{anchorId}",
                get({
                    let anchors = Arc::clone(&anchors);
                    move |Path(anchor_id): Path<String>| {
                        let anchors = Arc::clone(&anchors);
                        async move {
                            let anchors = anchors.read().await;
                            if let Some(anchor) = anchors.get(anchor_id.as_str()) {
                                (StatusCode::OK, Json(json!({ "anchor": anchor })))
                            } else {
                                (
                                    StatusCode::NOT_FOUND,
                                    Json(json!({"code": "404", "message": "anchor not found"})),
                                )
                            }
                        }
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

    async fn spawn_stateful_resolver_stub(
        initial_payload: serde_json::Value,
    ) -> (
        String,
        Arc<RwLock<serde_json::Value>>,
        tokio::task::JoinHandle<()>,
    ) {
        let payload = Arc::new(RwLock::new(initial_payload));
        let anchors = Arc::new(RwLock::new(HashMap::<String, serde_json::Value>::new()));
        let app = Router::new()
            .route(
                "/v1/dids/{did}",
                get({
                    let payload = Arc::clone(&payload);
                    move |Path(_did): Path<String>| {
                        let payload = Arc::clone(&payload);
                        async move {
                            let current = payload.read().await.clone();
                            (StatusCode::OK, Json(current))
                        }
                    }
                }),
            )
            .route(
                "/v1/anchors",
                post({
                    let anchors = Arc::clone(&anchors);
                    move |Json(request): Json<serde_json::Value>| {
                        let anchors = Arc::clone(&anchors);
                        async move {
                            let Some(anchor_id) = request.get("anchorId").and_then(serde_json::Value::as_str) else {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({"code": "400", "message": "anchorId is required"})),
                                );
                            };
                            let Some(owner) = request.get("owner").and_then(serde_json::Value::as_str) else {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({"code": "400", "message": "owner is required"})),
                                );
                            };
                            let Some(artifact_type) = request.get("artifactType").and_then(serde_json::Value::as_u64) else {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({"code": "400", "message": "artifactType is required"})),
                                );
                            };
                            let Some(encrypted_reference) = request.get("encryptedReference").and_then(serde_json::Value::as_str) else {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({"code": "400", "message": "encryptedReference is required"})),
                                );
                            };
                            let Some(content_hash_hex) = request.get("contentHashHex").and_then(serde_json::Value::as_str) else {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({"code": "400", "message": "contentHashHex is required"})),
                                );
                            };
                            let Some(status) = request.get("status").and_then(serde_json::Value::as_u64) else {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({"code": "400", "message": "status is required"})),
                                );
                            };

                            let mut anchors = anchors.write().await;
                            let version = anchors
                                .get(anchor_id)
                                .and_then(|existing| existing.get("version"))
                                .and_then(serde_json::Value::as_u64)
                                .unwrap_or(0)
                                .saturating_add(1);
                            let anchor = json!({
                                "anchorId": anchor_id,
                                "owner": owner,
                                "artifactType": artifact_type,
                                "encryptedReference": encrypted_reference,
                                "contentHashHex": content_hash_hex,
                                "status": status,
                                "version": version,
                                "createdBlock": 1,
                                "updatedBlock": version
                            });
                            anchors.insert(anchor_id.to_string(), anchor.clone());
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "anchor": anchor,
                                    "tx": {
                                        "state": "simulated",
                                        "finalized": false
                                    }
                                })),
                            )
                        }
                    }
                }),
            )
            .route(
                "/v1/anchors/{anchorId}",
                get({
                    let anchors = Arc::clone(&anchors);
                    move |Path(anchor_id): Path<String>| {
                        let anchors = Arc::clone(&anchors);
                        async move {
                            let anchors = anchors.read().await;
                            if let Some(anchor) = anchors.get(anchor_id.as_str()) {
                                (StatusCode::OK, Json(json!({ "anchor": anchor })))
                            } else {
                                (
                                    StatusCode::NOT_FOUND,
                                    Json(json!({"code": "404", "message": "anchor not found"})),
                                )
                            }
                        }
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

        (format!("http://{}", addr), payload, handle)
    }

    #[derive(Clone, Copy)]
    struct ResolverPayloadMetadata {
        version: u64,
        finalized_block: u64,
        deactivated: bool,
    }

    fn resolver_metadata(
        version: u64,
        finalized_block: u64,
        deactivated: bool,
    ) -> ResolverPayloadMetadata {
        ResolverPayloadMetadata {
            version,
            finalized_block,
            deactivated,
        }
    }

    fn resolver_payload(
        did: &str,
        verification_method_id: &str,
        public_key_multibase: String,
        metadata: ResolverPayloadMetadata,
    ) -> serde_json::Value {
        resolver_payload_with_controller_set(
            did,
            verification_method_id,
            public_key_multibase,
            metadata,
            Some(did),
            &[did],
        )
    }

    fn resolver_payload_with_controller_set(
        did: &str,
        verification_method_id: &str,
        public_key_multibase: String,
        metadata: ResolverPayloadMetadata,
        controller: Option<&str>,
        controllers: &[&str],
    ) -> serde_json::Value {
        json!({
            "document": {
                "id": did,
                "controller": controller,
                "controllers": controllers,
                "verificationMethod": [{
                    "id": verification_method_id,
                    "keyType": "ed25519",
                    "publicKeyMultibase": public_key_multibase
                }]
            },
            "metadata": {
                "deactivated": metadata.deactivated,
                "version": metadata.version,
                "resolvedBlock": metadata.finalized_block,
                "finalizedBlock": metadata.finalized_block
            }
        })
    }

    async fn spawn_test_server(app: Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let addr = listener.local_addr().expect("test server local addr");
        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("test server should run");
        });

        (format!("http://{}", addr), handle)
    }

    fn unique_sqlite_test_path(prefix: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("{prefix}-{}.db", Uuid::new_v4()));
        path
    }

    fn test_redis_url() -> Option<String> {
        std::env::var("TEST_REDIS_URL").ok()
    }

    fn unique_redis_test_prefix(prefix: &str) -> String {
        format!("{prefix}:{}", Uuid::new_v4())
    }

    async fn purge_redis_prefix(redis_url: &str, key_prefix: &str) {
        let client = match redis::Client::open(redis_url) {
            Ok(client) => client,
            Err(_) => return,
        };
        let mut connection = match client.get_multiplexed_async_connection().await {
            Ok(connection) => connection,
            Err(_) => return,
        };
        let pattern = format!("{key_prefix}:*");
        let keys = redis::cmd("KEYS")
            .arg(&pattern)
            .query_async::<Vec<String>>(&mut connection)
            .await
            .unwrap_or_default();
        if keys.is_empty() {
            return;
        }
        let _ = redis::cmd("DEL")
            .arg(keys)
            .query_async::<usize>(&mut connection)
            .await;
    }
}
