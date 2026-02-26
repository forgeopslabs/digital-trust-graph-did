use std::{
    collections::HashMap,
    fmt, fs,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_graphql::{Context, EmptyMutation, EmptySubscription, Object, Schema, SimpleObject};
use async_graphql_axum::{GraphQLRequest, GraphQLResponse, GraphQLSubscription};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{Path, State},
    http::{
        HeaderMap, HeaderName, Request, StatusCode, Uri,
        header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, LOCATION},
    },
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use did_api_types::{
    ChallengeRequest, ErrorResponse, Oidc4VciCreateCredentialOfferRequest,
    Oidc4VciCredentialRequest, Oidc4VpRequestObjectRequest, Oidc4VpValidateRequestObjectRequest,
    TokenRequest, VcIssueRequest, VcRevokeRequest, VcVerifyRequest, VerifyRequest,
};
use reqwest::{Client, redirect::Policy};
use rusqlite::{Connection, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tower_http::{
    cors::CorsLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};
use tracing::{error, info, warn};

#[derive(Clone)]
struct AppState {
    http: Client,
    resolver_base_url: String,
    oidc_base_url: String,
    vc_base_url: String,
    upstream_timeout: Duration,
    upstream_retries: usize,
    abuse_limiter: AbuseLimiter,
}

const REQUEST_ID_HEADER: &str = "x-request-id";
const DEFAULT_ABUSE_BURST_WINDOW_SECONDS: i64 = 10;
const DEFAULT_ABUSE_BURST_MAX_REQUESTS: u32 = 30;
const DEFAULT_ABUSE_SUSTAINED_WINDOW_SECONDS: i64 = 60;
const DEFAULT_ABUSE_SUSTAINED_MAX_REQUESTS: u32 = 120;
const DEFAULT_ABUSE_CLEANUP_INTERVAL_SECONDS: i64 = 30;
const DEFAULT_ABUSE_REDIS_TIMEOUT_MS: u64 = 2_000;
const DEFAULT_ABUSE_REDIS_RETRIES: usize = 2;
const MAX_ABUSE_WINDOW_SECONDS: i64 = 3_600;
const MAX_ABUSE_MAX_REQUESTS: u32 = 100_000;
const MAX_ABUSE_CLEANUP_INTERVAL_SECONDS: i64 = 3_600;
const MAX_ABUSE_REDIS_TIMEOUT_MS: u64 = 60_000;
const MAX_ABUSE_REDIS_RETRIES: usize = 10;
const DEFAULT_MIGRATION_STAGE: &str = "full_cutover";
const GATEWAY_OIDC4VCI_DEFERRED_CREDENTIALS_ROUTE: &str = "/v1/auth/oidc4vci/deferred-credentials";

#[derive(Clone, Copy, Debug)]
enum AbuseProfile {
    Normal,
    Strict,
    Lockdown,
}

impl AbuseProfile {
    fn from_env() -> Self {
        match std::env::var("ABUSE_LOCKDOWN_PROFILE")
            .unwrap_or_else(|_| "normal".to_string())
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "normal" => Self::Normal,
            "strict" => Self::Strict,
            "lockdown" => Self::Lockdown,
            other => panic!(
                "ABUSE_LOCKDOWN_PROFILE must be one of normal|strict|lockdown (received {other})"
            ),
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Strict => "strict",
            Self::Lockdown => "lockdown",
        }
    }
}

#[derive(Clone, Debug)]
struct AbusePolicy {
    burst_window_seconds: i64,
    burst_max_requests: u32,
    sustained_window_seconds: i64,
    sustained_max_requests: u32,
}

impl AbusePolicy {
    fn from_env(profile: AbuseProfile) -> Self {
        let base = Self {
            burst_window_seconds: parse_env_i64_in_range(
                "ABUSE_BURST_WINDOW_SECONDS",
                DEFAULT_ABUSE_BURST_WINDOW_SECONDS,
                1,
                MAX_ABUSE_WINDOW_SECONDS,
            ),
            burst_max_requests: parse_env_u32_in_range(
                "ABUSE_BURST_MAX_REQUESTS",
                DEFAULT_ABUSE_BURST_MAX_REQUESTS,
                1,
                MAX_ABUSE_MAX_REQUESTS,
            ),
            sustained_window_seconds: parse_env_i64_in_range(
                "ABUSE_SUSTAINED_WINDOW_SECONDS",
                DEFAULT_ABUSE_SUSTAINED_WINDOW_SECONDS,
                1,
                MAX_ABUSE_WINDOW_SECONDS,
            ),
            sustained_max_requests: parse_env_u32_in_range(
                "ABUSE_SUSTAINED_MAX_REQUESTS",
                DEFAULT_ABUSE_SUSTAINED_MAX_REQUESTS,
                1,
                MAX_ABUSE_MAX_REQUESTS,
            ),
        };
        base.apply_profile(profile)
    }

    fn apply_profile(&self, profile: AbuseProfile) -> Self {
        match profile {
            AbuseProfile::Normal => self.clone(),
            AbuseProfile::Strict => Self {
                burst_window_seconds: self.burst_window_seconds,
                burst_max_requests: (self.burst_max_requests / 2).max(1),
                sustained_window_seconds: self.sustained_window_seconds,
                sustained_max_requests: (self.sustained_max_requests / 2).max(1),
            },
            AbuseProfile::Lockdown => Self {
                burst_window_seconds: self.burst_window_seconds.min(5),
                burst_max_requests: 1,
                sustained_window_seconds: self.sustained_window_seconds,
                sustained_max_requests: 5,
            },
        }
    }

    fn cleanup_retention_seconds(&self) -> i64 {
        self.sustained_window_seconds.max(self.burst_window_seconds) * 3
    }
}

type AbuseWindowKey = (String, i64, i64);
type AbuseCounterMap = HashMap<AbuseWindowKey, u32>;

#[derive(Clone, Debug)]
struct InMemoryAbuseStore {
    counters: Arc<RwLock<AbuseCounterMap>>,
}

impl Default for InMemoryAbuseStore {
    fn default() -> Self {
        Self {
            counters: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

#[derive(Clone, Debug)]
struct SqliteAbuseStore {
    db_path: Arc<PathBuf>,
}

impl SqliteAbuseStore {
    fn new(path: impl Into<PathBuf>) -> Result<Self, String> {
        let db_path = path.into();
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|error| {
                format!(
                    "create abuse-store sqlite parent directory {} failed: {error}",
                    parent.display()
                )
            })?;
        }

        let connection = Connection::open(&db_path).map_err(|error| {
            format!(
                "open abuse-store sqlite database {} failed: {error}",
                db_path.display()
            )
        })?;
        configure_sqlite_connection(&connection).map_err(|error| {
            format!(
                "configure abuse-store sqlite database {} failed: {error}",
                db_path.display()
            )
        })?;
        initialize_abuse_schema(&connection).map_err(|error| {
            format!(
                "initialize abuse-store sqlite schema {} failed: {error}",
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
                    "abuse store ({operation}) open failed: {error}"
                ))
            })?;
            configure_sqlite_connection(&connection).map_err(|error| {
                ApiError::ServiceUnavailable(format!(
                    "abuse store ({operation}) configure failed: {error}"
                ))
            })?;
            op(&mut connection)
        })
        .await
        .map_err(|error| {
            ApiError::ServiceUnavailable(format!("abuse store ({operation}) unavailable: {error}"))
        })?
    }
}

#[derive(Clone, Debug)]
struct RedisAbuseStore {
    client: redis::Client,
    key_prefix: Arc<String>,
    op_timeout: Duration,
    max_retries: usize,
}

impl RedisAbuseStore {
    fn new(
        redis_url: &str,
        key_prefix: String,
        timeout_ms: u64,
        max_retries: usize,
    ) -> Result<Self, String> {
        let client = redis::Client::open(redis_url)
            .map_err(|error| format!("invalid ABUSE_LIMIT_REDIS_URL {redis_url}: {error}"))?;
        Ok(Self {
            client,
            key_prefix: Arc::new(key_prefix),
            op_timeout: Duration::from_millis(timeout_ms),
            max_retries,
        })
    }

    fn from_env() -> Result<Self, String> {
        let redis_url = std::env::var("ABUSE_LIMIT_REDIS_URL")
            .unwrap_or_else(|_| "redis://127.0.0.1:6379/".to_string());
        let key_prefix = std::env::var("ABUSE_LIMIT_REDIS_KEY_PREFIX")
            .unwrap_or_else(|_| "gateway-abuse".to_string())
            .trim()
            .to_string();
        let timeout_ms = parse_env_u64_in_range(
            "ABUSE_LIMIT_REDIS_TIMEOUT_MS",
            DEFAULT_ABUSE_REDIS_TIMEOUT_MS,
            100,
            MAX_ABUSE_REDIS_TIMEOUT_MS,
        );
        let max_retries = parse_env_usize_in_range(
            "ABUSE_LIMIT_REDIS_RETRIES",
            DEFAULT_ABUSE_REDIS_RETRIES,
            0,
            MAX_ABUSE_REDIS_RETRIES,
        );

        Self::new(&redis_url, key_prefix, timeout_ms, max_retries)
    }

    fn counter_key(&self, key: &str, window_seconds: i64, bucket_start: i64) -> String {
        format!(
            "{}:counter:{}:{}:{}",
            self.key_prefix, key, window_seconds, bucket_start
        )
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
                            event = "abuse_store_retry",
                            backend = "redis",
                            operation,
                            attempt = attempt + 1,
                            error = %error,
                            "retrying redis abuse-store operation after connection error"
                        );
                        continue;
                    }
                    return Err(ApiError::ServiceUnavailable(format!(
                        "abuse store ({operation}) redis connection failed: {error}"
                    )));
                }
                Err(_) => {
                    if attempt < self.max_retries {
                        warn!(
                            event = "abuse_store_retry",
                            backend = "redis",
                            operation,
                            attempt = attempt + 1,
                            "retrying redis abuse-store operation after timeout"
                        );
                        continue;
                    }
                    return Err(ApiError::ServiceUnavailable(format!(
                        "abuse store ({operation}) redis connection timed out after {:?}",
                        self.op_timeout
                    )));
                }
            }
        }
        Err(ApiError::ServiceUnavailable(format!(
            "abuse store ({operation}) redis connection exhausted retries"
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
                    "abuse store ({operation}) redis operation timed out after {:?}",
                    self.op_timeout
                ))
            })?;
        result.map_err(|error| {
            ApiError::ServiceUnavailable(format!(
                "abuse store ({operation}) redis operation failed: {error}"
            ))
        })
    }
}

#[derive(Clone, Debug)]
enum AbuseStoreBackend {
    Memory(InMemoryAbuseStore),
    Sqlite(SqliteAbuseStore),
    Redis(RedisAbuseStore),
}

impl AbuseStoreBackend {
    fn from_env() -> Result<Self, String> {
        let backend = std::env::var("ABUSE_LIMIT_BACKEND")
            .unwrap_or_else(|_| "memory".to_string())
            .trim()
            .to_ascii_lowercase();

        match backend.as_str() {
            "memory" => Ok(Self::Memory(InMemoryAbuseStore::default())),
            "sqlite" => {
                let path = std::env::var("ABUSE_LIMIT_SQLITE_PATH")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("./data/gateway-abuse-limit.db"));
                Ok(Self::Sqlite(SqliteAbuseStore::new(path)?))
            }
            "redis" => Ok(Self::Redis(RedisAbuseStore::from_env()?)),
            unknown => Err(format!(
                "ABUSE_LIMIT_BACKEND must be one of memory|sqlite|redis (received {unknown})"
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

    async fn increment_and_get(
        &self,
        key: &str,
        window_seconds: i64,
        now_epoch_seconds: i64,
    ) -> Result<u32, ApiError> {
        let bucket_start = now_epoch_seconds - now_epoch_seconds.rem_euclid(window_seconds);
        match self {
            Self::Memory(store) => {
                let mut counters = store.counters.write().await;
                let counter = counters
                    .entry((key.to_string(), window_seconds, bucket_start))
                    .or_insert(0);
                *counter = counter.saturating_add(1);
                Ok(*counter)
            }
            Self::Sqlite(store) => {
                let key = key.to_string();
                store
                    .with_connection("increment_and_get", move |connection| {
                        let tx = connection
                            .transaction_with_behavior(TransactionBehavior::Immediate)
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "abuse store (increment_and_get) transaction start failed: {error}"
                                ))
                            })?;

                        tx.execute(
                            "INSERT INTO gateway_rate_limit_windows (counter_key, window_seconds, bucket_start, count, updated_at)
                             VALUES (?1, ?2, ?3, 1, ?4)
                             ON CONFLICT(counter_key, window_seconds, bucket_start)
                             DO UPDATE SET count = count + 1, updated_at = excluded.updated_at",
                            params![&key, window_seconds, bucket_start, now_epoch_seconds],
                        )
                        .map_err(|error| {
                            ApiError::ServiceUnavailable(format!(
                                "abuse store (increment_and_get) upsert failed: {error}"
                            ))
                        })?;

                        let count: i64 = tx
                            .query_row(
                                "SELECT count FROM gateway_rate_limit_windows
                                 WHERE counter_key = ?1 AND window_seconds = ?2 AND bucket_start = ?3",
                                params![&key, window_seconds, bucket_start],
                                |row| row.get(0),
                            )
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "abuse store (increment_and_get) read failed: {error}"
                                ))
                            })?;

                        tx.commit().map_err(|error| {
                            ApiError::ServiceUnavailable(format!(
                                "abuse store (increment_and_get) transaction commit failed: {error}"
                            ))
                        })?;
                        Ok(count as u32)
                    })
                    .await
            }
            Self::Redis(store) => {
                let counter_key = store.counter_key(key, window_seconds, bucket_start);
                let retention_seconds = window_seconds.saturating_mul(3).max(1);
                let count = store
                    .query("increment_and_get", {
                        let counter_key = counter_key.clone();
                        move |connection| {
                            Box::pin(async move {
                                redis::cmd("INCR")
                                    .arg(&counter_key)
                                    .query_async::<u32>(connection)
                                    .await
                            })
                        }
                    })
                    .await?;

                if count == 1 {
                    store
                        .query("increment_and_get_expire", move |connection| {
                            Box::pin(async move {
                                redis::cmd("EXPIRE")
                                    .arg(&counter_key)
                                    .arg(retention_seconds)
                                    .query_async::<bool>(connection)
                                    .await
                            })
                        })
                        .await?;
                }

                Ok(count)
            }
        }
    }

    async fn cleanup(
        &self,
        now_epoch_seconds: i64,
        retention_seconds: i64,
    ) -> Result<usize, ApiError> {
        match self {
            Self::Memory(store) => {
                let mut counters = store.counters.write().await;
                let before = counters.len();
                counters.retain(|(_, window_seconds, bucket_start), _| {
                    let expiry = bucket_start.saturating_add(*window_seconds);
                    expiry >= now_epoch_seconds.saturating_sub(retention_seconds)
                });
                Ok(before.saturating_sub(counters.len()))
            }
            Self::Sqlite(store) => {
                let delete_before = now_epoch_seconds.saturating_sub(retention_seconds);
                store
                    .with_connection("cleanup", move |connection| {
                        let removed = connection
                            .execute(
                                "DELETE FROM gateway_rate_limit_windows WHERE updated_at < ?1",
                                params![delete_before],
                            )
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "abuse store (cleanup) failed: {error}"
                                ))
                            })?;
                        Ok(removed)
                    })
                    .await
            }
            Self::Redis(_) => {
                let _ = (now_epoch_seconds, retention_seconds);
                Ok(0)
            }
        }
    }

    async fn counts(&self) -> Result<usize, ApiError> {
        match self {
            Self::Memory(store) => Ok(store.counters.read().await.len()),
            Self::Sqlite(store) => {
                store
                    .with_connection("counts", move |connection| {
                        let count: i64 = connection
                            .query_row(
                                "SELECT COUNT(*) FROM gateway_rate_limit_windows",
                                [],
                                |row| row.get(0),
                            )
                            .map_err(|error| {
                                ApiError::ServiceUnavailable(format!(
                                    "abuse store (counts) failed: {error}"
                                ))
                            })?;
                        Ok(count as usize)
                    })
                    .await
            }
            Self::Redis(store) => {
                let pattern = format!("{}:counter:*", store.key_prefix);
                let count = store
                    .query("counts", move |connection| {
                        Box::pin(async move {
                            redis::cmd("KEYS")
                                .arg(&pattern)
                                .query_async::<Vec<String>>(connection)
                                .await
                        })
                    })
                    .await?
                    .len();
                Ok(count)
            }
        }
    }
}

#[derive(Clone)]
struct AbuseLimiter {
    backend: AbuseStoreBackend,
    policy: AbusePolicy,
    profile: AbuseProfile,
    cleanup_interval_seconds: i64,
    last_cleanup_at: Arc<RwLock<i64>>,
}

impl AbuseLimiter {
    fn from_env() -> Result<Self, String> {
        let profile = AbuseProfile::from_env();
        let policy = AbusePolicy::from_env(profile);
        let backend = AbuseStoreBackend::from_env()?;
        let cleanup_interval_seconds = parse_env_i64_in_range(
            "ABUSE_LIMIT_CLEANUP_INTERVAL_SECONDS",
            DEFAULT_ABUSE_CLEANUP_INTERVAL_SECONDS,
            1,
            MAX_ABUSE_CLEANUP_INTERVAL_SECONDS,
        );
        let now = unix_now_seconds();

        Ok(Self {
            backend,
            policy,
            profile,
            cleanup_interval_seconds,
            last_cleanup_at: Arc::new(RwLock::new(now)),
        })
    }

    async fn enforce(
        &self,
        scope: &'static str,
        headers: &HeaderMap,
        client_id: Option<&str>,
        did: Option<&str>,
    ) -> Result<(), ApiError> {
        self.maybe_cleanup().await?;
        let identity = rate_limit_identity(headers);
        let mut layered_keys = vec![
            format!("scope:{scope}:endpoint"),
            format!("scope:{scope}:ip:{identity}"),
        ];
        if let Some(client_id) = normalize_limit_identity(client_id) {
            layered_keys.push(format!("scope:{scope}:client_id:{client_id}"));
        }
        if let Some(did) = normalize_limit_identity(did) {
            layered_keys.push(format!("scope:{scope}:did:{did}"));
        }

        for key in layered_keys {
            let decision = self.enforce_single_key(&key).await?;
            if let Some(reason) = decision {
                warn!(
                    event = "abuse_control_decision",
                    result = "rejected",
                    reason = reason,
                    scope = scope,
                    profile = self.profile.as_str(),
                    key = %key,
                    "request rejected by gateway abuse controls"
                );
                return Err(ApiError::TooManyRequests(format!(
                    "rate limit exceeded for {scope} under {} profile",
                    self.profile.as_str()
                )));
            }
        }

        Ok(())
    }

    async fn enforce_single_key(&self, key: &str) -> Result<Option<&'static str>, ApiError> {
        let now = unix_now_seconds();
        let burst_count = self
            .backend
            .increment_and_get(key, self.policy.burst_window_seconds, now)
            .await?;
        if burst_count > self.policy.burst_max_requests {
            return Ok(Some("burst_limit_exceeded"));
        }

        if self.policy.sustained_window_seconds == self.policy.burst_window_seconds {
            if burst_count > self.policy.sustained_max_requests {
                return Ok(Some("sustained_limit_exceeded"));
            }
            return Ok(None);
        }

        let sustained_count = self
            .backend
            .increment_and_get(key, self.policy.sustained_window_seconds, now)
            .await?;
        if sustained_count > self.policy.sustained_max_requests {
            return Ok(Some("sustained_limit_exceeded"));
        }

        Ok(None)
    }

    async fn maybe_cleanup(&self) -> Result<(), ApiError> {
        let now = unix_now_seconds();
        {
            let last_cleanup = self.last_cleanup_at.read().await;
            if now.saturating_sub(*last_cleanup) < self.cleanup_interval_seconds {
                return Ok(());
            }
        }

        {
            let mut last_cleanup = self.last_cleanup_at.write().await;
            if now.saturating_sub(*last_cleanup) < self.cleanup_interval_seconds {
                return Ok(());
            }
            *last_cleanup = now;
        }

        let removed = self
            .backend
            .cleanup(now, self.policy.cleanup_retention_seconds())
            .await?;
        if removed > 0 {
            info!(
                event = "abuse_control_cleanup",
                removed_entries = removed,
                backend = self.backend.name(),
                "removed stale abuse-control counters"
            );
        }
        Ok(())
    }

    async fn counter_count(&self) -> Result<usize, ApiError> {
        self.backend.counts().await
    }
}

fn normalize_limit_identity(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.to_ascii_lowercase())
}

fn unix_now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn parse_env_i64_in_range(key: &str, default: i64, min: i64, max: i64) -> i64 {
    let value = match std::env::var(key) {
        Ok(raw) => raw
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
        Ok(raw) => raw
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
        Ok(raw) => raw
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
        Ok(raw) => raw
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

fn configure_sqlite_connection(connection: &Connection) -> rusqlite::Result<()> {
    connection.pragma_update(None, "journal_mode", "WAL")?;
    connection.pragma_update(None, "synchronous", "NORMAL")?;
    connection.pragma_update(None, "busy_timeout", 5_000)?;
    Ok(())
}

fn initialize_abuse_schema(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS gateway_rate_limit_windows (
            counter_key TEXT NOT NULL,
            window_seconds INTEGER NOT NULL,
            bucket_start INTEGER NOT NULL,
            count INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (counter_key, window_seconds, bucket_start)
        );
        CREATE INDEX IF NOT EXISTS idx_gateway_rate_limit_windows_updated_at
            ON gateway_rate_limit_windows (updated_at);
        ",
    )?;
    Ok(())
}

fn build_http_client() -> Client {
    Client::builder()
        .redirect(Policy::none())
        .build()
        .expect("build api gateway http client")
}

type GatewaySchema = Schema<QueryRoot, EmptyMutation, EmptySubscription>;

#[derive(Clone)]
struct QueryRoot;

#[Object]
impl QueryRoot {
    async fn did(&self, ctx: &Context<'_>, did: String) -> async_graphql::Result<DidGraphView> {
        let state = ctx.data::<AppState>()?;
        let endpoint = format!("{}/v1/dids/{}", state.resolver_base_url, did);

        let response = send_with_retry(state, "resolver", || state.http.get(&endpoint))
            .await
            .map_err(|error| async_graphql::Error::new(error.to_string()))?;
        if response.status() == StatusCode::NOT_FOUND {
            return Err("did not found".into());
        }

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_else(|_| "".to_string());
            return Err(format!("resolver request failed: status={status}, body={body}").into());
        }

        let payload: ResolverDidResponse = response.json().await?;

        Ok(DidGraphView {
            id: payload.document.id,
            version: payload.metadata.version as i64,
            deactivated: payload.metadata.deactivated,
            updated_at: payload.document.updated_at,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolverDidResponse {
    document: ResolverDocument,
    metadata: ResolverMetadata,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolverDocument {
    id: String,
    updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolverMetadata {
    version: u64,
    deactivated: bool,
}

#[derive(Debug, Clone, SimpleObject)]
#[graphql(rename_fields = "camelCase")]
struct DidGraphView {
    id: String,
    version: i64,
    deactivated: bool,
    updated_at: String,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "api_gateway=info,tower_http=info".to_string()),
        )
        .init();

    let upstream_timeout_ms = std::env::var("UPSTREAM_TIMEOUT_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(2_000);
    let upstream_retries = std::env::var("UPSTREAM_RETRIES")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(1);
    let abuse_limiter = AbuseLimiter::from_env()
        .unwrap_or_else(|error| panic!("configure abuse limiter failed: {error}"));

    let state = AppState {
        http: build_http_client(),
        resolver_base_url: std::env::var("RESOLVER_BASE_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8081".to_string()),
        oidc_base_url: std::env::var("OIDC_BASE_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8082".to_string()),
        vc_base_url: std::env::var("VC_BASE_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8083".to_string()),
        upstream_timeout: Duration::from_millis(upstream_timeout_ms),
        upstream_retries,
        abuse_limiter: abuse_limiter.clone(),
    };

    let app = build_app(state.clone());

    let port = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(8080);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    info!(
        %addr,
        resolver_base_url = state.resolver_base_url,
        oidc_base_url = state.oidc_base_url,
        vc_base_url = state.vc_base_url,
        upstream_timeout_ms,
        upstream_retries,
        abuse_backend = abuse_limiter.backend.name(),
        abuse_profile = abuse_limiter.profile.as_str(),
        abuse_burst_window_seconds = abuse_limiter.policy.burst_window_seconds,
        abuse_burst_max_requests = abuse_limiter.policy.burst_max_requests,
        abuse_sustained_window_seconds = abuse_limiter.policy.sustained_window_seconds,
        abuse_sustained_max_requests = abuse_limiter.policy.sustained_max_requests,
        "starting api gateway"
    );

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind api gateway listener");

    axum::serve(listener, app).await.expect("run api gateway");
}

fn build_app(state: AppState) -> Router {
    let schema = Schema::build(QueryRoot, EmptyMutation, EmptySubscription)
        .data(state.clone())
        .finish();

    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/capabilities", get(proxy_capabilities))
        .route("/v1/dids/{did}", get(proxy_resolve_did))
        .route("/v1/identifiers/{did}", get(proxy_resolve_identifier))
        .route("/v1/dereference", get(proxy_dereference))
        .route(
            "/v1/anchors",
            post(proxy_upsert_anchor).get(proxy_list_anchors),
        )
        .route("/v1/anchors/{anchor_id}", get(proxy_get_anchor))
        .route("/v1/tx-intents/dids", post(proxy_create_did_tx_intent))
        .route(
            "/v1/tx-intents/dids/{did}/update",
            post(proxy_update_did_tx_intent),
        )
        .route(
            "/v1/tx-intents/dids/{did}/rotate-key",
            post(proxy_rotate_key_tx_intent),
        )
        .route(
            "/v1/tx-intents/dids/{did}/deactivate",
            post(proxy_deactivate_did_tx_intent),
        )
        .route(
            "/v1/tx-intents/dids/{did}/recover",
            post(proxy_recover_did_tx_intent),
        )
        .route("/v1/tx-status/{extrinsic_hash}", get(proxy_tx_status))
        .route("/v1/auth/authorize", get(proxy_authorize))
        .route("/v1/auth/challenge", post(proxy_challenge))
        .route("/v1/auth/verify", post(proxy_verify))
        .route("/v1/auth/token", post(proxy_token))
        .route("/v1/auth/oidc4vp/metadata", get(proxy_oidc4vp_metadata))
        .route("/v1/auth/oidc4vci/metadata", get(proxy_oidc4vci_metadata))
        .route(
            "/v1/auth/oidc4vci/credential-offers",
            post(proxy_oidc4vci_create_credential_offer),
        )
        .route(
            "/v1/auth/oidc4vci/credential-offers/{offer_id}",
            get(proxy_oidc4vci_get_credential_offer),
        )
        .route(
            "/v1/auth/oidc4vci/credentials",
            post(proxy_oidc4vci_issue_credential),
        )
        .route(
            GATEWAY_OIDC4VCI_DEFERRED_CREDENTIALS_ROUTE,
            get(proxy_oidc4vci_deferred_credential_get)
                .post(proxy_oidc4vci_deferred_credential_post),
        )
        .route(
            "/v1/auth/oidc4vci/nonce",
            get(proxy_oidc4vci_nonce_get).post(proxy_oidc4vci_nonce_post),
        )
        .route(
            "/v1/auth/oidc4vp/request-object",
            post(proxy_oidc4vp_request_object),
        )
        .route(
            "/v1/auth/oidc4vp/request-object/validate",
            post(proxy_oidc4vp_validate_request_object),
        )
        .route(
            "/v1/auth/oidc4vp/response/direct-post",
            post(proxy_oidc4vp_direct_post_response),
        )
        .route(
            "/v1/auth/oidc4vp/response/direct-post.jwt",
            post(proxy_oidc4vp_direct_post_jwt_response),
        )
        .route(
            "/v1/auth/oidc4vp/session/refresh",
            post(proxy_oidc4vp_session_refresh),
        )
        .route(
            "/v1/auth/oidc4vp/session/logout",
            post(proxy_oidc4vp_session_logout),
        )
        .route("/v1/vc/issue", post(proxy_vc_issue))
        .route("/v1/vc/verify", post(proxy_vc_verify))
        .route("/v1/vc/revoke", post(proxy_vc_revoke))
        .route("/v1/vc/status/{credential_id}", get(proxy_vc_status))
        .route("/graphql", post(graphql_handler))
        .route("/graphql/playground", get(graphql_playground))
        .route_service("/ws", GraphQLSubscription::new(schema.clone()))
        .with_state(state)
        .layer(axum::Extension(Arc::new(schema)))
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
}

async fn healthz() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

async fn readyz(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    check_upstream_health(&state, &state.resolver_base_url, "resolver").await?;
    check_upstream_health(&state, &state.oidc_base_url, "oidc").await?;
    check_upstream_health(&state, &state.vc_base_url, "vc").await?;
    let abuse_counter_count = state.abuse_limiter.counter_count().await?;

    Ok(Json(json!({
        "status": "ready",
        "resolverBaseUrl": state.resolver_base_url,
        "oidcBaseUrl": state.oidc_base_url,
        "vcBaseUrl": state.vc_base_url,
        "upstreamTimeoutMs": state.upstream_timeout.as_millis(),
        "upstreamRetries": state.upstream_retries,
        "abuseLimitBackend": state.abuse_limiter.backend.name(),
        "abuseLimitProfile": state.abuse_limiter.profile.as_str(),
        "abuseBurstWindowSeconds": state.abuse_limiter.policy.burst_window_seconds,
        "abuseBurstMaxRequests": state.abuse_limiter.policy.burst_max_requests,
        "abuseSustainedWindowSeconds": state.abuse_limiter.policy.sustained_window_seconds,
        "abuseSustainedMaxRequests": state.abuse_limiter.policy.sustained_max_requests,
        "abuseCounterCount": abuse_counter_count,
        "migrationStage": migration_stage(),
        "legacyWriteCompatibilityEnabled": parse_bool_env("LEGACY_WRITE_COMPATIBILITY_ENABLED", false),
        "compatibilityWindowEndUtc": migration_compatibility_window_end_utc(),
        "oidc4InteropRoutes": gateway_oidc4_interop_routes()
    })))
}

async fn proxy_capabilities(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_capabilities", &headers, None, None)
        .await?;

    let endpoint = format!("{}/v1/capabilities", state.resolver_base_url);
    let response = send_with_retry(&state, "resolver", || state.http.get(&endpoint)).await?;
    if !response.status().is_success() {
        return Err(ApiError::Upstream(format!(
            "resolver capabilities request failed with status {}",
            response.status()
        )));
    }

    let resolver_payload: Value = response.json().await.map_err(|error| {
        ApiError::Upstream(format!("invalid resolver capabilities payload: {error}"))
    })?;

    Ok(Json(gateway_capabilities_payload(resolver_payload)))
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

fn migration_stage() -> String {
    std::env::var("MIGRATION_STAGE")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_MIGRATION_STAGE.to_string())
}

fn migration_compatibility_window_end_utc() -> Option<String> {
    std::env::var("MIGRATION_COMPAT_WINDOW_END_UTC")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn gateway_oidc4_interop_routes() -> Value {
    json!({
        "oidc4vpMetadataEndpoint": "/v1/auth/oidc4vp/metadata",
        "oidc4vpRequestObjectEndpoint": "/v1/auth/oidc4vp/request-object",
        "oidc4vpRequestObjectValidationEndpoint": "/v1/auth/oidc4vp/request-object/validate",
        "oidc4vpDirectPostEndpoint": "/v1/auth/oidc4vp/response/direct-post",
        "oidc4vpDirectPostJwtEndpoint": "/v1/auth/oidc4vp/response/direct-post.jwt",
        "oidc4vpSessionRefreshEndpoint": "/v1/auth/oidc4vp/session/refresh",
        "oidc4vpSessionLogoutEndpoint": "/v1/auth/oidc4vp/session/logout",
        "oidc4vciMetadataEndpoint": "/v1/auth/oidc4vci/metadata",
        "oidc4vciCredentialOfferEndpoint": "/v1/auth/oidc4vci/credential-offers",
        "oidc4vciCredentialEndpoint": "/v1/auth/oidc4vci/credentials",
        "oidc4vciDeferredCredentialEndpoint": GATEWAY_OIDC4VCI_DEFERRED_CREDENTIALS_ROUTE,
        "oidc4vciNonceEndpoint": "/v1/auth/oidc4vci/nonce"
    })
}

fn gateway_capabilities_payload(resolver_payload: Value) -> Value {
    json!({
        "capabilityVersion": "2026-02-16",
        "resolver": resolver_payload,
        "gateway": {
            "migrationStage": migration_stage(),
            "legacyWriteCompatibilityEnabled": parse_bool_env("LEGACY_WRITE_COMPATIBILITY_ENABLED", false),
            "compatibilityWindowEndUtc": migration_compatibility_window_end_utc(),
            "capabilitiesEndpoint": "/v1/capabilities",
            "oidc4InteropRoutes": gateway_oidc4_interop_routes()
        }
    })
}

async fn proxy_resolve_did(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(did): Path<String>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_resolve_did", &headers, None, Some(&did))
        .await?;
    let endpoint = format!("{}/v1/dids/{}", state.resolver_base_url, did);
    proxy_upstream(&state, "resolver", headers, || state.http.get(&endpoint)).await
}

async fn proxy_resolve_identifier(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(did): Path<String>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_resolve_identifier", &headers, None, Some(&did))
        .await?;
    let endpoint = format!("{}/v1/identifiers/{}", state.resolver_base_url, did);
    proxy_upstream(&state, "resolver", headers, || state.http.get(&endpoint)).await
}

async fn proxy_dereference(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_dereference", &headers, None, None)
        .await?;
    let endpoint = if let Some(query) = uri.query() {
        format!("{}/v1/dereference?{query}", state.resolver_base_url)
    } else {
        format!("{}/v1/dereference", state.resolver_base_url)
    };

    proxy_upstream(&state, "resolver", headers, || state.http.get(&endpoint)).await
}

async fn proxy_upsert_anchor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Result<Response, ApiError> {
    let owner = payload.get("owner").and_then(Value::as_str);
    state
        .abuse_limiter
        .enforce("gateway_anchor_upsert", &headers, None, owner)
        .await?;

    let endpoint = format!("{}/v1/anchors", state.resolver_base_url);
    proxy_upstream(&state, "resolver", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_list_anchors(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_anchor_list", &headers, None, None)
        .await?;
    let endpoint = if let Some(query) = uri.query() {
        format!("{}/v1/anchors?{query}", state.resolver_base_url)
    } else {
        format!("{}/v1/anchors", state.resolver_base_url)
    };
    proxy_upstream(&state, "resolver", headers, || state.http.get(&endpoint)).await
}

async fn proxy_get_anchor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(anchor_id): Path<String>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_anchor_get", &headers, None, Some(&anchor_id))
        .await?;
    let endpoint = format!("{}/v1/anchors/{anchor_id}", state.resolver_base_url);
    proxy_upstream(&state, "resolver", headers, || state.http.get(&endpoint)).await
}

async fn proxy_create_did_tx_intent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Result<Response, ApiError> {
    let did = payload
        .get("did")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    state
        .abuse_limiter
        .enforce("gateway_did_create_intent", &headers, None, did.as_deref())
        .await?;

    let endpoint = format!("{}/v1/tx-intents/dids", state.resolver_base_url);
    proxy_upstream(&state, "resolver", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_update_did_tx_intent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(did): Path<String>,
    Json(payload): Json<Value>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_did_update_intent", &headers, None, Some(&did))
        .await?;

    let endpoint = format!(
        "{}/v1/tx-intents/dids/{did}/update",
        state.resolver_base_url
    );
    proxy_upstream(&state, "resolver", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_rotate_key_tx_intent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(did): Path<String>,
    Json(payload): Json<Value>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_did_rotate_intent", &headers, None, Some(&did))
        .await?;

    let endpoint = format!(
        "{}/v1/tx-intents/dids/{did}/rotate-key",
        state.resolver_base_url
    );
    proxy_upstream(&state, "resolver", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_deactivate_did_tx_intent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(did): Path<String>,
    Json(payload): Json<Value>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_did_deactivate_intent", &headers, None, Some(&did))
        .await?;

    let endpoint = format!(
        "{}/v1/tx-intents/dids/{did}/deactivate",
        state.resolver_base_url
    );
    proxy_upstream(&state, "resolver", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_recover_did_tx_intent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(did): Path<String>,
    Json(payload): Json<Value>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_did_recover_intent", &headers, None, Some(&did))
        .await?;

    let endpoint = format!(
        "{}/v1/tx-intents/dids/{did}/recover",
        state.resolver_base_url
    );
    proxy_upstream(&state, "resolver", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_tx_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(extrinsic_hash): Path<String>,
    uri: Uri,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_tx_status", &headers, None, None)
        .await?;
    let endpoint = if let Some(query) = uri.query() {
        format!(
            "{}/v1/tx-status/{}?{}",
            state.resolver_base_url, extrinsic_hash, query
        )
    } else {
        format!(
            "{}/v1/tx-status/{}",
            state.resolver_base_url, extrinsic_hash
        )
    };
    proxy_upstream(&state, "resolver", headers, || state.http.get(&endpoint)).await
}

#[derive(Debug, Deserialize, Default)]
struct AuthorizeIdentityQuery {
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    did: Option<String>,
}

fn parse_authorize_query(query: Option<&str>) -> Result<AuthorizeIdentityQuery, ApiError> {
    let Some(query) = query else {
        return Ok(AuthorizeIdentityQuery::default());
    };
    serde_urlencoded::from_str(query).map_err(|error| {
        ApiError::BadRequest(format!("invalid authorize query parameters: {error}"))
    })
}

#[derive(Debug, Deserialize, Default)]
struct Oidc4VciDeferredCredentialQuery {
    #[serde(default)]
    transaction_id: Option<String>,
    #[serde(default, rename = "transactionId")]
    transaction_id_camel_case: Option<String>,
}

impl Oidc4VciDeferredCredentialQuery {
    fn transaction_id(&self) -> Option<&str> {
        self.transaction_id
            .as_deref()
            .or(self.transaction_id_camel_case.as_deref())
    }
}

fn parse_oidc4vci_deferred_query(
    query: Option<&str>,
) -> Result<Oidc4VciDeferredCredentialQuery, ApiError> {
    let Some(query) = query else {
        return Ok(Oidc4VciDeferredCredentialQuery::default());
    };
    serde_urlencoded::from_str(query).map_err(|error| {
        ApiError::BadRequest(format!(
            "invalid oidc4vci deferred-credentials query parameters: {error}"
        ))
    })
}

fn deferred_transaction_id_from_payload(payload: &Value) -> Option<&str> {
    payload
        .get("transactionId")
        .and_then(Value::as_str)
        .or_else(|| payload.get("transaction_id").and_then(Value::as_str))
}

async fn proxy_authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Response, ApiError> {
    let authorize_query = parse_authorize_query(uri.query())?;
    state
        .abuse_limiter
        .enforce(
            "gateway_authorize",
            &headers,
            authorize_query.client_id.as_deref(),
            authorize_query.did.as_deref(),
        )
        .await?;

    let endpoint = if let Some(query) = uri.query() {
        format!("{}/authorize?{query}", state.oidc_base_url)
    } else {
        format!("{}/authorize", state.oidc_base_url)
    };

    proxy_upstream(&state, "oidc", headers, || state.http.get(&endpoint)).await
}

async fn proxy_challenge(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<ChallengeRequest>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce(
            "gateway_did_challenge",
            &headers,
            Some(&payload.client_id),
            Some(&payload.did),
        )
        .await?;

    let endpoint = format!("{}/did/challenge", state.oidc_base_url);
    proxy_upstream(&state, "oidc", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<VerifyRequest>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_did_verify", &headers, None, Some(&payload.did))
        .await?;

    let endpoint = format!("{}/did/verify", state.oidc_base_url);
    proxy_upstream(&state, "oidc", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<TokenRequest>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce(
            "gateway_token_exchange",
            &headers,
            Some(&payload.client_id),
            None,
        )
        .await?;

    let endpoint = format!("{}/token", state.oidc_base_url);
    proxy_upstream(&state, "oidc", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_oidc4vp_metadata(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_oidc4vp_metadata", &headers, None, None)
        .await?;

    let endpoint = format!(
        "{}/.well-known/openid-configuration/oidc4vp",
        state.oidc_base_url
    );
    proxy_upstream(&state, "oidc", headers, || state.http.get(&endpoint)).await
}

async fn proxy_oidc4vci_metadata(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_oidc4vci_metadata", &headers, None, None)
        .await?;

    let endpoint = format!(
        "{}/.well-known/openid-credential-issuer",
        state.oidc_base_url
    );
    proxy_upstream(&state, "oidc", headers, || state.http.get(&endpoint)).await
}

async fn proxy_oidc4vci_create_credential_offer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<Oidc4VciCreateCredentialOfferRequest>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce(
            "gateway_oidc4vci_credential_offer_create",
            &headers,
            None,
            Some(&payload.credential_subject_did),
        )
        .await?;

    let endpoint = format!("{}/oidc4vci/credential-offers", state.oidc_base_url);
    proxy_upstream(&state, "oidc", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_oidc4vci_get_credential_offer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(offer_id): Path<String>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce(
            "gateway_oidc4vci_credential_offer_get",
            &headers,
            None,
            None,
        )
        .await?;

    let endpoint = format!(
        "{}/oidc4vci/credential-offers/{offer_id}",
        state.oidc_base_url
    );
    proxy_upstream(&state, "oidc", headers, || state.http.get(&endpoint)).await
}

async fn proxy_oidc4vci_issue_credential(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<Oidc4VciCredentialRequest>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_oidc4vci_credential_issue", &headers, None, None)
        .await?;

    let endpoint = format!("{}/oidc4vci/credentials", state.oidc_base_url);
    proxy_upstream(&state, "oidc", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_oidc4vci_deferred_credential_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Response, ApiError> {
    let deferred_query = parse_oidc4vci_deferred_query(uri.query())?;
    state
        .abuse_limiter
        .enforce(
            "gateway_oidc4vci_deferred_credential_complete",
            &headers,
            deferred_query.transaction_id(),
            None,
        )
        .await?;

    let endpoint = if let Some(query) = uri.query() {
        format!(
            "{}/oidc4vci/deferred-credentials?{query}",
            state.oidc_base_url
        )
    } else {
        format!("{}/oidc4vci/deferred-credentials", state.oidc_base_url)
    };
    proxy_upstream(&state, "oidc", headers, || state.http.get(&endpoint)).await
}

async fn proxy_oidc4vci_deferred_credential_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<serde_json::Value>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce(
            "gateway_oidc4vci_deferred_credential_complete",
            &headers,
            deferred_transaction_id_from_payload(&payload),
            None,
        )
        .await?;

    let endpoint = format!("{}/oidc4vci/deferred-credentials", state.oidc_base_url);
    proxy_upstream(&state, "oidc", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_oidc4vci_nonce_get(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_oidc4vci_credential_issue", &headers, None, None)
        .await?;

    let endpoint = format!("{}/oidc4vci/nonce", state.oidc_base_url);
    proxy_upstream(&state, "oidc", headers, || state.http.get(&endpoint)).await
}

async fn proxy_oidc4vci_nonce_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<serde_json::Value>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_oidc4vci_credential_issue", &headers, None, None)
        .await?;

    let endpoint = format!("{}/oidc4vci/nonce", state.oidc_base_url);
    proxy_upstream(&state, "oidc", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_oidc4vp_request_object(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<Oidc4VpRequestObjectRequest>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce(
            "gateway_oidc4vp_request_object_create",
            &headers,
            Some(&payload.client_id),
            None,
        )
        .await?;

    let endpoint = format!("{}/oidc4vp/request-object", state.oidc_base_url);
    proxy_upstream(&state, "oidc", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_oidc4vp_validate_request_object(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<Oidc4VpValidateRequestObjectRequest>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce(
            "gateway_oidc4vp_request_object_validate",
            &headers,
            Some(&payload.client_id),
            None,
        )
        .await?;

    let endpoint = format!("{}/oidc4vp/request-object/validate", state.oidc_base_url);
    proxy_upstream(&state, "oidc", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_oidc4vp_direct_post_response(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_oidc4vp_direct_post_response", &headers, None, None)
        .await?;

    let endpoint = format!("{}/oidc4vp/response/direct-post", state.oidc_base_url);
    let content_type = headers.get(CONTENT_TYPE).cloned();
    proxy_upstream(&state, "oidc", headers, || {
        let mut request = state.http.post(&endpoint).body(body.clone());
        if let Some(content_type) = content_type.clone() {
            request = request.header(CONTENT_TYPE, content_type);
        }
        request
    })
    .await
}

async fn proxy_oidc4vp_direct_post_jwt_response(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce(
            "gateway_oidc4vp_direct_post_jwt_response",
            &headers,
            None,
            None,
        )
        .await?;

    let endpoint = format!("{}/oidc4vp/response/direct-post.jwt", state.oidc_base_url);
    let content_type = headers.get(CONTENT_TYPE).cloned();
    proxy_upstream(&state, "oidc", headers, || {
        let mut request = state.http.post(&endpoint).body(body.clone());
        if let Some(content_type) = content_type.clone() {
            request = request.header(CONTENT_TYPE, content_type);
        }
        request
    })
    .await
}

async fn proxy_oidc4vp_session_refresh(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_oidc4vp_session_refresh", &headers, None, None)
        .await?;

    let endpoint = format!("{}/oidc4vp/session/refresh", state.oidc_base_url);
    proxy_upstream(&state, "oidc", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_oidc4vp_session_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_oidc4vp_session_logout", &headers, None, None)
        .await?;

    let endpoint = format!("{}/oidc4vp/session/logout", state.oidc_base_url);
    proxy_upstream(&state, "oidc", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_vc_issue(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<VcIssueRequest>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce(
            "gateway_vc_issue",
            &headers,
            None,
            Some(&payload.issuer_did),
        )
        .await?;

    let endpoint = format!("{}/v1/vc/issue", state.vc_base_url);
    proxy_upstream(&state, "vc", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_vc_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<VcVerifyRequest>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_vc_verify", &headers, None, None)
        .await?;

    let endpoint = format!("{}/v1/vc/verify", state.vc_base_url);
    proxy_upstream(&state, "vc", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_vc_revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<VcRevokeRequest>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce(
            "gateway_vc_revoke",
            &headers,
            None,
            Some(&payload.issuer_did),
        )
        .await?;

    let endpoint = format!("{}/v1/vc/revoke", state.vc_base_url);
    proxy_upstream(&state, "vc", headers, || {
        state.http.post(&endpoint).json(&payload)
    })
    .await
}

async fn proxy_vc_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(credential_id): Path<String>,
) -> Result<Response, ApiError> {
    state
        .abuse_limiter
        .enforce("gateway_vc_status", &headers, None, None)
        .await?;

    let endpoint = format!("{}/v1/vc/status/{}", state.vc_base_url, credential_id);
    proxy_upstream(&state, "vc", headers, || state.http.get(&endpoint)).await
}

async fn proxy_upstream<F>(
    state: &AppState,
    service_name: &'static str,
    headers: HeaderMap,
    make_request: F,
) -> Result<Response, ApiError>
where
    F: Fn() -> reqwest::RequestBuilder,
{
    let request_id = request_id_from_headers(&headers);
    let accept_header = headers.get(ACCEPT).cloned();
    let authorization_header = headers.get(AUTHORIZATION).cloned();
    let response = send_with_retry(state, service_name, || {
        let mut builder = with_request_id(make_request(), request_id.as_deref());
        if let Some(accept) = accept_header.clone() {
            builder = builder.header(ACCEPT, accept);
        }
        if let Some(authorization) = authorization_header.clone() {
            builder = builder.header(AUTHORIZATION, authorization);
        }
        builder
    })
    .await?;

    forward_response(response).await
}

async fn forward_response(response: reqwest::Response) -> Result<Response, ApiError> {
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.bytes().await.map_err(|error| {
        ApiError::Upstream(format!("failed to read upstream response body: {error}"))
    })?;

    let mut builder = Response::builder().status(status);

    if let Some(content_type) = headers.get(CONTENT_TYPE) {
        builder = builder.header(CONTENT_TYPE, content_type);
    }
    if let Some(location) = headers.get(LOCATION) {
        builder = builder.header(LOCATION, location);
    }
    if let Some(request_id) = headers.get(REQUEST_ID_HEADER) {
        builder = builder.header(REQUEST_ID_HEADER, request_id);
    }

    builder
        .body(Body::from(body.to_vec()))
        .map_err(|error| ApiError::Upstream(format!("failed to build response: {error}")))
}

async fn graphql_handler(
    axum::Extension(schema): axum::Extension<Arc<GatewaySchema>>,
    request: GraphQLRequest,
) -> GraphQLResponse {
    schema.execute(request.into_inner()).await.into()
}

async fn graphql_playground() -> impl IntoResponse {
    Html(async_graphql::http::playground_source(
        async_graphql::http::GraphQLPlaygroundConfig::new("/graphql").subscription_endpoint("/ws"),
    ))
}

#[derive(Debug)]
enum ApiError {
    BadRequest(String),
    TooManyRequests(String),
    ServiceUnavailable(String),
    Upstream(String),
    UpstreamTimeout(String),
    NotReady(String),
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::BadRequest(message) => write!(f, "{message}"),
            ApiError::TooManyRequests(message) => write!(f, "{message}"),
            ApiError::ServiceUnavailable(message) => write!(f, "{message}"),
            ApiError::Upstream(message) => write!(f, "{message}"),
            ApiError::UpstreamTimeout(message) => write!(f, "{message}"),
            ApiError::NotReady(message) => write!(f, "{message}"),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            ApiError::BadRequest(message) => (StatusCode::BAD_REQUEST, message),
            ApiError::TooManyRequests(message) => (StatusCode::TOO_MANY_REQUESTS, message),
            ApiError::ServiceUnavailable(message) => (StatusCode::SERVICE_UNAVAILABLE, message),
            ApiError::Upstream(message) => (StatusCode::BAD_GATEWAY, message),
            ApiError::UpstreamTimeout(message) => (StatusCode::GATEWAY_TIMEOUT, message),
            ApiError::NotReady(message) => (StatusCode::SERVICE_UNAVAILABLE, message),
        };

        if status.is_server_error() {
            error!(%message, "api gateway internal error");
        }

        let body = ErrorResponse {
            code: status.as_u16().to_string(),
            message,
        };

        (status, Json(body)).into_response()
    }
}

async fn send_with_retry<F>(
    state: &AppState,
    service_name: &'static str,
    mut make_request: F,
) -> Result<reqwest::Response, ApiError>
where
    F: FnMut() -> reqwest::RequestBuilder,
{
    let mut attempt = 0usize;
    loop {
        let response = make_request().timeout(state.upstream_timeout).send().await;
        match response {
            Ok(response) => {
                if should_retry_status(response.status()) && attempt < state.upstream_retries {
                    attempt += 1;
                    continue;
                }
                return Ok(response);
            }
            Err(error) => {
                if attempt < state.upstream_retries {
                    attempt += 1;
                    continue;
                }
                if error.is_timeout() {
                    return Err(ApiError::UpstreamTimeout(format!(
                        "upstream {service_name} request timed out after {:?}",
                        state.upstream_timeout
                    )));
                }
                return Err(ApiError::Upstream(format!(
                    "upstream {service_name} request failed: {error}"
                )));
            }
        }
    }
}

fn should_retry_status(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

async fn check_upstream_health(
    state: &AppState,
    base_url: &str,
    service_name: &'static str,
) -> Result<(), ApiError> {
    let endpoint = format!("{base_url}/healthz");
    let response = send_with_retry(state, service_name, || state.http.get(&endpoint)).await?;

    if !response.status().is_success() {
        return Err(ApiError::NotReady(format!(
            "upstream {service_name} is unhealthy: status={}",
            response.status()
        )));
    }

    Ok(())
}

fn rate_limit_identity(headers: &HeaderMap) -> String {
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

fn request_id_from_headers(headers: &HeaderMap) -> Option<String> {
    headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

fn with_request_id(
    builder: reqwest::RequestBuilder,
    request_id: Option<&str>,
) -> reqwest::RequestBuilder {
    if let Some(request_id) = request_id {
        builder.header(REQUEST_ID_HEADER, request_id)
    } else {
        builder
    }
}

fn request_id_header() -> HeaderName {
    HeaderName::from_static(REQUEST_ID_HEADER)
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use super::*;
    use axum::{
        extract::{Path, Query},
        http::HeaderValue,
        routing::get,
    };
    use did_api_types::{Oidc4VpDirectPostJwtResponseRequest, Oidc4VpDirectPostResponseRequest};
    use serde_json::json;

    #[tokio::test]
    async fn gateway_proxies_rest_and_graphql_resolution() {
        let resolver_payload = json!({
            "document": {
                "id": "did:dtg:dev:alice",
                "updatedAt": "2026-02-13T00:00:00Z"
            },
            "metadata": {
                "version": 3,
                "deactivated": false
            }
        });
        let (resolver_url, resolver_handle) =
            spawn_resolver_stub(resolver_payload, Arc::new(AtomicUsize::new(0)), false).await;
        let (oidc_url, oidc_handle) = spawn_oidc_stub().await;
        let (vc_url, vc_handle) = spawn_vc_stub().await;

        let (gateway_url, gateway_handle) =
            spawn_gateway(resolver_url, oidc_url, vc_url, 500, 0).await;
        let client = Client::new();

        let rest_response: Value = client
            .get(format!("{gateway_url}/v1/dids/did:dtg:dev:alice"))
            .send()
            .await
            .expect("rest request")
            .error_for_status()
            .expect("rest success")
            .json()
            .await
            .expect("rest json");
        assert_eq!(rest_response["document"]["id"], "did:dtg:dev:alice");

        let graphql_response: Value = client
            .post(format!("{gateway_url}/graphql"))
            .json(&json!({
                "query": "{ did(did:\"did:dtg:dev:alice\") { id version deactivated updatedAt } }"
            }))
            .send()
            .await
            .expect("graphql request")
            .error_for_status()
            .expect("graphql success")
            .json()
            .await
            .expect("graphql json");

        assert_eq!(
            graphql_response["data"]["did"]["id"],
            Value::String("did:dtg:dev:alice".to_string())
        );
        assert_eq!(
            graphql_response["data"]["did"]["version"],
            Value::Number(3.into())
        );

        gateway_handle.abort();
        vc_handle.abort();
        oidc_handle.abort();
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn gateway_proxies_identifier_resolution_and_dereference_envelopes() {
        let did = "did:dtg:dev:alice";
        let resolver_app = Router::new()
            .route("/healthz", get(|| async { Json(json!({"status":"ok"})) }))
            .route(
                "/v1/identifiers/{did}",
                get(
                    move |Path(path_did): Path<String>, headers: HeaderMap| async move {
                        let accept = headers
                            .get("accept")
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or("application/did+json");
                        let content_type = if accept.contains("did+ld+json") {
                            "application/did+ld+json"
                        } else {
                            "application/did+json"
                        };
                        (
                            StatusCode::OK,
                            Json(json!({
                                "didDocument": {
                                    "id": path_did
                                },
                                "didResolutionMetadata": {
                                    "contentType": content_type,
                                    "error": null,
                                    "message": null
                                },
                                "didDocumentMetadata": {
                                    "versionId": "1",
                                    "deactivated": false
                                }
                            })),
                        )
                    },
                ),
            )
            .route(
                "/v1/dereference",
                get(
                    |Query(query): Query<std::collections::HashMap<String, String>>| async move {
                        let did_url = query.get("didUrl").cloned().unwrap_or_default();
                        (
                            StatusCode::OK,
                            Json(json!({
                                "dereferencingMetadata": {
                                    "contentType": "application/did+json",
                                    "error": null,
                                    "message": null
                                },
                                "contentStream": {
                                    "id": did_url
                                },
                                "contentMetadata": {}
                            })),
                        )
                    },
                ),
            );
        let (resolver_url, resolver_handle) = spawn_server(resolver_app).await;
        let (oidc_url, oidc_handle) = spawn_oidc_stub().await;
        let (vc_url, vc_handle) = spawn_vc_stub().await;
        let (gateway_url, gateway_handle) =
            spawn_gateway(resolver_url, oidc_url, vc_url, 500, 0).await;
        let client = Client::new();

        let identifier_response: Value = client
            .get(format!("{gateway_url}/v1/identifiers/{did}"))
            .header("accept", "application/did+ld+json")
            .send()
            .await
            .expect("identifier request")
            .error_for_status()
            .expect("identifier success")
            .json()
            .await
            .expect("identifier json");
        assert_eq!(identifier_response["didDocument"]["id"], json!(did));
        assert_eq!(
            identifier_response["didResolutionMetadata"]["contentType"],
            json!("application/did+ld+json")
        );

        let dereference_response: Value = client
            .get(format!("{gateway_url}/v1/dereference"))
            .query(&[("didUrl", format!("{did}#key-1"))])
            .send()
            .await
            .expect("dereference request")
            .error_for_status()
            .expect("dereference success")
            .json()
            .await
            .expect("dereference json");
        assert_eq!(
            dereference_response["contentStream"]["id"],
            json!(format!("{did}#key-1"))
        );

        gateway_handle.abort();
        vc_handle.abort();
        oidc_handle.abort();
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn gateway_proxies_anchor_upsert_and_queries() {
        let resolver_payload = json!({
            "document": {
                "id": "did:dtg:dev:alice",
                "updatedAt": "2026-02-13T00:00:00Z"
            },
            "metadata": {
                "version": 3,
                "deactivated": false
            }
        });
        let (resolver_url, resolver_handle) =
            spawn_resolver_stub(resolver_payload, Arc::new(AtomicUsize::new(0)), false).await;
        let (oidc_url, oidc_handle) = spawn_oidc_stub().await;
        let (vc_url, vc_handle) = spawn_vc_stub().await;
        let (gateway_url, gateway_handle) =
            spawn_gateway(resolver_url, oidc_url, vc_url, 500, 0).await;
        let client = Client::new();
        let owner = "did:dtg:dev:alice";
        let anchor_id = "anchor:did:dtg:dev:alice:vc:1";

        let upsert_response: Value = client
            .post(format!("{gateway_url}/v1/anchors"))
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
            .expect("upsert request")
            .error_for_status()
            .expect("upsert success")
            .json()
            .await
            .expect("upsert json");
        assert_eq!(upsert_response["anchor"]["anchorId"], json!(anchor_id));

        let get_response: Value = client
            .get(format!("{gateway_url}/v1/anchors/{anchor_id}"))
            .send()
            .await
            .expect("get request")
            .error_for_status()
            .expect("get success")
            .json()
            .await
            .expect("get json");
        assert_eq!(get_response["anchor"]["owner"], json!(owner));

        let list_response: Value = client
            .get(format!("{gateway_url}/v1/anchors"))
            .query(&[("owner", owner)])
            .send()
            .await
            .expect("list request")
            .error_for_status()
            .expect("list success")
            .json()
            .await
            .expect("list json");
        assert_eq!(list_response["owner"], json!(owner));
        assert_eq!(list_response["anchors"].as_array().map(Vec::len), Some(1));

        gateway_handle.abort();
        vc_handle.abort();
        oidc_handle.abort();
        resolver_handle.abort();
    }

    #[test]
    fn gateway_capabilities_payload_wraps_resolver_contract() {
        let resolver_payload = json!({
            "backend": "chain",
            "writeFlow": {
                "mode": "wallet_tx_intent_only"
            }
        });

        let payload = gateway_capabilities_payload(resolver_payload);
        assert_eq!(payload["capabilityVersion"], json!("2026-02-16"));
        assert_eq!(payload["resolver"]["backend"], json!("chain"));
        assert_eq!(
            payload["gateway"]["capabilitiesEndpoint"],
            json!("/v1/capabilities")
        );
        assert_eq!(
            payload["gateway"]["migrationStage"],
            json!(DEFAULT_MIGRATION_STAGE)
        );
        assert_eq!(
            payload["gateway"]["oidc4InteropRoutes"]["oidc4vciDeferredCredentialEndpoint"],
            json!(GATEWAY_OIDC4VCI_DEFERRED_CREDENTIALS_ROUTE)
        );
    }

    #[tokio::test]
    async fn gateway_proxies_capabilities_with_gateway_migration_metadata() {
        let resolver_app = Router::new()
            .route("/healthz", get(|| async { Json(json!({"status":"ok"})) }))
            .route(
                "/v1/capabilities",
                get(|| async {
                    Json(json!({
                        "backend": "chain",
                        "writeFlow": {
                            "mode": "wallet_tx_intent_only",
                            "txIntentRequired": true
                        }
                    }))
                }),
            );
        let (resolver_url, resolver_handle) = spawn_server(resolver_app).await;
        let (oidc_url, oidc_handle) = spawn_oidc_stub().await;
        let (vc_url, vc_handle) = spawn_vc_stub().await;
        let (gateway_url, gateway_handle) =
            spawn_gateway(resolver_url, oidc_url, vc_url, 500, 0).await;
        let client = Client::new();

        let response = client
            .get(format!("{gateway_url}/v1/capabilities"))
            .send()
            .await
            .expect("capabilities request");
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = response.json().await.expect("capabilities response json");
        assert_eq!(body["resolver"]["backend"], json!("chain"));
        assert_eq!(
            body["resolver"]["writeFlow"]["txIntentRequired"],
            json!(true)
        );
        assert_eq!(
            body["gateway"]["capabilitiesEndpoint"],
            json!("/v1/capabilities")
        );
        assert_eq!(
            body["gateway"]["oidc4InteropRoutes"]["oidc4vciDeferredCredentialEndpoint"],
            json!(GATEWAY_OIDC4VCI_DEFERRED_CREDENTIALS_ROUTE)
        );

        gateway_handle.abort();
        vc_handle.abort();
        oidc_handle.abort();
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn gateway_readyz_reports_oidc4_deferred_route_contract() {
        let resolver_payload = json!({
            "document": {
                "id": "did:dtg:dev:alice",
                "updatedAt": "2026-02-13T00:00:00Z"
            },
            "metadata": {
                "version": 1,
                "deactivated": false
            }
        });
        let (resolver_url, resolver_handle) =
            spawn_resolver_stub(resolver_payload, Arc::new(AtomicUsize::new(0)), false).await;
        let (oidc_url, oidc_handle) = spawn_oidc_stub().await;
        let (vc_url, vc_handle) = spawn_vc_stub().await;
        let (gateway_url, gateway_handle) =
            spawn_gateway(resolver_url, oidc_url, vc_url, 500, 0).await;

        let client = Client::new();
        let response = client
            .get(format!("{gateway_url}/readyz"))
            .send()
            .await
            .expect("readyz request");
        assert_eq!(response.status(), StatusCode::OK);
        let payload: Value = response.json().await.expect("readyz json");
        assert_eq!(
            payload["oidc4InteropRoutes"]["oidc4vciDeferredCredentialEndpoint"],
            json!(GATEWAY_OIDC4VCI_DEFERRED_CREDENTIALS_ROUTE)
        );

        gateway_handle.abort();
        vc_handle.abort();
        oidc_handle.abort();
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn gateway_retries_transient_upstream_failure() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let resolver_payload = json!({
            "document": {
                "id": "did:dtg:dev:retry",
                "updatedAt": "2026-02-13T00:00:00Z"
            },
            "metadata": {
                "version": 1,
                "deactivated": false
            }
        });
        let (resolver_url, resolver_handle) =
            spawn_resolver_stub(resolver_payload, Arc::clone(&attempts), true).await;
        let (oidc_url, oidc_handle) = spawn_oidc_stub().await;
        let (vc_url, vc_handle) = spawn_vc_stub().await;
        let (gateway_url, gateway_handle) =
            spawn_gateway(resolver_url, oidc_url, vc_url, 500, 1).await;

        let client = Client::new();
        let response = client
            .get(format!("{gateway_url}/v1/dids/did:dtg:dev:retry"))
            .send()
            .await
            .expect("gateway request");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);

        gateway_handle.abort();
        vc_handle.abort();
        oidc_handle.abort();
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn gateway_maps_upstream_timeout_to_gateway_timeout() {
        let resolver_app = Router::new()
            .route("/healthz", get(|| async { Json(json!({"status":"ok"})) }))
            .route(
                "/v1/dids/{did}",
                get(|Path(_did): Path<String>| async move {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    (StatusCode::OK, Json(json!({"slow": true})))
                }),
            );
        let (resolver_url, resolver_handle) = spawn_server(resolver_app).await;
        let (oidc_url, oidc_handle) = spawn_oidc_stub().await;
        let (vc_url, vc_handle) = spawn_vc_stub().await;
        let (gateway_url, gateway_handle) =
            spawn_gateway(resolver_url, oidc_url, vc_url, 50, 0).await;

        let client = Client::new();
        let response = client
            .get(format!("{gateway_url}/v1/dids/did:dtg:dev:slow"))
            .send()
            .await
            .expect("gateway request");

        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        let payload: Value = response.json().await.expect("error json");
        assert_eq!(payload["code"], "504");

        gateway_handle.abort();
        vc_handle.abort();
        oidc_handle.abort();
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn gateway_forwards_upstream_authorize_redirect() {
        let resolver_payload = json!({
            "document": {
                "id": "did:dtg:dev:alice",
                "updatedAt": "2026-02-13T00:00:00Z"
            },
            "metadata": {
                "version": 1,
                "deactivated": false
            }
        });
        let (resolver_url, resolver_handle) =
            spawn_resolver_stub(resolver_payload, Arc::new(AtomicUsize::new(0)), false).await;
        let (vc_url, vc_handle) = spawn_vc_stub().await;

        let expected_location = "http://localhost:3000/callback?code=test-code&state=state-123";
        let oidc_redirect_app = Router::new()
            .route("/healthz", get(|| async { Json(json!({"status":"ok"})) }))
            .route(
                "/authorize",
                get(move || async move {
                    Response::builder()
                        .status(StatusCode::TEMPORARY_REDIRECT)
                        .header(LOCATION, expected_location)
                        .body(Body::empty())
                        .expect("build authorize redirect response")
                }),
            );
        let (oidc_url, oidc_handle) = spawn_server(oidc_redirect_app).await;

        let (gateway_url, gateway_handle) =
            spawn_gateway(resolver_url, oidc_url, vc_url, 500, 0).await;

        let client = Client::builder()
            .redirect(Policy::none())
            .build()
            .expect("build test client");
        let response = client
            .get(format!("{gateway_url}/v1/auth/authorize"))
            .query(&[
                ("response_type", "code"),
                ("client_id", "wallet-ui"),
                ("redirect_uri", "http://localhost:3000/callback"),
            ])
            .send()
            .await
            .expect("gateway request");

        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .expect("location header should be present");
        assert_eq!(location, expected_location);

        gateway_handle.abort();
        vc_handle.abort();
        oidc_handle.abort();
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn gateway_proxies_oidc4vp_and_oidc4vci_endpoints() {
        let resolver_payload = json!({
            "document": {
                "id": "did:dtg:dev:alice",
                "updatedAt": "2026-02-13T00:00:00Z"
            },
            "metadata": {
                "version": 1,
                "deactivated": false
            }
        });
        let (resolver_url, resolver_handle) =
            spawn_resolver_stub(resolver_payload, Arc::new(AtomicUsize::new(0)), false).await;
        let (oidc_url, oidc_handle) = spawn_oidc_stub().await;
        let (vc_url, vc_handle) = spawn_vc_stub().await;
        let (gateway_url, gateway_handle) =
            spawn_gateway(resolver_url, oidc_url, vc_url, 500, 0).await;

        let client = Client::new();
        let metadata_response = client
            .get(format!("{gateway_url}/v1/auth/oidc4vp/metadata"))
            .send()
            .await
            .expect("metadata request");
        assert_eq!(metadata_response.status(), StatusCode::OK);
        let metadata_payload: Value = metadata_response.json().await.expect("metadata json");
        assert_eq!(
            metadata_payload["response_modes_supported"],
            json!(["direct_post", "direct_post.jwt"])
        );
        assert_eq!(
            metadata_payload["authorization_encryption_alg_values_supported"],
            json!([])
        );
        assert_eq!(
            metadata_payload["authorization_encryption_enc_values_supported"],
            json!([])
        );
        assert_eq!(
            metadata_payload["direct_post_jwt_encryption_supported"],
            json!(false)
        );

        let oidc4vci_metadata_response = client
            .get(format!("{gateway_url}/v1/auth/oidc4vci/metadata"))
            .send()
            .await
            .expect("oidc4vci metadata request");
        assert_eq!(oidc4vci_metadata_response.status(), StatusCode::OK);
        let oidc4vci_metadata_payload: Value = oidc4vci_metadata_response
            .json()
            .await
            .expect("oidc4vci metadata json");
        assert_eq!(
            oidc4vci_metadata_payload["credential_issuer"],
            json!("https://issuer.wallet.example")
        );
        assert_eq!(
            oidc4vci_metadata_payload["nonce_endpoint"],
            json!("https://issuer.wallet.example/oidc4vci/nonce")
        );
        assert!(
            oidc4vci_metadata_payload["credential_configurations_supported"]["IdentityCredential"]
                .is_object()
        );

        let create_offer_response = client
            .post(format!("{gateway_url}/v1/auth/oidc4vci/credential-offers"))
            .json(&Oidc4VciCreateCredentialOfferRequest {
                credential_configuration_id: "IdentityCredential".to_string(),
                credential_subject_did: "did:dtg:dev:alice".to_string(),
                pre_authorized_code: Some("pre-offer-code-1".to_string()),
                issuer_state: Some("issuer-state-1".to_string()),
                tx_code: None,
                expires_in_seconds: Some(120),
            })
            .send()
            .await
            .expect("create credential offer response");
        assert_eq!(create_offer_response.status(), StatusCode::OK);
        let create_offer_payload: Value = create_offer_response
            .json()
            .await
            .expect("create credential offer payload");
        assert_eq!(create_offer_payload["offerId"], json!("offer-1"));
        assert_eq!(
            create_offer_payload["credentialOffer"]["credential_configuration_ids"],
            json!(["IdentityCredential"])
        );

        let get_offer_response = client
            .get(format!(
                "{gateway_url}/v1/auth/oidc4vci/credential-offers/offer-1"
            ))
            .send()
            .await
            .expect("get credential offer response");
        assert_eq!(get_offer_response.status(), StatusCode::OK);
        let get_offer_payload: Value = get_offer_response
            .json()
            .await
            .expect("get credential offer payload");
        assert_eq!(
            get_offer_payload["grants"]["urn:ietf:params:oauth:grant-type:pre-authorized_code"]["pre-authorized_code"],
            json!("pre-offer-code-1")
        );

        let credential_issue_response = client
            .post(format!("{gateway_url}/v1/auth/oidc4vci/credentials"))
            .header("authorization", "Bearer access-token-1")
            .json(&json!({
                "format": "dc+sd-jwt",
                "credentialConfigurationId": "IdentityCredential",
                "proofs": {
                    "jwt": ["a.b.c"]
                },
                "credentialSubject": {
                    "givenName": "Alice"
                }
            }))
            .send()
            .await
            .expect("issue credential response");
        assert_eq!(credential_issue_response.status(), StatusCode::OK);
        let credential_issue_payload: Value = credential_issue_response
            .json()
            .await
            .expect("issue credential payload");
        assert_eq!(credential_issue_payload["format"], json!("dc+sd-jwt"));
        assert_eq!(credential_issue_payload["deferred"], json!(false));
        assert_eq!(credential_issue_payload["credential"], Value::Null);
        assert_eq!(
            credential_issue_payload["credentials"][0]["format"],
            json!("dc+sd-jwt")
        );
        assert_eq!(
            credential_issue_payload["credentials"][0]["credential"],
            json!("stub-sd-jwt")
        );
        assert_eq!(credential_issue_payload["cNonce"], json!("nonce-next-1"));

        let nonce_response = client
            .get(format!("{gateway_url}/v1/auth/oidc4vci/nonce"))
            .header("authorization", "Bearer access-token-1")
            .send()
            .await
            .expect("nonce endpoint response");
        assert_eq!(nonce_response.status(), StatusCode::OK);
        let nonce_payload: Value = nonce_response.json().await.expect("nonce endpoint payload");
        assert_eq!(nonce_payload["c_nonce"], json!("nonce-next-2"));
        assert_eq!(nonce_payload["c_nonce_expires_in"], json!(120));

        let deferred_post_response = client
            .post(format!(
                "{gateway_url}{GATEWAY_OIDC4VCI_DEFERRED_CREDENTIALS_ROUTE}"
            ))
            .header("authorization", "Bearer access-token-1")
            .json(&json!({
                "transactionId": "tx-gateway-e2e"
            }))
            .send()
            .await
            .expect("deferred completion response");
        assert_eq!(deferred_post_response.status(), StatusCode::OK);
        let deferred_post_payload: Value = deferred_post_response
            .json()
            .await
            .expect("deferred completion payload");
        assert_eq!(deferred_post_payload["deferred"], json!(false));
        assert_eq!(
            deferred_post_payload["transactionId"],
            json!("tx-gateway-e2e")
        );

        let create_payload = Oidc4VpRequestObjectRequest {
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: None,
            response_mode: "direct_post".to_string(),
            nonce: "nonce-1".to_string(),
            state: "state-1".to_string(),
            session_id: "session-1".to_string(),
            scope: Some("openid".to_string()),
            audience: Some("wallet-ui".to_string()),
            presentation_definition: None,
            dcql: None,
            expires_in_seconds: Some(120),
        };
        let create_response = client
            .post(format!("{gateway_url}/v1/auth/oidc4vp/request-object"))
            .json(&create_payload)
            .send()
            .await
            .expect("create request-object response");
        assert_eq!(create_response.status(), StatusCode::OK);
        let created_payload: Value = create_response.json().await.expect("created payload");
        assert_eq!(created_payload["requestObjectId"], json!("req-1"));

        let validate_payload = Oidc4VpValidateRequestObjectRequest {
            request_object: "stub-request-object".to_string(),
            request_object_id: "req-1".to_string(),
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: None,
            nonce: "nonce-1".to_string(),
            state: "state-1".to_string(),
            session_id: "session-1".to_string(),
        };
        let validate_response = client
            .post(format!(
                "{gateway_url}/v1/auth/oidc4vp/request-object/validate"
            ))
            .json(&validate_payload)
            .send()
            .await
            .expect("validate request-object response");
        assert_eq!(validate_response.status(), StatusCode::OK);
        let validate_body: Value = validate_response.json().await.expect("validate json");
        assert_eq!(validate_body["valid"], json!(true));

        let direct_post_payload = Oidc4VpDirectPostResponseRequest {
            request_object_id: "req-1".to_string(),
            client_id: "wallet-ui".to_string(),
            response_uri: Some("http://localhost:3000/callback".to_string()),
            redirect_uri: None,
            nonce: "nonce-1".to_string(),
            state: "state-1".to_string(),
            session_id: "session-1".to_string(),
            transaction_id: "tx-1".to_string(),
            vp_token: "a.b.c".to_string(),
            presentation_submission: json!({
                "id": "submission-1",
                "descriptor_map": [{
                    "id": "cred-1",
                    "path": "$.vp_token",
                    "format": "jwt_vp_json"
                }]
            }),
        };
        let direct_post_response = client
            .post(format!(
                "{gateway_url}/v1/auth/oidc4vp/response/direct-post"
            ))
            .json(&direct_post_payload)
            .send()
            .await
            .expect("direct_post response");
        assert_eq!(direct_post_response.status(), StatusCode::OK);
        let direct_post_body: Value = direct_post_response
            .json()
            .await
            .expect("direct_post body json");
        assert_eq!(direct_post_body["accepted"], json!(true));
        assert_eq!(direct_post_body["mode"], json!("direct_post"));

        let direct_post_jwt_payload = Oidc4VpDirectPostJwtResponseRequest {
            response_jwt: "stub-jwt".to_string(),
        };
        let direct_post_jwt_response = client
            .post(format!(
                "{gateway_url}/v1/auth/oidc4vp/response/direct-post.jwt"
            ))
            .json(&direct_post_jwt_payload)
            .send()
            .await
            .expect("direct_post.jwt response");
        assert_eq!(direct_post_jwt_response.status(), StatusCode::OK);
        let direct_post_jwt_body: Value = direct_post_jwt_response
            .json()
            .await
            .expect("direct_post.jwt json body");
        assert_eq!(direct_post_jwt_body["accepted"], json!(true));
        assert_eq!(direct_post_jwt_body["mode"], json!("direct_post.jwt"));

        let refresh_response = client
            .post(format!("{gateway_url}/v1/auth/oidc4vp/session/refresh"))
            .json(&json!({
                "refreshToken": "refresh-token-1"
            }))
            .send()
            .await
            .expect("session refresh response");
        assert_eq!(refresh_response.status(), StatusCode::OK);
        let refresh_body: Value = refresh_response.json().await.expect("session refresh body");
        assert_eq!(refresh_body["sessionId"], json!("session-1"));
        assert_eq!(refresh_body["tokenType"], json!("Bearer"));

        let logout_response = client
            .post(format!("{gateway_url}/v1/auth/oidc4vp/session/logout"))
            .json(&json!({
                "sessionToken": "session-token-2"
            }))
            .send()
            .await
            .expect("session logout response");
        assert_eq!(logout_response.status(), StatusCode::OK);
        let logout_body: Value = logout_response.json().await.expect("session logout body");
        assert_eq!(logout_body["revoked"], json!(true));
        assert_eq!(logout_body["sessionId"], json!("session-1"));

        gateway_handle.abort();
        vc_handle.abort();
        oidc_handle.abort();
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn gateway_proxies_oidc4vci_deferred_credentials_with_deterministic_error_mapping() {
        let resolver_payload = json!({
            "document": {
                "id": "did:dtg:dev:alice",
                "updatedAt": "2026-02-13T00:00:00Z"
            },
            "metadata": {
                "version": 1,
                "deactivated": false
            }
        });
        let (resolver_url, resolver_handle) =
            spawn_resolver_stub(resolver_payload, Arc::new(AtomicUsize::new(0)), false).await;
        let (oidc_url, oidc_handle) = spawn_oidc_deferred_completion_stub().await;
        let (vc_url, vc_handle) = spawn_vc_stub().await;
        let (gateway_url, gateway_handle) =
            spawn_gateway(resolver_url, oidc_url, vc_url, 500, 0).await;
        let client = Client::new();

        let post_success = client
            .post(format!(
                "{gateway_url}{GATEWAY_OIDC4VCI_DEFERRED_CREDENTIALS_ROUTE}"
            ))
            .header("authorization", "Bearer access-token-1")
            .json(&json!({
                "transactionId": "tx-post-success"
            }))
            .send()
            .await
            .expect("deferred post success");
        assert_eq!(post_success.status(), StatusCode::OK);
        let post_success_payload: Value = post_success.json().await.expect("deferred post payload");
        assert_eq!(post_success_payload["deferred"], json!(false));
        assert_eq!(
            post_success_payload["credentials"][0]["credential"],
            json!("stub-sd-jwt-deferred")
        );

        let get_success = client
            .get(format!(
                "{gateway_url}{GATEWAY_OIDC4VCI_DEFERRED_CREDENTIALS_ROUTE}"
            ))
            .query(&[("transaction_id", "tx-get-success")])
            .header("authorization", "Bearer access-token-1")
            .send()
            .await
            .expect("deferred get success");
        assert_eq!(get_success.status(), StatusCode::OK);
        let get_success_payload: Value = get_success.json().await.expect("deferred get payload");
        assert_eq!(get_success_payload["deferred"], json!(false));

        let missing_auth = client
            .post(format!(
                "{gateway_url}{GATEWAY_OIDC4VCI_DEFERRED_CREDENTIALS_ROUTE}"
            ))
            .json(&json!({
                "transactionId": "tx-auth-fail"
            }))
            .send()
            .await
            .expect("missing auth response");
        assert_eq!(missing_auth.status(), StatusCode::UNAUTHORIZED);
        let missing_auth_payload: Value = missing_auth.json().await.expect("missing auth payload");
        assert_eq!(missing_auth_payload["error"], json!("invalid_token"));

        let mismatch = client
            .post(format!(
                "{gateway_url}{GATEWAY_OIDC4VCI_DEFERRED_CREDENTIALS_ROUTE}"
            ))
            .header("authorization", "Bearer access-token-1")
            .json(&json!({
                "transactionId": "tx-mismatch"
            }))
            .send()
            .await
            .expect("transaction mismatch response");
        assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);
        let mismatch_payload: Value = mismatch.json().await.expect("transaction mismatch payload");
        assert_eq!(mismatch_payload["error"], json!("invalid_request"));

        let replay_first = client
            .post(format!(
                "{gateway_url}{GATEWAY_OIDC4VCI_DEFERRED_CREDENTIALS_ROUTE}"
            ))
            .header("authorization", "Bearer access-token-1")
            .json(&json!({
                "transactionId": "tx-replay"
            }))
            .send()
            .await
            .expect("replay first response");
        assert_eq!(replay_first.status(), StatusCode::OK);

        let replay_second = client
            .post(format!(
                "{gateway_url}{GATEWAY_OIDC4VCI_DEFERRED_CREDENTIALS_ROUTE}"
            ))
            .header("authorization", "Bearer access-token-1")
            .json(&json!({
                "transactionId": "tx-replay"
            }))
            .send()
            .await
            .expect("replay second response");
        assert_eq!(replay_second.status(), StatusCode::CONFLICT);
        let replay_payload: Value = replay_second.json().await.expect("replay payload");
        assert_eq!(replay_payload["error"], json!("invalid_grant"));

        let upstream_failure = client
            .get(format!(
                "{gateway_url}{GATEWAY_OIDC4VCI_DEFERRED_CREDENTIALS_ROUTE}"
            ))
            .query(&[("transaction_id", "tx-upstream-failure")])
            .header("authorization", "Bearer access-token-1")
            .send()
            .await
            .expect("upstream failure response");
        assert_eq!(upstream_failure.status(), StatusCode::SERVICE_UNAVAILABLE);
        let upstream_failure_payload: Value = upstream_failure
            .json()
            .await
            .expect("upstream failure payload");
        assert_eq!(
            upstream_failure_payload["error"],
            json!("temporarily_unavailable")
        );
        assert_eq!(
            upstream_failure_payload["error_description"],
            json!("upstream deferred store unavailable")
        );

        gateway_handle.abort();
        vc_handle.abort();
        oidc_handle.abort();
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn gateway_preserves_oidc4vci_oauth_error_objects_for_credential_endpoints() {
        let resolver_payload = json!({
            "document": {
                "id": "did:dtg:dev:alice",
                "updatedAt": "2026-02-13T00:00:00Z"
            },
            "metadata": {
                "version": 1,
                "deactivated": false
            }
        });
        let (resolver_url, resolver_handle) =
            spawn_resolver_stub(resolver_payload, Arc::new(AtomicUsize::new(0)), false).await;
        let (vc_url, vc_handle) = spawn_vc_stub().await;

        let oidc_app = Router::new()
            .route("/healthz", get(|| async { Json(json!({"status":"ok"})) }))
            .route(
                "/oidc4vci/credentials",
                post(|| async {
                    (
                        StatusCode::BAD_REQUEST,
                        Json(json!({
                            "error": "invalid_proof",
                            "error_description": "proof.jwt nonce does not match c_nonce"
                        })),
                    )
                }),
            )
            .route(
                "/oidc4vci/deferred-credentials",
                get(|| async {
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({
                            "error": "invalid_token",
                            "error_description": "acceptance_token is invalid"
                        })),
                    )
                })
                .post(|| async {
                    (
                        StatusCode::CONFLICT,
                        Json(json!({
                            "error": "invalid_grant",
                            "error_description": "deferred transaction already consumed"
                        })),
                    )
                }),
            );
        let (oidc_url, oidc_handle) = spawn_server(oidc_app).await;
        let (gateway_url, gateway_handle) =
            spawn_gateway(resolver_url, oidc_url, vc_url, 500, 0).await;
        let client = Client::new();

        let credential_error = client
            .post(format!("{gateway_url}/v1/auth/oidc4vci/credentials"))
            .header("authorization", "Bearer access-token-1")
            .json(&json!({
                "format": "dc+sd-jwt",
                "credentialConfigurationId": "IdentityCredential",
                "proofs": {
                    "jwt": ["proof.jwt.value"]
                }
            }))
            .send()
            .await
            .expect("credential endpoint error response");
        assert_eq!(credential_error.status(), StatusCode::BAD_REQUEST);
        let credential_error_payload: Value = credential_error
            .json()
            .await
            .expect("credential endpoint error payload");
        assert_eq!(credential_error_payload["error"], json!("invalid_proof"));
        assert!(
            credential_error_payload["error_description"]
                .as_str()
                .is_some_and(|value| value.contains("nonce"))
        );

        let deferred_error = client
            .post(format!(
                "{gateway_url}{GATEWAY_OIDC4VCI_DEFERRED_CREDENTIALS_ROUTE}"
            ))
            .header("authorization", "Bearer access-token-1")
            .json(&json!({
                "transactionId": "tx-replay"
            }))
            .send()
            .await
            .expect("deferred endpoint error response");
        assert_eq!(deferred_error.status(), StatusCode::CONFLICT);
        let deferred_error_payload: Value = deferred_error
            .json()
            .await
            .expect("deferred endpoint error payload");
        assert_eq!(deferred_error_payload["error"], json!("invalid_grant"));
        assert!(
            deferred_error_payload["error_description"]
                .as_str()
                .is_some_and(|value| value.contains("consumed"))
        );

        let deferred_get_error = client
            .get(format!(
                "{gateway_url}{GATEWAY_OIDC4VCI_DEFERRED_CREDENTIALS_ROUTE}"
            ))
            .query(&[("transaction_id", "tx-1")])
            .header("authorization", "Bearer invalid-acceptance-token")
            .send()
            .await
            .expect("deferred get error response");
        assert_eq!(deferred_get_error.status(), StatusCode::UNAUTHORIZED);
        let deferred_get_error_payload: Value = deferred_get_error
            .json()
            .await
            .expect("deferred get error payload");
        assert_eq!(deferred_get_error_payload["error"], json!("invalid_token"));

        gateway_handle.abort();
        vc_handle.abort();
        oidc_handle.abort();
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn gateway_abuse_controls_reject_when_layered_limit_is_exceeded() {
        let resolver_payload = json!({
            "document": {
                "id": "did:dtg:dev:alice",
                "updatedAt": "2026-02-13T00:00:00Z"
            },
            "metadata": {
                "version": 1,
                "deactivated": false
            }
        });
        let (resolver_url, resolver_handle) =
            spawn_resolver_stub(resolver_payload, Arc::new(AtomicUsize::new(0)), false).await;
        let (oidc_url, oidc_handle) = spawn_oidc_stub().await;
        let (vc_url, vc_handle) = spawn_vc_stub().await;

        let state = AppState {
            http: build_http_client(),
            resolver_base_url: resolver_url,
            oidc_base_url: oidc_url,
            vc_base_url: vc_url,
            upstream_timeout: Duration::from_millis(500),
            upstream_retries: 0,
            abuse_limiter: test_abuse_limiter(1, 1),
        };
        let (gateway_url, gateway_handle) = spawn_server(build_app(state)).await;

        let client = Client::new();
        let request = || {
            client
                .get(format!("{gateway_url}/v1/auth/authorize"))
                .query(&[
                    ("response_type", "code"),
                    ("client_id", "wallet-ui"),
                    ("redirect_uri", "http://localhost:3000/callback"),
                    ("did", "did:dtg:dev:alice"),
                    ("domain", "wallet.local"),
                ])
                .header("x-forwarded-for", "203.0.113.10")
        };

        let first = request().send().await.expect("first authorize request");
        assert_eq!(first.status(), StatusCode::OK);

        let second = request().send().await.expect("second authorize request");
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        let body: ErrorResponse = second.json().await.expect("rate-limit response");
        assert_eq!(body.code, "429");

        gateway_handle.abort();
        vc_handle.abort();
        oidc_handle.abort();
        resolver_handle.abort();
    }

    #[tokio::test]
    async fn sqlite_abuse_limits_are_consistent_across_replicas() {
        let db_path = unique_sqlite_test_path("gateway-abuse-limit");
        let limiter_a = AbuseLimiter {
            backend: AbuseStoreBackend::Sqlite(
                SqliteAbuseStore::new(db_path.clone()).expect("sqlite backend a"),
            ),
            policy: AbusePolicy {
                burst_window_seconds: 60,
                burst_max_requests: 1,
                sustained_window_seconds: 60,
                sustained_max_requests: 1,
            },
            profile: AbuseProfile::Normal,
            cleanup_interval_seconds: 60,
            last_cleanup_at: Arc::new(RwLock::new(unix_now_seconds())),
        };
        let limiter_b = AbuseLimiter {
            backend: AbuseStoreBackend::Sqlite(
                SqliteAbuseStore::new(db_path.clone()).expect("sqlite backend b"),
            ),
            policy: AbusePolicy {
                burst_window_seconds: 60,
                burst_max_requests: 1,
                sustained_window_seconds: 60,
                sustained_max_requests: 1,
            },
            profile: AbuseProfile::Normal,
            cleanup_interval_seconds: 60,
            last_cleanup_at: Arc::new(RwLock::new(unix_now_seconds())),
        };

        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));

        limiter_a
            .enforce(
                "gateway_authorize",
                &headers,
                Some("wallet-ui"),
                Some("did:dtg:dev:alice"),
            )
            .await
            .expect("first request should pass");

        let second = limiter_b
            .enforce(
                "gateway_authorize",
                &headers,
                Some("wallet-ui"),
                Some("did:dtg:dev:alice"),
            )
            .await
            .expect_err("second request should be rejected across replica");
        assert!(matches!(second, ApiError::TooManyRequests(_)));

        let _ = fs::remove_file(db_path);
    }

    #[tokio::test]
    async fn redis_abuse_limits_are_consistent_across_replicas() {
        let Some(redis_url) = test_redis_url() else {
            eprintln!("skipping redis abuse replica test; TEST_REDIS_URL is not set");
            return;
        };
        let prefix = unique_redis_test_prefix("gateway-abuse-limit");
        purge_redis_prefix(&redis_url, &prefix).await;

        let limiter_a = AbuseLimiter {
            backend: AbuseStoreBackend::Redis(
                RedisAbuseStore::new(&redis_url, prefix.clone(), 1_000, 1)
                    .expect("redis backend a"),
            ),
            policy: AbusePolicy {
                burst_window_seconds: 60,
                burst_max_requests: 1,
                sustained_window_seconds: 60,
                sustained_max_requests: 1,
            },
            profile: AbuseProfile::Normal,
            cleanup_interval_seconds: 60,
            last_cleanup_at: Arc::new(RwLock::new(unix_now_seconds())),
        };
        let limiter_b = AbuseLimiter {
            backend: AbuseStoreBackend::Redis(
                RedisAbuseStore::new(&redis_url, prefix.clone(), 1_000, 1)
                    .expect("redis backend b"),
            ),
            policy: AbusePolicy {
                burst_window_seconds: 60,
                burst_max_requests: 1,
                sustained_window_seconds: 60,
                sustained_max_requests: 1,
            },
            profile: AbuseProfile::Normal,
            cleanup_interval_seconds: 60,
            last_cleanup_at: Arc::new(RwLock::new(unix_now_seconds())),
        };

        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.99"));

        limiter_a
            .enforce(
                "gateway_authorize",
                &headers,
                Some("wallet-ui"),
                Some("did:dtg:dev:alice"),
            )
            .await
            .expect("first request should pass");

        let second = limiter_b
            .enforce(
                "gateway_authorize",
                &headers,
                Some("wallet-ui"),
                Some("did:dtg:dev:alice"),
            )
            .await
            .expect_err("second request should be rejected across redis-backed replica");
        assert!(matches!(second, ApiError::TooManyRequests(_)));

        purge_redis_prefix(&redis_url, &prefix).await;
    }

    #[tokio::test]
    async fn redis_abuse_store_outage_fails_closed() {
        let limiter = AbuseLimiter {
            backend: AbuseStoreBackend::Redis(
                RedisAbuseStore::new(
                    "redis://127.0.0.1:1/",
                    unique_redis_test_prefix("gateway-abuse-outage"),
                    100,
                    0,
                )
                .expect("redis backend"),
            ),
            policy: AbusePolicy {
                burst_window_seconds: 60,
                burst_max_requests: 1,
                sustained_window_seconds: 60,
                sustained_max_requests: 1,
            },
            profile: AbuseProfile::Normal,
            cleanup_interval_seconds: 60,
            last_cleanup_at: Arc::new(RwLock::new(unix_now_seconds())),
        };

        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.11"));

        let error = limiter
            .enforce(
                "gateway_authorize",
                &headers,
                Some("wallet-ui"),
                Some("did:dtg:dev:alice"),
            )
            .await
            .expect_err("redis outage should fail closed");
        assert!(matches!(error, ApiError::ServiceUnavailable(_)));
    }

    async fn spawn_gateway(
        resolver_base_url: String,
        oidc_base_url: String,
        vc_base_url: String,
        timeout_ms: u64,
        retries: usize,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let state = AppState {
            http: build_http_client(),
            resolver_base_url,
            oidc_base_url,
            vc_base_url,
            upstream_timeout: Duration::from_millis(timeout_ms),
            upstream_retries: retries,
            abuse_limiter: test_abuse_limiter(10_000, 10_000),
        };
        let app = build_app(state);
        spawn_server(app).await
    }

    async fn spawn_resolver_stub(
        response_payload: Value,
        attempts: Arc<AtomicUsize>,
        fail_first_attempt: bool,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let payload = Arc::new(response_payload);
        let anchors = Arc::new(RwLock::new(HashMap::<String, Value>::new()));
        let resolver_app = Router::new()
            .route("/healthz", get(|| async { Json(json!({"status":"ok"})) }))
            .route(
                "/v1/dids/{did}",
                get({
                    let payload = Arc::clone(&payload);
                    let attempts = Arc::clone(&attempts);
                    move |Path(_did): Path<String>| {
                        let payload = Arc::clone(&payload);
                        let attempts = Arc::clone(&attempts);
                        async move {
                            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
                            if fail_first_attempt && attempt == 0 {
                                return (
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    Json(json!({"error":"transient"})),
                                );
                            }
                            (StatusCode::OK, Json((*payload).clone()))
                        }
                    }
                }),
            )
            .route(
                "/v1/anchors",
                post({
                    let anchors = Arc::clone(&anchors);
                    move |Json(request): Json<Value>| {
                        let anchors = Arc::clone(&anchors);
                        async move {
                            let Some(anchor_id) = request.get("anchorId").and_then(Value::as_str) else {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({"code":"400","message":"anchorId is required"})),
                                );
                            };
                            let mut anchors = anchors.write().await;
                            let version = anchors
                                .get(anchor_id)
                                .and_then(|value| value.get("version"))
                                .and_then(Value::as_u64)
                                .unwrap_or(0)
                                .saturating_add(1);
                            let anchor = json!({
                                "anchorId": anchor_id,
                                "owner": request.get("owner").and_then(Value::as_str).unwrap_or("unknown"),
                                "artifactType": request.get("artifactType").and_then(Value::as_u64).unwrap_or(0),
                                "encryptedReference": request.get("encryptedReference").and_then(Value::as_str).unwrap_or(""),
                                "contentHashHex": request.get("contentHashHex").and_then(Value::as_str).unwrap_or(""),
                                "status": request.get("status").and_then(Value::as_u64).unwrap_or(0),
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
                })
                .get({
                    let anchors = Arc::clone(&anchors);
                    move |uri: Uri| {
                        let anchors = Arc::clone(&anchors);
                        async move {
                            let owner = uri
                                .query()
                                .and_then(|query| {
                                    serde_urlencoded::from_str::<HashMap<String, String>>(query).ok()
                                })
                                .and_then(|params| params.get("owner").cloned())
                                .unwrap_or_default();
                            let anchors = anchors.read().await;
                            let mut filtered: Vec<Value> = anchors
                                .values()
                                .filter(|value| {
                                    owner.is_empty()
                                        || value.get("owner").and_then(Value::as_str) == Some(owner.as_str())
                                })
                                .cloned()
                                .collect();
                            filtered.sort_by(|left, right| {
                                left.get("anchorId")
                                    .and_then(Value::as_str)
                                    .cmp(&right.get("anchorId").and_then(Value::as_str))
                            });
                            (StatusCode::OK, Json(json!({"owner": owner, "anchors": filtered})))
                        }
                    }
                }),
            )
            .route(
                "/v1/anchors/{anchor_id}",
                get({
                    let anchors = Arc::clone(&anchors);
                    move |Path(anchor_id): Path<String>| {
                        let anchors = Arc::clone(&anchors);
                        async move {
                            let anchors = anchors.read().await;
                            if let Some(anchor) = anchors.get(anchor_id.as_str()) {
                                (StatusCode::OK, Json(json!({"anchor": anchor})))
                            } else {
                                (
                                    StatusCode::NOT_FOUND,
                                    Json(json!({"code":"404","message":"anchor not found"})),
                                )
                            }
                        }
                    }
                }),
            );
        spawn_server(resolver_app).await
    }

    async fn deferred_stub_completion_response(
        headers: HeaderMap,
        transaction_id: Option<String>,
        completion_attempts: Arc<RwLock<HashMap<String, usize>>>,
    ) -> (StatusCode, Json<Value>) {
        if headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            != Some("Bearer access-token-1")
        {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "invalid_token",
                    "error_description": "missing or invalid bearer token"
                })),
            );
        }

        let Some(transaction_id) = transaction_id.filter(|value| !value.trim().is_empty()) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "invalid_request",
                    "error_description": "transaction_id is required"
                })),
            );
        };

        if transaction_id == "tx-mismatch" {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "invalid_request",
                    "error_description": "deferred transaction binding does not match token subject/client"
                })),
            );
        }

        if transaction_id == "tx-upstream-failure" {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "error": "temporarily_unavailable",
                    "error_description": "upstream deferred store unavailable"
                })),
            );
        }

        let mut completion_attempts = completion_attempts.write().await;
        let attempts = completion_attempts
            .entry(transaction_id.clone())
            .or_insert(0);
        if *attempts > 0 {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "invalid_grant",
                    "error_description": "deferred transaction already consumed"
                })),
            );
        }
        *attempts += 1;

        (
            StatusCode::OK,
            Json(json!({
                "format": "dc+sd-jwt",
                "credential": null,
                "credentials": [{
                    "format": "dc+sd-jwt",
                    "credential": "stub-sd-jwt-deferred"
                }],
                "deferred": false,
                "transactionId": transaction_id,
                "acceptanceToken": null,
                "cNonce": "nonce-next-deferred",
                "cNonceExpiresIn": 120
            })),
        )
    }

    async fn spawn_oidc_deferred_completion_stub() -> (String, tokio::task::JoinHandle<()>) {
        let completion_attempts = Arc::new(RwLock::new(HashMap::<String, usize>::new()));
        let app = Router::new()
            .route("/healthz", get(|| async { Json(json!({"status":"ok"})) }))
            .route(
                "/oidc4vci/deferred-credentials",
                get({
                    let completion_attempts = Arc::clone(&completion_attempts);
                    move |headers: HeaderMap, Query(query): Query<HashMap<String, String>>| {
                        let completion_attempts = Arc::clone(&completion_attempts);
                        async move {
                            deferred_stub_completion_response(
                                headers,
                                query
                                    .get("transaction_id")
                                    .cloned()
                                    .or_else(|| query.get("transactionId").cloned()),
                                completion_attempts,
                            )
                            .await
                        }
                    }
                })
                .post({
                    let completion_attempts = Arc::clone(&completion_attempts);
                    move |headers: HeaderMap, Json(payload): Json<Value>| {
                        let completion_attempts = Arc::clone(&completion_attempts);
                        async move {
                            deferred_stub_completion_response(
                                headers,
                                payload
                                    .get("transactionId")
                                    .and_then(Value::as_str)
                                    .map(ToOwned::to_owned)
                                    .or_else(|| {
                                        payload
                                            .get("transaction_id")
                                            .and_then(Value::as_str)
                                            .map(ToOwned::to_owned)
                                    }),
                                completion_attempts,
                            )
                            .await
                        }
                    }
                }),
            );
        spawn_server(app).await
    }

    async fn spawn_oidc_stub() -> (String, tokio::task::JoinHandle<()>) {
        let app = Router::new()
            .route("/healthz", get(|| async { Json(json!({"status":"ok"})) }))
            .route(
                "/did/challenge",
                post(|| async { (StatusCode::OK, Json(json!({"challengeId":"1"}))) }),
            )
            .route(
                "/did/verify",
                post(|| async { (StatusCode::OK, Json(json!({"valid": true}))) }),
            )
            .route(
                "/token",
                post(|| async { (StatusCode::OK, Json(json!({"accessToken":"t"}))) }),
            )
            .route(
                "/authorize",
                get(|| async { (StatusCode::OK, Json(json!({"status":"challenge_required"}))) }),
            )
            .route(
                "/.well-known/openid-configuration/oidc4vp",
                get(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "issuer": "https://issuer.wallet.example",
                            "response_modes_supported": ["direct_post", "direct_post.jwt"],
                            "authorization_encryption_alg_values_supported": [],
                            "authorization_encryption_enc_values_supported": [],
                            "direct_post_jwt_encryption_supported": false
                        })),
                    )
                }),
            )
            .route(
                "/.well-known/openid-credential-issuer",
                get(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "credential_issuer": "https://issuer.wallet.example",
                            "credential_endpoint": "https://issuer.wallet.example/oidc4vci/credentials",
                            "nonce_endpoint": "https://issuer.wallet.example/oidc4vci/nonce",
                            "credential_offer_endpoint": "https://issuer.wallet.example/oidc4vci/credential-offers",
                            "credential_configurations_supported": {
                                "IdentityCredential": {
                                    "format": "dc+sd-jwt",
                                    "scope": "credential:IdentityCredential",
                                    "credential_signing_alg_values_supported": ["EdDSA"],
                                    "proof_types_supported": {
                                        "jwt": {
                                            "proof_signing_alg_values_supported": ["EdDSA"]
                                        }
                                    }
                                }
                            }
                        })),
                    )
                }),
            )
            .route(
                "/oidc4vci/credential-offers",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "offerId": "offer-1",
                            "credentialOfferUri": "openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fissuer.wallet.example%2Foidc4vci%2Fcredential-offers%2Foffer-1",
                            "credentialOfferEndpoint": "https://issuer.wallet.example/oidc4vci/credential-offers/offer-1",
                            "preAuthorizedCode": "pre-offer-code-1",
                            "expiresAt": "2026-02-16T00:00:00Z",
                            "credentialOffer": {
                                "credential_issuer": "https://issuer.wallet.example",
                                "credential_configuration_ids": ["IdentityCredential"],
                                "grants": {
                                    "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                                        "pre-authorized_code": "pre-offer-code-1"
                                    }
                                },
                                "credential_subject": {
                                    "id": "did:dtg:dev:alice"
                                }
                            }
                        })),
                    )
                }),
            )
            .route(
                "/oidc4vci/credential-offers/{offer_id}",
                get(|Path(_offer_id): Path<String>| async move {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "credential_issuer": "https://issuer.wallet.example",
                            "credential_configuration_ids": ["IdentityCredential"],
                            "grants": {
                                "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                                    "pre-authorized_code": "pre-offer-code-1"
                                }
                            },
                            "credential_subject": {
                                "id": "did:dtg:dev:alice"
                            }
                        })),
                    )
                }),
            )
            .route(
                "/oidc4vci/nonce",
                get(|headers: HeaderMap| async move {
                    if headers
                        .get(AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        != Some("Bearer access-token-1")
                    {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({
                                "error": "invalid_token"
                            })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "c_nonce": "nonce-next-2",
                            "c_nonce_expires_in": 120
                        })),
                    )
                })
                .post(|headers: HeaderMap| async move {
                    if headers
                        .get(AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        != Some("Bearer access-token-1")
                    {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({
                                "error": "invalid_token"
                            })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "c_nonce": "nonce-next-2",
                            "c_nonce_expires_in": 120
                        })),
                    )
                }),
            )
            .route(
                "/oidc4vci/credentials",
                post(|headers: HeaderMap| async move {
                    if headers
                        .get(AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        != Some("Bearer access-token-1")
                    {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({
                                "error": "invalid_token"
                            })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "format": "dc+sd-jwt",
                            "credential": null,
                            "credentials": [{
                                "format": "dc+sd-jwt",
                                "credential": "stub-sd-jwt"
                            }],
                            "deferred": false,
                            "transactionId": null,
                            "acceptanceToken": null,
                            "cNonce": "nonce-next-1",
                            "cNonceExpiresIn": 120
                        })),
                    )
                }),
            )
            .route(
                "/oidc4vci/deferred-credentials",
                get(
                    |headers: HeaderMap, Query(query): Query<HashMap<String, String>>| async move {
                        if headers
                            .get(AUTHORIZATION)
                            .and_then(|value| value.to_str().ok())
                            != Some("Bearer access-token-1")
                        {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({
                                    "error": "invalid_token"
                                })),
                            );
                        }

                        let Some(transaction_id) = query
                            .get("transaction_id")
                            .cloned()
                            .or_else(|| query.get("transactionId").cloned())
                        else {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({
                                    "error": "invalid_request",
                                    "error_description": "transaction_id is required"
                                })),
                            );
                        };

                        (
                            StatusCode::OK,
                            Json(json!({
                                "format": "dc+sd-jwt",
                                "credential": null,
                                "credentials": [{
                                    "format": "dc+sd-jwt",
                                    "credential": "stub-sd-jwt-deferred"
                                }],
                                "deferred": false,
                                "transactionId": transaction_id,
                                "acceptanceToken": null,
                                "cNonce": "nonce-next-deferred",
                                "cNonceExpiresIn": 120
                            })),
                        )
                    },
                )
                .post(|headers: HeaderMap, Json(payload): Json<Value>| async move {
                    if headers
                        .get(AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        != Some("Bearer access-token-1")
                    {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({
                                "error": "invalid_token"
                            })),
                        );
                    }

                    let Some(transaction_id) = payload
                        .get("transactionId")
                        .and_then(Value::as_str)
                        .or_else(|| payload.get("transaction_id").and_then(Value::as_str))
                    else {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({
                                "error": "invalid_request",
                                "error_description": "transaction_id is required"
                            })),
                        );
                    };

                    (
                        StatusCode::OK,
                        Json(json!({
                            "format": "dc+sd-jwt",
                            "credential": null,
                            "credentials": [{
                                "format": "dc+sd-jwt",
                                "credential": "stub-sd-jwt-deferred"
                            }],
                            "deferred": false,
                            "transactionId": transaction_id,
                            "acceptanceToken": null,
                            "cNonce": "nonce-next-deferred",
                            "cNonceExpiresIn": 120
                        })),
                    )
                }),
            )
            .route(
                "/oidc4vp/request-object",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "requestObject": "stub-request-object",
                            "requestUri": "urn:ietf:params:oauth:request_uri:req-1",
                            "requestObjectId": "req-1",
                            "transactionId": "tx-1",
                            "expiresAt": "2026-02-16T00:00:00Z",
                            "nonce": "nonce-1",
                            "state": "state-1",
                            "sessionId": "session-1"
                        })),
                    )
                }),
            )
            .route(
                "/oidc4vp/request-object/validate",
                post(|| async { (StatusCode::OK, Json(json!({"valid": true}))) }),
            )
            .route(
                "/oidc4vp/response/direct-post",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "accepted": true,
                            "mode": "direct_post",
                            "requestObjectId": "req-1",
                            "transactionId": "tx-1",
                            "verificationResult": "accepted",
                            "reason": null
                        })),
                    )
                }),
            )
            .route(
                "/oidc4vp/response/direct-post.jwt",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "accepted": true,
                            "mode": "direct_post.jwt",
                            "requestObjectId": "req-1",
                            "transactionId": "tx-1",
                            "verificationResult": "accepted",
                            "reason": null
                        })),
                    )
                }),
            )
            .route(
                "/oidc4vp/session/refresh",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "sessionId": "session-1",
                            "sessionToken": "session-token-2",
                            "refreshToken": "refresh-token-2",
                            "tokenType": "Bearer",
                            "expiresIn": 900,
                            "refreshExpiresIn": 3600,
                            "expiresAt": "2026-02-16T00:15:00Z",
                            "refreshExpiresAt": "2026-02-16T01:00:00Z",
                            "subjectDid": "did:dtg:dev:alice",
                            "clientId": "wallet-ui"
                        })),
                    )
                }),
            )
            .route(
                "/oidc4vp/session/logout",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "revoked": true,
                            "sessionId": "session-1",
                            "revokedAt": "2026-02-16T00:20:00Z",
                            "reason": null
                        })),
                    )
                }),
            );
        spawn_server(app).await
    }

    async fn spawn_vc_stub() -> (String, tokio::task::JoinHandle<()>) {
        let app = Router::new()
            .route("/healthz", get(|| async { Json(json!({"status":"ok"})) }))
            .route(
                "/v1/vc/issue",
                post(|| async { (StatusCode::OK, Json(json!({"jwt":"vc"}))) }),
            )
            .route(
                "/v1/vc/verify",
                post(|| async { (StatusCode::OK, Json(json!({"valid": true}))) }),
            )
            .route(
                "/v1/vc/revoke",
                post(|| async { (StatusCode::OK, Json(json!({"revoked": true}))) }),
            )
            .route(
                "/v1/vc/status/{credential_id}",
                get(|| async { (StatusCode::OK, Json(json!({"revoked": false}))) }),
            );
        spawn_server(app).await
    }

    async fn spawn_server(app: Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("local addr");
        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("test server should run");
        });

        (format!("http://{}", addr), handle)
    }

    fn test_abuse_limiter(burst_max_requests: u32, sustained_max_requests: u32) -> AbuseLimiter {
        AbuseLimiter {
            backend: AbuseStoreBackend::Memory(InMemoryAbuseStore::default()),
            policy: AbusePolicy {
                burst_window_seconds: 60,
                burst_max_requests,
                sustained_window_seconds: 300,
                sustained_max_requests,
            },
            profile: AbuseProfile::Normal,
            cleanup_interval_seconds: 60,
            last_cleanup_at: Arc::new(RwLock::new(unix_now_seconds())),
        }
    }

    fn unique_sqlite_test_path(prefix: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let mut path = std::env::temp_dir();
        path.push(format!("{prefix}-{nonce}-{}", std::process::id()));
        path.push("rate-limits.db");
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        path
    }

    fn test_redis_url() -> Option<String> {
        std::env::var("TEST_REDIS_URL").ok()
    }

    fn unique_redis_test_prefix(prefix: &str) -> String {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        format!("{prefix}:{nonce}:{}", std::process::id())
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
