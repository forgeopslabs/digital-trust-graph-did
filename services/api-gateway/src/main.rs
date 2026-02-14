use std::{fmt, net::SocketAddr, sync::Arc, time::Duration};

use async_graphql::{Context, EmptyMutation, EmptySubscription, Object, Schema, SimpleObject};
use async_graphql_axum::{GraphQLRequest, GraphQLResponse, GraphQLSubscription};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, State},
    http::{
        HeaderMap, HeaderName, Request, StatusCode, Uri,
        header::{ACCEPT, CONTENT_TYPE, LOCATION},
    },
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use did_api_types::{
    ChallengeRequest, ErrorResponse, TokenRequest, VcIssueRequest, VcRevokeRequest,
    VcVerifyRequest, VerifyRequest,
};
use reqwest::{Client, redirect::Policy};
use serde::Deserialize;
use serde_json::{Value, json};
use tower_http::{
    cors::CorsLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};
use tracing::{error, info};

#[derive(Clone)]
struct AppState {
    http: Client,
    resolver_base_url: String,
    oidc_base_url: String,
    vc_base_url: String,
    upstream_timeout: Duration,
    upstream_retries: usize,
}

const REQUEST_ID_HEADER: &str = "x-request-id";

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
        .route("/v1/dids/{did}", get(proxy_resolve_did))
        .route("/v1/identifiers/{did}", get(proxy_resolve_identifier))
        .route("/v1/dereference", get(proxy_dereference))
        .route("/v1/auth/authorize", get(proxy_authorize))
        .route("/v1/auth/challenge", post(proxy_challenge))
        .route("/v1/auth/verify", post(proxy_verify))
        .route("/v1/auth/token", post(proxy_token))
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

    Ok(Json(json!({
        "status": "ready",
        "resolverBaseUrl": state.resolver_base_url,
        "oidcBaseUrl": state.oidc_base_url,
        "vcBaseUrl": state.vc_base_url,
        "upstreamTimeoutMs": state.upstream_timeout.as_millis(),
        "upstreamRetries": state.upstream_retries
    })))
}

async fn proxy_resolve_did(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(did): Path<String>,
) -> Result<Response, ApiError> {
    let endpoint = format!("{}/v1/dids/{}", state.resolver_base_url, did);
    proxy_upstream(&state, "resolver", headers, || state.http.get(&endpoint)).await
}

async fn proxy_resolve_identifier(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(did): Path<String>,
) -> Result<Response, ApiError> {
    let endpoint = format!("{}/v1/identifiers/{}", state.resolver_base_url, did);
    proxy_upstream(&state, "resolver", headers, || state.http.get(&endpoint)).await
}

async fn proxy_dereference(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Response, ApiError> {
    let endpoint = if let Some(query) = uri.query() {
        format!("{}/v1/dereference?{query}", state.resolver_base_url)
    } else {
        format!("{}/v1/dereference", state.resolver_base_url)
    };

    proxy_upstream(&state, "resolver", headers, || state.http.get(&endpoint)).await
}

async fn proxy_authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Response, ApiError> {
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
    let endpoint = format!("{}/token", state.oidc_base_url);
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
    let response = send_with_retry(state, service_name, || {
        let mut builder = with_request_id(make_request(), request_id.as_deref());
        if let Some(accept) = accept_header.clone() {
            builder = builder.header(ACCEPT, accept);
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
    Upstream(String),
    UpstreamTimeout(String),
    NotReady(String),
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::Upstream(message) => write!(f, "{message}"),
            ApiError::UpstreamTimeout(message) => write!(f, "{message}"),
            ApiError::NotReady(message) => write!(f, "{message}"),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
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
        routing::get,
    };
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
            );
        spawn_server(resolver_app).await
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
}
