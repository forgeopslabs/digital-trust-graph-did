use std::{net::SocketAddr, sync::Arc, time::Duration};

use async_graphql::{Context, EmptyMutation, EmptySubscription, Object, Schema, SimpleObject};
use async_graphql_axum::{GraphQLRequest, GraphQLResponse, GraphQLSubscription};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, HeaderName, Request, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use did_api_types::{ChallengeRequest, ErrorResponse, VerifyRequest};
use reqwest::Client;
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
}

const REQUEST_ID_HEADER: &str = "x-request-id";

type GatewaySchema = Schema<QueryRoot, EmptyMutation, EmptySubscription>;

#[derive(Clone)]
struct QueryRoot;

#[Object]
impl QueryRoot {
    async fn did(&self, ctx: &Context<'_>, did: String) -> async_graphql::Result<DidGraphView> {
        let state = ctx.data::<AppState>()?;
        let endpoint = format!("{}/v1/dids/{}", state.resolver_base_url, did);

        let response = state.http.get(endpoint).send().await?;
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

    let state = AppState {
        http: Client::new(),
        resolver_base_url: std::env::var("RESOLVER_BASE_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8081".to_string()),
        oidc_base_url: std::env::var("OIDC_BASE_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8082".to_string()),
    };

    let schema = Schema::build(QueryRoot, EmptyMutation, EmptySubscription)
        .data(state.clone())
        .finish();

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/dids/{did}", get(proxy_resolve_did))
        .route("/v1/auth/challenge", post(proxy_challenge))
        .route("/v1/auth/verify", post(proxy_verify))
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
        );

    let port = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(8080);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    info!(%addr, "starting api gateway");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind api gateway listener");

    axum::serve(listener, app).await.expect("run api gateway");
}

async fn healthz() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

async fn readyz(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    check_upstream_health(&state.http, &state.resolver_base_url, "resolver").await?;
    check_upstream_health(&state.http, &state.oidc_base_url, "oidc").await?;

    Ok(Json(json!({
        "status": "ready",
        "resolverBaseUrl": state.resolver_base_url,
        "oidcBaseUrl": state.oidc_base_url
    })))
}

async fn proxy_resolve_did(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(did): Path<String>,
) -> Result<Response, ApiError> {
    let endpoint = format!("{}/v1/dids/{}", state.resolver_base_url, did);
    let request_id = request_id_from_headers(&headers);
    forward_json(
        with_request_id(state.http.get(endpoint), request_id.as_deref())
            .send()
            .await,
    )
    .await
}

async fn proxy_challenge(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<ChallengeRequest>,
) -> Result<Response, ApiError> {
    let endpoint = format!("{}/did/challenge", state.oidc_base_url);
    let request_id = request_id_from_headers(&headers);
    forward_json(
        with_request_id(
            state.http.post(endpoint).json(&payload),
            request_id.as_deref(),
        )
        .send()
        .await,
    )
    .await
}

async fn proxy_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<VerifyRequest>,
) -> Result<Response, ApiError> {
    let endpoint = format!("{}/did/verify", state.oidc_base_url);
    let request_id = request_id_from_headers(&headers);
    forward_json(
        with_request_id(
            state.http.post(endpoint).json(&payload),
            request_id.as_deref(),
        )
        .send()
        .await,
    )
    .await
}

async fn forward_json(
    response: Result<reqwest::Response, reqwest::Error>,
) -> Result<Response, ApiError> {
    let response = response.map_err(|error| ApiError::Upstream(error.to_string()))?;
    let status = response.status();
    let body = response
        .text()
        .await
        .map_err(|error| ApiError::Upstream(error.to_string()))?;

    let value: Value = serde_json::from_str(&body).unwrap_or_else(|_| json!({ "raw": body }));
    Ok((status, Json(value)).into_response())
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
    NotReady(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            ApiError::Upstream(message) => (StatusCode::BAD_GATEWAY, message),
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

async fn check_upstream_health(
    http: &Client,
    base_url: &str,
    service_name: &str,
) -> Result<(), ApiError> {
    let endpoint = format!("{base_url}/healthz");
    let response = http
        .get(&endpoint)
        .timeout(Duration::from_secs(2))
        .send()
        .await
        .map_err(|error| {
            ApiError::NotReady(format!(
                "upstream {service_name} health check failed: {error}"
            ))
        })?;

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
