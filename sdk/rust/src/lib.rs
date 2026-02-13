use std::time::Duration;

use did_api_types::{
    ChallengeRequest, ChallengeResponse, CreateDidRequest, DeactivateDidRequest, ErrorResponse,
    RecoverDidRequest, RotateKeyRequest, TokenRequest, TokenResponse, UpdateDidRequest,
    VcIssueRequest, VcIssueResponse, VcRevokeRequest, VcRevokeResponse, VcStatusResponse,
    VcVerifyRequest, VcVerifyResponse, VerifyRequest, VerifyResponse,
};
use did_core::{DidDocument, DidEvent};
use reqwest::{Client, Method, RequestBuilder, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;

#[derive(Debug, Clone)]
pub struct DidClientConfig {
    pub timeout: Duration,
    pub max_retries: usize,
}

impl Default for DidClientConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(2),
            max_retries: 1,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RequestOptions {
    pub idempotency_key: Option<String>,
    pub allow_retries: bool,
}

impl RequestOptions {
    pub fn retry_safe(idempotency_key: impl Into<String>) -> Self {
        Self {
            idempotency_key: Some(idempotency_key.into()),
            allow_retries: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DidClient {
    http: Client,
    base_url: String,
    config: DidClientConfig,
}

impl DidClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self::with_config(base_url, DidClientConfig::default())
    }

    pub fn with_config(base_url: impl Into<String>, config: DidClientConfig) -> Self {
        Self {
            http: Client::new(),
            base_url: base_url.into(),
            config,
        }
    }

    pub async fn resolve_did(&self, did: &str) -> Result<DidResolutionResponse, DidClientError> {
        self.send_json("resolve_did", true, || {
            self.http.get(self.endpoint(&format!("/v1/dids/{did}")))
        })
        .await
    }

    pub async fn resolve_did_at_block(
        &self,
        did: &str,
        at_block: u64,
    ) -> Result<DidResolutionResponse, DidClientError> {
        self.send_json("resolve_did_at_block", true, || {
            self.http
                .get(self.endpoint(&format!("/v1/dids/{did}")))
                .query(&[("atBlock", at_block)])
        })
        .await
    }

    pub async fn did_history(&self, did: &str) -> Result<DidHistoryResponse, DidClientError> {
        self.send_json("did_history", true, || {
            self.http
                .get(self.endpoint(&format!("/v1/dids/{did}/history")))
        })
        .await
    }

    pub async fn did_history_at_block(
        &self,
        did: &str,
        at_block: u64,
    ) -> Result<DidHistoryResponse, DidClientError> {
        self.send_json("did_history_at_block", true, || {
            self.http
                .get(self.endpoint(&format!("/v1/dids/{did}/history")))
                .query(&[("atBlock", at_block)])
        })
        .await
    }

    pub async fn create_did(
        &self,
        request: &CreateDidRequest,
    ) -> Result<DidRecordResponse, DidClientError> {
        self.create_did_with_options(request, &RequestOptions::default())
            .await
    }

    pub async fn create_did_with_options(
        &self,
        request: &CreateDidRequest,
        options: &RequestOptions,
    ) -> Result<DidRecordResponse, DidClientError> {
        self.send_json_with_options("create_did", Method::POST, request, options, || {
            self.http.post(self.endpoint("/v1/dids"))
        })
        .await
    }

    pub async fn update_did(
        &self,
        did: &str,
        request: &UpdateDidRequest,
    ) -> Result<DidRecordResponse, DidClientError> {
        self.send_json_with_options(
            "update_did",
            Method::PATCH,
            request,
            &RequestOptions::default(),
            || self.http.patch(self.endpoint(&format!("/v1/dids/{did}"))),
        )
        .await
    }

    pub async fn rotate_key(
        &self,
        did: &str,
        request: &RotateKeyRequest,
    ) -> Result<DidRecordResponse, DidClientError> {
        self.send_json_with_options(
            "rotate_key",
            Method::POST,
            request,
            &RequestOptions::default(),
            || {
                self.http
                    .post(self.endpoint(&format!("/v1/dids/{did}/rotate-key")))
            },
        )
        .await
    }

    pub async fn deactivate_did(
        &self,
        did: &str,
        request: &DeactivateDidRequest,
    ) -> Result<DidRecordResponse, DidClientError> {
        self.send_json_with_options(
            "deactivate_did",
            Method::POST,
            request,
            &RequestOptions::default(),
            || {
                self.http
                    .post(self.endpoint(&format!("/v1/dids/{did}/deactivate")))
            },
        )
        .await
    }

    pub async fn recover_did(
        &self,
        did: &str,
        request: &RecoverDidRequest,
    ) -> Result<DidRecordResponse, DidClientError> {
        self.send_json_with_options(
            "recover_did",
            Method::POST,
            request,
            &RequestOptions::default(),
            || {
                self.http
                    .post(self.endpoint(&format!("/v1/dids/{did}/recover")))
            },
        )
        .await
    }

    pub async fn request_challenge(
        &self,
        request: &ChallengeRequest,
    ) -> Result<ChallengeResponse, DidClientError> {
        self.send_json_with_options(
            "request_challenge",
            Method::POST,
            request,
            &RequestOptions::default(),
            || self.http.post(self.endpoint("/v1/auth/challenge")),
        )
        .await
    }

    pub async fn request_challenge_with_options(
        &self,
        request: &ChallengeRequest,
        options: &RequestOptions,
    ) -> Result<ChallengeResponse, DidClientError> {
        self.send_json_with_options("request_challenge", Method::POST, request, options, || {
            self.http.post(self.endpoint("/v1/auth/challenge"))
        })
        .await
    }

    pub async fn verify_challenge(
        &self,
        request: &VerifyRequest,
    ) -> Result<VerifyResponse, DidClientError> {
        self.send_json_with_options(
            "verify_challenge",
            Method::POST,
            request,
            &RequestOptions::default(),
            || self.http.post(self.endpoint("/v1/auth/verify")),
        )
        .await
    }

    pub async fn verify_challenge_with_options(
        &self,
        request: &VerifyRequest,
        options: &RequestOptions,
    ) -> Result<VerifyResponse, DidClientError> {
        self.send_json_with_options("verify_challenge", Method::POST, request, options, || {
            self.http.post(self.endpoint("/v1/auth/verify"))
        })
        .await
    }

    pub async fn exchange_token(
        &self,
        request: &TokenRequest,
    ) -> Result<TokenResponse, DidClientError> {
        self.send_json_with_options(
            "exchange_token",
            Method::POST,
            request,
            &RequestOptions::default(),
            || self.http.post(self.endpoint("/v1/auth/token")),
        )
        .await
    }

    pub async fn issue_vc(
        &self,
        request: &VcIssueRequest,
    ) -> Result<VcIssueResponse, DidClientError> {
        self.send_json_with_options(
            "issue_vc",
            Method::POST,
            request,
            &RequestOptions::default(),
            || self.http.post(self.endpoint("/v1/vc/issue")),
        )
        .await
    }

    pub async fn verify_vc(
        &self,
        request: &VcVerifyRequest,
    ) -> Result<VcVerifyResponse, DidClientError> {
        self.send_json_with_options(
            "verify_vc",
            Method::POST,
            request,
            &RequestOptions::default(),
            || self.http.post(self.endpoint("/v1/vc/verify")),
        )
        .await
    }

    pub async fn revoke_vc(
        &self,
        request: &VcRevokeRequest,
    ) -> Result<VcRevokeResponse, DidClientError> {
        self.send_json_with_options(
            "revoke_vc",
            Method::POST,
            request,
            &RequestOptions::default(),
            || self.http.post(self.endpoint("/v1/vc/revoke")),
        )
        .await
    }

    pub async fn vc_status(&self, credential_id: &str) -> Result<VcStatusResponse, DidClientError> {
        self.send_json("vc_status", true, || {
            self.http
                .get(self.endpoint(&format!("/v1/vc/status/{credential_id}")))
        })
        .await
    }

    fn endpoint(&self, path: &str) -> String {
        format!(
            "{}/{}",
            self.base_url.trim_end_matches('/'),
            path.trim_start_matches('/')
        )
    }

    async fn send_json_with_options<TReq, TResp, F>(
        &self,
        operation: &'static str,
        method: Method,
        payload: &TReq,
        options: &RequestOptions,
        make_request: F,
    ) -> Result<TResp, DidClientError>
    where
        TReq: Serialize,
        TResp: DeserializeOwned,
        F: Fn() -> RequestBuilder,
    {
        let retryable = options.allow_retries || method == Method::GET;
        let request_options = options.clone();
        self.send_json(operation, retryable, || {
            let request = make_request().json(payload);
            apply_request_options(request, &request_options)
        })
        .await
    }

    async fn send_json<T, F>(
        &self,
        operation: &'static str,
        retryable: bool,
        mut make_request: F,
    ) -> Result<T, DidClientError>
    where
        T: DeserializeOwned,
        F: FnMut() -> RequestBuilder,
    {
        let mut attempt = 0usize;
        loop {
            let response = make_request().timeout(self.config.timeout).send().await;
            match response {
                Ok(response) => {
                    let status = response.status();
                    if should_retry_status(status) && retryable && attempt < self.config.max_retries
                    {
                        attempt += 1;
                        continue;
                    }

                    if !status.is_success() {
                        let body = response.text().await.unwrap_or_else(|_| "".to_string());
                        return Err(http_error(operation, status, body));
                    }

                    let bytes = response
                        .bytes()
                        .await
                        .map_err(|source| DidClientError::Transport { operation, source })?;
                    return serde_json::from_slice::<T>(&bytes)
                        .map_err(|source| DidClientError::InvalidJson { operation, source });
                }
                Err(source) => {
                    let should_retry = retryable
                        && attempt < self.config.max_retries
                        && is_retryable_transport_error(&source);
                    if should_retry {
                        attempt += 1;
                        continue;
                    }
                    if source.is_timeout() {
                        return Err(DidClientError::Timeout {
                            operation,
                            timeout: self.config.timeout,
                        });
                    }
                    return Err(DidClientError::Transport { operation, source });
                }
            }
        }
    }
}

fn should_retry_status(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

fn is_retryable_transport_error(error: &reqwest::Error) -> bool {
    error.is_connect() || error.is_timeout() || error.is_request()
}

fn apply_request_options(builder: RequestBuilder, options: &RequestOptions) -> RequestBuilder {
    if let Some(idempotency_key) = options.idempotency_key.as_deref() {
        builder.header("Idempotency-Key", idempotency_key)
    } else {
        builder
    }
}

fn http_error(operation: &'static str, status: StatusCode, body: String) -> DidClientError {
    let parsed = serde_json::from_str::<ErrorResponse>(&body).ok();
    DidClientError::Http {
        operation,
        status,
        code: parsed.as_ref().map(|error| error.code.clone()),
        message: parsed.as_ref().map(|error| error.message.clone()),
        body,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DidRecordResponse {
    pub document: DidDocument,
    pub history: Vec<DidEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DidResolutionMetadata {
    pub version: u64,
    pub deactivated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DidResolutionResponse {
    pub document: DidDocument,
    pub metadata: DidResolutionMetadata,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DidHistoryResponse {
    pub events: Vec<DidEvent>,
}

#[derive(Debug, Error)]
pub enum DidClientError {
    #[error(
        "http error during {operation}: status={status}, code={code:?}, message={message:?}, body={body}"
    )]
    Http {
        operation: &'static str,
        status: StatusCode,
        code: Option<String>,
        message: Option<String>,
        body: String,
    },
    #[error("timeout during {operation} after {timeout:?}")]
    Timeout {
        operation: &'static str,
        timeout: Duration,
    },
    #[error("transport error during {operation}: {source}")]
    Transport {
        operation: &'static str,
        #[source]
        source: reqwest::Error,
    },
    #[error("invalid JSON during {operation}: {source}")]
    InvalidJson {
        operation: &'static str,
        #[source]
        source: serde_json::Error,
    },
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
        Json, Router,
        routing::{get, post},
    };
    use serde_json::json;

    #[tokio::test]
    async fn resolve_did_is_typed() {
        let app = Router::new().route(
            "/v1/dids/{did}",
            get(|| async {
                Json(json!({
                    "document": {
                        "id": "did:dtg:dev:alice",
                        "controller": "did:dtg:dev:alice",
                        "verificationMethod": [],
                        "authentication": [],
                        "assertionMethod": [],
                        "service": [],
                        "createdAt": "2026-01-01T00:00:00Z",
                        "updatedAt": "2026-01-01T00:00:00Z",
                        "version": 1,
                        "deactivated": false,
                        "recoveryCommitment": null
                    },
                    "metadata": { "version": 1, "deactivated": false }
                }))
            }),
        );
        let (base_url, server_handle) = spawn_server(app).await;

        let client = DidClient::new(base_url);
        let response = client
            .resolve_did("did:dtg:dev:alice")
            .await
            .expect("resolve");
        assert_eq!(response.document.id, "did:dtg:dev:alice");
        assert_eq!(response.metadata.version, 1);

        server_handle.abort();
    }

    #[tokio::test]
    async fn idempotent_get_retries_transient_failures() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let app = Router::new().route(
            "/v1/dids/{did}",
            get({
                let attempts = Arc::clone(&attempts);
                move || {
                    let attempts = Arc::clone(&attempts);
                    async move {
                        let current = attempts.fetch_add(1, Ordering::SeqCst);
                        if current == 0 {
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(json!({ "code": "500", "message": "transient"})),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "document": {
                                    "id": "did:dtg:dev:retry",
                                    "controller": "did:dtg:dev:retry",
                                    "verificationMethod": [],
                                    "authentication": [],
                                    "assertionMethod": [],
                                    "service": [],
                                    "createdAt": "2026-01-01T00:00:00Z",
                                    "updatedAt": "2026-01-01T00:00:00Z",
                                    "version": 1,
                                    "deactivated": false,
                                    "recoveryCommitment": null
                                },
                                "metadata": { "version": 1, "deactivated": false }
                            })),
                        )
                    }
                }
            }),
        );
        let (base_url, server_handle) = spawn_server(app).await;

        let client = DidClient::with_config(
            base_url,
            DidClientConfig {
                timeout: Duration::from_secs(1),
                max_retries: 1,
            },
        );
        let response = client
            .resolve_did("did:dtg:dev:retry")
            .await
            .expect("resolve");
        assert_eq!(response.document.id, "did:dtg:dev:retry");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);

        server_handle.abort();
    }

    #[tokio::test]
    async fn non_retry_safe_post_does_not_retry() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let app = Router::new().route(
            "/v1/auth/challenge",
            post({
                let attempts = Arc::clone(&attempts);
                move || {
                    let attempts = Arc::clone(&attempts);
                    async move {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"code":"500","message":"temporary failure"})),
                        )
                    }
                }
            }),
        );
        let (base_url, server_handle) = spawn_server(app).await;
        let client = DidClient::with_config(
            base_url,
            DidClientConfig {
                timeout: Duration::from_secs(1),
                max_retries: 2,
            },
        );

        let error = client
            .request_challenge(&ChallengeRequest {
                did: "did:dtg:dev:alice".to_string(),
                client_id: "wallet-ui".to_string(),
                domain: "wallet.local".to_string(),
                audience: None,
                redirect_uri: None,
                state: None,
                scope: None,
                nonce: None,
            })
            .await
            .expect_err("post should fail");

        assert!(matches!(error, DidClientError::Http { .. }));
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        server_handle.abort();
    }

    #[tokio::test]
    async fn retry_safe_post_with_idempotency_key_retries() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let app = Router::new().route(
            "/v1/auth/challenge",
            post({
                let attempts = Arc::clone(&attempts);
                move || {
                    let attempts = Arc::clone(&attempts);
                    async move {
                        let current = attempts.fetch_add(1, Ordering::SeqCst);
                        if current == 0 {
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(json!({"code":"500","message":"temporary failure"})),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "challengeId": "7d839f71-416f-4f4d-9323-4b55d6ed0fe5",
                                "nonce": "nonce-1",
                                "message": "did-auth",
                                "expiresAt": "2026-01-01T00:00:00Z"
                            })),
                        )
                    }
                }
            }),
        );
        let (base_url, server_handle) = spawn_server(app).await;
        let client = DidClient::with_config(
            base_url,
            DidClientConfig {
                timeout: Duration::from_secs(1),
                max_retries: 1,
            },
        );

        let challenge = client
            .request_challenge_with_options(
                &ChallengeRequest {
                    did: "did:dtg:dev:alice".to_string(),
                    client_id: "wallet-ui".to_string(),
                    domain: "wallet.local".to_string(),
                    audience: None,
                    redirect_uri: None,
                    state: None,
                    scope: None,
                    nonce: None,
                },
                &RequestOptions::retry_safe("challenge-1"),
            )
            .await
            .expect("challenge should succeed");

        assert_eq!(challenge.nonce, "nonce-1");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        server_handle.abort();
    }

    #[tokio::test]
    async fn vc_endpoints_are_typed() {
        let app = Router::new()
            .route(
                "/v1/vc/issue",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "jwt": "header.payload.signature",
                            "credentialId": "urn:uuid:vc-1",
                            "issuerDid": "did:dtg:issuer:kyc-authority",
                            "schemaId": "schema:dtg:kyc:v1",
                            "issuedAt": "2026-01-01T00:00:00Z",
                            "expiresAt": "2026-01-02T00:00:00Z"
                        })),
                    )
                }),
            )
            .route(
                "/v1/vc/verify",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "valid": true,
                            "revoked": false,
                            "statusKnown": true,
                            "issuerDid": "did:dtg:issuer:kyc-authority",
                            "credentialId": "urn:uuid:vc-1",
                            "schemaId": "schema:dtg:kyc:v1",
                            "reason": null
                        })),
                    )
                }),
            )
            .route(
                "/v1/vc/revoke",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "credentialId": "urn:uuid:vc-1",
                            "revoked": true,
                            "revokedAt": "2026-01-01T00:30:00Z",
                            "anchorIndex": 1,
                            "anchorHash": "abc123"
                        })),
                    )
                }),
            )
            .route(
                "/v1/vc/status/{credential_id}",
                get(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "credentialId": "urn:uuid:vc-1",
                            "issuerDid": "did:dtg:issuer:kyc-authority",
                            "schemaId": "schema:dtg:kyc:v1",
                            "issuedAt": "2026-01-01T00:00:00Z",
                            "expiresAt": "2026-01-02T00:00:00Z",
                            "revoked": true,
                            "revokedAt": "2026-01-01T00:30:00Z",
                            "revocationReason": "policy update",
                            "revocationAnchorIndex": 1,
                            "revocationAnchorHash": "abc123",
                            "anchorHeadIndex": 1,
                            "anchorHeadHash": "abc123"
                        })),
                    )
                }),
            );
        let (base_url, server_handle) = spawn_server(app).await;

        let client = DidClient::new(base_url);
        let issue = client
            .issue_vc(&VcIssueRequest {
                issuer_did: "did:dtg:issuer:kyc-authority".to_string(),
                verification_method_id: "did:dtg:issuer:kyc-authority#keys-1".to_string(),
                issuer_secret_key_multibase: "zSecret".to_string(),
                schema_id: "schema:dtg:kyc:v1".to_string(),
                credential_subject: json!({
                    "id": "did:dtg:subject:alice",
                    "givenName": "Alice",
                    "familyName": "Ng"
                }),
                additional_context: Vec::new(),
                credential_id: Some("urn:uuid:vc-1".to_string()),
                expires_in_seconds: Some(600),
            })
            .await
            .expect("issue vc");
        assert_eq!(issue.credential_id, "urn:uuid:vc-1");

        let verify = client
            .verify_vc(&VcVerifyRequest {
                jwt: issue.jwt.clone(),
                check_revocation: Some(true),
            })
            .await
            .expect("verify vc");
        assert!(verify.valid);

        let revoke = client
            .revoke_vc(&VcRevokeRequest {
                credential_id: "urn:uuid:vc-1".to_string(),
                issuer_did: "did:dtg:issuer:kyc-authority".to_string(),
                verification_method_id: "did:dtg:issuer:kyc-authority#keys-1".to_string(),
                issuer_secret_key_multibase: "zSecret".to_string(),
                reason: Some("policy update".to_string()),
            })
            .await
            .expect("revoke vc");
        assert!(revoke.revoked);

        let status = client.vc_status("urn:uuid:vc-1").await.expect("vc status");
        assert!(status.revoked);
        assert_eq!(status.revocation_anchor_index, Some(1));

        server_handle.abort();
    }

    async fn spawn_server(app: Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let address = listener.local_addr().expect("local address");
        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("test server should run");
        });

        (format!("http://{}", address), handle)
    }
}
