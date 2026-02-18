use std::time::Duration;

use did_api_types::{
    ChallengeRequest, ChallengeResponse, CreateDidRequest, DeactivateDidRequest,
    Oidc4VciCreateCredentialOfferRequest, Oidc4VciCredentialOfferResponse,
    Oidc4VciCredentialRequest, Oidc4VciCredentialResponse, Oidc4VciDeferredCredentialRequest,
    Oidc4VpDirectPostJwtResponseRequest, Oidc4VpDirectPostResponseRequest,
    Oidc4VpPresentationResponse, Oidc4VpRequestObjectRequest, Oidc4VpRequestObjectResponse,
    Oidc4VpValidateRequestObjectRequest, Oidc4VpValidateRequestObjectResponse, RecoverDidRequest,
    RotateKeyRequest, TokenRequest, TokenResponse, UpdateDidRequest, VcIssueRequest,
    VcIssueResponse, VcRevokeRequest, VcRevokeResponse, VcStatusResponse, VcVerifyRequest,
    VcVerifyResponse, VerifyRequest, VerifyResponse,
};
use did_core::{DidDocument, DidEvent};
use reqwest::{Client, Method, RequestBuilder, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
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

#[derive(Debug, Clone, Serialize)]
pub struct Oidc4VpDirectPostFormRequest {
    pub state: String,
    pub vp_token: String,
    pub presentation_submission: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Oidc4VpDirectPostJwtFormRequest {
    pub response: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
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

    pub async fn oidc4vp_metadata(&self) -> Result<Value, DidClientError> {
        self.send_json("oidc4vp_metadata", true, || {
            self.http.get(self.endpoint("/v1/auth/oidc4vp/metadata"))
        })
        .await
    }

    pub async fn oidc4vci_metadata(&self) -> Result<Value, DidClientError> {
        self.send_json("oidc4vci_metadata", true, || {
            self.http.get(self.endpoint("/v1/auth/oidc4vci/metadata"))
        })
        .await
    }

    pub async fn oidc4vp_create_request_object(
        &self,
        request: &Oidc4VpRequestObjectRequest,
    ) -> Result<Oidc4VpRequestObjectResponse, DidClientError> {
        self.send_json_with_options(
            "oidc4vp_create_request_object",
            Method::POST,
            request,
            &RequestOptions::default(),
            || {
                self.http
                    .post(self.endpoint("/v1/auth/oidc4vp/request-object"))
            },
        )
        .await
    }

    pub async fn oidc4vp_validate_request_object(
        &self,
        request: &Oidc4VpValidateRequestObjectRequest,
    ) -> Result<Oidc4VpValidateRequestObjectResponse, DidClientError> {
        self.send_json_with_options(
            "oidc4vp_validate_request_object",
            Method::POST,
            request,
            &RequestOptions::default(),
            || {
                self.http
                    .post(self.endpoint("/v1/auth/oidc4vp/request-object/validate"))
            },
        )
        .await
    }

    pub async fn oidc4vp_submit_direct_post(
        &self,
        request: &Oidc4VpDirectPostResponseRequest,
    ) -> Result<Oidc4VpPresentationResponse, DidClientError> {
        self.send_json_with_options(
            "oidc4vp_submit_direct_post",
            Method::POST,
            request,
            &RequestOptions::default(),
            || {
                self.http
                    .post(self.endpoint("/v1/auth/oidc4vp/response/direct-post"))
            },
        )
        .await
    }

    pub async fn oidc4vp_submit_direct_post_form(
        &self,
        request: &Oidc4VpDirectPostFormRequest,
    ) -> Result<Oidc4VpPresentationResponse, DidClientError> {
        let presentation_submission =
            serde_json::to_string(&request.presentation_submission).map_err(|source| {
                DidClientError::InvalidJson {
                    operation: "oidc4vp_submit_direct_post_form",
                    source,
                }
            })?;
        let state = request.state.clone();
        let vp_token = request.vp_token.clone();
        let id_token = request.id_token.clone();
        self.send_json("oidc4vp_submit_direct_post_form", false, || {
            let mut fields = vec![
                ("state".to_string(), state.clone()),
                ("vp_token".to_string(), vp_token.clone()),
                (
                    "presentation_submission".to_string(),
                    presentation_submission.clone(),
                ),
            ];
            if let Some(id_token) = id_token.clone() {
                fields.push(("id_token".to_string(), id_token));
            }
            self.http
                .post(self.endpoint("/v1/auth/oidc4vp/response/direct-post"))
                .form(&fields)
        })
        .await
    }

    pub async fn oidc4vp_submit_direct_post_jwt(
        &self,
        request: &Oidc4VpDirectPostJwtResponseRequest,
    ) -> Result<Oidc4VpPresentationResponse, DidClientError> {
        self.send_json_with_options(
            "oidc4vp_submit_direct_post_jwt",
            Method::POST,
            request,
            &RequestOptions::default(),
            || {
                self.http
                    .post(self.endpoint("/v1/auth/oidc4vp/response/direct-post.jwt"))
            },
        )
        .await
    }

    pub async fn oidc4vp_submit_direct_post_jwt_form(
        &self,
        request: &Oidc4VpDirectPostJwtFormRequest,
    ) -> Result<Oidc4VpPresentationResponse, DidClientError> {
        self.send_form_with_options(
            "oidc4vp_submit_direct_post_jwt_form",
            Method::POST,
            request,
            &RequestOptions::default(),
            || {
                self.http
                    .post(self.endpoint("/v1/auth/oidc4vp/response/direct-post.jwt"))
            },
        )
        .await
    }

    pub async fn oidc4vci_create_credential_offer(
        &self,
        request: &Oidc4VciCreateCredentialOfferRequest,
    ) -> Result<Oidc4VciCredentialOfferResponse, DidClientError> {
        self.send_json_with_options(
            "oidc4vci_create_credential_offer",
            Method::POST,
            request,
            &RequestOptions::default(),
            || {
                self.http
                    .post(self.endpoint("/v1/auth/oidc4vci/credential-offers"))
            },
        )
        .await
    }

    pub async fn oidc4vci_get_credential_offer(
        &self,
        offer_id: &str,
    ) -> Result<Value, DidClientError> {
        self.send_json("oidc4vci_get_credential_offer", true, || {
            self.http
                .get(self.endpoint(&format!("/v1/auth/oidc4vci/credential-offers/{offer_id}")))
        })
        .await
    }

    pub async fn oidc4vci_issue_credential(
        &self,
        access_token: &str,
        request: &Oidc4VciCredentialRequest,
    ) -> Result<Oidc4VciCredentialResponse, DidClientError> {
        self.oidc4vci_issue_credential_with_options(
            access_token,
            request,
            &RequestOptions::default(),
        )
        .await
    }

    pub async fn oidc4vci_issue_credential_with_options(
        &self,
        access_token: &str,
        request: &Oidc4VciCredentialRequest,
        options: &RequestOptions,
    ) -> Result<Oidc4VciCredentialResponse, DidClientError> {
        let request_options = options.clone();
        self.send_json("oidc4vci_issue_credential", options.allow_retries, || {
            let request = self
                .http
                .post(self.endpoint("/v1/auth/oidc4vci/credentials"))
                .bearer_auth(access_token)
                .json(request);
            apply_request_options(request, &request_options)
        })
        .await
    }

    pub async fn oidc4vci_get_deferred_credential(
        &self,
        access_token: &str,
        transaction_id: &str,
    ) -> Result<Oidc4VciCredentialResponse, DidClientError> {
        self.oidc4vci_get_deferred_credential_with_options(
            access_token,
            transaction_id,
            &RequestOptions::default(),
        )
        .await
    }

    pub async fn oidc4vci_get_deferred_credential_with_options(
        &self,
        access_token: &str,
        transaction_id: &str,
        options: &RequestOptions,
    ) -> Result<Oidc4VciCredentialResponse, DidClientError> {
        let request_options = options.clone();
        let transaction_id = transaction_id.trim().to_string();
        self.send_json("oidc4vci_get_deferred_credential", true, || {
            let request = self
                .http
                .get(self.endpoint("/v1/auth/oidc4vci/deferred-credentials"))
                .bearer_auth(access_token)
                .query(&[("transaction_id", transaction_id.as_str())]);
            apply_request_options(request, &request_options)
        })
        .await
    }

    pub async fn oidc4vci_complete_deferred_credential(
        &self,
        access_token: &str,
        request: &Oidc4VciDeferredCredentialRequest,
    ) -> Result<Oidc4VciCredentialResponse, DidClientError> {
        self.oidc4vci_complete_deferred_credential_with_options(
            access_token,
            request,
            &RequestOptions::default(),
        )
        .await
    }

    pub async fn oidc4vci_complete_deferred_credential_with_options(
        &self,
        access_token: &str,
        request: &Oidc4VciDeferredCredentialRequest,
        options: &RequestOptions,
    ) -> Result<Oidc4VciCredentialResponse, DidClientError> {
        let request_options = options.clone();
        self.send_json(
            "oidc4vci_complete_deferred_credential",
            options.allow_retries,
            || {
                let request = self
                    .http
                    .post(self.endpoint("/v1/auth/oidc4vci/deferred-credentials"))
                    .bearer_auth(access_token)
                    .json(request);
                apply_request_options(request, &request_options)
            },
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

    async fn send_form_with_options<TReq, TResp, F>(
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
            let request = make_request().form(payload);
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
    let parsed = serde_json::from_str::<Value>(&body).ok();
    let code = parsed
        .as_ref()
        .and_then(|payload| payload.get("code").and_then(Value::as_str))
        .or_else(|| {
            parsed
                .as_ref()
                .and_then(|payload| payload.get("error").and_then(Value::as_str))
        })
        .map(ToOwned::to_owned);
    let message = parsed
        .as_ref()
        .and_then(|payload| payload.get("message").and_then(Value::as_str))
        .or_else(|| {
            parsed
                .as_ref()
                .and_then(|payload| payload.get("error_description").and_then(Value::as_str))
        })
        .map(ToOwned::to_owned);
    DidClientError::Http {
        operation,
        status,
        code,
        message,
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
        collections::HashMap,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use super::*;
    use axum::{
        extract::Query,
        Json, Router,
        http::HeaderMap,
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
                code_challenge: None,
                code_challenge_method: None,
                authorization_details: None,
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
                    code_challenge: None,
                    code_challenge_method: None,
                    authorization_details: None,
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

    #[tokio::test]
    async fn oidc4vp_and_oidc4vci_endpoints_are_typed() {
        let app = Router::new()
            .route(
                "/v1/auth/oidc4vp/metadata",
                get(|| async {
                    Json(json!({
                        "issuer": "https://issuer.wallet.example",
                        "response_modes_supported": ["direct_post", "direct_post.jwt"],
                        "authorization_encryption_alg_values_supported": [],
                        "authorization_encryption_enc_values_supported": [],
                        "direct_post_jwt_encryption_supported": false,
                        "request_object_endpoint": "https://issuer.wallet.example/oidc4vp/request-object"
                    }))
                }),
            )
            .route(
                "/v1/auth/oidc4vci/metadata",
                get(|| async {
                    Json(json!({
                        "credential_issuer": "https://issuer.wallet.example",
                        "credential_endpoint": "https://issuer.wallet.example/oidc4vci/credentials",
                        "credential_offer_endpoint": "https://issuer.wallet.example/oidc4vci/credential-offers"
                    }))
                }),
            )
            .route(
                "/v1/auth/oidc4vp/request-object",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "requestObject": "eyJhbGciOiJFZERTQSJ9.payload.signature",
                            "requestUri": "urn:request:oidc4vp:req-1",
                            "requestObjectId": "req-1",
                            "transactionId": "tx-1",
                            "responseUri": "http://localhost:3000/callback",
                            "expiresAt": "2026-02-16T00:10:00Z",
                            "nonce": "nonce-1",
                            "state": "state-1",
                            "sessionId": "session-1"
                        })),
                    )
                }),
            )
            .route(
                "/v1/auth/oidc4vp/request-object/validate",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "valid": true,
                            "reason": null,
                            "claims": { "nonce": "nonce-1" }
                        })),
                    )
                }),
            )
            .route(
                "/v1/auth/oidc4vp/response/direct-post",
                post(|headers: HeaderMap, body: String| async move {
                    let content_type = headers
                        .get("content-type")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default();
                    if !content_type.starts_with("application/x-www-form-urlencoded") {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({
                                "code": "400",
                                "message": "direct-post expects form transport"
                            })),
                        );
                    }
                    if !body.contains("state=state-1")
                        || !body.contains("vp_token=a.b.c")
                        || !body.contains("presentation_submission=")
                    {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({
                                "code": "400",
                                "message": "direct-post form fields are missing"
                            })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "accepted": true,
                            "mode": "direct_post",
                            "requestObjectId": "req-1",
                            "transactionId": "tx-1",
                            "verificationResult": "verified",
                            "reason": null
                        })),
                    )
                }),
            )
            .route(
                "/v1/auth/oidc4vp/response/direct-post.jwt",
                post(|headers: HeaderMap, body: String| async move {
                    let content_type = headers
                        .get("content-type")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default();
                    if !content_type.starts_with("application/x-www-form-urlencoded") {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({
                                "code": "400",
                                "message": "direct-post.jwt expects form transport"
                            })),
                        );
                    }
                    if !body.contains("response=header.payload.signature")
                        || !body.contains("state=state-1")
                    {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({
                                "code": "400",
                                "message": "direct-post.jwt form fields are missing"
                            })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "accepted": true,
                            "mode": "direct_post.jwt",
                            "requestObjectId": "req-1",
                            "transactionId": "tx-1",
                            "verificationResult": "verified",
                            "reason": null
                        })),
                    )
                }),
            )
            .route(
                "/v1/auth/oidc4vci/credential-offers",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "offerId": "offer-1",
                            "credentialOfferUri": "openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fissuer.wallet.example%2Foidc4vci%2Fcredential-offers%2Foffer-1",
                            "credentialOfferEndpoint": "https://issuer.wallet.example/oidc4vci/credential-offers/offer-1",
                            "credentialOffer": {
                                "credential_issuer": "https://issuer.wallet.example",
                                "credential_configuration_ids": ["IdentityCredential"],
                                "grants": {
                                    "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                                        "pre-authorized_code": "pre-auth-1"
                                    }
                                }
                            },
                            "preAuthorizedCode": "pre-auth-1",
                            "expiresAt": "2026-02-16T00:10:00Z"
                        })),
                    )
                }),
            )
            .route(
                "/v1/auth/oidc4vci/credential-offers/{offer_id}",
                get(|| async {
                    Json(json!({
                        "credential_issuer": "https://issuer.wallet.example",
                        "credential_configuration_ids": ["IdentityCredential"],
                        "grants": {
                            "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                                "pre-authorized_code": "pre-auth-1"
                            }
                        }
                    }))
                }),
            )
            .route(
                "/v1/auth/oidc4vci/credentials",
                post(|headers: HeaderMap| async move {
                    let authorization = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    if authorization != "Bearer access-token-1" {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({
                                "code": "401",
                                "message": "missing authorization"
                            })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "format": "dc+sd-jwt",
                            "credential": "header.payload.signature",
                            "deferred": false,
                            "transactionId": null,
                            "acceptanceToken": null,
                            "cNonce": "nonce-2",
                            "cNonceExpiresIn": 300
                        })),
                    )
                }),
            )
            .route(
                "/v1/auth/oidc4vci/deferred-credentials",
                get(
                    |headers: HeaderMap, Query(query): Query<HashMap<String, String>>| async move {
                        let authorization = headers
                            .get("authorization")
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        if authorization != "Bearer access-token-1" {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({
                                    "code": "401",
                                    "message": "missing authorization"
                                })),
                            );
                        }

                        let transaction_id = query
                            .get("transaction_id")
                            .cloned()
                            .unwrap_or_default();
                        if transaction_id != "tx-deferred-get-1" {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({
                                    "code": "400",
                                    "message": "invalid transaction_id query"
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
                                    "credential": "header.deferred-get.signature"
                                }],
                                "deferred": false,
                                "transactionId": transaction_id,
                                "acceptanceToken": null,
                                "cNonce": "nonce-deferred-get",
                                "cNonceExpiresIn": 300
                            })),
                        )
                    },
                )
                .post(|headers: HeaderMap, Json(payload): Json<Value>| async move {
                    let authorization = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    if authorization != "Bearer access-token-1" {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({
                                "code": "401",
                                "message": "missing authorization"
                            })),
                        );
                    }

                    let transaction_id = payload
                        .get("transactionId")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    if transaction_id != "tx-deferred-post-1" {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({
                                "code": "400",
                                "message": "invalid deferred completion payload"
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
                                "credential": "header.deferred-post.signature"
                            }],
                            "deferred": false,
                            "transactionId": transaction_id,
                            "acceptanceToken": null,
                            "cNonce": "nonce-deferred-post",
                            "cNonceExpiresIn": 300
                        })),
                    )
                }),
            );
        let (base_url, server_handle) = spawn_server(app).await;

        let client = DidClient::new(base_url);
        let oidc4vp_metadata = client.oidc4vp_metadata().await.expect("oidc4vp metadata");
        assert_eq!(
            oidc4vp_metadata["issuer"],
            json!("https://issuer.wallet.example")
        );
        assert_eq!(
            oidc4vp_metadata["direct_post_jwt_encryption_supported"],
            json!(false)
        );

        let oidc4vci_metadata = client.oidc4vci_metadata().await.expect("oidc4vci metadata");
        assert_eq!(
            oidc4vci_metadata["credential_issuer"],
            json!("https://issuer.wallet.example")
        );

        let request_object = client
            .oidc4vp_create_request_object(&Oidc4VpRequestObjectRequest {
                client_id: "wallet-ui".to_string(),
                response_uri: Some("http://localhost:3000/callback".to_string()),
                redirect_uri: None,
                response_mode: "direct_post".to_string(),
                nonce: "nonce-1".to_string(),
                state: "state-1".to_string(),
                session_id: "session-1".to_string(),
                scope: Some("openid did_auth".to_string()),
                audience: None,
                presentation_definition: None,
                dcql: Some(json!({
                    "credentials": [{
                        "id": "descriptor-1"
                    }]
                })),
                expires_in_seconds: Some(300),
            })
            .await
            .expect("create request-object");
        assert_eq!(request_object.request_object_id, "req-1");

        let validated = client
            .oidc4vp_validate_request_object(&Oidc4VpValidateRequestObjectRequest {
                request_object: request_object.request_object.clone(),
                request_object_id: request_object.request_object_id.clone(),
                client_id: "wallet-ui".to_string(),
                response_uri: Some("http://localhost:3000/callback".to_string()),
                redirect_uri: None,
                nonce: "nonce-1".to_string(),
                state: "state-1".to_string(),
                session_id: "session-1".to_string(),
            })
            .await
            .expect("validate request-object");
        assert!(validated.valid);

        let direct_post = client
            .oidc4vp_submit_direct_post_form(&Oidc4VpDirectPostFormRequest {
                state: "state-1".to_string(),
                vp_token: "a.b.c".to_string(),
                presentation_submission: json!({
                    "id": "ps-1",
                    "descriptor_map": [{
                        "id": "descriptor-1",
                        "path": "$.vp_token",
                        "format": "jwt_vp_json"
                    }]
                }),
                id_token: None,
            })
            .await
            .expect("submit direct-post");
        assert!(direct_post.accepted);

        let direct_post_jwt = client
            .oidc4vp_submit_direct_post_jwt_form(&Oidc4VpDirectPostJwtFormRequest {
                response: "header.payload.signature".to_string(),
                state: Some("state-1".to_string()),
            })
            .await
            .expect("submit direct-post jwt");
        assert_eq!(direct_post_jwt.mode, "direct_post.jwt");

        let offer = client
            .oidc4vci_create_credential_offer(&Oidc4VciCreateCredentialOfferRequest {
                credential_configuration_id: "IdentityCredential".to_string(),
                credential_subject_did: "did:dtg:dev:alice".to_string(),
                pre_authorized_code: None,
                issuer_state: None,
                tx_code: None,
                expires_in_seconds: Some(300),
            })
            .await
            .expect("create credential offer");
        assert_eq!(offer.offer_id, "offer-1");

        let offer_document = client
            .oidc4vci_get_credential_offer("offer-1")
            .await
            .expect("get offer");
        assert_eq!(
            offer_document["credential_issuer"],
            json!("https://issuer.wallet.example")
        );

        let credential = client
            .oidc4vci_issue_credential(
                "access-token-1",
                &Oidc4VciCredentialRequest {
                    format: "dc+sd-jwt".to_string(),
                    credential_configuration_id: Some("IdentityCredential".to_string()),
                    credential_configuration_ids: None,
                    credential_identifier: None,
                    credential_identifiers: None,
                    proof: did_api_types::Oidc4VciCredentialProof::default(),
                    proofs: Some(did_api_types::Oidc4VciCredentialProofSet {
                        jwt: vec!["proof.jwt.value".to_string()],
                    }),
                    credential_subject: Some(json!({"id": "did:dtg:dev:alice"})),
                    deferred: Some(false),
                },
            )
            .await
            .expect("issue credential");
        assert_eq!(credential.c_nonce.as_deref(), Some("nonce-2"));

        let deferred_post = client
            .oidc4vci_complete_deferred_credential(
                "access-token-1",
                &Oidc4VciDeferredCredentialRequest {
                    transaction_id: "tx-deferred-post-1".to_string(),
                },
            )
            .await
            .expect("deferred post completion");
        assert_eq!(
            deferred_post.credentials.as_ref().map(Vec::len),
            Some(1),
            "deferred post should return one credential entry"
        );
        assert_eq!(
            deferred_post.transaction_id.as_deref(),
            Some("tx-deferred-post-1")
        );
        assert_eq!(deferred_post.c_nonce.as_deref(), Some("nonce-deferred-post"));

        let deferred_get = client
            .oidc4vci_get_deferred_credential("access-token-1", "tx-deferred-get-1")
            .await
            .expect("deferred get completion");
        assert_eq!(
            deferred_get.credentials.as_ref().map(Vec::len),
            Some(1),
            "deferred get should return one credential entry"
        );
        assert_eq!(
            deferred_get.transaction_id.as_deref(),
            Some("tx-deferred-get-1")
        );
        assert_eq!(deferred_get.c_nonce.as_deref(), Some("nonce-deferred-get"));

        server_handle.abort();
    }

    #[tokio::test]
    async fn oidc4vci_issue_credential_propagates_http_error() {
        let app = Router::new().route(
            "/v1/auth/oidc4vci/credentials",
            post(|| async {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": "invalid_token",
                        "error_description": "invalid access token"
                    })),
                )
            }),
        );
        let (base_url, server_handle) = spawn_server(app).await;

        let client = DidClient::new(base_url);
        let error = client
            .oidc4vci_issue_credential(
                "bad-token",
                &Oidc4VciCredentialRequest {
                    format: "dc+sd-jwt".to_string(),
                    credential_configuration_id: Some("IdentityCredential".to_string()),
                    credential_configuration_ids: None,
                    credential_identifier: None,
                    credential_identifiers: None,
                    proof: did_api_types::Oidc4VciCredentialProof::default(),
                    proofs: Some(did_api_types::Oidc4VciCredentialProofSet {
                        jwt: vec!["proof.jwt.value".to_string()],
                    }),
                    credential_subject: None,
                    deferred: Some(false),
                },
            )
            .await
            .expect_err("issue credential should fail");

        assert!(matches!(
            error,
            DidClientError::Http {
                status: StatusCode::UNAUTHORIZED,
                code: Some(ref code),
                message: Some(ref message),
                ..
            } if code == "invalid_token" && message.contains("invalid access token")
        ));

        server_handle.abort();
    }

    #[tokio::test]
    async fn oidc4vci_deferred_methods_propagate_http_errors() {
        let app = Router::new().route(
            "/v1/auth/oidc4vci/deferred-credentials",
            get(|| async {
                (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "error": "invalid_grant",
                        "error_description": "deferred transaction already consumed"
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
        let (base_url, server_handle) = spawn_server(app).await;

        let client = DidClient::new(base_url);

        let post_error = client
            .oidc4vci_complete_deferred_credential(
                "access-token-1",
                &Oidc4VciDeferredCredentialRequest {
                    transaction_id: "tx-1".to_string(),
                },
            )
            .await
            .expect_err("deferred post should fail");
        assert!(matches!(
            post_error,
            DidClientError::Http {
                status: StatusCode::CONFLICT,
                code: Some(ref code),
                ..
            } if code == "invalid_grant"
        ));

        let get_error = client
            .oidc4vci_get_deferred_credential("access-token-1", "tx-1")
            .await
            .expect_err("deferred get should fail");
        assert!(matches!(
            get_error,
            DidClientError::Http {
                status: StatusCode::CONFLICT,
                code: Some(ref code),
                ..
            } if code == "invalid_grant"
        ));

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
