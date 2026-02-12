use did_api_types::{ChallengeRequest, CreateDidRequest, VerifyRequest};
use reqwest::{Client, StatusCode};
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Clone)]
pub struct DidClient {
    http: Client,
    base_url: String,
}

impl DidClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            http: Client::new(),
            base_url: base_url.into(),
        }
    }

    pub async fn resolve_did(&self, did: &str) -> Result<Value, DidClientError> {
        let endpoint = format!("{}/v1/dids/{}", self.base_url, did);
        self.send_json(self.http.get(endpoint)).await
    }

    pub async fn create_did(&self, request: &CreateDidRequest) -> Result<Value, DidClientError> {
        let endpoint = format!("{}/v1/dids", self.base_url);
        self.send_json(self.http.post(endpoint).json(request)).await
    }

    pub async fn request_challenge(
        &self,
        request: &ChallengeRequest,
    ) -> Result<Value, DidClientError> {
        let endpoint = format!("{}/v1/auth/challenge", self.base_url);
        self.send_json(self.http.post(endpoint).json(request)).await
    }

    pub async fn verify_challenge(&self, request: &VerifyRequest) -> Result<Value, DidClientError> {
        let endpoint = format!("{}/v1/auth/verify", self.base_url);
        self.send_json(self.http.post(endpoint).json(request)).await
    }

    async fn send_json(&self, request: reqwest::RequestBuilder) -> Result<Value, DidClientError> {
        let response = request.send().await.map_err(DidClientError::Transport)?;
        let status = response.status();
        let body = response.text().await.map_err(DidClientError::Transport)?;

        if !status.is_success() {
            return Err(DidClientError::Http(status, body));
        }

        serde_json::from_str(&body).map_err(DidClientError::InvalidJson)
    }
}

#[derive(Debug, Error)]
pub enum DidClientError {
    #[error("http error: status={0}, body={1}")]
    Http(StatusCode, String),
    #[error(transparent)]
    Transport(#[from] reqwest::Error),
    #[error(transparent)]
    InvalidJson(#[from] serde_json::Error),
}
