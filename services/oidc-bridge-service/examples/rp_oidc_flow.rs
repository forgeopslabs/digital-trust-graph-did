use base64::Engine;
use did_api_types::{ChallengeRequest, TokenRequest, VerifyRequest};
use ed25519_dalek::{Signer, SigningKey};
use reqwest::{Client, Url, redirect::Policy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let resolver_base_url =
        std::env::var("RESOLVER_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:8081".to_string());
    let oidc_base_url =
        std::env::var("OIDC_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:8082".to_string());

    let client = Client::new();
    let no_redirect_client = Client::builder().redirect(Policy::none()).build()?;

    let did = "did:dtg:dev:rp-sample:alice";
    let method_id = format!("{did}#key-1");
    let client_id = "rp-sample-client";
    let domain = "rp.local";
    let redirect_uri = "http://localhost:3000/callback";
    let state = "sample-state";
    let scope = "openid did_auth";
    let nonce = "sample-oidc-nonce";
    let code_verifier = "pkce-verifier-1234567890123456789012345678901234567890123";
    let code_challenge = build_pkce_s256(code_verifier);

    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let public_key_multibase = multibase::encode(
        multibase::Base::Base58Btc,
        signing_key.verifying_key().to_bytes(),
    );

    ensure_sample_did(
        &client,
        &resolver_base_url,
        did,
        &method_id,
        &public_key_multibase,
    )
    .await?;

    let authorize_url = Url::parse_with_params(
        &format!("{oidc_base_url}/authorize"),
        &[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("scope", scope),
            ("state", state),
            ("nonce", nonce),
            ("did", did),
            ("domain", domain),
            ("code_challenge", &code_challenge),
            ("code_challenge_method", "S256"),
        ],
    )?;
    let authorize_bootstrap: Value = client
        .get(authorize_url.clone())
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    println!("authorize bootstrap: {}", authorize_bootstrap);

    let challenge_request = ChallengeRequest {
        did: did.to_string(),
        client_id: client_id.to_string(),
        domain: domain.to_string(),
        audience: Some(client_id.to_string()),
        redirect_uri: Some(redirect_uri.to_string()),
        state: Some(state.to_string()),
        scope: Some(scope.to_string()),
        nonce: Some(nonce.to_string()),
        code_challenge: Some(code_challenge.clone()),
        code_challenge_method: Some("S256".to_string()),
        authorization_details: None,
    };
    let challenge_response: Value = client
        .post(format!("{oidc_base_url}/did/challenge"))
        .json(&challenge_request)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    let challenge_id = challenge_response
        .get("challengeId")
        .and_then(Value::as_str)
        .ok_or("challengeId missing")?
        .to_string();
    let challenge_message = challenge_response
        .get("message")
        .and_then(Value::as_str)
        .ok_or("challenge message missing")?;

    let signature = signing_key.sign(challenge_message.as_bytes());
    let signature_base64 = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());

    let verify_request = VerifyRequest {
        challenge_id: challenge_id.parse()?,
        did: did.to_string(),
        signature_base64,
        verification_method_id: method_id.clone(),
    };
    let verify_response: Value = client
        .post(format!("{oidc_base_url}/did/verify"))
        .json(&verify_request)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    println!("verify response: {}", verify_response);

    let authorization_code = verify_response
        .get("authorizationCode")
        .and_then(Value::as_str)
        .ok_or("authorizationCode missing")?
        .to_string();

    let authorize_redirect_url = Url::parse_with_params(
        &format!("{oidc_base_url}/authorize"),
        &[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("state", state),
            ("scope", scope),
            ("nonce", nonce),
            ("code_challenge", &code_challenge),
            ("code_challenge_method", "S256"),
            ("code", &authorization_code),
        ],
    )?;
    let redirect_response = no_redirect_client
        .get(authorize_redirect_url)
        .send()
        .await?;
    let location = redirect_response
        .headers()
        .get("location")
        .and_then(|value| value.to_str().ok())
        .ok_or("missing redirect location header")?;
    println!("authorize redirect location: {location}");

    let token_request = TokenRequest {
        grant_type: "authorization_code".to_string(),
        code: Some(authorization_code),
        pre_authorized_code: None,
        tx_code: None,
        client_id: client_id.to_string(),
        client_secret: None,
        redirect_uri: Some(redirect_uri.to_string()),
        code_verifier: Some(code_verifier.to_string()),
        c_nonce: None,
    };
    let token_response: Value = client
        .post(format!("{oidc_base_url}/token"))
        .json(&token_request)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    println!("token response: {}", token_response);

    Ok(())
}

async fn ensure_sample_did(
    client: &Client,
    resolver_base_url: &str,
    did: &str,
    method_id: &str,
    public_key_multibase: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let payload = json!({
        "did": did,
        "controller": did,
        "verificationMethod": [{
            "id": method_id,
            "controller": did,
            "keyType": "ed25519",
            "publicKeyMultibase": public_key_multibase
        }],
        "authentication": [method_id],
        "assertionMethod": [method_id],
        "service": [],
        "recoveryCommitment": "sample-recovery-commitment",
        "actor": did
    });

    let response = client
        .post(format!("{resolver_base_url}/v1/dids"))
        .json(&payload)
        .send()
        .await?;
    let status = response.status();

    if status.is_success() {
        return Ok(());
    }

    if status == reqwest::StatusCode::CONFLICT {
        return Ok(());
    }

    let body = response.text().await.unwrap_or_else(|_| "".to_string());
    Err(format!("failed to create sample DID: status={status} body={body}").into())
}

fn build_pkce_s256(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}
