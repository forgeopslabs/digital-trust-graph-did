use std::{sync::Arc, time::Instant};

use base64::Engine;
use chrono::Utc;
use did_api_types::{
    ChallengeRequest, ChallengeResponse, CreateDidRequest, VerifyRequest, VerifyResponse,
};
use did_core::{KeyType, VerificationMethod};
use ed25519_dalek::{Signer, SigningKey};
use reqwest::{Client, StatusCode};
use serde::Serialize;
use tokio::sync::Semaphore;

const DEFAULT_RESOLVER_BASE_URL: &str = "http://127.0.0.1:8081";
const DEFAULT_OIDC_BASE_URL: &str = "http://127.0.0.1:8082";
const DEFAULT_CONCURRENCY: u64 = 25;
const DEFAULT_ITERATIONS: u64 = 250;

#[derive(Debug, Clone)]
struct LoadConfig {
    resolver_base_url: String,
    oidc_base_url: String,
    concurrency: u64,
    iterations: u64,
}

impl LoadConfig {
    fn from_env_and_args() -> Self {
        let args: Vec<String> = std::env::args().collect();
        Self {
            resolver_base_url: std::env::var("RESOLVER_BASE_URL")
                .unwrap_or_else(|_| DEFAULT_RESOLVER_BASE_URL.to_string()),
            oidc_base_url: std::env::var("OIDC_BASE_URL")
                .unwrap_or_else(|_| DEFAULT_OIDC_BASE_URL.to_string()),
            concurrency: parse_flag_u64(&args, "--concurrency", DEFAULT_CONCURRENCY),
            iterations: parse_flag_u64(&args, "--iterations", DEFAULT_ITERATIONS),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ScenarioMetrics {
    name: String,
    total_requests: u64,
    successful_requests: u64,
    success_rate: f64,
    duration_ms: u128,
    throughput_rps: f64,
    latency_p50_ms: f64,
    latency_p95_ms: f64,
    latency_p99_ms: f64,
    latency_avg_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct LoadBaselineReport {
    generated_at: String,
    resolver_base_url: String,
    oidc_base_url: String,
    concurrency: u64,
    iterations: u64,
    resolver_scenario: ScenarioMetrics,
    auth_scenario: ScenarioMetrics,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = LoadConfig::from_env_and_args();
    let client = Client::new();

    let did = "did:dtg:perf:load".to_string();
    let method_id = format!("{did}#key-1");
    let signing_key_bytes = [19u8; 32];
    let signing_key = SigningKey::from_bytes(&signing_key_bytes);
    let public_key_multibase = multibase::encode(
        multibase::Base::Base58Btc,
        signing_key.verifying_key().to_bytes(),
    );

    ensure_did(
        &client,
        &config.resolver_base_url,
        &did,
        &method_id,
        &public_key_multibase,
    )
    .await?;

    let resolver_scenario = run_resolver_scenario(
        &client,
        &config.resolver_base_url,
        &did,
        config.concurrency,
        config.iterations,
    )
    .await;

    let auth_scenario = run_auth_scenario(
        &client,
        &config.oidc_base_url,
        &did,
        &method_id,
        &signing_key_bytes,
        config.concurrency,
        config.iterations,
    )
    .await;

    let report = LoadBaselineReport {
        generated_at: Utc::now().to_rfc3339(),
        resolver_base_url: config.resolver_base_url,
        oidc_base_url: config.oidc_base_url,
        concurrency: config.concurrency,
        iterations: config.iterations,
        resolver_scenario,
        auth_scenario,
    };

    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

async fn ensure_did(
    client: &Client,
    resolver_base_url: &str,
    did: &str,
    method_id: &str,
    public_key_multibase: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let request = CreateDidRequest {
        did: did.to_string(),
        controller: Some(did.to_string()),
        controllers: vec![],
        also_known_as: vec![],
        verification_method: vec![VerificationMethod {
            id: method_id.to_string(),
            controller: did.to_string(),
            key_type: KeyType::Ed25519,
            public_key_multibase: public_key_multibase.to_string(),
        }],
        authentication: vec![method_id.to_string()],
        assertion_method: vec![method_id.to_string()],
        key_agreement: vec![],
        capability_invocation: vec![],
        capability_delegation: vec![],
        service: vec![],
        recovery_commitment: Some("perf-recovery-commitment".to_string()),
        actor: did.to_string(),
    };

    let endpoint = format!("{}/v1/dids", resolver_base_url.trim_end_matches('/'));
    let response = client.post(endpoint).json(&request).send().await?;

    if response.status() == StatusCode::CONFLICT {
        return Ok(());
    }

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.unwrap_or_else(|_| "".to_string());
        return Err(format!("failed to seed DID: status={status}, body={body}").into());
    }

    Ok(())
}

async fn run_resolver_scenario(
    client: &Client,
    resolver_base_url: &str,
    did: &str,
    concurrency: u64,
    iterations: u64,
) -> ScenarioMetrics {
    let endpoint = format!("{}/v1/dids/{did}", resolver_base_url.trim_end_matches('/'));
    let limiter = Arc::new(Semaphore::new(concurrency as usize));
    let start = Instant::now();

    let mut handles = Vec::with_capacity(iterations as usize);
    for _ in 0..iterations {
        let permit = limiter
            .clone()
            .acquire_owned()
            .await
            .expect("acquire resolver permit");
        let client = client.clone();
        let endpoint = endpoint.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let request_start = Instant::now();
            let success = match client.get(endpoint).send().await {
                Ok(response) => response.status() == StatusCode::OK,
                Err(_) => false,
            };
            let latency_ms = request_start.elapsed().as_millis();
            (success, latency_ms)
        }));
    }

    let mut successful = 0u64;
    let mut latencies = Vec::with_capacity(iterations as usize);
    for handle in handles {
        if let Ok((success, latency_ms)) = handle.await {
            if success {
                successful += 1;
            }
            latencies.push(latency_ms);
        }
    }

    summarize_metrics(
        "resolver_did_resolution",
        iterations,
        successful,
        start.elapsed().as_millis(),
        latencies,
    )
}

async fn run_auth_scenario(
    client: &Client,
    oidc_base_url: &str,
    did: &str,
    verification_method_id: &str,
    signing_key_bytes: &[u8; 32],
    concurrency: u64,
    iterations: u64,
) -> ScenarioMetrics {
    let challenge_endpoint = format!("{}/did/challenge", oidc_base_url.trim_end_matches('/'));
    let verify_endpoint = format!("{}/did/verify", oidc_base_url.trim_end_matches('/'));

    let limiter = Arc::new(Semaphore::new(concurrency as usize));
    let start = Instant::now();

    let mut handles = Vec::with_capacity(iterations as usize);
    for _ in 0..iterations {
        let permit = limiter
            .clone()
            .acquire_owned()
            .await
            .expect("acquire auth permit");
        let client = client.clone();
        let challenge_endpoint = challenge_endpoint.clone();
        let verify_endpoint = verify_endpoint.clone();
        let did = did.to_string();
        let verification_method_id = verification_method_id.to_string();
        let signing_key_bytes = *signing_key_bytes;

        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let request_start = Instant::now();
            let success = run_single_auth_attempt(
                &client,
                &challenge_endpoint,
                &verify_endpoint,
                &did,
                &verification_method_id,
                &signing_key_bytes,
            )
            .await;
            let latency_ms = request_start.elapsed().as_millis();
            (success, latency_ms)
        }));
    }

    let mut successful = 0u64;
    let mut latencies = Vec::with_capacity(iterations as usize);
    for handle in handles {
        if let Ok((success, latency_ms)) = handle.await {
            if success {
                successful += 1;
            }
            latencies.push(latency_ms);
        }
    }

    summarize_metrics(
        "oidc_did_auth_challenge_verify",
        iterations,
        successful,
        start.elapsed().as_millis(),
        latencies,
    )
}

async fn run_single_auth_attempt(
    client: &Client,
    challenge_endpoint: &str,
    verify_endpoint: &str,
    did: &str,
    verification_method_id: &str,
    signing_key_bytes: &[u8; 32],
) -> bool {
    let challenge_request = ChallengeRequest {
        did: did.to_string(),
        client_id: "perf-wallet-ui".to_string(),
        domain: "perf.wallet.local".to_string(),
        audience: Some("perf-wallet-ui".to_string()),
        redirect_uri: None,
        state: None,
        scope: Some("openid did_auth".to_string()),
        nonce: None,
        code_challenge: None,
        code_challenge_method: None,
        authorization_details: None,
    };

    let challenge_response = match client
        .post(challenge_endpoint)
        .json(&challenge_request)
        .send()
        .await
    {
        Ok(response) if response.status() == StatusCode::OK => {
            match response.json::<ChallengeResponse>().await {
                Ok(payload) => payload,
                Err(_) => return false,
            }
        }
        _ => return false,
    };

    let signing_key = SigningKey::from_bytes(signing_key_bytes);
    let signature = signing_key.sign(challenge_response.message.as_bytes());
    let signature_base64 = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());

    let verify_request = VerifyRequest {
        challenge_id: challenge_response.challenge_id,
        did: did.to_string(),
        signature_base64,
        verification_method_id: verification_method_id.to_string(),
    };

    match client
        .post(verify_endpoint)
        .json(&verify_request)
        .send()
        .await
    {
        Ok(response) if response.status() == StatusCode::OK => {
            match response.json::<VerifyResponse>().await {
                Ok(payload) => payload.valid,
                Err(_) => false,
            }
        }
        _ => false,
    }
}

fn summarize_metrics(
    name: &str,
    total_requests: u64,
    successful_requests: u64,
    duration_ms: u128,
    mut latencies_ms: Vec<u128>,
) -> ScenarioMetrics {
    latencies_ms.sort_unstable();

    let success_rate = if total_requests == 0 {
        0.0
    } else {
        (successful_requests as f64 / total_requests as f64) * 100.0
    };

    let throughput_rps = if duration_ms == 0 {
        0.0
    } else {
        successful_requests as f64 / (duration_ms as f64 / 1_000.0)
    };

    let latency_avg_ms = if latencies_ms.is_empty() {
        0.0
    } else {
        let sum: u128 = latencies_ms.iter().copied().sum();
        sum as f64 / latencies_ms.len() as f64
    };

    ScenarioMetrics {
        name: name.to_string(),
        total_requests,
        successful_requests,
        success_rate,
        duration_ms,
        throughput_rps,
        latency_p50_ms: percentile(&latencies_ms, 0.50),
        latency_p95_ms: percentile(&latencies_ms, 0.95),
        latency_p99_ms: percentile(&latencies_ms, 0.99),
        latency_avg_ms,
    }
}

fn percentile(values: &[u128], p: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }

    let rank = (p * (values.len().saturating_sub(1)) as f64).round() as usize;
    values[rank] as f64
}

fn parse_flag_u64(args: &[String], flag: &str, default: u64) -> u64 {
    args.windows(2)
        .find_map(|window| {
            if window[0] == flag {
                window[1].parse::<u64>().ok()
            } else {
                None
            }
        })
        .unwrap_or(default)
}
