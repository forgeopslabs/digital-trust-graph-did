use did_api_types::{
    Oidc4VciCreateCredentialOfferRequest, Oidc4VciCredentialProof, Oidc4VciCredentialRequest,
    Oidc4VciDeferredCredentialRequest, Oidc4VpRequestObjectRequest,
    Oidc4VpValidateRequestObjectRequest, TokenRequest,
};
use did_sdk_rust::{DidClient, Oidc4VpDirectPostFormRequest};
use serde_json::json;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let base_url =
        std::env::var("DID_GATEWAY_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".to_string());
    let client_id = std::env::var("CLIENT_ID").unwrap_or_else(|_| "wallet-ui".to_string());
    let redirect_uri = std::env::var("REDIRECT_URI")
        .unwrap_or_else(|_| "http://localhost:3000/callback".to_string());
    let did = std::env::var("DID").unwrap_or_else(|_| "did:dtg:dev:alice".to_string());
    let proof_jwt =
        std::env::var("PROOF_JWT").unwrap_or_else(|_| "replace-with-valid-proof-jwt".to_string());

    let client = DidClient::new(base_url);

    let oidc4vp_metadata = client.oidc4vp_metadata().await?;
    println!(
        "oidc4vp issuer={}",
        oidc4vp_metadata["issuer"].as_str().unwrap_or_default()
    );

    let request_object = client
        .oidc4vp_create_request_object(&Oidc4VpRequestObjectRequest {
            client_id: client_id.clone(),
            response_uri: Some(redirect_uri.clone()),
            redirect_uri: None,
            response_mode: "direct_post".to_string(),
            nonce: "example-nonce".to_string(),
            state: "example-state".to_string(),
            session_id: "example-session".to_string(),
            scope: Some("openid did_auth".to_string()),
            audience: Some(client_id.clone()),
            presentation_definition: Some(json!({
                "id": "pd-1",
                "input_descriptors": [{
                    "id": "descriptor-1",
                    "constraints": {}
                }]
            })),
            dcql: None,
            expires_in_seconds: Some(300),
        })
        .await?;
    println!(
        "created request-object id={} tx={}",
        request_object.request_object_id, request_object.transaction_id
    );

    let validation = client
        .oidc4vp_validate_request_object(&Oidc4VpValidateRequestObjectRequest {
            request_object: request_object.request_object.clone(),
            request_object_id: request_object.request_object_id.clone(),
            client_id: client_id.clone(),
            response_uri: Some(redirect_uri.clone()),
            redirect_uri: None,
            nonce: request_object.nonce.clone(),
            state: request_object.state.clone(),
            session_id: request_object.session_id.clone(),
        })
        .await?;
    println!("request-object validation={}", validation.valid);

    let direct_post_result = client
        .oidc4vp_submit_direct_post_form(&Oidc4VpDirectPostFormRequest {
            state: request_object.state.clone(),
            vp_token: "replace-with-valid-vp-jwt".to_string(),
            presentation_submission: json!({
                "id": "submission-1",
                "descriptor_map": [{
                    "id": "descriptor-1",
                    "path": "$.vp_token",
                    "format": "jwt_vp_json"
                }]
            }),
            id_token: None,
        })
        .await?;
    println!(
        "direct-post accepted={} mode={}",
        direct_post_result.accepted, direct_post_result.mode
    );

    let oidc4vci_metadata = client.oidc4vci_metadata().await?;
    println!(
        "oidc4vci issuer={}",
        oidc4vci_metadata["credential_issuer"]
            .as_str()
            .unwrap_or_default()
    );

    let offer = client
        .oidc4vci_create_credential_offer(&Oidc4VciCreateCredentialOfferRequest {
            credential_configuration_id: "IdentityCredential".to_string(),
            credential_subject_did: did.clone(),
            pre_authorized_code: None,
            issuer_state: None,
            tx_code: None,
            expires_in_seconds: Some(600),
        })
        .await?;
    println!("created offer id={}", offer.offer_id);

    let _offer_document = client
        .oidc4vci_get_credential_offer(&offer.offer_id)
        .await?;

    let token = client
        .exchange_token(&TokenRequest {
            grant_type: "urn:ietf:params:oauth:grant-type:pre-authorized_code".to_string(),
            code: None,
            pre_authorized_code: Some(offer.pre_authorized_code.clone()),
            tx_code: None,
            client_id: client_id.clone(),
            client_secret: None,
            redirect_uri: None,
            code_verifier: None,
            c_nonce: None,
        })
        .await?;
    println!("received pre-authorized access token");

    let issued = client
        .oidc4vci_issue_credential(
            &token.access_token,
            &Oidc4VciCredentialRequest {
                format: "vc+sd-jwt".to_string(),
                credential_configuration_id: Some("IdentityCredential".to_string()),
                credential_configuration_ids: None,
                credential_identifier: None,
                credential_identifiers: None,
                proof: Oidc4VciCredentialProof {
                    proof_type: "jwt".to_string(),
                    jwt: proof_jwt,
                },
                proofs: None,
                credential_subject: Some(json!({ "id": did })),
                deferred: Some(true),
            },
        )
        .await?;
    let credential = if issued.deferred {
        let transaction_id = issued.transaction_id.as_deref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "deferred credential response is missing transaction_id",
            )
        })?;
        client
            .oidc4vci_complete_deferred_credential(
                &token.access_token,
                &Oidc4VciDeferredCredentialRequest {
                    transaction_id: transaction_id.to_string(),
                },
            )
            .await?
    } else {
        issued
    };
    println!(
        "credential issued format={} c_nonce={:?}",
        credential.format, credential.c_nonce
    );

    Ok(())
}
