use did_sdk_rust::DidClient;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let base_url =
        std::env::var("DID_GATEWAY_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".to_string());
    let did = std::env::var("DID").unwrap_or_else(|_| "did:dtg:dev:alice".to_string());

    let client = DidClient::new(base_url);
    let resolution = client.resolve_did(&did).await?;

    println!("resolved DID id={}", resolution.document.id);
    println!(
        "metadata version={} deactivated={}",
        resolution.metadata.version, resolution.metadata.deactivated
    );

    Ok(())
}
