use did_sdk_rust::DidClient;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: cargo run -p did-sdk-rust --example cli_resolve -- <did> [base_url]");
        std::process::exit(2);
    }

    let did = &args[1];
    let base_url = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| "http://127.0.0.1:8080".to_string());

    let client = DidClient::new(base_url);
    let resolution = client.resolve_did(did).await?;

    println!("{}", serde_json::to_string_pretty(&resolution)?);
    Ok(())
}
