use std::{collections::HashMap, fs};

use did_chain_client::{
    ChainClientConfig, DidChainClient, Sr25519PairSigner, TxIntent,
    build_signed_extrinsic_hex_from_tx_intent,
};
use serde_json::{Value, json};

#[tokio::main]
async fn main() {
    match run().await {
        Ok(output) => println!("{output}"),
        Err(error_output) => {
            println!("{error_output}");
            std::process::exit(1);
        }
    }
}

async fn run() -> Result<Value, Value> {
    let mut args = std::env::args().skip(1);
    let Some(command) = args.next() else {
        return Err(usage_error("missing command: account | sign-submit"));
    };

    let parsed = parse_options(args.collect::<Vec<_>>())?;

    match command.as_str() {
        "account" => handle_account(&parsed),
        "sign-submit" => handle_sign_submit(&parsed).await,
        _ => Err(usage_error(
            "unsupported command; expected account | sign-submit",
        )),
    }
}

fn handle_account(options: &HashMap<String, String>) -> Result<Value, Value> {
    let signer_uri = required_option(options, "signer-uri")?;
    let signer = Sr25519PairSigner::from_uri(signer_uri).map_err(|error| {
        json!({
            "ok": false,
            "stage": "load_signer",
            "error": error.to_string()
        })
    })?;

    Ok(json!({
        "ok": true,
        "signerAccount": signer.account_ss58()
    }))
}

async fn handle_sign_submit(options: &HashMap<String, String>) -> Result<Value, Value> {
    let signer_uri = required_option(options, "signer-uri")?;
    let ws_url = required_option(options, "ws-url")?.to_string();
    let intent_file = required_option(options, "intent-file")?;

    let intent = read_intent_file(intent_file)?;
    let signer = Sr25519PairSigner::from_uri(signer_uri).map_err(|error| {
        json!({
            "ok": false,
            "stage": "load_signer",
            "error": error.to_string()
        })
    })?;

    let signed_extrinsic_hex = build_signed_extrinsic_hex_from_tx_intent(&intent, &signer)
        .map_err(|error| {
            json!({
                "ok": false,
                "stage": "build_signed_extrinsic",
                "operation": intent.operation,
                "did": intent.did,
                "error": error.to_string()
            })
        })?;

    let client = DidChainClient::connect(ChainClientConfig {
        ws_url,
        ..ChainClientConfig::default()
    })
    .await
    .map_err(|error| {
        json!({
            "ok": false,
            "stage": "connect_chain",
            "operation": intent.operation,
            "did": intent.did,
            "error": error.to_string()
        })
    })?;

    let receipt = client
        .submit_signed_extrinsic_hex(&signed_extrinsic_hex)
        .await
        .map_err(|error| {
            json!({
                "ok": false,
                "stage": "submit_extrinsic",
                "operation": intent.operation,
                "did": intent.did,
                "nonce": intent.nonce,
                "error": error.to_string()
            })
        })?;

    Ok(json!({
        "ok": true,
        "operation": intent.operation,
        "did": intent.did,
        "nonce": intent.nonce,
        "signerAccount": intent.signer_account,
        "signedExtrinsicHex": signed_extrinsic_hex,
        "receipt": {
            "extrinsicHash": receipt.extrinsic_hash,
            "blockHash": receipt.block_hash,
            "blockNumber": receipt.block_number,
            "finalized": receipt.finalized
        }
    }))
}

fn read_intent_file(path: &str) -> Result<TxIntent, Value> {
    let raw = fs::read_to_string(path).map_err(|error| {
        json!({
            "ok": false,
            "stage": "read_intent_file",
            "error": format!("{path}: {error}")
        })
    })?;

    serde_json::from_str::<TxIntent>(&raw).map_err(|error| {
        json!({
            "ok": false,
            "stage": "parse_intent_file",
            "error": error.to_string()
        })
    })
}

fn parse_options(args: Vec<String>) -> Result<HashMap<String, String>, Value> {
    let mut options = HashMap::new();
    let mut index = 0usize;
    while index < args.len() {
        let key = &args[index];
        if !key.starts_with("--") {
            return Err(usage_error("expected option name starting with --"));
        }
        let normalized_key = key.trim_start_matches("--");
        index += 1;
        if index >= args.len() {
            return Err(usage_error("option is missing value"));
        }
        options.insert(normalized_key.to_string(), args[index].clone());
        index += 1;
    }

    Ok(options)
}

fn required_option<'a>(options: &'a HashMap<String, String>, key: &str) -> Result<&'a str, Value> {
    options
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| usage_error(&format!("missing required option --{key}")))
}

fn usage_error(message: &str) -> Value {
    json!({
        "ok": false,
        "stage": "usage",
        "error": message,
        "usage": {
            "account": "wallet_tx_intent_submit account --signer-uri //Alice",
            "sign-submit": "wallet_tx_intent_submit sign-submit --ws-url ws://127.0.0.1:9944 --signer-uri //Alice --intent-file /path/to/intent.json"
        }
    })
}
