# did:dtg Test Vectors and Interop Examples

- Vector set version: `1.0.0`
- Method spec: `docs/methods/did-dtg-method-spec.v1.md`

## 1. DID Syntax Vectors

Valid:
- `did:dtg:dev:alice`
- `did:dtg:testnet:user-123`
- `did:dtg:prod:org.example.identity`

Invalid:
- `did:dtg:dev` (missing method-specific-id)
- `did:dtg::alice` (missing network)
- `did:example:alice` (wrong method name)

## 2. Lifecycle Payload Vectors

Create (legacy compatible payload):

```json
{
  "did": "did:dtg:dev:alice",
  "controller": "did:dtg:dev:alice",
  "verificationMethod": [{
    "id": "did:dtg:dev:alice#key-1",
    "controller": "did:dtg:dev:alice",
    "keyType": "ed25519",
    "publicKeyMultibase": "z6MkoDummyPublicKeyMaterial"
  }],
  "authentication": ["did:dtg:dev:alice#key-1"],
  "assertionMethod": ["did:dtg:dev:alice#key-1"],
  "service": [],
  "recoveryCommitment": "recovery-proof",
  "actor": "did:dtg:dev:alice"
}
```

Create (extended fields):

```json
{
  "did": "did:dtg:dev:alice",
  "controller": "did:dtg:dev:alice",
  "controllers": ["did:dtg:dev:alice", "did:dtg:dev:guardian"],
  "alsoKnownAs": ["https://wallet.example/alice"],
  "verificationMethod": [{
    "id": "did:dtg:dev:alice#key-1",
    "controller": "did:dtg:dev:alice",
    "keyType": "ed25519",
    "publicKeyMultibase": "z6MkoDummyPublicKeyMaterial"
  }],
  "authentication": ["did:dtg:dev:alice#key-1"],
  "assertionMethod": ["did:dtg:dev:alice#key-1"],
  "keyAgreement": ["#key-1"],
  "capabilityInvocation": ["#key-1"],
  "capabilityDelegation": ["#key-1"],
  "service": [{
    "id": "did:dtg:dev:alice#svc-1",
    "serviceType": "OIDC",
    "serviceEndpoint": "https://wallet.example/oidc"
  }],
  "recoveryCommitment": "recovery-proof",
  "actor": "did:dtg:dev:alice"
}
```

## 3. Resolution and Dereference Vectors

Resolution (default representation):
- request: `GET /v1/identifiers/did:dtg:dev:alice`
- expected metadata: `didResolutionMetadata.contentType == application/did+json`

Resolution (JSON-LD representation):
- request header: `Accept: application/did+ld+json`
- expected metadata: `didResolutionMetadata.contentType == application/did+ld+json`
- expected document: includes `@context: ["https://www.w3.org/ns/did/v1"]`

Dereference verification method:
- request: `GET /v1/dereference?didUrl=did:dtg:dev:alice#key-1`
- expected: `contentStream.id == did:dtg:dev:alice#key-1`

Dereference service:
- request: `GET /v1/dereference?didUrl=did:dtg:dev:alice#svc-1`
- expected: `contentStream.id == did:dtg:dev:alice#svc-1`

## 4. Error Mapping Vectors

- invalid DID: `invalid-did`
- invalid DID URL: `invalid-did-url`
- missing DID/fragment: `not-found`
- deactivated DID: `deactivated`
- unsupported representation (`Accept: application/xml`): `representation-not-supported`

## 5. Cross-Implementation Examples

HTTP (resolver):

```bash
curl -sS "http://127.0.0.1:8081/v1/identifiers/did:dtg:dev:alice"
```

HTTP (gateway proxy):

```bash
curl -sS "http://127.0.0.1:8080/v1/identifiers/did:dtg:dev:alice"
```

Rust SDK (simplified):

```rust
use did_sdk_rust::DidClient;

# async fn run() -> anyhow::Result<()> {
let client = DidClient::new("http://127.0.0.1:8081");
let resolved = client.resolve_did("did:dtg:dev:alice").await?;
println!("resolved DID: {}", resolved.document.id);
# Ok(())
# }
```
