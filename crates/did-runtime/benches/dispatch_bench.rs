use criterion::{Criterion, criterion_group, criterion_main};
use did_api_types::{CreateDidRequest, UpdateDidRequest};
use did_core::{DidPatch, KeyType, VerificationMethod};
use did_runtime::DidRuntime;

fn bench_runtime_dispatch(c: &mut Criterion) {
    c.bench_function("did_create_and_update_dispatch", |b| {
        b.iter(|| {
            let mut runtime = DidRuntime::default();
            runtime.fund_account("alice", 1000);

            let did = "did:dtg:dev:bench";
            let request = CreateDidRequest {
                did: did.to_string(),
                controller: None,
                controllers: vec![],
                also_known_as: vec![],
                verification_method: vec![VerificationMethod {
                    id: format!("{did}#key-1"),
                    controller: did.to_string(),
                    key_type: KeyType::Ed25519,
                    public_key_multibase: "z6Mkg4bench...".to_string(),
                }],
                authentication: vec![format!("{did}#key-1")],
                assertion_method: vec![format!("{did}#key-1")],
                key_agreement: vec![],
                capability_invocation: vec![],
                capability_delegation: vec![],
                service: vec![],
                recovery_commitment: None,
                actor: "alice".to_string(),
            };

            runtime
                .did_create("alice", request)
                .expect("create should succeed");

            runtime
                .did_update(
                    "alice",
                    did,
                    UpdateDidRequest {
                        patch: DidPatch::default(),
                        prev_version: 1,
                        actor: "alice".to_string(),
                    },
                )
                .expect("update should succeed");
        });
    });

    c.bench_function("did_replay_resolution", |b| {
        b.iter(|| {
            let mut runtime = DidRuntime::default();
            runtime.fund_account("alice", 1000);

            let did = "did:dtg:dev:bench-replay";
            let request = CreateDidRequest {
                did: did.to_string(),
                controller: None,
                controllers: vec![],
                also_known_as: vec![],
                verification_method: vec![VerificationMethod {
                    id: format!("{did}#key-1"),
                    controller: did.to_string(),
                    key_type: KeyType::Ed25519,
                    public_key_multibase: "z6Mkg4bench...".to_string(),
                }],
                authentication: vec![format!("{did}#key-1")],
                assertion_method: vec![format!("{did}#key-1")],
                key_agreement: vec![],
                capability_invocation: vec![],
                capability_delegation: vec![],
                service: vec![],
                recovery_commitment: None,
                actor: "alice".to_string(),
            };

            runtime
                .did_create("alice", request)
                .expect("create should succeed");

            runtime
                .did_update(
                    "alice",
                    did,
                    UpdateDidRequest {
                        patch: DidPatch::default(),
                        prev_version: 1,
                        actor: "alice".to_string(),
                    },
                )
                .expect("update should succeed");

            runtime
                .replay_did_record_at(did, Some(2))
                .expect("replay should resolve");
        });
    });
}

criterion_group!(dispatch, bench_runtime_dispatch);
criterion_main!(dispatch);
