//! Benchmarking setup for pallet-did.

extern crate alloc;

use super::*;
use alloc::vec;
use alloc::vec::Vec;
use frame::{deps::frame_benchmarking::v2::*, prelude::*};

#[benchmarks]
mod benchmarks {
    use super::*;
    #[cfg(test)]
    use crate::pallet::Pallet as Did;
    use frame_system::RawOrigin;

    fn did() -> Vec<u8> {
        b"did:dtg:dev:bench".to_vec()
    }

    fn actor() -> Vec<u8> {
        b"did:dtg:dev:bench".to_vec()
    }

    fn method_id() -> Vec<u8> {
        b"did:dtg:dev:bench#key-1".to_vec()
    }

    fn verification_methods() -> Vec<VerificationMethodInput> {
        vec![VerificationMethodInput {
            id: method_id(),
            controller: did(),
            key_type: b"ed25519".to_vec(),
            public_key_multibase: b"base64:AAA=".to_vec(),
        }]
    }

    fn authentication() -> Vec<Vec<u8>> {
        vec![method_id()]
    }

    fn assertion_method() -> Vec<Vec<u8>> {
        vec![method_id()]
    }

    fn services() -> Vec<ServiceInput> {
        vec![ServiceInput {
            id: b"did:dtg:dev:bench#resolver".to_vec(),
            service_type: b"DIDCommMessaging".to_vec(),
            service_endpoint: b"https://wallet.local/didcomm".to_vec(),
        }]
    }

    #[benchmark]
    fn create_did() {
        let caller: T::AccountId = whitelisted_caller();
        #[extrinsic_call]
        create_did(
            RawOrigin::Signed(caller),
            did(),
            verification_methods(),
            authentication(),
            assertion_method(),
            services(),
            actor(),
        );

        assert_eq!(DidDocuments::<T>::iter().count(), 1);
    }

    #[benchmark]
    fn update_did() {
        let caller: T::AccountId = whitelisted_caller();
        Pallet::<T>::create_did(
            RawOrigin::Signed(caller.clone()).into(),
            did(),
            verification_methods(),
            authentication(),
            assertion_method(),
            services(),
            actor(),
        )
        .expect("create should work");

        #[extrinsic_call]
        update_did(
            RawOrigin::Signed(caller),
            did(),
            verification_methods(),
            authentication(),
            assertion_method(),
            services(),
            actor(),
        );
    }

    #[benchmark]
    fn rotate_keys() {
        let caller: T::AccountId = whitelisted_caller();
        Pallet::<T>::create_did(
            RawOrigin::Signed(caller.clone()).into(),
            did(),
            verification_methods(),
            authentication(),
            assertion_method(),
            services(),
            actor(),
        )
        .expect("create should work");

        let rotated_methods = vec![VerificationMethodInput {
            id: b"did:dtg:dev:bench#key-2".to_vec(),
            controller: did(),
            key_type: b"ed25519".to_vec(),
            public_key_multibase: b"base64:BBB=".to_vec(),
        }];
        let rotated_refs = vec![b"did:dtg:dev:bench#key-2".to_vec()];

        #[extrinsic_call]
        rotate_keys(
            RawOrigin::Signed(caller),
            did(),
            rotated_methods,
            rotated_refs.clone(),
            rotated_refs,
            actor(),
        );
    }

    #[benchmark]
    fn deactivate_did() {
        let caller: T::AccountId = whitelisted_caller();
        Pallet::<T>::create_did(
            RawOrigin::Signed(caller.clone()).into(),
            did(),
            verification_methods(),
            authentication(),
            assertion_method(),
            services(),
            actor(),
        )
        .expect("create should work");

        #[extrinsic_call]
        deactivate_did(RawOrigin::Signed(caller), did(), actor());
    }

    #[benchmark]
    fn recover_did() {
        let caller: T::AccountId = whitelisted_caller();
        Pallet::<T>::create_did(
            RawOrigin::Signed(caller.clone()).into(),
            did(),
            verification_methods(),
            authentication(),
            assertion_method(),
            services(),
            actor(),
        )
        .expect("create should work");

        Pallet::<T>::deactivate_did(RawOrigin::Signed(caller.clone()).into(), did(), actor())
            .expect("deactivate should work");

        #[extrinsic_call]
        recover_did(
            RawOrigin::Signed(caller),
            did(),
            verification_methods(),
            authentication(),
            assertion_method(),
            services(),
            actor(),
        );
    }

    impl_benchmark_test_suite!(Did, crate::mock::new_test_ext(), crate::mock::Test);
}
