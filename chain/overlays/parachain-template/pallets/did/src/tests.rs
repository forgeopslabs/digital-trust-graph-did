use crate::{
    mock::*, DidControllerAccounts, DidDocuments, DidHistory, Error, ServiceInput,
    VerificationMethodInput, OP_CREATED,
};
use frame::testing_prelude::*;

fn did() -> Vec<u8> {
    b"did:dtg:dev:alice".to_vec()
}

fn actor() -> Vec<u8> {
    b"did:dtg:dev:alice".to_vec()
}

fn method_1() -> Vec<u8> {
    b"did:dtg:dev:alice#key-1".to_vec()
}

fn verification_methods() -> Vec<VerificationMethodInput> {
    vec![VerificationMethodInput {
        id: method_1(),
        controller: did(),
        key_type: b"ed25519".to_vec(),
        public_key_multibase: b"base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_vec(),
    }]
}

fn authentication() -> Vec<Vec<u8>> {
    vec![method_1()]
}

fn assertion_method() -> Vec<Vec<u8>> {
    vec![method_1()]
}

fn services() -> Vec<ServiceInput> {
    vec![ServiceInput {
        id: b"did:dtg:dev:alice#resolver".to_vec(),
        service_type: b"DIDCommMessaging".to_vec(),
        service_endpoint: b"https://wallet.local/didcomm".to_vec(),
    }]
}

#[test]
fn create_did_persists_document_and_history() {
    new_test_ext().execute_with(|| {
        assert_ok!(Did::create_did(
            RuntimeOrigin::signed(1),
            did(),
            verification_methods(),
            authentication(),
            assertion_method(),
            services(),
            actor(),
        ));

        let stored = DidDocuments::<Test>::iter_values()
            .next()
            .expect("did should exist");
        assert_eq!(stored.version, 1);
        assert!(!stored.deactivated);

        let history = DidHistory::<Test>::iter_values()
            .next()
            .expect("history should exist");
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].operation, OP_CREATED);

        let controllers = DidControllerAccounts::<Test>::iter_values()
            .next()
            .expect("controller accounts should exist");
        assert_eq!(controllers.len(), 1);
        assert_eq!(controllers[0], 1);
    });
}

#[test]
fn duplicate_verification_methods_are_rejected() {
    new_test_ext().execute_with(|| {
        let mut methods = verification_methods();
        methods.push(methods[0].clone());

        assert_noop!(
            Did::create_did(
                RuntimeOrigin::signed(1),
                did(),
                methods,
                authentication(),
                assertion_method(),
                services(),
                actor(),
            ),
            Error::<Test>::DuplicateVerificationMethod
        );
    });
}

#[test]
fn update_increments_document_version() {
    new_test_ext().execute_with(|| {
        assert_ok!(Did::create_did(
            RuntimeOrigin::signed(1),
            did(),
            verification_methods(),
            authentication(),
            assertion_method(),
            services(),
            actor(),
        ));

        let updated_methods = vec![VerificationMethodInput {
            id: b"did:dtg:dev:alice#key-2".to_vec(),
            controller: did(),
            key_type: b"ed25519".to_vec(),
            public_key_multibase: b"base64:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".to_vec(),
        }];
        let updated_ref = vec![b"did:dtg:dev:alice#key-2".to_vec()];

        assert_ok!(Did::update_did(
            RuntimeOrigin::signed(1),
            did(),
            updated_methods,
            updated_ref.clone(),
            updated_ref,
            services(),
            actor(),
        ));

        let stored = DidDocuments::<Test>::iter_values()
            .next()
            .expect("did should exist");
        assert_eq!(stored.version, 2);
        assert_eq!(stored.verification_methods.len(), 1);
        assert_eq!(
            stored.verification_methods[0].id.as_slice(),
            b"did:dtg:dev:alice#key-2"
        );
    });
}

#[test]
fn deactivated_did_rejects_update_until_recovered() {
    new_test_ext().execute_with(|| {
        assert_ok!(Did::create_did(
            RuntimeOrigin::signed(1),
            did(),
            verification_methods(),
            authentication(),
            assertion_method(),
            services(),
            actor(),
        ));

        assert_ok!(Did::deactivate_did(
            RuntimeOrigin::signed(1),
            did(),
            actor()
        ));

        assert_noop!(
            Did::update_did(
                RuntimeOrigin::signed(1),
                did(),
                verification_methods(),
                authentication(),
                assertion_method(),
                services(),
                actor(),
            ),
            Error::<Test>::DidDeactivated
        );

        assert_ok!(Did::recover_did(
            RuntimeOrigin::signed(1),
            did(),
            verification_methods(),
            authentication(),
            assertion_method(),
            services(),
            actor(),
        ));

        let stored = DidDocuments::<Test>::iter_values()
            .next()
            .expect("did should exist");
        assert!(!stored.deactivated);
        assert_eq!(stored.version, 3);
    });
}

#[test]
fn authentication_reference_must_exist() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            Did::create_did(
                RuntimeOrigin::signed(1),
                did(),
                verification_methods(),
                vec![b"did:dtg:dev:alice#unknown".to_vec()],
                assertion_method(),
                services(),
                actor(),
            ),
            Error::<Test>::InvalidAuthenticationReference
        );
    });
}

#[test]
fn unauthorized_account_cannot_mutate_existing_did() {
    new_test_ext().execute_with(|| {
        assert_ok!(Did::create_did(
            RuntimeOrigin::signed(1),
            did(),
            verification_methods(),
            authentication(),
            assertion_method(),
            services(),
            actor(),
        ));

        assert_noop!(
            Did::update_did(
                RuntimeOrigin::signed(2),
                did(),
                verification_methods(),
                authentication(),
                assertion_method(),
                services(),
                actor(),
            ),
            Error::<Test>::UnauthorizedSigner
        );

        assert_noop!(
            Did::rotate_keys(
                RuntimeOrigin::signed(2),
                did(),
                verification_methods(),
                authentication(),
                assertion_method(),
                actor(),
            ),
            Error::<Test>::UnauthorizedSigner
        );

        assert_noop!(
            Did::deactivate_did(RuntimeOrigin::signed(2), did(), actor()),
            Error::<Test>::UnauthorizedSigner
        );

        assert_ok!(Did::deactivate_did(
            RuntimeOrigin::signed(1),
            did(),
            actor()
        ));

        assert_noop!(
            Did::recover_did(
                RuntimeOrigin::signed(2),
                did(),
                verification_methods(),
                authentication(),
                assertion_method(),
                services(),
                actor(),
            ),
            Error::<Test>::UnauthorizedSigner
        );
    });
}
