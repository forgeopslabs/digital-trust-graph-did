//! DID lifecycle pallet for `did:dtg`.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub use pallet::*;

#[cfg(test)]
mod mock;

#[cfg(test)]
mod tests;

pub mod weights;

#[cfg(feature = "runtime-benchmarks")]
mod benchmarking;

#[frame::pallet]
pub mod pallet {
    use crate::weights::WeightInfo;
    use alloc::vec::Vec;
    use frame::prelude::*;
    use frame::traits::StorageVersion;
    use frame_system::ensure_signed;
    use frame_system::pallet_prelude::BlockNumberFor;

    const STORAGE_VERSION: StorageVersion = StorageVersion::new(1);

    pub type Did<T> = BoundedVec<u8, <T as Config>::MaxDidLength>;
    pub type MethodId<T> = BoundedVec<u8, <T as Config>::MaxMethodIdLength>;
    pub type MethodController<T> = BoundedVec<u8, <T as Config>::MaxControllerLength>;
    pub type KeyType<T> = BoundedVec<u8, <T as Config>::MaxKeyTypeLength>;
    pub type PublicKeyMultibase<T> = BoundedVec<u8, <T as Config>::MaxPublicKeyLength>;
    pub type ServiceId<T> = BoundedVec<u8, <T as Config>::MaxServiceIdLength>;
    pub type ServiceType<T> = BoundedVec<u8, <T as Config>::MaxServiceTypeLength>;
    pub type ServiceEndpointValue<T> = BoundedVec<u8, <T as Config>::MaxServiceEndpointLength>;
    pub type ControllerAccounts<T> =
        BoundedVec<<T as frame_system::Config>::AccountId, <T as Config>::MaxControllerAccounts>;

    #[derive(
        Encode, Decode, DecodeWithMemTracking, TypeInfo, Clone, PartialEq, Eq, RuntimeDebug,
    )]
    pub struct VerificationMethodInput {
        pub id: Vec<u8>,
        pub controller: Vec<u8>,
        pub key_type: Vec<u8>,
        pub public_key_multibase: Vec<u8>,
    }

    #[derive(
        Encode, Decode, DecodeWithMemTracking, TypeInfo, Clone, PartialEq, Eq, RuntimeDebug,
    )]
    pub struct ServiceInput {
        pub id: Vec<u8>,
        pub service_type: Vec<u8>,
        pub service_endpoint: Vec<u8>,
    }

    #[derive(
        Encode,
        Decode,
        DecodeWithMemTracking,
        MaxEncodedLen,
        TypeInfo,
        CloneNoBound,
        PartialEqNoBound,
        EqNoBound,
        RuntimeDebugNoBound,
    )]
    #[scale_info(skip_type_params(T))]
    pub struct VerificationMethod<T: Config> {
        pub id: MethodId<T>,
        pub controller: MethodController<T>,
        pub key_type: KeyType<T>,
        pub public_key_multibase: PublicKeyMultibase<T>,
    }

    #[derive(
        Encode,
        Decode,
        DecodeWithMemTracking,
        MaxEncodedLen,
        TypeInfo,
        CloneNoBound,
        PartialEqNoBound,
        EqNoBound,
        RuntimeDebugNoBound,
    )]
    #[scale_info(skip_type_params(T))]
    pub struct Service<T: Config> {
        pub id: ServiceId<T>,
        pub service_type: ServiceType<T>,
        pub service_endpoint: ServiceEndpointValue<T>,
    }

    pub const OP_CREATED: u8 = 0;
    pub const OP_UPDATED: u8 = 1;
    pub const OP_KEY_ROTATED: u8 = 2;
    pub const OP_DEACTIVATED: u8 = 3;
    pub const OP_RECOVERED: u8 = 4;

    #[derive(
        Encode,
        Decode,
        DecodeWithMemTracking,
        MaxEncodedLen,
        TypeInfo,
        CloneNoBound,
        PartialEqNoBound,
        EqNoBound,
        RuntimeDebugNoBound,
    )]
    #[scale_info(skip_type_params(T))]
    pub struct DidDocument<T: Config> {
        pub id: Did<T>,
        pub verification_methods: BoundedVec<VerificationMethod<T>, T::MaxVerificationMethods>,
        pub authentication: BoundedVec<MethodId<T>, T::MaxAuthenticationMethods>,
        pub assertion_method: BoundedVec<MethodId<T>, T::MaxAssertionMethods>,
        pub services: BoundedVec<Service<T>, T::MaxServices>,
        pub deactivated: bool,
        pub version: u32,
        pub created_block: BlockNumberFor<T>,
        pub updated_block: BlockNumberFor<T>,
    }

    #[derive(
        Encode,
        Decode,
        DecodeWithMemTracking,
        MaxEncodedLen,
        TypeInfo,
        CloneNoBound,
        PartialEqNoBound,
        EqNoBound,
        RuntimeDebugNoBound,
    )]
    #[scale_info(skip_type_params(T))]
    pub struct DidHistoryEntry<T: Config> {
        pub operation: u8,
        pub actor: Did<T>,
        pub version: u32,
        pub block_number: BlockNumberFor<T>,
    }

    /// Configure the pallet by specifying the parameters and types on which it depends.
    #[pallet::config]
    pub trait Config: frame_system::Config {
        #[allow(deprecated)]
        type RuntimeEvent: From<Event<Self>> + IsType<<Self as frame_system::Config>::RuntimeEvent>;

        type WeightInfo: crate::weights::WeightInfo;
        #[pallet::constant]
        type MaxDidLength: Get<u32>;
        #[pallet::constant]
        type MaxMethodIdLength: Get<u32>;
        #[pallet::constant]
        type MaxControllerLength: Get<u32>;
        #[pallet::constant]
        type MaxKeyTypeLength: Get<u32>;
        #[pallet::constant]
        type MaxPublicKeyLength: Get<u32>;
        #[pallet::constant]
        type MaxServiceIdLength: Get<u32>;
        #[pallet::constant]
        type MaxServiceTypeLength: Get<u32>;
        #[pallet::constant]
        type MaxServiceEndpointLength: Get<u32>;
        #[pallet::constant]
        type MaxVerificationMethods: Get<u32>;
        #[pallet::constant]
        type MaxAuthenticationMethods: Get<u32>;
        #[pallet::constant]
        type MaxAssertionMethods: Get<u32>;
        #[pallet::constant]
        type MaxServices: Get<u32>;
        #[pallet::constant]
        type MaxHistoryEntries: Get<u32>;
        #[pallet::constant]
        type MaxControllerAccounts: Get<u32>;
    }

    #[pallet::pallet]
    #[pallet::storage_version(STORAGE_VERSION)]
    pub struct Pallet<T>(_);

    #[pallet::storage]
    pub type DidDocuments<T: Config> = StorageMap<_, Blake2_128Concat, Did<T>, DidDocument<T>>;

    #[pallet::storage]
    pub type DidHistory<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        Did<T>,
        BoundedVec<DidHistoryEntry<T>, T::MaxHistoryEntries>,
        ValueQuery,
    >;

    #[pallet::storage]
    pub type DidControllerAccounts<T: Config> =
        StorageMap<_, Blake2_128Concat, Did<T>, ControllerAccounts<T>, ValueQuery>;

    #[pallet::storage]
    pub type LegacyUnboundDids<T: Config> =
        StorageMap<_, Blake2_128Concat, Did<T>, (), OptionQuery>;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        DidChanged {
            did: Did<T>,
            actor: Did<T>,
            operation: u8,
            version: u32,
            deactivated: bool,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        DidAlreadyExists,
        DidNotFound,
        DidDeactivated,
        DidNotDeactivated,
        DidTooLong,
        MethodIdTooLong,
        ControllerTooLong,
        KeyTypeTooLong,
        PublicKeyTooLong,
        ServiceIdTooLong,
        ServiceTypeTooLong,
        ServiceEndpointTooLong,
        TooManyVerificationMethods,
        TooManyAuthenticationMethods,
        TooManyAssertionMethods,
        TooManyServices,
        MissingVerificationMethods,
        DuplicateVerificationMethod,
        InvalidAuthenticationReference,
        InvalidAssertionReference,
        InvalidControllerReference,
        ActorTooLong,
        HistoryCapacityExceeded,
        TooManyControllerAccounts,
        MissingControllerAccounts,
        UnauthorizedSigner,
    }

    #[pallet::hooks]
    impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
        fn on_runtime_upgrade() -> Weight {
            let on_chain = StorageVersion::get::<Pallet<T>>();
            if on_chain >= STORAGE_VERSION {
                return Weight::zero();
            }

            let mut reads: u64 = 1;
            let mut writes: u64 = 0;

            for did in DidDocuments::<T>::iter_keys() {
                reads = reads.saturating_add(1);
                if !DidControllerAccounts::<T>::contains_key(&did) {
                    DidControllerAccounts::<T>::insert(&did, ControllerAccounts::<T>::default());
                    LegacyUnboundDids::<T>::insert(&did, ());
                    writes = writes.saturating_add(2);
                }
            }

            STORAGE_VERSION.put::<Pallet<T>>();
            writes = writes.saturating_add(1);
            T::DbWeight::get().reads_writes(reads, writes)
        }
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::create_did())]
        pub fn create_did(
            origin: OriginFor<T>,
            did: Vec<u8>,
            verification_methods: Vec<VerificationMethodInput>,
            authentication: Vec<Vec<u8>>,
            assertion_method: Vec<Vec<u8>>,
            services: Vec<ServiceInput>,
            actor: Vec<u8>,
        ) -> DispatchResult {
            let caller = ensure_signed(origin)?;
            let did = Self::to_did(did)?;
            let actor = Self::to_actor(actor)?;
            ensure!(
                !DidDocuments::<T>::contains_key(&did),
                Error::<T>::DidAlreadyExists
            );
            ensure!(
                !DidControllerAccounts::<T>::contains_key(&did),
                Error::<T>::DidAlreadyExists
            );

            let block_number = frame_system::Pallet::<T>::block_number();
            let document = Self::build_document(
                &did,
                verification_methods,
                authentication,
                assertion_method,
                services,
                1,
                false,
                block_number,
                block_number,
            )?;

            DidDocuments::<T>::insert(&did, document.clone());
            let mut controller_accounts: ControllerAccounts<T> = BoundedVec::default();
            controller_accounts
                .try_push(caller)
                .map_err(|_| Error::<T>::TooManyControllerAccounts)?;
            DidControllerAccounts::<T>::insert(&did, controller_accounts);
            LegacyUnboundDids::<T>::remove(&did);
            Self::append_history(
                &did,
                OP_CREATED,
                actor.clone(),
                document.version,
                block_number,
            )?;

            Self::deposit_event(Event::DidChanged {
                did,
                actor,
                operation: OP_CREATED,
                version: document.version,
                deactivated: document.deactivated,
            });
            Ok(())
        }

        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::update_did())]
        pub fn update_did(
            origin: OriginFor<T>,
            did: Vec<u8>,
            verification_methods: Vec<VerificationMethodInput>,
            authentication: Vec<Vec<u8>>,
            assertion_method: Vec<Vec<u8>>,
            services: Vec<ServiceInput>,
            actor: Vec<u8>,
        ) -> DispatchResult {
            let caller = ensure_signed(origin)?;
            let did = Self::to_did(did)?;
            let actor = Self::to_actor(actor)?;
            let existing = DidDocuments::<T>::get(&did).ok_or(Error::<T>::DidNotFound)?;
            let legacy_unbound = Self::ensure_controller_authorized(&did, &caller)?;
            ensure!(!existing.deactivated, Error::<T>::DidDeactivated);

            let block_number = frame_system::Pallet::<T>::block_number();
            let version = existing.version.saturating_add(1);
            let document = Self::build_document(
                &did,
                verification_methods,
                authentication,
                assertion_method,
                services,
                version,
                false,
                existing.created_block,
                block_number,
            )?;

            DidDocuments::<T>::insert(&did, document.clone());
            Self::bind_legacy_controller_if_required(&did, caller, legacy_unbound)?;
            Self::append_history(
                &did,
                OP_UPDATED,
                actor.clone(),
                document.version,
                block_number,
            )?;

            Self::deposit_event(Event::DidChanged {
                did,
                actor,
                operation: OP_UPDATED,
                version: document.version,
                deactivated: document.deactivated,
            });
            Ok(())
        }

        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::rotate_keys())]
        pub fn rotate_keys(
            origin: OriginFor<T>,
            did: Vec<u8>,
            verification_methods: Vec<VerificationMethodInput>,
            authentication: Vec<Vec<u8>>,
            assertion_method: Vec<Vec<u8>>,
            actor: Vec<u8>,
        ) -> DispatchResult {
            let caller = ensure_signed(origin)?;
            let did = Self::to_did(did)?;
            let actor = Self::to_actor(actor)?;
            let existing = DidDocuments::<T>::get(&did).ok_or(Error::<T>::DidNotFound)?;
            let legacy_unbound = Self::ensure_controller_authorized(&did, &caller)?;
            ensure!(!existing.deactivated, Error::<T>::DidDeactivated);

            let block_number = frame_system::Pallet::<T>::block_number();
            let version = existing.version.saturating_add(1);
            let document = Self::build_document(
                &did,
                verification_methods,
                authentication,
                assertion_method,
                existing
                    .services
                    .iter()
                    .cloned()
                    .map(|service| ServiceInput {
                        id: service.id.to_vec(),
                        service_type: service.service_type.to_vec(),
                        service_endpoint: service.service_endpoint.to_vec(),
                    })
                    .collect(),
                version,
                false,
                existing.created_block,
                block_number,
            )?;

            DidDocuments::<T>::insert(&did, document.clone());
            Self::bind_legacy_controller_if_required(&did, caller, legacy_unbound)?;
            Self::append_history(
                &did,
                OP_KEY_ROTATED,
                actor.clone(),
                document.version,
                block_number,
            )?;

            Self::deposit_event(Event::DidChanged {
                did,
                actor,
                operation: OP_KEY_ROTATED,
                version: document.version,
                deactivated: document.deactivated,
            });
            Ok(())
        }

        #[pallet::call_index(3)]
        #[pallet::weight(T::WeightInfo::deactivate_did())]
        pub fn deactivate_did(
            origin: OriginFor<T>,
            did: Vec<u8>,
            actor: Vec<u8>,
        ) -> DispatchResult {
            let caller = ensure_signed(origin)?;
            let did = Self::to_did(did)?;
            let actor = Self::to_actor(actor)?;
            let mut existing = DidDocuments::<T>::get(&did).ok_or(Error::<T>::DidNotFound)?;
            let legacy_unbound = Self::ensure_controller_authorized(&did, &caller)?;
            ensure!(!existing.deactivated, Error::<T>::DidDeactivated);

            let block_number = frame_system::Pallet::<T>::block_number();
            existing.deactivated = true;
            existing.version = existing.version.saturating_add(1);
            existing.updated_block = block_number;

            DidDocuments::<T>::insert(&did, existing.clone());
            Self::bind_legacy_controller_if_required(&did, caller, legacy_unbound)?;
            Self::append_history(
                &did,
                OP_DEACTIVATED,
                actor.clone(),
                existing.version,
                block_number,
            )?;

            Self::deposit_event(Event::DidChanged {
                did,
                actor,
                operation: OP_DEACTIVATED,
                version: existing.version,
                deactivated: existing.deactivated,
            });
            Ok(())
        }

        #[pallet::call_index(4)]
        #[pallet::weight(T::WeightInfo::recover_did())]
        pub fn recover_did(
            origin: OriginFor<T>,
            did: Vec<u8>,
            verification_methods: Vec<VerificationMethodInput>,
            authentication: Vec<Vec<u8>>,
            assertion_method: Vec<Vec<u8>>,
            services: Vec<ServiceInput>,
            actor: Vec<u8>,
        ) -> DispatchResult {
            let caller = ensure_signed(origin)?;
            let did = Self::to_did(did)?;
            let actor = Self::to_actor(actor)?;
            let existing = DidDocuments::<T>::get(&did).ok_or(Error::<T>::DidNotFound)?;
            let legacy_unbound = Self::ensure_controller_authorized(&did, &caller)?;
            ensure!(existing.deactivated, Error::<T>::DidNotDeactivated);

            let block_number = frame_system::Pallet::<T>::block_number();
            let version = existing.version.saturating_add(1);
            let document = Self::build_document(
                &did,
                verification_methods,
                authentication,
                assertion_method,
                services,
                version,
                false,
                existing.created_block,
                block_number,
            )?;

            DidDocuments::<T>::insert(&did, document.clone());
            Self::bind_legacy_controller_if_required(&did, caller, legacy_unbound)?;
            Self::append_history(
                &did,
                OP_RECOVERED,
                actor.clone(),
                document.version,
                block_number,
            )?;

            Self::deposit_event(Event::DidChanged {
                did,
                actor,
                operation: OP_RECOVERED,
                version: document.version,
                deactivated: document.deactivated,
            });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        fn ensure_controller_authorized(
            did: &Did<T>,
            caller: &<T as frame_system::Config>::AccountId,
        ) -> Result<bool, DispatchError> {
            let controller_accounts = DidControllerAccounts::<T>::get(did);
            if controller_accounts.is_empty() {
                ensure!(
                    LegacyUnboundDids::<T>::contains_key(did),
                    Error::<T>::MissingControllerAccounts
                );
                return Ok(true);
            }

            ensure!(
                controller_accounts.iter().any(|account| account == caller),
                Error::<T>::UnauthorizedSigner
            );
            Ok(false)
        }

        fn bind_legacy_controller_if_required(
            did: &Did<T>,
            caller: <T as frame_system::Config>::AccountId,
            legacy_unbound: bool,
        ) -> DispatchResult {
            if !legacy_unbound {
                return Ok(());
            }
            if !LegacyUnboundDids::<T>::contains_key(did) {
                return Ok(());
            }

            let mut controller_accounts = DidControllerAccounts::<T>::get(did);
            if controller_accounts.is_empty() {
                controller_accounts
                    .try_push(caller)
                    .map_err(|_| Error::<T>::TooManyControllerAccounts)?;
                DidControllerAccounts::<T>::insert(did, controller_accounts);
            }
            LegacyUnboundDids::<T>::remove(did);
            Ok(())
        }

        fn to_did(value: Vec<u8>) -> Result<Did<T>, DispatchError> {
            value.try_into().map_err(|_| Error::<T>::DidTooLong.into())
        }

        fn to_actor(value: Vec<u8>) -> Result<Did<T>, DispatchError> {
            value
                .try_into()
                .map_err(|_| Error::<T>::ActorTooLong.into())
        }

        fn to_method_id(value: Vec<u8>) -> Result<MethodId<T>, DispatchError> {
            value
                .try_into()
                .map_err(|_| Error::<T>::MethodIdTooLong.into())
        }

        fn to_method_controller(value: Vec<u8>) -> Result<MethodController<T>, DispatchError> {
            value
                .try_into()
                .map_err(|_| Error::<T>::ControllerTooLong.into())
        }

        fn to_key_type(value: Vec<u8>) -> Result<KeyType<T>, DispatchError> {
            value
                .try_into()
                .map_err(|_| Error::<T>::KeyTypeTooLong.into())
        }

        fn to_public_key_multibase(value: Vec<u8>) -> Result<PublicKeyMultibase<T>, DispatchError> {
            value
                .try_into()
                .map_err(|_| Error::<T>::PublicKeyTooLong.into())
        }

        fn to_service_id(value: Vec<u8>) -> Result<ServiceId<T>, DispatchError> {
            value
                .try_into()
                .map_err(|_| Error::<T>::ServiceIdTooLong.into())
        }

        fn to_service_type(value: Vec<u8>) -> Result<ServiceType<T>, DispatchError> {
            value
                .try_into()
                .map_err(|_| Error::<T>::ServiceTypeTooLong.into())
        }

        fn to_service_endpoint(value: Vec<u8>) -> Result<ServiceEndpointValue<T>, DispatchError> {
            value
                .try_into()
                .map_err(|_| Error::<T>::ServiceEndpointTooLong.into())
        }

        fn build_document(
            did: &Did<T>,
            verification_methods: Vec<VerificationMethodInput>,
            authentication: Vec<Vec<u8>>,
            assertion_method: Vec<Vec<u8>>,
            services: Vec<ServiceInput>,
            version: u32,
            deactivated: bool,
            created_block: BlockNumberFor<T>,
            updated_block: BlockNumberFor<T>,
        ) -> Result<DidDocument<T>, DispatchError> {
            let mut methods: BoundedVec<VerificationMethod<T>, T::MaxVerificationMethods> =
                BoundedVec::default();
            for input in verification_methods {
                let id = Self::to_method_id(input.id)?;
                let controller = Self::to_method_controller(input.controller)?;
                ensure!(
                    controller.as_slice() == did.as_slice(),
                    Error::<T>::InvalidControllerReference
                );

                let duplicate = methods.iter().any(|existing| existing.id == id);
                ensure!(!duplicate, Error::<T>::DuplicateVerificationMethod);

                methods
                    .try_push(VerificationMethod::<T> {
                        id,
                        controller,
                        key_type: Self::to_key_type(input.key_type)?,
                        public_key_multibase: Self::to_public_key_multibase(
                            input.public_key_multibase,
                        )?,
                    })
                    .map_err(|_| Error::<T>::TooManyVerificationMethods)?;
            }

            ensure!(!methods.is_empty(), Error::<T>::MissingVerificationMethods);

            let mut auth: BoundedVec<MethodId<T>, T::MaxAuthenticationMethods> =
                BoundedVec::default();
            for method in authentication {
                let method_id = Self::to_method_id(method)?;
                let found = methods.iter().any(|item| item.id == method_id);
                ensure!(found, Error::<T>::InvalidAuthenticationReference);
                auth.try_push(method_id)
                    .map_err(|_| Error::<T>::TooManyAuthenticationMethods)?;
            }

            let mut assertion: BoundedVec<MethodId<T>, T::MaxAssertionMethods> =
                BoundedVec::default();
            for method in assertion_method {
                let method_id = Self::to_method_id(method)?;
                let found = methods.iter().any(|item| item.id == method_id);
                ensure!(found, Error::<T>::InvalidAssertionReference);
                assertion
                    .try_push(method_id)
                    .map_err(|_| Error::<T>::TooManyAssertionMethods)?;
            }

            let mut converted_services: BoundedVec<Service<T>, T::MaxServices> =
                BoundedVec::default();
            for service in services {
                converted_services
                    .try_push(Service::<T> {
                        id: Self::to_service_id(service.id)?,
                        service_type: Self::to_service_type(service.service_type)?,
                        service_endpoint: Self::to_service_endpoint(service.service_endpoint)?,
                    })
                    .map_err(|_| Error::<T>::TooManyServices)?;
            }

            Ok(DidDocument::<T> {
                id: did.clone(),
                verification_methods: methods,
                authentication: auth,
                assertion_method: assertion,
                services: converted_services,
                deactivated,
                version,
                created_block,
                updated_block,
            })
        }

        fn append_history(
            did: &Did<T>,
            operation: u8,
            actor: Did<T>,
            version: u32,
            block_number: BlockNumberFor<T>,
        ) -> DispatchResult {
            DidHistory::<T>::try_mutate(did, |history| {
                history
                    .try_push(DidHistoryEntry::<T> {
                        operation,
                        actor,
                        version,
                        block_number,
                    })
                    .map_err(|_| Error::<T>::HistoryCapacityExceeded)?;
                Ok(())
            })
        }
    }
}
