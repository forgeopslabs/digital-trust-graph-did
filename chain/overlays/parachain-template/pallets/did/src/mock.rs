use frame::{
    deps::{frame_support::weights::constants::RocksDbWeight, frame_system::GenesisConfig},
    prelude::*,
    runtime::prelude::*,
    testing_prelude::*,
};

// Configure a mock runtime to test the pallet.
#[frame_construct_runtime]
mod test_runtime {
    #[runtime::runtime]
    #[runtime::derive(
        RuntimeCall,
        RuntimeEvent,
        RuntimeError,
        RuntimeOrigin,
        RuntimeFreezeReason,
        RuntimeHoldReason,
        RuntimeSlashReason,
        RuntimeLockId,
        RuntimeTask,
        RuntimeViewFunction
    )]
    pub struct Test;

    #[runtime::pallet_index(0)]
    pub type System = frame_system;
    #[runtime::pallet_index(1)]
    pub type Did = crate;
}

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Nonce = u64;
    type Block = MockBlock<Test>;
    type BlockHashCount = ConstU64<250>;
    type DbWeight = RocksDbWeight;
}

impl crate::Config for Test {
    type RuntimeEvent = RuntimeEvent;
    type WeightInfo = ();
    type MaxDidLength = ConstU32<128>;
    type MaxMethodIdLength = ConstU32<160>;
    type MaxControllerLength = ConstU32<128>;
    type MaxKeyTypeLength = ConstU32<32>;
    type MaxPublicKeyLength = ConstU32<256>;
    type MaxServiceIdLength = ConstU32<160>;
    type MaxServiceTypeLength = ConstU32<64>;
    type MaxServiceEndpointLength = ConstU32<256>;
    type MaxVerificationMethods = ConstU32<8>;
    type MaxAuthenticationMethods = ConstU32<8>;
    type MaxAssertionMethods = ConstU32<8>;
    type MaxServices = ConstU32<8>;
    type MaxHistoryEntries = ConstU32<32>;
    type MaxControllerAccounts = ConstU32<8>;
}

// Build genesis storage according to the mock runtime.
pub fn new_test_ext() -> TestState {
    GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap()
        .into()
}
