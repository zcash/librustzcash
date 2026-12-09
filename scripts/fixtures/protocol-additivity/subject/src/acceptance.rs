//! Proof-free public API workflows for fixed downstream bundle selections.

use alloc::{vec, vec::Vec};
use core::{convert::Infallible, num::NonZeroU8};

use corez::io;
use transparent::{
    address::Script,
    bundle::{Authorized as TransparentAuthorized, OutPoint, TxOut, pq},
    sighash::{SighashType, TransparentSigningContext},
};
use zcash_encoding::CompactSize;
use zcash_primitives::{
    block::{Block, BlockHash, BlockHeaderData},
    transaction::{
        EffectsTransactionError, RepresentationConversionError, RepresentationSlot, Transaction,
        TransactionData, TransparentTransaction, TxId, TxVersion, V7ValidationError,
        bytes::{
            CheckedTransparentBundle, CoinbaseBundleBytes, LegacyTransparentBundleBytes,
            LegacyTransparentInputBytes, OpaqueAuthBundleBytes, OpaqueEffectBundleBytes,
            OrchardSignatureBytes, SaplingSignatureBytes, SaplingSpendBytes, SighashInfo,
            TransactionBodyBytes, TransactionBytes, TransparentAuthBytes, TransparentBundleBytes,
            TransparentEffectsBytes, TransparentInputAuthBytes, TransparentInputEffectingBytes,
            TransparentOutPointBytes, TransparentOutputBytes, TransparentOutputValueBytes,
            TransparentScriptBytes, TransparentSighashInfo, V5TransactionBodyBytes,
            V6TransactionBodyBytes, V7AuthBundleBytes, V7EffectBundleBytes, V7OrchardAuthBytes,
            V7OrchardBundleBytes, V7SaplingAuthBytes, V7SaplingBundleBytes, V7TransactionBodyBytes,
            ValuePoolDeltaBytes,
        },
        parts::{
            Absent, BundleCodecError, BundleContext, BundleFieldValidationError,
            BundleFieldValidators, BundleSet, ByteBundles, ByteIronwood, ByteOrchard, ByteSapling,
            ByteSprout, ByteTransparent, CheckLegacyEffects, CheckV7Effects, DecodeBundle,
            EncodeBundle, NativeTransparentFields, Transparent, TransparentAccounting,
            TransparentPart, TransparentWire, UnavailableFields,
        },
        sighash::{PrecomputedSighashData, SighashError, V7SighashData, V7SignatureContext},
        txid::BlockTxCommitmentDigester,
        zip248::{
            BundleId, BundleType, BundleVariant, LevelOfSupport, LockboxId, MinerSignal,
            MinerSignals, PollDigest, SignalCode,
        },
    },
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    local_consensus::LocalNetwork,
    value::Zatoshis,
};

use super::WrappedTransparent;

#[path = "acceptance-digests.rs"]
mod digest_vectors;

#[cfg(not(feature = "sapling"))]
use zcash_primitives::transaction::parts::UnavailableFields as SaplingFields;
#[cfg(not(feature = "orchard"))]
use zcash_primitives::transaction::parts::{
    UnavailableFields as IronwoodFields, UnavailableFields as OrchardFields,
};
#[cfg(all(feature = "sapling", feature = "orchard"))]
use zcash_primitives::transaction::{
    Authorized,
    parts::{NativeBundles, NativeEffectsBundles},
};
#[cfg(feature = "orchard")]
use zcash_primitives::transaction::{
    OrchardTransaction,
    parts::{
        Ironwood, NativeIronwoodFields as IronwoodFields, NativeOrchardFields as OrchardFields,
        Orchard, OrchardWire,
    },
};
#[cfg(feature = "sapling")]
use zcash_primitives::transaction::{
    SaplingTransaction,
    parts::{NativeSaplingFields as SaplingFields, Sapling, SaplingWire},
};
#[cfg(any(feature = "sapling", feature = "orchard"))]
use zcash_protocol::value::ZatBalance;

const LOCK_TIME: u32 = 37;
const HEIGHT: BlockHeight = BlockHeight::from_u32(100);
const OUTPUT_VALUE: i64 = 5;
const PREVOUT_VALUE: Zatoshis = Zatoshis::const_from_u64(8);
const PROOF_BASE_SIZE: usize = 2720;
const PROOF_PER_ACTION_SIZE: usize = 2272;
const GROTH_PROOF_SIZE: usize = 192;
const SIGNATURE: [u8; 64] = [0x11; 64];
const ANCHOR_BYTES: [u8; 32] = [1; 32];
const UNKNOWN_TYPE: u64 = 99;
const UNKNOWN_VARIANT: u64 = 7;
const TRANSPARENT_ID: BundleId = BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT);
const SAPLING_ID: BundleId = BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT);

type NativeTransparent =
    BundleSet<Transparent<TransparentAuthorized>, Absent, Absent, Absent, Absent>;
type WrappedBytes =
    BundleSet<WrappedTransparent, ByteSprout, ByteSapling, ByteOrchard, ByteIronwood>;

// The subject explicitly opts into native checks only for its own selected features.
fn subject_fields()
-> BundleFieldValidators<NativeTransparentFields, SaplingFields, OrchardFields, IronwoodFields> {
    BundleFieldValidators::new(
        NativeTransparentFields,
        SaplingFields,
        OrchardFields,
        IronwoodFields,
    )
}

/// Native implementations enabled anywhere in the downstream dependency graph.
#[derive(Clone, Copy)]
pub struct NativeSupport {
    sapling: bool,
    orchard: bool,
}

impl NativeSupport {
    /// Records independently enabled native implementations.
    pub const fn new(sapling: bool, orchard: bool) -> Self {
        Self { sapling, orchard }
    }
}

fn network() -> LocalNetwork {
    LocalNetwork {
        overwinter: Some(1.into()),
        sapling: Some(2.into()),
        blossom: Some(3.into()),
        heartwood: Some(4.into()),
        canopy: Some(5.into()),
        nu5: Some(6.into()),
        nu6: Some(7.into()),
        nu6_1: Some(8.into()),
        nu6_2: Some(9.into()),
        nu6_3: Some(10.into()),
        nu7: None,
        nu8: Some(HEIGHT),
    }
}

fn delta(pool: BundleType, value: i64) -> ValuePoolDeltaBytes {
    ValuePoolDeltaBytes::from_parts(pool, BundleVariant::DEFAULT, value).unwrap()
}

fn transparent_effects() -> TransparentEffectsBytes {
    TransparentEffectsBytes::from_parts(
        vec![TransparentInputEffectingBytes::from_parts(
            TransparentOutPointBytes::from_parts(TxId::from_bytes([1; 32]), 0),
            u32::MAX - 1,
        )],
        vec![TransparentOutputBytes::from_parts(
            TransparentOutputValueBytes::from_i64(OUTPUT_VALUE),
            TransparentScriptBytes::from_bytes(vec![0x51]),
        )],
        vec![],
        vec![],
        LOCK_TIME,
    )
}

fn transparent_auth(info: TransparentSighashInfo) -> TransparentAuthBytes {
    TransparentAuthBytes::from_parts(
        vec![TransparentInputAuthBytes::from_parts(
            info,
            TransparentScriptBytes::from_bytes(vec![0x51]),
        )],
        vec![],
    )
}

fn body(
    deltas: Vec<ValuePoolDeltaBytes>,
    effects: Vec<V7EffectBundleBytes>,
    auth: Vec<V7AuthBundleBytes>,
) -> TransactionBytes {
    TransactionBytes::from_v7_parts(
        BranchId::Nu8.into(),
        HEIGHT,
        V7TransactionBodyBytes::from_parts(deltas, effects, auth).unwrap(),
    )
    .unwrap()
}

fn transparent_raw() -> TransactionBytes {
    body(
        vec![
            delta(BundleType::TRANSPARENT, 3),
            delta(BundleType::FEE, -2),
            delta(BundleType::ZIP233_NSM, -1),
        ],
        vec![V7EffectBundleBytes::Transparent(transparent_effects())],
        vec![V7AuthBundleBytes::Transparent(transparent_auth(
            SighashInfo::V0,
        ))],
    )
}

fn coins() -> TransparentSigningContext<Zatoshis> {
    TransparentSigningContext::new(
        vec![(
            OutPoint::new([1; 32], 0),
            TxOut::new(PREVOUT_VALUE, Script::default()),
        )],
        vec![],
    )
}

fn encode(raw: &TransactionBytes) -> Vec<u8> {
    let mut bytes = vec![];
    raw.write(&mut bytes).unwrap();
    bytes
}

fn fixture_effects(name: &str) -> Vec<u8> {
    let hex = include_str!("acceptance-effects.txt")
        .lines()
        .find_map(|line| line.strip_prefix(name).and_then(|s| s.strip_prefix('=')))
        .expect("the shared seeded fixture contains the requested pool");
    assert_eq!(hex.len() % 2, 0);
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |byte: u8| char::from(byte).to_digit(16).unwrap() as u8;
            (digit(pair[0]) << 4) | digit(pair[1])
        })
        .collect()
}

fn sapling() -> (V7SaplingBundleBytes, V7SaplingAuthBytes) {
    let fixture = V7SaplingBundleBytes::read(&fixture_effects("sapling")).unwrap();
    assert!(!fixture.spends().is_empty() && !fixture.outputs().is_empty());
    let effects = V7SaplingBundleBytes::from_parts(
        vec![fixture.spends()[0].clone()],
        vec![fixture.outputs()[0].clone()],
    );
    // These authorizations have the correct shape, but are not verified proofs or signatures.
    let auth = V7SaplingAuthBytes::from_parts(
        Some(ANCHOR_BYTES),
        vec![[0; GROTH_PROOF_SIZE]],
        vec![SaplingSignatureBytes::from_parts(
            SighashInfo::V0,
            SIGNATURE,
        )],
        vec![[0; GROTH_PROOF_SIZE]],
        Some(SaplingSignatureBytes::from_parts(
            SighashInfo::V0,
            SIGNATURE,
        )),
    );
    (effects, auth)
}

fn orchard(name: &str) -> (V7OrchardBundleBytes, V7OrchardAuthBytes) {
    let fixture = V7OrchardBundleBytes::read(&fixture_effects(name)).unwrap();
    assert!(!fixture.actions().is_empty());
    // Enable spends and outputs, without cross-address transfers.
    let effects = V7OrchardBundleBytes::from_parts(vec![fixture.actions()[0].clone()], 3);
    let auth = V7OrchardAuthBytes::from_parts(
        Some(ANCHOR_BYTES),
        vec![0; PROOF_BASE_SIZE + PROOF_PER_ACTION_SIZE],
        vec![OrchardSignatureBytes::from_parts(
            SighashInfo::V0,
            SIGNATURE,
        )],
        Some(OrchardSignatureBytes::from_parts(
            SighashInfo::V0,
            SIGNATURE,
        )),
    );
    (effects, auth)
}

fn shielded_raw(pools: &[BundleType]) -> TransactionBytes {
    let base = transparent_raw();
    let base = base.body().as_v7().unwrap();
    let mut effects = base.effect_bundles().to_vec();
    let mut auth = base.auth_bundles().to_vec();
    for pool in pools {
        match *pool {
            BundleType::SAPLING => {
                let (e, a) = sapling();
                effects.push(V7EffectBundleBytes::Sapling(e));
                auth.push(V7AuthBundleBytes::Sapling(a));
            }
            BundleType::ORCHARD => {
                let (e, a) = orchard("orchard");
                effects.push(V7EffectBundleBytes::Orchard(e));
                auth.push(V7AuthBundleBytes::Orchard(a));
            }
            BundleType::IRONWOOD => {
                let (e, a) = orchard("ironwood");
                effects.push(V7EffectBundleBytes::Ironwood(e));
                auth.push(V7AuthBundleBytes::Ironwood(a));
            }
            _ => panic!("the workflow fixture only adds shielded pools"),
        }
    }
    body(base.value_pool_deltas().to_vec(), effects, auth)
}

/// Fingerprints populated selected representations for comparison across sibling feature graphs.
///
/// This is an invariance comparison, not an independently generated digest oracle.
pub fn populated_fingerprint() -> blake2b_simd::Hash {
    let raw = shielded_raw(&[
        BundleType::SAPLING,
        BundleType::ORCHARD,
        BundleType::IRONWOOD,
    ]);
    let data = TransactionData::<super::Selection>::from_bytes(raw.clone(), BranchId::Nu8).unwrap();
    assert!(data.transparent_bundle().is_some());
    assert!(data.sapling_bundle().is_some());
    assert!(data.orchard_bundle().is_some());
    assert!(data.ironwood_bundle().is_some());
    assert_eq!(data.to_bytes().unwrap(), raw);
    let mut hash = blake2b_simd::Params::new().hash_length(32).to_state();
    hash.update(&encode(&raw));
    hash.update(
        data.digest(BlockTxCommitmentDigester, &())
            .unwrap()
            .as_bytes(),
    );
    let cache = V7SighashData::from_transaction(&data, &(), &coins()).unwrap();
    for context in [
        V7SignatureContext::Transparent { index: 0 },
        V7SignatureContext::SaplingSpend { index: 0 },
        V7SignatureContext::SaplingBinding,
        V7SignatureContext::OrchardAction { index: 0 },
        V7SignatureContext::OrchardBinding,
        V7SignatureContext::IronwoodAction { index: 0 },
        V7SignatureContext::IronwoodBinding,
    ] {
        hash.update(cache.signature_hash(&context).unwrap().as_ref());
    }
    hash.update(cache.txid().as_ref());
    hash.finalize()
}

fn coinbase_raw() -> TransactionBytes {
    let signals = MinerSignals::from_parts(
        vec![MinerSignal::from_parts(
            SignalCode::new(1),
            LevelOfSupport::new(2),
        )],
        PollDigest::new([0x22; 16]),
    );
    let coinbase = CoinbaseBundleBytes::from_parts(
        HEIGHT,
        10,
        vec![(LockboxId::DEFERRED_POOL, 1)],
        vec![0x33, 0x44],
        signals,
    )
    .unwrap();
    body(
        vec![
            delta(BundleType::TRANSPARENT, -9),
            delta(BundleType::COINBASE, 9),
        ],
        vec![
            V7EffectBundleBytes::Transparent(TransparentEffectsBytes::from_parts(
                vec![],
                vec![TransparentOutputBytes::from_parts(
                    TransparentOutputValueBytes::from_i64(9),
                    TransparentScriptBytes::from_bytes(vec![0x51]),
                )],
                vec![],
                vec![],
                0,
            )),
            V7EffectBundleBytes::Coinbase(coinbase),
        ],
        vec![],
    )
}

fn block_wire(raw: &TransactionBytes) -> Vec<u8> {
    let header = BlockHeaderData {
        version: 4,
        prev_block: BlockHash::from_slice(&[0; 32]),
        merkle_root: [0; 32],
        final_sapling_root: [0; 32],
        time: 0,
        bits: 0,
        nonce: [0; 32],
        solution: vec![],
    }
    .freeze()
    .unwrap();
    let mut bytes = vec![];
    header.write(&mut bytes).unwrap();
    CompactSize::write(&mut bytes, 2).unwrap();
    coinbase_raw().write(&mut bytes).unwrap();
    raw.write(&mut bytes).unwrap();
    bytes
}

fn check_native_fields(raw: &TransactionBytes, support: NativeSupport) {
    raw.check_v7_rules().unwrap();
    let wire = raw.body().as_v7().unwrap();
    if wire.sapling().is_some() && cfg!(feature = "sapling") {
        assert!(support.sapling);
    }
    if (wire.orchard().is_some() || wire.ironwood().is_some()) && cfg!(feature = "orchard") {
        assert!(support.orchard);
    }
    let unavailable = [
        (
            BundleType::SAPLING,
            wire.sapling().is_some(),
            cfg!(feature = "sapling"),
        ),
        (
            BundleType::ORCHARD,
            wire.orchard().is_some(),
            cfg!(feature = "orchard"),
        ),
        (
            BundleType::IRONWOOD,
            wire.ironwood().is_some(),
            cfg!(feature = "orchard"),
        ),
    ]
    .into_iter()
    .find_map(|(pool, present, available)| (present && !available).then_some(pool));
    let result = raw.validate_v7_as::<ByteBundles>(&subject_fields());
    if let Some(pool) = unavailable {
        assert!(
            matches!(
                result,
                Err(V7ValidationError::BundleFields {
                    bundle,
                    source: BundleFieldValidationError::Unavailable,
                }) if bundle == BundleId::new(pool, BundleVariant::DEFAULT)
            ),
            "the requested present pool must report unavailable native field validation"
        );
    } else {
        let validated = result.unwrap();
        assert_eq!(validated.to_bytes().unwrap(), *raw);
    }
}

macro_rules! workflow {
    ($selection:ty, $raw:expr, $contexts:expr, $support:expr) => {{
        let raw = $raw;
        let wire = encode(&raw);
        let parsed = Transaction::<$selection>::read(wire.as_slice(), BranchId::Sprout).unwrap();
        let original_id = parsed.txid();
        let original_auth = parsed.auth_commitment(&()).unwrap();
        let data = parsed.clone().into_data();
        let converted = data.clone().try_convert_bundles::<ByteBundles>().unwrap();
        // TransactionBytes equality compares complete canonical fields, including every signature.
        assert_eq!(converted.to_bytes().unwrap(), raw);
        let converted = converted.try_convert_bundles::<$selection>().unwrap();
        assert_eq!(converted.to_bytes().unwrap(), raw);
        assert_eq!(
            converted.value_pool_deltas().to_wire_entries(),
            data.value_pool_deltas().to_wire_entries(),
        );
        assert_eq!(converted.coinbase_bundle(), data.coinbase_bundle());
        assert_eq!(converted.fee_amount(), Some(Zatoshis::const_from_u64(2)));
        assert_eq!(
            converted.value_pool_deltas().zip233_amount(),
            Some(Zatoshis::const_from_u64(1))
        );
        let mut called = [false; 5];
        let [transparent, sprout, sapling, orchard, ironwood] = &mut called;
        let mapped = converted
            .try_map_authorization_checked::<$selection, Infallible>(
                &(),
                |bundle| {
                    *transparent = true;
                    Ok(bundle)
                },
                |bundle| {
                    *sprout = true;
                    Ok(bundle)
                },
                |bundle| {
                    *sapling = true;
                    Ok(bundle)
                },
                |bundle| {
                    *orchard = true;
                    Ok(bundle)
                },
                |bundle| {
                    *ironwood = true;
                    Ok(bundle)
                },
            )
            .unwrap();
        assert_eq!(
            called,
            [
                data.transparent_bundle().is_some(),
                data.sprout_bundle().is_some(),
                data.sapling_bundle().is_some(),
                data.orchard_bundle().is_some(),
                data.ironwood_bundle().is_some(),
            ]
        );
        assert_eq!(mapped.to_bytes().unwrap(), raw);
        assert_eq!(
            mapped
                .clone()
                .freeze()
                .unwrap()
                .auth_commitment(&())
                .unwrap(),
            original_auth
        );
        mapped.check_v7_consensus_rules().unwrap();
        mapped
            .check_v7_contextual_rules(&network(), HEIGHT)
            .unwrap();
        check_native_fields(&raw, $support);
        let coins = coins();
        let cache = V7SighashData::from_transaction(&mapped, &(), &coins).unwrap();
        let reference = raw.v7_sighash_data(&(), &coins).unwrap();
        for context in $contexts {
            assert_eq!(
                cache.signature_hash(&context).unwrap().as_ref(),
                reference.signature_hash(&context).unwrap().as_ref(),
            );
        }
        let effects = mapped.into_effects().unwrap();
        assert_eq!(
            effects.value_pool_deltas().to_wire_entries(),
            data.value_pool_deltas().to_wire_entries()
        );
        assert_eq!(
            Transaction::from_effects(effects.clone().into_effects().unwrap(), &())
                .unwrap()
                .txid(),
            original_id
        );
        assert_eq!(
            Transaction::from_effects(effects, &()).unwrap().txid(),
            original_id
        );
        assert_eq!(parsed.into_effects().unwrap().txid(), original_id);
        let block_wire = block_wire(&raw);
        let block = Block::<$selection>::read_selected(block_wire.as_slice(), &network()).unwrap();
        assert_eq!(block.claimed_height(), HEIGHT);
        assert_eq!(block.vtx().len(), 2);
        assert_eq!(block.vtx().last().txid(), original_id);
        let mut encoded = vec![];
        block.write(&mut encoded).unwrap();
        assert_eq!(encoded, block_wire);
        data
    }};
}

/// Exercises an authorized native transparent subset without shielded features.
pub fn authorized_transparent_workflow() {
    let empty = body(vec![], vec![], vec![]);
    let frozen = |name| {
        digest_vectors::TEST_VECTORS
            .iter()
            .find(|vector| vector.name == name)
            .expect("the pinned digest corpus includes this name")
            .digest
    };
    assert_eq!(empty.v7_txid(&()).unwrap().as_ref(), &frozen("empty.txid"));
    assert_eq!(
        empty.v7_auth_commitment(&()).unwrap().as_bytes(),
        &frozen("empty.auth")
    );
    assert_eq!(
        Transaction::<NativeTransparent>::read(encode(&empty).as_slice(), BranchId::Nu8)
            .unwrap()
            .txid()
            .as_ref(),
        &frozen("empty.txid"),
    );
    let data = workflow!(
        NativeTransparent,
        transparent_raw(),
        [V7SignatureContext::Transparent { index: 0 }],
        NativeSupport::new(false, false)
    );
    let _: TransparentTransaction = data.freeze().unwrap();
    type Effects =
        BundleSet<Transparent<transparent::bundle::EffectsOnly>, Absent, Absent, Absent, Absent>;
    let effects: TransactionData<Effects> =
        TransactionData::<NativeTransparent>::from_bytes(transparent_raw(), BranchId::Nu8)
            .unwrap()
            .into_effects()
            .unwrap();
    assert_eq!(
        Transaction::<Effects>::from_effects(effects, &())
            .unwrap()
            .txid(),
        transparent_raw().v7_txid(&()).unwrap(),
    );
    let mut completed = 0;
    for (version, branch) in [
        (TxVersion::V5, BranchId::Nu5),
        (TxVersion::V6, BranchId::Nu6_3),
    ] {
        let transparent = LegacyTransparentBundleBytes::from_parts(
            vec![LegacyTransparentInputBytes::from_parts(
                TransparentOutPointBytes::from_parts(TxId::from_bytes([1; 32]), 0),
                TransparentScriptBytes::from_bytes(vec![0x51]),
                u32::MAX - 1,
            )],
            vec![TransparentOutputBytes::from_parts(
                TransparentOutputValueBytes::from_i64(OUTPUT_VALUE),
                TransparentScriptBytes::from_bytes(vec![0x51]),
            )],
        );
        let body = if version == TxVersion::V5 {
            TransactionBodyBytes::V5(V5TransactionBodyBytes::from_parts(transparent, None, None))
        } else {
            TransactionBodyBytes::V6(V6TransactionBodyBytes::from_parts(
                transparent,
                None,
                None,
                None,
            ))
        };
        let raw =
            TransactionBytes::from_parts(version, Some(branch.into()), LOCK_TIME, HEIGHT, body)
                .unwrap();
        let native =
            Transaction::<NativeTransparent>::read(encode(&raw).as_slice(), branch).unwrap();
        let bytes = native
            .clone()
            .into_data()
            .try_convert_bundles::<ByteBundles>()
            .unwrap();
        assert_eq!(bytes.to_bytes().unwrap(), raw);
        let native_cache = PrecomputedSighashData::new_zip244_with_context(
            native.clone().into_data(),
            &(),
            &coins(),
        )
        .unwrap();
        let byte_cache =
            PrecomputedSighashData::new_zip244_with_context(bytes.clone(), &(), &coins()).unwrap();
        let script = Script::default();
        let native_input = native_cache
            .transparent_input(SighashType::ALL, 0, &script, &script, PREVOUT_VALUE)
            .unwrap();
        let byte_input = byte_cache
            .transparent_input(SighashType::ALL, 0, &script, &script, PREVOUT_VALUE)
            .unwrap();
        assert_eq!(
            native_cache.signature_hash(&native_input).unwrap().as_ref(),
            byte_cache.signature_hash(&byte_input).unwrap().as_ref(),
        );
        assert_eq!(
            Transaction::from_effects(native.clone().into_data().into_effects().unwrap(), &())
                .unwrap()
                .txid(),
            native.txid(),
        );
        assert_eq!(native.clone().into_effects().unwrap().txid(), native.txid());
        assert!(
            matches!(bytes.into_effects(), Err(EffectsTransactionError::UnsupportedVersion(v)) if v == version)
        );
        completed += 1;
    }
    assert_eq!(completed, 2);
    #[cfg(all(feature = "sapling", feature = "orchard"))]
    {
        let raw = shielded_raw(&[
            BundleType::SAPLING,
            BundleType::ORCHARD,
            BundleType::IRONWOOD,
        ]);
        let data =
            TransactionData::<NativeBundles<Authorized>>::from_bytes(raw.clone(), BranchId::Nu8)
                .unwrap();
        let effects: TransactionData<NativeEffectsBundles> = data.into_effects().unwrap();
        let effects: TransactionData<NativeEffectsBundles> = effects.into_effects().unwrap();
        assert_eq!(
            Transaction::from_effects(effects, &()).unwrap().txid(),
            raw.v7_txid(&()).unwrap()
        );
    }
}

/// Preserves complete slot encodings and all transaction state without a UTXO provider.
pub fn conversion_preserves_authorization_accounting_coinbase_and_retention() {
    let ordinary = transparent_raw();
    let original = ordinary.body().as_v7().unwrap();
    let mut effects = original.effect_bundles().to_vec();
    let mut auth = original.auth_bundles().to_vec();
    for id in [
        BundleId::new(
            BundleType::SAPLING,
            BundleVariant::new(UNKNOWN_VARIANT).unwrap(),
        ),
        BundleId::new(
            BundleType::new(UNKNOWN_TYPE).unwrap(),
            BundleVariant::DEFAULT,
        ),
    ] {
        effects.push(V7EffectBundleBytes::Opaque(
            OpaqueEffectBundleBytes::from_parts(id, vec![0x55, 0x66]).unwrap(),
        ));
        auth.push(V7AuthBundleBytes::Opaque(
            OpaqueAuthBundleBytes::from_parts(id, vec![0x77, 0x88]).unwrap(),
        ));
    }
    let retained = body(original.value_pool_deltas().to_vec(), effects, auth);
    let mut completed = 0;
    for raw in [ordinary, coinbase_raw(), retained] {
        let before =
            TransactionData::<ByteBundles>::from_bytes(raw.clone(), BranchId::Nu8).unwrap();
        let after = before
            .clone()
            .try_convert_bundles::<WrappedBytes>()
            .unwrap();
        assert_eq!(after.version(), before.version());
        assert_eq!(after.consensus_branch_id(), before.consensus_branch_id());
        assert_eq!(after.lock_time(), before.lock_time());
        assert_eq!(after.expiry_height(), before.expiry_height());
        assert_eq!(
            after.value_pool_deltas().to_wire_entries(),
            before.value_pool_deltas().to_wire_entries()
        );
        assert_eq!(after.coinbase_bundle(), before.coinbase_bundle());
        assert_eq!(
            after.uninterpreted_bundles(),
            before.uninterpreted_bundles()
        );
        let context = BundleContext::new(
            TxVersion::V7,
            BranchId::Nu8,
            TRANSPARENT_ID,
            before.lock_time(),
        );
        assert_eq!(
            WrappedTransparent::encode_bundle(after.transparent_bundle().unwrap(), context)
                .unwrap(),
            ByteTransparent::encode_bundle(before.transparent_bundle().unwrap(), context).unwrap(),
        );
        let roundtrip = after.try_convert_bundles::<ByteBundles>().unwrap();
        assert_eq!(roundtrip.transparent_bundle(), before.transparent_bundle());
        assert_eq!(
            roundtrip.uninterpreted_bundles(),
            before.uninterpreted_bundles()
        );
        let projected = roundtrip.clone().into_effects().unwrap();
        assert_eq!(projected.coinbase_bundle(), before.coinbase_bundle());
        assert_eq!(
            projected.value_pool_deltas().to_wire_entries(),
            before.value_pool_deltas().to_wire_entries(),
        );
        for (key, original) in before.uninterpreted_bundles() {
            let retained = &projected.uninterpreted_bundles()[key];
            assert_eq!(retained.effects(), original.effects());
            assert!(retained.auth().is_none());
        }
        if before.uninterpreted_bundles().is_empty() {
            assert_eq!(roundtrip.to_bytes().unwrap(), raw);
        } else {
            assert_eq!(before.uninterpreted_bundles().len(), 2);
            // Complete transaction serialization intentionally rejects retained uninterpreted data.
            assert!(roundtrip.to_bytes().is_err());
        }
        completed += 1;
    }
    assert_eq!(completed, 3);
}

/// A destination codec that deliberately changes effects or authorization.
struct CorruptTransparent<const AUTH: bool>;

impl<const AUTH: bool> TransparentPart for CorruptTransparent<AUTH> {
    type Bundle = CheckedTransparentBundle<TransparentWire>;
}

impl<const AUTH: bool> DecodeBundle<TransparentWire, CheckedTransparentBundle<TransparentWire>>
    for CorruptTransparent<AUTH>
{
    fn decode_bundle(
        wire: TransparentWire,
        context: BundleContext,
    ) -> Result<<Self as TransparentPart>::Bundle, BundleCodecError> {
        ByteTransparent::decode_bundle(wire, context)
    }
}

impl<const AUTH: bool> EncodeBundle<TransparentWire, CheckedTransparentBundle<TransparentWire>>
    for CorruptTransparent<AUTH>
{
    fn encode_bundle(
        bundle: &<Self as TransparentPart>::Bundle,
        context: BundleContext,
    ) -> Result<TransparentWire, BundleCodecError> {
        let wire = ByteTransparent::encode_bundle(bundle, context)?;
        let TransparentWire::V7(wire) = wire else {
            panic!("the corrupt codec fixture is V7");
        };
        let (effects, auth) = wire.into_parts();
        let (effects, auth) = if AUTH {
            let auth = TransparentAuthBytes::from_parts(
                vec![TransparentInputAuthBytes::from_parts(
                    SighashInfo::V0,
                    TransparentScriptBytes::from_bytes(vec![0x52]),
                )],
                vec![],
            );
            (effects, Some(auth))
        } else {
            let effects = TransparentEffectsBytes::from_parts(
                effects.inputs().to_vec(),
                vec![TransparentOutputBytes::from_parts(
                    TransparentOutputValueBytes::from_i64(OUTPUT_VALUE + 1),
                    TransparentScriptBytes::from_bytes(vec![0x51]),
                )],
                vec![],
                vec![],
                effects.lock_time(),
            );
            (effects, auth)
        };
        Ok(TransparentWire::V7(
            TransparentBundleBytes::from_parts(effects, auth).unwrap(),
        ))
    }
}

impl<const AUTH: bool> TransparentAccounting for CorruptTransparent<AUTH> {
    fn input_count(bundle: &Self::Bundle) -> usize {
        ByteTransparent::input_count(bundle)
    }
    fn prevouts(bundle: &Self::Bundle) -> impl Iterator<Item = OutPoint> + '_ {
        ByteTransparent::prevouts(bundle)
    }
    fn pq_output_protocols(
        bundle: &<Self as TransparentPart>::Bundle,
    ) -> impl Iterator<Item = (pq::Format, pq::Scheme)> + '_ {
        ByteTransparent::pq_output_protocols(bundle)
    }
    fn output_values(bundle: &Self::Bundle) -> impl Iterator<Item = Zatoshis> + '_ {
        ByteTransparent::output_values(bundle)
    }
    fn has_pq(bundle: &Self::Bundle) -> bool {
        ByteTransparent::has_pq(bundle)
    }
    fn embedded_lock_time(bundle: &Self::Bundle) -> Option<u32> {
        ByteTransparent::embedded_lock_time(bundle)
    }
}

impl<const AUTH: bool> CheckV7Effects<CheckedTransparentBundle<TransparentWire>>
    for CorruptTransparent<AUTH>
{
    fn check_v7_effects(
        bundle: &<Self as TransparentPart>::Bundle,
        context: BundleContext,
    ) -> Result<(), super::V7DigestError> {
        ByteTransparent::check_v7_effects(bundle, context)
    }
}

impl<const AUTH: bool> CheckLegacyEffects<CheckedTransparentBundle<TransparentWire>>
    for CorruptTransparent<AUTH>
{
    fn check_legacy_effects(
        bundle: &<Self as TransparentPart>::Bundle,
        version: TxVersion,
        branch: BranchId,
    ) -> io::Result<()> {
        ByteTransparent::check_legacy_effects(bundle, version, branch)
    }
}

/// Rejects destination codecs that change either complete wire component.
pub fn conversion_rejects_effect_or_authorization_changes() {
    type Corrupt<const AUTH: bool> =
        BundleSet<CorruptTransparent<AUTH>, ByteSprout, ByteSapling, ByteOrchard, ByteIronwood>;
    let data =
        TransactionData::<ByteBundles>::from_bytes(transparent_raw(), BranchId::Nu8).unwrap();
    let context = BundleContext::new(TxVersion::V7, BranchId::Nu8, TRANSPARENT_ID, LOCK_TIME);
    let TransparentWire::V7(changed_auth) =
        CorruptTransparent::<true>::encode_bundle(data.transparent_bundle().unwrap(), context)
            .unwrap()
    else {
        panic!("the corruption fixture must retain V7 framing");
    };
    let raw = transparent_raw();
    let original = raw.body().as_v7().unwrap();
    let changed_auth = body(
        original.value_pool_deltas().to_vec(),
        vec![V7EffectBundleBytes::Transparent(
            changed_auth.effects().clone(),
        )],
        vec![V7AuthBundleBytes::Transparent(
            changed_auth.auth().unwrap().clone(),
        )],
    );
    assert_eq!(
        raw.v7_txid(&()).unwrap(),
        changed_auth.v7_txid(&()).unwrap()
    );
    assert_ne!(
        raw.v7_auth_commitment(&()).unwrap(),
        changed_auth.v7_auth_commitment(&()).unwrap()
    );
    assert!(matches!(
        data.clone().try_convert_bundles::<Corrupt<false>>(),
        Err(RepresentationConversionError::Changed {
            slot: RepresentationSlot::Transparent
        }),
    ));
    assert!(matches!(
        data.try_convert_bundles::<Corrupt<true>>(),
        Err(RepresentationConversionError::Changed {
            slot: RepresentationSlot::Transparent
        }),
    ));
}

fn unsupported() -> SighashInfo {
    SighashInfo::Unrecognized {
        variant: NonZeroU8::MIN,
        associated_data: vec![0x99],
    }
}

/// Rejects projection from both selected byte slots and retained recognized authorizations.
pub fn projection_rejects_unsupported_signing_declarations() {
    type NativeTransparentMixed = BundleSet<
        Transparent<TransparentAuthorized>,
        ByteSprout,
        ByteSapling,
        ByteOrchard,
        ByteIronwood,
    >;
    let base = shielded_raw(&[BundleType::SAPLING]);
    let wire = base.body().as_v7().unwrap();
    let mut auth = wire.auth_bundles().to_vec();
    auth[0] = V7AuthBundleBytes::Transparent(transparent_auth(unsupported()));
    let raw = body(
        wire.value_pool_deltas().to_vec(),
        wire.effect_bundles().to_vec(),
        auth,
    );
    let checked = TransactionData::<ByteBundles>::from_bytes_with_policy(
        raw.clone(),
        BranchId::Nu8,
        zcash_primitives::transaction::parts::UnsupportedSighashInfoPolicy::Decode,
    )
    .unwrap();
    assert!(matches!(
        checked.clone().into_effects(),
        Err(EffectsTransactionError::UnsupportedSighashInfo(key))
            if key == TRANSPARENT_ID
    ));
    let retained =
        TransactionData::<NativeTransparentMixed>::from_bytes(raw.clone(), BranchId::Nu8).unwrap();
    assert!(retained.transparent_bundle().is_none());
    assert_eq!(retained.uninterpreted_bundles().len(), 1);
    assert!(matches!(
        retained.into_effects(),
        Err(EffectsTransactionError::UnsupportedSighashInfo(key))
            if key == TRANSPARENT_ID
    ));
    let cache = V7SighashData::from_transaction(&checked, &(), &coins()).unwrap();
    assert!(matches!(
        cache.signature_hash(&V7SignatureContext::Transparent { index: 0 }),
        Err(SighashError::UnsupportedSighashInfo { .. }),
    ));
    assert!(
        cache
            .signature_hash(&V7SignatureContext::SaplingBinding)
            .is_ok()
    );
    assert!(raw.check_v7_rules().is_err());

    let mut completed = 0;
    for pool in [
        BundleType::SAPLING,
        BundleType::ORCHARD,
        BundleType::IRONWOOD,
    ] {
        for binding in [false, true] {
            let raw = shielded_raw(&[pool]);
            let wire = raw.body().as_v7().unwrap();
            let mut auth = wire.auth_bundles().to_vec();
            auth[1] = if pool == BundleType::SAPLING {
                let (effects, original) = sapling();
                assert!(!effects.spends().is_empty());
                V7AuthBundleBytes::Sapling(V7SaplingAuthBytes::from_parts(
                    original.anchor().copied(),
                    original.spend_proofs().to_vec(),
                    vec![SaplingSignatureBytes::from_parts(
                        if binding {
                            SighashInfo::V0
                        } else {
                            unsupported()
                        },
                        SIGNATURE,
                    )],
                    original.output_proofs().to_vec(),
                    Some(SaplingSignatureBytes::from_parts(
                        if binding {
                            unsupported()
                        } else {
                            SighashInfo::V0
                        },
                        SIGNATURE,
                    )),
                ))
            } else {
                let (_, original) = orchard(if pool == BundleType::ORCHARD {
                    "orchard"
                } else {
                    "ironwood"
                });
                let a = V7OrchardAuthBytes::from_parts(
                    original.anchor().copied(),
                    original.proof().to_vec(),
                    vec![OrchardSignatureBytes::from_parts(
                        if binding {
                            SighashInfo::V0
                        } else {
                            unsupported()
                        },
                        SIGNATURE,
                    )],
                    Some(OrchardSignatureBytes::from_parts(
                        if binding {
                            unsupported()
                        } else {
                            SighashInfo::V0
                        },
                        SIGNATURE,
                    )),
                );
                if pool == BundleType::ORCHARD {
                    V7AuthBundleBytes::Orchard(a)
                } else {
                    V7AuthBundleBytes::Ironwood(a)
                }
            };
            let raw = body(
                wire.value_pool_deltas().to_vec(),
                wire.effect_bundles().to_vec(),
                auth,
            );
            let checked = TransactionData::<ByteBundles>::from_bytes_with_policy(
                raw,
                BranchId::Nu8,
                zcash_primitives::transaction::parts::UnsupportedSighashInfoPolicy::Decode,
            )
            .unwrap();
            assert!(matches!(
                checked.into_effects(),
                Err(EffectsTransactionError::UnsupportedSighashInfo(key)) if key.bundle_type() == pool,
            ));
            completed += 1;
        }
    }
    assert_eq!(completed, 6);
}

/// Separates structural rules, native field checks, and explicit implementation availability.
pub fn validation_distinguishes_available_and_unavailable_checks(support: NativeSupport) {
    let raw = transparent_raw();
    raw.check_v7_rules().unwrap();
    raw.validate_v7_as::<NativeTransparent>(&subject_fields())
        .unwrap();
    let wire = raw.body().as_v7().unwrap();
    let missing_auth = body(
        wire.value_pool_deltas().to_vec(),
        wire.effect_bundles().to_vec(),
        vec![],
    );
    assert!(missing_auth.check_v7_rules().is_err());
    let mut completed = 0;
    for pool in [
        BundleType::SAPLING,
        BundleType::ORCHARD,
        BundleType::IRONWOOD,
    ] {
        let populated = shielded_raw(&[pool]);
        // This fixed policy remains unavailable when a sibling adds native features.
        let error = populated
            .validate_v7_as::<ByteBundles>(&BundleFieldValidators::new(
                NativeTransparentFields,
                UnavailableFields,
                UnavailableFields,
                UnavailableFields,
            ))
            .unwrap_err();
        assert!(matches!(
            error,
            V7ValidationError::BundleFields {
                bundle, source: BundleFieldValidationError::Unavailable,
            } if bundle.bundle_type() == pool
        ));
        check_native_fields(&populated, support);
        completed += 1;
    }
    assert_eq!(completed, 3);
    let (sapling, auth) = sapling();
    let spend = &sapling.spends()[0];
    let invalid = V7SaplingBundleBytes::from_parts(
        vec![SaplingSpendBytes::from_parts(
            [0xff; 32],
            *spend.nullifier(),
            *spend.rk(),
        )],
        sapling.outputs().to_vec(),
    );
    let invalid = body(
        wire.value_pool_deltas().to_vec(),
        vec![
            V7EffectBundleBytes::Transparent(transparent_effects()),
            V7EffectBundleBytes::Sapling(invalid),
        ],
        vec![
            V7AuthBundleBytes::Transparent(transparent_auth(SighashInfo::V0)),
            V7AuthBundleBytes::Sapling(auth),
        ],
    );
    invalid.check_v7_rules().unwrap();
    assert!(TransactionData::<ByteBundles>::from_bytes(invalid.clone(), BranchId::Nu8).is_ok());
    let error = invalid
        .validate_v7_as::<ByteBundles>(&subject_fields())
        .unwrap_err();
    let V7ValidationError::BundleFields { bundle, source } = error else {
        panic!("the invalid field must reach native field validation: {error:?}");
    };
    assert_eq!(bundle, SAPLING_ID);
    if cfg!(feature = "sapling") {
        assert!(matches!(
            source,
            BundleFieldValidationError::InvalidFields(_)
        ));
    } else {
        assert!(matches!(source, BundleFieldValidationError::Unavailable));
    }
}

#[cfg(feature = "sapling")]
type SaplingSubset = BundleSet<
    Transparent<TransparentAuthorized>,
    Absent,
    Sapling<sapling::bundle::Authorized>,
    Absent,
    Absent,
>;

#[cfg(feature = "sapling")]
fn sapling_projected_state(
    projected: &sapling::Bundle<sapling::bundle::EffectsOnly, ZatBalance>,
    original: &sapling::Bundle<sapling::bundle::Authorized, ZatBalance>,
    context: BundleContext,
) -> (SaplingWire, Vec<Option<[u8; 32]>>) {
    let anchors = projected
        .shielded_spends()
        .iter()
        .map(|spend| spend.anchor().map(|anchor| anchor.to_bytes()))
        .collect();
    // Fixed placeholder authorization permits complete canonical encoding of all effect fields.
    // The separately recorded optional anchors preserve the projected representation exactly.
    let restored: sapling::Bundle<sapling::bundle::Authorized, ZatBalance> =
        projected.clone().map_authorization_with_anchor(
            (),
            |_, anchor| anchor.unwrap_or(*original.shielded_spends()[0].anchor()),
            |_, _| [0; GROTH_PROOF_SIZE],
            |_, _| [0; GROTH_PROOF_SIZE],
            |_, _| SIGNATURE.into(),
            |_, _| *original.authorization(),
        );
    (
        Sapling::<sapling::bundle::Authorized>::encode_bundle(&restored, context).unwrap(),
        anchors,
    )
}

#[cfg(feature = "sapling")]
fn sapling_projection_versions() {
    let source = TransactionData::<SaplingSubset>::from_bytes(
        shielded_raw(&[BundleType::SAPLING]),
        BranchId::Nu8,
    )
    .unwrap();
    let mut completed = 0;
    for (version, branch) in [
        (TxVersion::V5, BranchId::Nu5),
        (TxVersion::V6, BranchId::Nu6_3),
        (TxVersion::V7, BranchId::Nu8),
    ] {
        let data = match version {
            TxVersion::V5 => TransactionData::<SaplingSubset>::from_parts(
                version,
                branch,
                LOCK_TIME,
                HEIGHT,
                source.transparent_bundle().cloned(),
                None,
                source.sapling_bundle().cloned(),
                None,
            )
            .unwrap(),
            TxVersion::V6 => TransactionData::<SaplingSubset>::from_parts_v6(
                branch,
                LOCK_TIME,
                HEIGHT,
                source.transparent_bundle().cloned(),
                source.sapling_bundle().cloned(),
                None,
                None,
            ),
            TxVersion::V7 => source.clone(),
            _ => unreachable!(),
        };
        let original = data.sapling_bundle().unwrap().clone();
        assert!(!original.shielded_spends().is_empty());
        let anchor = *original.shielded_spends()[0].anchor();
        assert_eq!(anchor.to_bytes(), ANCHOR_BYTES);
        let id = data.clone().freeze().unwrap().txid();
        let once = data.into_effects().unwrap();
        let twice = once.clone().into_effects().unwrap();
        let first_bundle = once.sapling_bundle().unwrap();
        let second_bundle = twice.sapling_bundle().unwrap();
        for spend in first_bundle.shielded_spends() {
            assert_eq!(
                *spend.anchor(),
                (version == TxVersion::V5).then_some(anchor)
            );
        }
        let context = BundleContext::new(version, branch, SAPLING_ID, LOCK_TIME);
        assert_eq!(
            sapling_projected_state(first_bundle, &original, context),
            sapling_projected_state(second_bundle, &original, context),
        );
        assert_eq!(
            once.value_pool_deltas().to_wire_entries(),
            twice.value_pool_deltas().to_wire_entries()
        );
        assert_eq!(once.version(), twice.version());
        assert_eq!(once.consensus_branch_id(), twice.consensus_branch_id());
        assert_eq!(once.lock_time(), twice.lock_time());
        assert_eq!(once.expiry_height(), twice.expiry_height());
        assert_eq!(Transaction::from_effects(once, &()).unwrap().txid(), id);
        assert_eq!(Transaction::from_effects(twice, &()).unwrap().txid(), id);
        completed += 1;
    }
    assert_eq!(completed, 3);
}

/// Exercises a present native Sapling bundle without native Orchard.
#[cfg(feature = "sapling")]
pub fn authorized_sapling_workflow() {
    let data = workflow!(
        SaplingSubset,
        shielded_raw(&[BundleType::SAPLING]),
        [
            V7SignatureContext::Transparent { index: 0 },
            V7SignatureContext::SaplingSpend { index: 0 },
            V7SignatureContext::SaplingBinding,
        ],
        NativeSupport::new(true, false)
    );
    assert!(!data.sapling_bundle().unwrap().shielded_spends().is_empty());
    let _: SaplingTransaction = data.freeze().unwrap();
    sapling_projection_versions();
}

/// Keeps Orchard-family authorization byte-backed while native Sapling authorization changes.
#[cfg(feature = "sapling")]
pub fn native_sapling_byte_orchard_family_workflow(support: NativeSupport) {
    type Mixed = BundleSet<
        Transparent<TransparentAuthorized>,
        Absent,
        Sapling<sapling::bundle::Authorized>,
        ByteOrchard,
        ByteIronwood,
    >;
    type Mapped = BundleSet<
        Transparent<TransparentAuthorized>,
        Absent,
        Sapling<sapling::bundle::EffectsOnly>,
        ByteOrchard,
        ByteIronwood,
    >;
    let data = workflow!(
        Mixed,
        shielded_raw(&[
            BundleType::SAPLING,
            BundleType::ORCHARD,
            BundleType::IRONWOOD
        ]),
        [
            V7SignatureContext::SaplingSpend { index: 0 },
            V7SignatureContext::OrchardAction { index: 0 },
            V7SignatureContext::IronwoodAction { index: 0 },
        ],
        support
    );
    let orchard = data.orchard_bundle().unwrap().clone();
    let ironwood = data.ironwood_bundle().unwrap().clone();
    let before = data.clone().freeze().unwrap().txid();
    let mapped = data
        .try_map_authorization_checked::<Mapped, Infallible>(
            &(),
            Ok,
            Ok,
            |bundle| {
                Ok(bundle.map_authorization_with_anchor(
                    (),
                    |_, _| None,
                    |_, _| (),
                    |_, _| (),
                    |_, _| (),
                    |_, _| sapling::bundle::EffectsOnly,
                ))
            },
            Ok,
            Ok,
        )
        .unwrap();
    assert_eq!(mapped.orchard_bundle(), Some(&orchard));
    assert_eq!(mapped.ironwood_bundle(), Some(&ironwood));
    let effects = mapped.into_effects().unwrap();
    assert_eq!(
        Transaction::from_effects(effects, &()).unwrap().txid(),
        before
    );
}

#[cfg(feature = "orchard")]
type OrchardSubset = BundleSet<
    Transparent<TransparentAuthorized>,
    Absent,
    Absent,
    Orchard<orchard::bundle::Authorized>,
    Ironwood<orchard::bundle::Authorized>,
>;

#[cfg(feature = "orchard")]
fn orchard_projected_state(
    projected: &orchard::Bundle<orchard::bundle::EffectsOnly, ZatBalance>,
    original: &orchard::Bundle<orchard::bundle::Authorized, ZatBalance>,
    context: BundleContext,
    ironwood: bool,
) -> (
    OrchardWire,
    Option<[u8; 32]>,
    orchard::bundle::BundleVersion,
) {
    let restored: orchard::Bundle<orchard::bundle::Authorized, ZatBalance> =
        projected.clone().map_authorization_with_anchor(
            &mut (),
            |_, anchor| anchor.unwrap_or(*original.anchor()),
            |_, _, _| SIGNATURE.into(),
            |_, _| original.authorization().clone(),
        );
    let wire = if ironwood {
        Ironwood::<orchard::bundle::Authorized>::encode_bundle(&restored, context).unwrap()
    } else {
        Orchard::<orchard::bundle::Authorized>::encode_bundle(&restored, context).unwrap()
    };
    (
        wire,
        projected.anchor().map(|anchor| anchor.to_bytes()),
        projected.bundle_version(),
    )
}

#[cfg(feature = "orchard")]
fn orchard_projection_versions() {
    type OrchardOnly = BundleSet<
        Transparent<TransparentAuthorized>,
        Absent,
        Absent,
        Orchard<orchard::bundle::Authorized>,
        Absent,
    >;
    let source = TransactionData::<OrchardSubset>::from_bytes(
        shielded_raw(&[BundleType::ORCHARD, BundleType::IRONWOOD]),
        BranchId::Nu8,
    )
    .unwrap();
    let mut completed = 0;
    macro_rules! check_projection {
        ($data:expr, $version:expr, $(($accessor:ident, $pool:expr, $ironwood:expr)),+ $(,)?) => {{
            let data = $data;
            let version = $version;
            let id = data.clone().freeze().unwrap().txid();
            let once = data.clone().into_effects().unwrap();
            let twice = once.clone().into_effects().unwrap();
            $(
                let original = data.$accessor().unwrap();
                assert!(!original.actions().is_empty());
                assert_eq!(original.anchor().to_bytes(), ANCHOR_BYTES);
                let first = once.$accessor().unwrap();
                let second = twice.$accessor().unwrap();
                assert_eq!(*first.anchor(), (version == TxVersion::V5).then_some(*original.anchor()));
                let context = BundleContext::new(
                    version, data.consensus_branch_id(),
                    BundleId::new($pool, BundleVariant::DEFAULT), LOCK_TIME,
                );
                assert_eq!(
                    orchard_projected_state(first, original, context, $ironwood),
                    orchard_projected_state(second, original, context, $ironwood),
                );
            )+
            assert_eq!(once.value_pool_deltas().to_wire_entries(), twice.value_pool_deltas().to_wire_entries());
            assert_eq!(once.version(), twice.version());
            assert_eq!(once.consensus_branch_id(), twice.consensus_branch_id());
            assert_eq!(once.lock_time(), twice.lock_time());
            assert_eq!(once.expiry_height(), twice.expiry_height());
            assert_eq!(Transaction::from_effects(once, &()).unwrap().txid(), id);
            assert_eq!(Transaction::from_effects(twice, &()).unwrap().txid(), id);
            completed += 1;
        }};
    }
    // V5 supports Orchard, but does not have an Ironwood slot.
    let v5 = TransactionData::<OrchardOnly>::from_parts(
        TxVersion::V5,
        BranchId::Nu6_3,
        LOCK_TIME,
        HEIGHT,
        source.transparent_bundle().cloned(),
        None,
        None,
        source.orchard_bundle().cloned(),
    )
    .unwrap();
    check_projection!(
        v5,
        TxVersion::V5,
        (orchard_bundle, BundleType::ORCHARD, false)
    );
    let v6 = TransactionData::<OrchardSubset>::from_parts_v6(
        BranchId::Nu6_3,
        LOCK_TIME,
        HEIGHT,
        source.transparent_bundle().cloned(),
        None,
        source.orchard_bundle().cloned(),
        source.ironwood_bundle().cloned(),
    );
    check_projection!(
        v6,
        TxVersion::V6,
        (orchard_bundle, BundleType::ORCHARD, false),
        (ironwood_bundle, BundleType::IRONWOOD, true),
    );
    check_projection!(
        source,
        TxVersion::V7,
        (orchard_bundle, BundleType::ORCHARD, false),
        (ironwood_bundle, BundleType::IRONWOOD, true),
    );
    assert_eq!(completed, 3);
}

/// Exercises both present native Orchard-family slots and independent authorization states.
#[cfg(feature = "orchard")]
pub fn authorized_orchard_family_workflow() {
    orchard_projection_versions();
    let data = workflow!(
        OrchardSubset,
        shielded_raw(&[BundleType::ORCHARD, BundleType::IRONWOOD]),
        [
            V7SignatureContext::OrchardAction { index: 0 },
            V7SignatureContext::OrchardBinding,
            V7SignatureContext::IronwoodAction { index: 0 },
            V7SignatureContext::IronwoodBinding,
        ],
        NativeSupport::new(false, true)
    );
    assert!(!data.orchard_bundle().unwrap().actions().is_empty());
    assert!(!data.ironwood_bundle().unwrap().actions().is_empty());
    let _: OrchardTransaction = data.clone().freeze().unwrap();
    type OrchardEffects = BundleSet<
        Transparent<TransparentAuthorized>,
        Absent,
        Absent,
        Orchard<orchard::bundle::EffectsOnly>,
        Ironwood<orchard::bundle::Authorized>,
    >;
    type IronwoodEffects = BundleSet<
        Transparent<TransparentAuthorized>,
        Absent,
        Absent,
        Orchard<orchard::bundle::Authorized>,
        Ironwood<orchard::bundle::EffectsOnly>,
    >;
    let map = |bundle: orchard::Bundle<orchard::bundle::Authorized, ZatBalance>| {
        Ok::<_, Infallible>(bundle.map_authorization_with_anchor(
            &mut (),
            |_, _| None,
            |_, _, _| (),
            |_, _| orchard::bundle::EffectsOnly,
        ))
    };
    let left = data
        .clone()
        .try_map_authorization_checked::<OrchardEffects, Infallible>(&(), Ok, Ok, Ok, map, Ok)
        .unwrap();
    let right = data
        .clone()
        .try_map_authorization_checked::<IronwoodEffects, Infallible>(&(), Ok, Ok, Ok, Ok, map)
        .unwrap();
    assert_eq!(
        left.ironwood_bundle()
            .unwrap()
            .authorization()
            .proof()
            .as_ref(),
        data.ironwood_bundle()
            .unwrap()
            .authorization()
            .proof()
            .as_ref(),
    );
    assert_eq!(
        right
            .orchard_bundle()
            .unwrap()
            .authorization()
            .proof()
            .as_ref(),
        data.orchard_bundle()
            .unwrap()
            .authorization()
            .proof()
            .as_ref(),
    );
    let id = data.freeze().unwrap().txid();
    assert_eq!(
        Transaction::from_effects(left.into_effects().unwrap(), &())
            .unwrap()
            .txid(),
        id
    );
    assert_eq!(
        Transaction::from_effects(right.into_effects().unwrap(), &())
            .unwrap()
            .txid(),
        id
    );
}

/// Exercises native Orchard alongside a present byte-backed Ironwood bundle.
#[cfg(feature = "orchard")]
pub fn native_orchard_byte_ironwood_workflow(support: NativeSupport) {
    type Mixed = BundleSet<
        Transparent<TransparentAuthorized>,
        Absent,
        ByteSapling,
        Orchard<orchard::bundle::Authorized>,
        ByteIronwood,
    >;
    let data = workflow!(
        Mixed,
        shielded_raw(&[BundleType::ORCHARD, BundleType::IRONWOOD]),
        [
            V7SignatureContext::OrchardAction { index: 0 },
            V7SignatureContext::IronwoodBinding
        ],
        support
    );
    assert!(!data.orchard_bundle().unwrap().actions().is_empty());
    assert!(data.ironwood_bundle().is_some());
}

/// Exercises native Ironwood alongside a present byte-backed Orchard bundle.
#[cfg(feature = "orchard")]
pub fn byte_orchard_native_ironwood_workflow(support: NativeSupport) {
    type Mixed = BundleSet<
        Transparent<TransparentAuthorized>,
        Absent,
        ByteSapling,
        ByteOrchard,
        Ironwood<orchard::bundle::Authorized>,
    >;
    let data = workflow!(
        Mixed,
        shielded_raw(&[BundleType::ORCHARD, BundleType::IRONWOOD]),
        [
            V7SignatureContext::OrchardBinding,
            V7SignatureContext::IronwoodAction { index: 0 }
        ],
        support
    );
    assert!(data.orchard_bundle().is_some());
    assert!(!data.ironwood_bundle().unwrap().actions().is_empty());
}
