use alloc::{string::ToString, vec::Vec};

use corez::io::{self, Write};
use zcash_protocol::consensus::BranchId;

use crate::transaction::{
    TransactionData, TxVersion,
    bytes::{
        LegacyTransparentBundleBytes, OrchardBundleBytes, SproutBundleBytes, TransactionBodyBytes,
        TransactionBytes, V6TransactionBodyBytes, orchard::expected_proof_size,
    },
    parts::{
        BundleContext, ByteBundles, ByteIronwood, ByteOrchard, ByteSapling, ByteSprout,
        ByteTransparent, DecodeBundle, DecodeSprout, LegacySproutContext, OrchardWire, SaplingWire,
        Sprout, Transparent, TransparentWire, WriteBundle, WriteSprout, WriteV4Sapling,
    },
    representation_tests::data::{tx_read_write::TX_READ_WRITE, zip_0243, zip_0244},
    zip248::{BundleId, BundleType, BundleVariant},
};

#[cfg(feature = "sapling")]
use crate::transaction::parts::Sapling;
#[cfg(any(feature = "sapling", feature = "orchard"))]
use crate::transaction::parts::{BundleSet, EncodeBundle};
#[cfg(feature = "orchard")]
use crate::transaction::parts::{Ironwood, Orchard};

/// Number of bytes accepted before the writer reports its injected error.
const ACCEPTED_PREFIX: usize = 1;
const INJECTED_MESSAGE: &str = "injected streaming failure";
#[cfg(feature = "std")]
const INJECTED_ERROR: io::ErrorKind = io::ErrorKind::BrokenPipe;
#[cfg(not(feature = "std"))]
const INJECTED_ERROR: io::ErrorKind = io::ErrorKind::Other;

struct FailingWriter {
    written: Vec<u8>,
}

impl Write for FailingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.written.len() == ACCEPTED_PREFIX {
            return Err(io::Error::new(INJECTED_ERROR, INJECTED_MESSAGE));
        }
        let count = bytes.len().min(ACCEPTED_PREFIX - self.written.len());
        self.written.extend_from_slice(&bytes[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn assert_streaming(expected: &[u8], mut write: impl FnMut(&mut dyn Write) -> io::Result<()>) {
    assert!(expected.len() > ACCEPTED_PREFIX);
    let mut actual = Vec::new();
    write(&mut actual).unwrap();
    assert_eq!(actual, expected);

    let mut failing = FailingWriter {
        written: Vec::new(),
    };
    let error = write(&mut failing).unwrap_err();
    assert_eq!(error.kind(), INJECTED_ERROR);
    assert_eq!(error.to_string(), INJECTED_MESSAGE);
    assert_eq!(failing.written, expected[..ACCEPTED_PREFIX]);
}

fn assert_invalid(write: impl FnOnce(&mut Vec<u8>) -> io::Result<()>) {
    let mut actual = Vec::new();
    assert_eq!(
        write(&mut actual).unwrap_err().kind(),
        io::ErrorKind::InvalidInput,
    );
    assert!(actual.is_empty());
}

fn context(raw: &TransactionBytes, branch: BranchId, slot: BundleType) -> BundleContext {
    BundleContext::new(
        raw.version(),
        branch,
        BundleId::new(slot, BundleVariant::DEFAULT),
        raw.lock_time(),
    )
}

fn wrong_version(context: BundleContext) -> BundleContext {
    BundleContext::new(
        TxVersion::V3,
        BranchId::Overwinter,
        context.bundle_id(),
        context.lock_time(),
    )
}

fn check_transparent<P, B>(wire: LegacyTransparentBundleBytes, context: BundleContext)
where
    P: DecodeBundle<TransparentWire, B> + WriteBundle<TransparentWire, B>,
{
    if wire.is_empty() {
        return;
    }
    let bundle = P::decode_bundle(TransparentWire::Legacy(wire.clone()), context).unwrap();
    let canonical = P::encode_bundle(&bundle, context).unwrap();
    assert_eq!(canonical, TransparentWire::Legacy(wire.clone()));
    let mut expected = Vec::new();
    wire.write(&mut expected).unwrap();
    assert_streaming(&expected, |writer| {
        P::write_contiguous_bundle(&bundle, context, writer)
    });
    let v7 = BundleContext::new(
        TxVersion::V7,
        BranchId::Nu8,
        context.bundle_id(),
        context.lock_time(),
    );
    assert_invalid(|writer| P::write_contiguous_bundle(&bundle, v7, writer));
}

fn check_sapling<P, B>(wire: SaplingWire, context: BundleContext)
where
    P: DecodeBundle<SaplingWire, B> + WriteBundle<SaplingWire, B> + WriteV4Sapling<B>,
{
    let bundle = P::decode_bundle(wire.clone(), context).unwrap();
    assert_eq!(P::encode_bundle(&bundle, context).unwrap(), wire);
    let mut expected = Vec::new();
    match &wire {
        SaplingWire::V4(components, _) => components.write(&mut expected).unwrap(),
        SaplingWire::V5OrV6(wire) => {
            crate::transaction::bytes::SaplingBundleBytes::write_opt(&mut expected, Some(wire))
                .unwrap();
        }
        SaplingWire::V7(_, _) => panic!("the contiguous corpus uses V4 through V6"),
    }
    assert_streaming(&expected, |writer| {
        P::write_contiguous_bundle(&bundle, context, writer)
    });
    assert_invalid(|writer| P::write_contiguous_bundle(&bundle, wrong_version(context), writer));
    assert_invalid(|writer| P::write_v4_binding_sig(&bundle, wrong_version(context), writer));
    if let SaplingWire::V4(_, binding_sig) = wire {
        assert_streaming(&binding_sig, |writer| {
            P::write_v4_binding_sig(&bundle, context, writer)
        });
        let mut complete = Vec::new();
        P::write_contiguous_bundle(&bundle, context, &mut complete).unwrap();
        let boundary = complete.len();
        P::write_v4_binding_sig(&bundle, context, &mut complete).unwrap();
        assert_eq!(&complete[..boundary], expected);
        assert_eq!(&complete[boundary..], binding_sig);
    } else {
        assert_invalid(|writer| P::write_v4_binding_sig(&bundle, context, writer));
    }
}

fn check_orchard<P, B>(wire: OrchardBundleBytes, context: BundleContext)
where
    P: DecodeBundle<OrchardWire, B> + WriteBundle<OrchardWire, B>,
{
    let bundle = P::decode_bundle(OrchardWire::V5OrV6(wire.clone()), context).unwrap();
    assert_eq!(
        P::encode_bundle(&bundle, context).unwrap(),
        OrchardWire::V5OrV6(wire.clone()),
    );
    let mut expected = Vec::new();
    OrchardBundleBytes::write_opt(&mut expected, Some(&wire)).unwrap();
    assert_streaming(&expected, |writer| {
        P::write_contiguous_bundle(&bundle, context, writer)
    });
    assert_invalid(|writer| P::write_contiguous_bundle(&bundle, wrong_version(context), writer));
}

fn check_sprout<P: DecodeSprout + WriteSprout>(wire: SproutBundleBytes, branch: BranchId) {
    let context = LegacySproutContext::new(TxVersion::V4, branch);
    let bundle = P::decode_sprout(wire.clone(), context).unwrap();
    assert_eq!(P::encode_sprout(&bundle, context).unwrap(), wire);
    let mut expected = Vec::new();
    SproutBundleBytes::write_opt(&mut expected, Some(&wire)).unwrap();
    assert_streaming(&expected, |writer| {
        P::write_sprout(&bundle, context, writer)
    });
    let mismatched_proof = LegacySproutContext::new(TxVersion::V3, BranchId::Overwinter);
    assert_invalid(|writer| P::write_sprout(&bundle, mismatched_proof, writer));
}

fn v4_corpus() -> Vec<(TransactionBytes, BranchId)> {
    core::iter::once((TX_READ_WRITE.to_vec(), BranchId::Sapling))
        .chain(
            zip_0243::make_test_vectors()
                .into_iter()
                .map(|vector| (vector.tx, vector.consensus_branch_id)),
        )
        .map(|(bytes, branch)| (TransactionBytes::read(&bytes[..]).unwrap(), branch))
        .collect()
}

/// Retargets canonical domain fields and signatures to the V6 pool layout.
fn v6_fixture(raw: &TransactionBytes) -> TransactionBytes {
    let (transparent, sapling, orchard) = raw.body().as_v5().unwrap().clone().into_parts();
    let orchard = orchard.map(|wire| {
        let mut proof = wire.proof().to_vec();
        proof.resize(expected_proof_size(wire.actions().len()).unwrap(), 0);
        OrchardBundleBytes::from_parts(
            wire.actions().to_vec(),
            wire.flags(),
            wire.value_balance(),
            *wire.anchor(),
            proof,
            wire.spend_auth_sigs().to_vec(),
            *wire.binding_sig(),
        )
        .unwrap()
    });
    TransactionBytes::from_parts(
        TxVersion::V6,
        Some(BranchId::Nu6_3.into()),
        raw.lock_time(),
        raw.expiry_height(),
        TransactionBodyBytes::V6(V6TransactionBodyBytes::from_parts(
            transparent,
            sapling,
            orchard.clone(),
            orchard,
        )),
    )
    .unwrap()
}

macro_rules! check_transaction {
    ($bundles:ty, $raw:expr, $branch:expr) => {{
        let raw = $raw;
        let mut expected = Vec::new();
        raw.write(&mut expected).unwrap();
        let data = TransactionData::<$bundles>::from_bytes(raw.clone(), $branch).unwrap();
        let mut canonical = Vec::new();
        data.to_bytes().unwrap().write(&mut canonical).unwrap();
        assert_eq!(canonical, expected);
        let transaction = data.freeze().unwrap();
        assert_streaming(&canonical, |writer| transaction.write(writer));
    }};
}

#[test]
fn checked_byte_streaming_v4_corpus_keeps_binding_signatures_separate() {
    let (mut sapling_count, mut sprout_count) = (0, 0);
    for (raw, branch) in v4_corpus() {
        let TransactionBodyBytes::Legacy(body) = raw.body() else {
            panic!("the ZIP 243 corpus uses V4");
        };
        let (transparent, sapling, sprout, binding_sig) = body.clone().into_parts();
        let transparent_context = context(&raw, branch, BundleType::TRANSPARENT);
        check_transparent::<ByteTransparent, _>(transparent.clone(), transparent_context);
        check_transparent::<Transparent<transparent::bundle::Authorized>, _>(
            transparent,
            transparent_context,
        );
        if let (Some(sapling), Some(binding_sig)) = (sapling, binding_sig) {
            sapling_count += 1;
            check_sapling::<ByteSapling, _>(
                SaplingWire::V4(sapling, binding_sig),
                context(&raw, branch, BundleType::SAPLING),
            );
        }
        if let Some(sprout) = sprout {
            sprout_count += 1;
            check_sprout::<ByteSprout>(sprout.clone(), branch);
            check_sprout::<Sprout>(sprout, branch);
        }
        check_transaction!(ByteBundles, &raw, branch);
    }
    assert!(sapling_count > 0 && sprout_count > 0);
}

#[test]
fn checked_byte_streaming_v5_v6_corpus_includes_all_authorization() {
    let (mut sapling_count, mut orchard_count, mut ironwood_count) = (0, 0, 0);
    for vector in zip_0244::make_test_vectors() {
        let v5 = TransactionBytes::read(&vector.tx[..]).unwrap();
        for raw in [v5.clone(), v6_fixture(&v5)] {
            let branch = raw.try_consensus_branch_id().unwrap().unwrap();
            let (transparent, sapling, orchard, ironwood) = match raw.body().clone() {
                TransactionBodyBytes::V5(body) => {
                    let (t, s, o) = body.into_parts();
                    (t, s, o, None)
                }
                TransactionBodyBytes::V6(body) => body.into_parts(),
                _ => unreachable!(),
            };
            check_transparent::<ByteTransparent, _>(
                transparent.clone(),
                context(&raw, branch, BundleType::TRANSPARENT),
            );
            check_transparent::<Transparent<transparent::bundle::Authorized>, _>(
                transparent,
                context(&raw, branch, BundleType::TRANSPARENT),
            );
            if let Some(sapling) = sapling {
                sapling_count += 1;
                check_sapling::<ByteSapling, _>(
                    SaplingWire::V5OrV6(sapling),
                    context(&raw, branch, BundleType::SAPLING),
                );
            }
            if let Some(orchard) = orchard {
                orchard_count += 1;
                check_orchard::<ByteOrchard, _>(
                    orchard,
                    context(&raw, branch, BundleType::ORCHARD),
                );
            }
            if let Some(ironwood) = ironwood {
                ironwood_count += 1;
                check_orchard::<ByteIronwood, _>(
                    ironwood,
                    context(&raw, branch, BundleType::IRONWOOD),
                );
            }
            check_transaction!(ByteBundles, &raw, branch);
        }
    }
    assert!(sapling_count > 0 && orchard_count > 0 && ironwood_count > 0);
}

#[cfg(feature = "sapling")]
#[test]
fn native_sapling_streaming_composes_with_other_byte_slots() {
    type Mixed = BundleSet<
        ByteTransparent,
        ByteSprout,
        Sapling<sapling::bundle::Authorized>,
        ByteOrchard,
        ByteIronwood,
    >;
    let mut present = 0;
    for (raw, branch) in v4_corpus() {
        let TransactionBodyBytes::Legacy(body) = raw.body() else {
            unreachable!();
        };
        let (_, sapling, _, signature) = body.clone().into_parts();
        if let (Some(sapling), Some(signature)) = (sapling, signature) {
            present += 1;
            check_sapling::<Sapling<sapling::bundle::Authorized>, _>(
                SaplingWire::V4(sapling, signature),
                context(&raw, branch, BundleType::SAPLING),
            );
        }
        check_transaction!(Mixed, &raw, branch);
    }
    assert!(present > 0);
    for vector in zip_0244::make_test_vectors() {
        let v5 = TransactionBytes::read(&vector.tx[..]).unwrap();
        for raw in [v5.clone(), v6_fixture(&v5)] {
            let branch = raw.try_consensus_branch_id().unwrap().unwrap();
            let sapling = match raw.body() {
                TransactionBodyBytes::V5(body) => body.sapling(),
                TransactionBodyBytes::V6(body) => body.sapling(),
                _ => unreachable!(),
            };
            if let Some(sapling) = sapling {
                check_sapling::<Sapling<sapling::bundle::Authorized>, _>(
                    SaplingWire::V5OrV6(sapling.clone()),
                    context(&raw, branch, BundleType::SAPLING),
                );
            }
            check_transaction!(Mixed, &raw, branch);
        }
    }
}

#[cfg(feature = "sapling")]
#[test]
fn native_sapling_streaming_rejects_unshared_v5_anchors() {
    let (raw, branch, wire) = v4_corpus()
        .into_iter()
        .find_map(|(raw, branch)| {
            let TransactionBodyBytes::Legacy(body) = raw.body() else {
                unreachable!();
            };
            let (_, sapling, _, signature) = body.clone().into_parts();
            match (sapling, signature) {
                (Some(sapling), Some(signature))
                    if sapling.spends().first().is_some_and(|first| {
                        sapling
                            .spends()
                            .iter()
                            .any(|spend| spend.anchor() != first.anchor())
                    }) =>
                {
                    Some((raw, branch, SaplingWire::V4(sapling, signature)))
                }
                _ => None,
            }
        })
        .expect("ZIP 243 includes independently anchored Sapling spends");
    let bundle = Sapling::<sapling::bundle::Authorized>::decode_bundle(
        wire,
        context(&raw, branch, BundleType::SAPLING),
    )
    .unwrap();
    let v5 = BundleContext::new(
        TxVersion::V5,
        BranchId::Nu5,
        BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT),
        raw.lock_time(),
    );
    assert!(Sapling::<sapling::bundle::Authorized>::encode_bundle(&bundle, v5).is_err());
    assert_invalid(|writer| {
        Sapling::<sapling::bundle::Authorized>::write_contiguous_bundle(&bundle, v5, writer)
    });
}

#[cfg(feature = "orchard")]
#[test]
fn native_orchard_streaming_composes_with_byte_sapling() {
    type Mixed = BundleSet<
        ByteTransparent,
        ByteSprout,
        ByteSapling,
        Orchard<orchard::bundle::Authorized>,
        Ironwood<orchard::bundle::Authorized>,
    >;
    let (mut orchard_count, mut ironwood_count) = (0, 0);
    for vector in zip_0244::make_test_vectors() {
        let v5 = TransactionBytes::read(&vector.tx[..]).unwrap();
        for raw in [v5.clone(), v6_fixture(&v5)] {
            let branch = raw.try_consensus_branch_id().unwrap().unwrap();
            let (orchard, ironwood) = match raw.body() {
                TransactionBodyBytes::V5(body) => (body.orchard(), None),
                TransactionBodyBytes::V6(body) => (body.orchard(), body.ironwood()),
                _ => unreachable!(),
            };
            if let Some(orchard) = orchard {
                orchard_count += 1;
                check_orchard::<Orchard<orchard::bundle::Authorized>, _>(
                    orchard.clone(),
                    context(&raw, branch, BundleType::ORCHARD),
                );
            }
            if let Some(ironwood) = ironwood {
                ironwood_count += 1;
                check_orchard::<Ironwood<orchard::bundle::Authorized>, _>(
                    ironwood.clone(),
                    context(&raw, branch, BundleType::IRONWOOD),
                );
            }
            check_transaction!(Mixed, &raw, branch);
        }
    }
    assert!(orchard_count > 0 && ironwood_count > 0);
}

#[cfg(feature = "orchard")]
#[test]
fn native_orchard_streaming_rejects_the_wrong_pool_and_revision() {
    let raw = zip_0244::make_test_vectors()
        .into_iter()
        .map(|vector| TransactionBytes::read(&vector.tx[..]).unwrap())
        .find(|raw| raw.body().as_v5().unwrap().orchard().is_some())
        .expect("ZIP 244 includes an Orchard bundle");
    let wire = raw.body().as_v5().unwrap().orchard().unwrap().clone();
    let legacy = Orchard::<orchard::bundle::Authorized>::decode_bundle(
        OrchardWire::V5OrV6(wire),
        context(&raw, BranchId::Nu5, BundleType::ORCHARD),
    )
    .unwrap();
    let v6 = v6_fixture(&raw);
    let orchard_context = context(&v6, BranchId::Nu6_3, BundleType::ORCHARD);
    assert!(
        Orchard::<orchard::bundle::Authorized>::encode_bundle(&legacy, orchard_context).is_err()
    );
    assert_invalid(|writer| {
        Orchard::<orchard::bundle::Authorized>::write_contiguous_bundle(
            &legacy,
            orchard_context,
            writer,
        )
    });
    let ironwood = Ironwood::<orchard::bundle::Authorized>::decode_bundle(
        OrchardWire::V5OrV6(v6.body().as_v6().unwrap().ironwood().unwrap().clone()),
        context(&v6, BranchId::Nu6_3, BundleType::IRONWOOD),
    )
    .unwrap();
    let v5_ironwood = context(&raw, BranchId::Nu5, BundleType::IRONWOOD);
    assert!(
        Ironwood::<orchard::bundle::Authorized>::encode_bundle(&ironwood, v5_ironwood).is_err()
    );
    assert_invalid(|writer| {
        Ironwood::<orchard::bundle::Authorized>::write_contiguous_bundle(
            &ironwood,
            v5_ironwood,
            writer,
        )
    });
}
