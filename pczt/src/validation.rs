//! Checks of the rules for the whole transaction in a PCZT.
//!
//! The functions in this module read the global fields and the bundle structs of a PCZT.
//! One function calls a protocol crate: with the `unstable-pczt-v3` feature,
//! `Pczt::validate` passes the fields of each PQ input and each PQ output to
//! `zcash_transparent::pczt::verify_pq_metadata`. Every other check that needs the types
//! of a protocol crate belongs in that crate. The "Scope" section of the crate
//! documentation lists which crate provides each operation.

use alloc::collections::BTreeSet;

use zcash_protocol::{
    PoolType,
    consensus::{BlockHeight, BranchId, MAX_TX_EXPIRY_HEIGHT},
    constants::V7_VERSION_GROUP_ID,
    value::MAX_MONEY,
};

use crate::{Pczt, common::MAX_V7_SIGNATURE_COUNT};

#[cfg(feature = "unstable-pczt-v3")]
use ::transparent::{
    bundle::pq::{Commitment, Format, Scheme},
    pczt::{PqMetadataError, verify_pq_metadata},
};

/// Errors in the transaction-wide invariants of a PCZT.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValidationError {
    /// Reserved transaction-modification flags, or V7's SIGHASH_SINGLE flag, are set.
    InvalidFlags,
    /// Two transparent inputs spend the same outpoint.
    RepeatedOutpoint,
    /// PQ inputs or outputs require a V7 transaction.
    PqRequiresV7,
    /// A PQ coin's output format or signature scheme is unsupported.
    UnsupportedPqProtocol,
    /// A PQ input has an invalid key origin.
    InvalidPqInputKeyOrigin(usize),
    /// A PQ output has an invalid key origin.
    InvalidPqOutputKeyOrigin(usize),
    /// A present PQ input body does not match its commitment.
    InvalidPqInputBody(usize),
    /// A present PQ output body does not match its commitment.
    InvalidPqOutputBody(usize),
    /// The transparent protocol reported a PQ metadata error not recognized by this crate.
    UnrecognizedPqMetadata,
    /// An empty shielded bundle carries a nonzero value sum.
    NonzeroEmptyBundle(PoolType),
    /// A transparent coin or value-pool delta is outside its permitted range.
    ValueOutOfRange(PoolType),
    /// A V7 Sapling or Orchard pool delta is negative.
    NegativeShieldedBalance(PoolType),
    /// The V7 PCZT has no explicit transaction fee.
    MissingFee,
    /// The stored V7 value-pool deltas, fee, and ZIP 233 amount do not balance.
    ValueImbalance,
    /// A signer was given a dummy spend's secret key.
    DummySpendKey,
    /// A V7 transparent input requests a sighash type other than ALL.
    NonAllSighash,
    /// The V7 version group, consensus branch, or expiry height is invalid.
    InvalidV7Header,
    /// A V7 sequence has more entries than its signature indices can address.
    TooManySignatures {
        /// The pool containing the sequence.
        pool: PoolType,
        /// The number of entries.
        count: usize,
    },
    /// The PQ input sequence has more entries than V7 signature indices can address.
    TooManyPqSignatures {
        /// The number of entries.
        count: usize,
    },
    /// The Sapling spend at this index has a `position` and a `witness` for different
    /// note positions.
    MismatchedSaplingWitnessPosition(usize),
}

impl core::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidFlags => f.write_str("invalid transaction modification flags"),
            Self::RepeatedOutpoint => f.write_str("repeated transparent outpoint"),
            Self::PqRequiresV7 => f.write_str("PQ transparent data requires V7"),
            Self::UnsupportedPqProtocol => f.write_str("unsupported PQ output format or scheme"),
            Self::InvalidPqInputKeyOrigin(index) => {
                write!(f, "PQ input {index} has an invalid key origin")
            }
            Self::InvalidPqOutputKeyOrigin(index) => {
                write!(f, "PQ output {index} has an invalid key origin")
            }
            Self::InvalidPqInputBody(index) => {
                write!(f, "PQ input {index} has a mismatched body")
            }
            Self::InvalidPqOutputBody(index) => {
                write!(f, "PQ output {index} has a mismatched body")
            }
            Self::UnrecognizedPqMetadata => f.write_str("unrecognized PQ metadata error"),
            Self::NonzeroEmptyBundle(pool) => {
                write!(f, "empty {pool} bundle has a nonzero value sum")
            }
            Self::ValueOutOfRange(pool) => write!(f, "{pool} value is out of range"),
            Self::NegativeShieldedBalance(pool) => {
                write!(f, "{pool} pool delta is negative")
            }
            Self::MissingFee => f.write_str("V7 PCZT has no explicit fee"),
            Self::ValueImbalance => f.write_str("V7 PCZT value-pool deltas do not balance"),
            Self::DummySpendKey => f.write_str("PCZT contains a dummy spend secret key"),
            Self::NonAllSighash => f.write_str("V7 transparent input requests a non-ALL sighash"),
            Self::InvalidV7Header => f.write_str("invalid V7 transaction header"),
            Self::TooManySignatures { pool, count } => {
                write!(f, "{pool} has too many V7 signature indices: {count}")
            }
            Self::TooManyPqSignatures { count } => {
                write!(
                    f,
                    "PQ transparent has too many V7 signature indices: {count}"
                )
            }
            Self::MismatchedSaplingWitnessPosition(index) => {
                write!(
                    f,
                    "Sapling spend {index} has a position and a witness for different note positions"
                )
            }
        }
    }
}

impl core::error::Error for ValidationError {}

/// A violation of the ZIP 248 V7 transaction header rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum V7HeaderError {
    /// The consensus branch does not permit V7 transactions.
    UnsupportedBranch,
    /// The expiry height is in the timestamp range.
    InvalidExpiryHeight,
    /// A sequence has more entries than its signature indices can address.
    TooManySignatures { pool: PoolType, count: usize },
    /// The PQ input sequence has more entries than its signature indices can address.
    TooManyPqSignatures { count: usize },
}

/// Checks that every V7 signature sequence is addressable by a `u16` index.
pub(crate) fn check_v7_signature_counts(
    counts: [(PoolType, usize); 4],
) -> Result<(), V7HeaderError> {
    for (pool, count) in counts {
        if count > MAX_V7_SIGNATURE_COUNT {
            return Err(V7HeaderError::TooManySignatures { pool, count });
        }
    }
    Ok(())
}

fn signed_delta((magnitude, negative): (u64, bool)) -> i128 {
    let value = i128::from(magnitude);
    if negative { -value } else { value }
}

/// Checks the independent PQ input signature index space.
pub(crate) fn check_v7_pq_signature_count(count: usize) -> Result<(), V7HeaderError> {
    if count > MAX_V7_SIGNATURE_COUNT {
        Err(V7HeaderError::TooManyPqSignatures { count })
    } else {
        Ok(())
    }
}

impl Pczt {
    /// Checks invariants required by every role, including on incomplete transactions.
    pub(crate) fn validate(&self) -> Result<(), ValidationError> {
        if !self.global.has_valid_flags() {
            return Err(ValidationError::InvalidFlags);
        }
        let mut outpoints = BTreeSet::new();
        for input in &self.transparent.inputs {
            if !outpoints.insert((input.prevout_txid, input.prevout_index)) {
                return Err(ValidationError::RepeatedOutpoint);
            }
        }
        if !self.global.is_v7()
            && (!self.transparent.pq_inputs.is_empty() || !self.transparent.pq_outputs.is_empty())
        {
            return Err(ValidationError::PqRequiresV7);
        }
        for input in &self.transparent.pq_inputs {
            if !outpoints.insert((input.prevout_txid, input.prevout_index)) {
                return Err(ValidationError::RepeatedOutpoint);
            }
        }
        for (index, spend) in self.sapling.spends.iter().enumerate() {
            if matches!(
                (spend.position, spend.witness),
                (Some(position), Some((witness_position, _))) if position != witness_position
            ) {
                return Err(ValidationError::MismatchedSaplingWitnessPosition(index));
            }
        }
        #[cfg(feature = "unstable-pczt-v3")]
        {
            for (index, input) in self.transparent.pq_inputs.iter().enumerate() {
                verify_pq_metadata(
                    Format::from_byte(input.format),
                    Scheme::from_byte(input.scheme),
                    &Commitment::from_bytes(input.commitment),
                    input.body.as_deref(),
                    input
                        .key_origins
                        .iter()
                        .map(|(key, origin)| (key, origin.to_parsed())),
                    self.global.coin_type,
                )
                .map_err(|error| match error {
                    PqMetadataError::UnsupportedCoin => ValidationError::UnsupportedPqProtocol,
                    PqMetadataError::WrongBody => ValidationError::InvalidPqInputBody(index),
                    PqMetadataError::InvalidKeyOrigin | PqMetadataError::KeyNotInBody => {
                        ValidationError::InvalidPqInputKeyOrigin(index)
                    }
                    _ => ValidationError::UnrecognizedPqMetadata,
                })?;
            }
            for (index, output) in self.transparent.pq_outputs.iter().enumerate() {
                verify_pq_metadata(
                    Format::from_byte(output.format),
                    Scheme::from_byte(output.scheme),
                    &Commitment::from_bytes(output.commitment),
                    output.body.as_deref(),
                    output
                        .key_origins
                        .iter()
                        .map(|(key, origin)| (key, origin.to_parsed())),
                    self.global.coin_type,
                )
                .map_err(|error| match error {
                    PqMetadataError::UnsupportedCoin => ValidationError::UnsupportedPqProtocol,
                    PqMetadataError::WrongBody => ValidationError::InvalidPqOutputBody(index),
                    PqMetadataError::InvalidKeyOrigin | PqMetadataError::KeyNotInBody => {
                        ValidationError::InvalidPqOutputKeyOrigin(index)
                    }
                    _ => ValidationError::UnrecognizedPqMetadata,
                })?;
            }
        }
        Ok(())
    }

    /// Checks that no empty shielded bundle of a V7 transaction carries a value sum.
    pub(crate) fn validate_empty_balances(&self) -> Result<(), ValidationError> {
        if !self.global.is_v7() {
            return Ok(());
        }
        for (pool, empty, nonzero) in [
            (
                PoolType::SAPLING,
                self.sapling.spends.is_empty() && self.sapling.outputs.is_empty(),
                self.sapling.value_sum != 0,
            ),
            (
                PoolType::ORCHARD,
                self.orchard.actions.is_empty(),
                self.orchard.value_sum.0 != 0,
            ),
            (
                PoolType::IRONWOOD,
                self.ironwood.actions.is_empty(),
                self.ironwood.value_sum.0 != 0,
            ),
        ] {
            if empty && nonzero {
                return Err(ValidationError::NonzeroEmptyBundle(pool));
            }
        }
        Ok(())
    }

    /// Checks the stored V7 accounting without constructing or normalizing bundles.
    #[cfg(feature = "unstable-pczt-v3")]
    pub(crate) fn validate_v7_balance(&self) -> Result<(), ValidationError> {
        if !self.global.is_v7() {
            return Ok(());
        }
        self.validate_empty_balances()?;
        self.validate_v7_shielded_deltas()?;
        let transparent =
            i128::from(i64::from(self.transparent.value_balance().map_err(
                |_| ValidationError::ValueOutOfRange(PoolType::TRANSPARENT),
            )?));
        let deltas = [
            (PoolType::TRANSPARENT, transparent),
            (PoolType::SAPLING, self.sapling.value_sum),
            (PoolType::ORCHARD, signed_delta(self.orchard.value_sum)),
            (PoolType::IRONWOOD, signed_delta(self.ironwood.value_sum)),
        ];
        let mut sum = 0i128;
        for (pool, delta) in deltas {
            // Four int64 deltas and two bounded negated amounts fit in i128.
            sum += i128::from(
                i64::try_from(delta).map_err(|_| ValidationError::ValueOutOfRange(pool))?,
            );
        }
        sum -= i128::from(
            self.global
                .fee
                .ok_or(ValidationError::MissingFee)?
                .into_u64(),
        );
        sum -= i128::from(self.global.zip233_amount.into_u64());
        if sum != 0 {
            return Err(ValidationError::ValueImbalance);
        }
        Ok(())
    }

    pub(crate) fn validate_signer_keys(&self) -> Result<(), ValidationError> {
        if self
            .sapling
            .spends
            .iter()
            .any(|spend| spend.dummy_ask.is_some())
            || self
                .orchard
                .actions
                .iter()
                .chain(&self.ironwood.actions)
                .any(|action| action.spend.dummy_sk.is_some())
        {
            return Err(ValidationError::DummySpendKey);
        }
        Ok(())
    }

    pub(crate) fn validate_for_signer(&self) -> Result<(), ValidationError> {
        self.validate()?;
        self.validate_signer_keys()?;
        if self.global.is_v7() {
            let branch = BranchId::try_from(self.global.consensus_branch_id)
                .map_err(|_| ValidationError::InvalidV7Header)?;
            if self.global.version_group_id != V7_VERSION_GROUP_ID {
                return Err(ValidationError::InvalidV7Header);
            }
            self.check_v7_header(branch).map_err(|error| match error {
                V7HeaderError::TooManySignatures { pool, count } => {
                    ValidationError::TooManySignatures { pool, count }
                }
                V7HeaderError::TooManyPqSignatures { count } => {
                    ValidationError::TooManyPqSignatures { count }
                }
                V7HeaderError::UnsupportedBranch | V7HeaderError::InvalidExpiryHeight => {
                    ValidationError::InvalidV7Header
                }
            })?;
            #[cfg(feature = "transparent")]
            self.validate_v7_sighashes()?;
            // Without `unstable-pczt-v3` a PCZT stores no fee, and the fee is the
            // balance of its deltas, as for the high-level Signer.
            self.validate_empty_balances()?;
            #[cfg(not(feature = "unstable-pczt-v3"))]
            self.validate_v7_shielded_deltas()?;
        }
        #[cfg(feature = "unstable-pczt-v3")]
        self.validate_v7_balance()?;
        Ok(())
    }

    /// Returns each shielded pool of a V7 transaction with its value pool delta.
    /// Returns no entries for an earlier transaction version.
    fn v7_shielded_deltas(&self) -> impl Iterator<Item = (PoolType, i128)> {
        self.global
            .is_v7()
            .then(|| {
                [
                    (PoolType::SAPLING, self.sapling.value_sum),
                    (PoolType::ORCHARD, signed_delta(self.orchard.value_sum)),
                    (PoolType::IRONWOOD, signed_delta(self.ironwood.value_sum)),
                ]
            })
            .into_iter()
            .flatten()
    }

    /// Checks the ZIP 248 monetary range of each V7 shielded pool delta.
    pub(crate) fn validate_v7_shielded_ranges(&self) -> Result<(), ValidationError> {
        for (pool, delta) in self.v7_shielded_deltas() {
            if delta < -i128::from(MAX_MONEY) || delta > i128::from(MAX_MONEY) {
                return Err(ValidationError::ValueOutOfRange(pool));
            }
        }
        Ok(())
    }

    /// Checks the ZIP 248 monetary range and sign of each V7 shielded pool delta.
    pub(crate) fn validate_v7_shielded_deltas(&self) -> Result<(), ValidationError> {
        self.validate_v7_shielded_ranges()?;
        for (pool, delta) in self.v7_shielded_deltas() {
            if delta < 0 && matches!(pool, PoolType::SAPLING | PoolType::ORCHARD) {
                return Err(ValidationError::NegativeShieldedBalance(pool));
            }
        }
        Ok(())
    }

    /// Checks that every transparent input of a V7 transaction requests
    /// `SIGHASH_ALL`, the only type ZIP 248 permits.
    #[cfg(feature = "transparent")]
    pub(crate) fn validate_v7_sighashes(&self) -> Result<(), ValidationError> {
        if self.global.is_v7()
            && self
                .transparent
                .inputs
                .iter()
                .any(|input| input.sighash_type != ::transparent::sighash::SIGHASH_ALL)
        {
            return Err(ValidationError::NonAllSighash);
        }
        Ok(())
    }

    /// Checks the ZIP 248 rules on a V7 transaction's branch, expiry height and
    /// signature counts. The caller has checked the transaction version.
    pub(crate) fn check_v7_header(&self, branch: BranchId) -> Result<(), V7HeaderError> {
        if !branch.supports_v7_transactions() {
            return Err(V7HeaderError::UnsupportedBranch);
        }
        if BlockHeight::from_u32(self.global.expiry_height) > MAX_TX_EXPIRY_HEIGHT {
            return Err(V7HeaderError::InvalidExpiryHeight);
        }
        check_v7_signature_counts([
            (PoolType::TRANSPARENT, self.transparent.inputs.len()),
            (PoolType::SAPLING, self.sapling.spends.len()),
            (PoolType::ORCHARD, self.orchard.actions.len()),
            (PoolType::IRONWOOD, self.ironwood.actions.len()),
        ])?;
        check_v7_pq_signature_count(self.transparent.pq_inputs.len())
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;

    #[cfg(feature = "tx-extractor")]
    use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
    use zcash_protocol::{
        PoolType,
        consensus::{BlockHeight, BranchId},
        value::MAX_MONEY,
    };

    use super::{V7HeaderError, check_v7_pq_signature_count};
    use crate::{
        Pczt, ValidationError,
        common::MAX_V7_SIGNATURE_COUNT,
        roles::creator::Creator,
        transparent::{PqInput, PqOutput},
    };

    #[cfg(feature = "unstable-pczt-v3")]
    use {
        crate::transparent::PqKeyOrigin,
        ::transparent::{
            bundle::pq::{Commitment, bonsai},
            pczt::{MAX_PQ_KEY_PATH_ELEMENTS, MIN_PQ_KEY_PATH_ELEMENTS},
        },
    };

    fn v7() -> Pczt {
        Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(0), 133)
            .unwrap()
            .build()
            .unwrap()
    }

    fn pq_input() -> PqInput {
        PqInput {
            prevout_txid: [1; 32],
            prevout_index: 0,
            sequence: None,
            required_time_lock_time: None,
            required_height_lock_time: None,
            input_script: None,
            value: 0,
            format: 0,
            scheme: 1,
            commitment: [2; 32],
            body: None,
            partial_signatures: BTreeMap::new(),
            key_origins: BTreeMap::new(),
            proprietary: BTreeMap::new(),
        }
    }

    fn pq_output() -> PqOutput {
        PqOutput {
            value: 0,
            format: 0,
            scheme: 1,
            commitment: [2; 32],
            body: None,
            key_origins: BTreeMap::new(),
            user_address: None,
            proprietary: BTreeMap::new(),
        }
    }

    #[cfg(feature = "unstable-pczt-v3")]
    #[test]
    fn wire_origin_constraints_cover_both_pq_maps() {
        let origin = PqKeyOrigin {
            seed_fingerprint: [3; 32],
            zip_number: 333,
            path: vec![133, 0, 0, 0],
            scheme: 1,
            mode: 0,
        };
        let mut pczt = v7();
        pczt.transparent.pq_inputs.push(pq_input());
        pczt.transparent.pq_outputs.push(pq_output());
        pczt.transparent.pq_inputs[0]
            .key_origins
            .insert([4; 40], origin.clone());
        pczt.transparent.pq_outputs[0]
            .key_origins
            .insert([4; 40], origin.clone());
        assert_eq!(pczt.validate(), Ok(()));
        let wire = pczt.clone().serialize().unwrap();
        let origin_bytes = postcard::to_allocvec(&origin).unwrap();
        let positions: alloc::vec::Vec<_> = wire
            .windows(origin_bytes.len())
            .enumerate()
            .filter_map(|(index, bytes)| (bytes == origin_bytes).then_some(index))
            .collect();
        assert_eq!(positions.len(), 2);
        for (position, expected) in positions.into_iter().zip([
            ValidationError::InvalidPqInputKeyOrigin(0),
            ValidationError::InvalidPqOutputKeyOrigin(0),
        ]) {
            let mut malformed = wire.clone();
            // The mode is the last field in the key origin's wire encoding.
            malformed[position + origin_bytes.len() - 1] = 2;
            assert!(matches!(
                Pczt::parse(&malformed),
                Err(crate::ParseError::InvalidPczt(error)) if error == expected
            ));
        }
        let mut other_zip = origin.clone();
        other_zip.zip_number = 999;
        other_zip.path[2] = 2;
        pczt.transparent.pq_outputs[0]
            .key_origins
            .insert([4; 40], other_zip);
        assert_eq!(pczt.validate(), Ok(()));
        let encoded = pczt.clone().serialize().unwrap();
        assert_eq!(
            Pczt::parse(&encoded).unwrap().transparent.pq_outputs[0].key_origins,
            pczt.transparent.pq_outputs[0].key_origins
        );
        for change in [
            (|o: &mut PqKeyOrigin| o.path[0] = 1) as fn(&mut PqKeyOrigin),
            |o| o.path[1] = 1 << 31,
            |o| o.path[2] = 1 << 31,
            |o| o.path[3] = 1 << 31,
            |o| o.scheme = 2,
            |o| o.mode = 2,
            |o| o.path.resize(MAX_PQ_KEY_PATH_ELEMENTS + 1, 0),
            |o| o.path.truncate(MIN_PQ_KEY_PATH_ELEMENTS - 1),
            |o| o.path.clear(),
        ] {
            let mut invalid = origin.clone();
            change(&mut invalid);
            for is_input in [true, false] {
                let mut pczt = pczt.clone();
                if is_input {
                    pczt.transparent.pq_inputs[0]
                        .key_origins
                        .insert([4; 40], invalid.clone());
                    assert_eq!(
                        pczt.validate(),
                        Err(ValidationError::InvalidPqInputKeyOrigin(0))
                    );
                    assert!(matches!(
                        pczt.serialize(),
                        Err(crate::EncodingError::InvalidPczt(
                            ValidationError::InvalidPqInputKeyOrigin(0)
                        ))
                    ));
                } else {
                    pczt.transparent.pq_outputs[0]
                        .key_origins
                        .insert([4; 40], invalid.clone());
                    assert_eq!(
                        pczt.validate(),
                        Err(ValidationError::InvalidPqOutputKeyOrigin(0))
                    );
                    assert!(matches!(
                        pczt.serialize(),
                        Err(crate::EncodingError::InvalidPczt(
                            ValidationError::InvalidPqOutputKeyOrigin(0)
                        ))
                    ));
                }
            }
        }
        let mut unsupported = origin;
        unsupported.path[0] = 2;
        pczt.global.coin_type = 2;
        pczt.transparent.pq_inputs[0]
            .key_origins
            .insert([4; 40], unsupported);
        assert_eq!(
            pczt.validate(),
            Err(ValidationError::InvalidPqInputKeyOrigin(0))
        );
    }

    #[cfg(feature = "unstable-pczt-v3")]
    #[test]
    fn imported_pq_origins_must_name_keys_in_present_bodies() {
        let key = bonsai::PublicKey::from_array([4; 40]);
        let body = key.single_key_body();
        let origin = PqKeyOrigin {
            seed_fingerprint: [3; 32],
            zip_number: 333,
            path: vec![133, 0, 0, 0],
            scheme: 1,
            mode: 0,
        };
        let mut pczt = v7();
        let commitment = *Commitment::from_body(&body).as_bytes();
        let mut input = pq_input();
        input.commitment = commitment;
        input.body = Some(body.to_vec());
        input.key_origins.insert(*key.as_bytes(), origin.clone());
        let mut output = pq_output();
        output.commitment = commitment;
        output.body = Some(body.to_vec());
        output.key_origins.insert(*key.as_bytes(), origin);
        pczt.transparent.pq_inputs.push(input);
        pczt.transparent.pq_outputs.push(output);
        let wire = pczt.clone().serialize().unwrap();
        assert!(Pczt::parse(&wire).is_ok());
        for (index, expected) in [
            ValidationError::InvalidPqInputKeyOrigin(0),
            ValidationError::InvalidPqOutputKeyOrigin(0),
        ]
        .into_iter()
        .enumerate()
        {
            let mut malformed = wire.clone();
            let positions: alloc::vec::Vec<_> = malformed
                .windows(key.as_bytes().len())
                .enumerate()
                .filter_map(|(position, bytes)| (bytes == key.as_bytes()).then_some(position))
                .collect();
            assert_eq!(positions.len(), 4);
            malformed[positions[index * 2 + 1]] ^= 1;
            assert!(matches!(
                Pczt::parse(&malformed),
                Err(crate::ParseError::InvalidPczt(error)) if error == expected
            ));
            let mut invalid = pczt.clone();
            if index == 0 {
                let origin = invalid.transparent.pq_inputs[0].key_origins[&[4; 40]].clone();
                invalid.transparent.pq_inputs[0]
                    .key_origins
                    .insert([5; 40], origin);
            } else {
                let origin = invalid.transparent.pq_outputs[0].key_origins[&[4; 40]].clone();
                invalid.transparent.pq_outputs[0]
                    .key_origins
                    .insert([5; 40], origin);
            }
            assert_eq!(invalid.validate(), Err(expected));
        }
        pczt.transparent.pq_inputs[0].body = None;
        pczt.transparent.pq_outputs[0].body = None;
        let input_origin = pczt.transparent.pq_inputs[0].key_origins[&[4; 40]].clone();
        let output_origin = pczt.transparent.pq_outputs[0].key_origins[&[4; 40]].clone();
        pczt.transparent.pq_inputs[0]
            .key_origins
            .insert([5; 40], input_origin);
        pczt.transparent.pq_outputs[0]
            .key_origins
            .insert([5; 40], output_origin);
        assert_eq!(pczt.validate(), Ok(()));
    }

    #[cfg(feature = "unstable-pczt-v3")]
    #[test]
    fn pq_origin_key_inside_another_push_is_not_direct() {
        let key = bonsai::PublicKey::from_array([4; 40]);
        let mut body = alloc::vec![41, 40];
        body.extend_from_slice(key.as_bytes());
        assert!(!::transparent::pczt::pq_key_in_body(&body, &key));
        body.extend_from_slice(&[40]);
        body.extend_from_slice(key.as_bytes());
        assert!(::transparent::pczt::pq_key_in_body(&body, &key));
    }

    #[test]
    fn pq_signature_indices_have_an_independent_limit() {
        check_v7_pq_signature_count(MAX_V7_SIGNATURE_COUNT).unwrap();
        assert!(matches!(
            check_v7_pq_signature_count(MAX_V7_SIGNATURE_COUNT + 1),
            Err(V7HeaderError::TooManyPqSignatures { count })
                if count == MAX_V7_SIGNATURE_COUNT + 1
        ));
    }

    #[test]
    fn shared_validation_rejects_unsupported_pq_coins() {
        let mut pczt = v7();
        pczt.transparent.pq_inputs.push(pq_input());
        pczt.transparent.pq_inputs[0].format = 2;
        assert_eq!(pczt.validate(), Err(ValidationError::UnsupportedPqProtocol));
        #[cfg(any(feature = "io-finalizer", feature = "signer"))]
        assert!(matches!(
            pczt.clone().into_effects(),
            Err(crate::ExtractError::InvalidPczt(
                ValidationError::UnsupportedPqProtocol
            ))
        ));
        #[cfg(feature = "signer")]
        assert!(matches!(
            crate::roles::signer::Signer::new(pczt.clone()),
            Err(crate::roles::signer::Error::Extract(
                crate::ExtractError::InvalidPczt(ValidationError::UnsupportedPqProtocol)
            ))
        ));
        #[cfg(feature = "tx-extractor")]
        assert!(matches!(
            crate::roles::tx_extractor::TransactionExtractor::new(pczt.clone())
                .extract(ChaCha20Rng::from_seed([0; 32])),
            Err(crate::roles::tx_extractor::Error::Extract(
                crate::ExtractError::InvalidPczt(ValidationError::UnsupportedPqProtocol)
            ))
        ));
        pczt.transparent.pq_inputs[0].format = 0;
        pczt.transparent.pq_inputs[0].scheme = 2;
        assert_eq!(pczt.validate(), Err(ValidationError::UnsupportedPqProtocol));
        pczt.transparent.pq_inputs[0].scheme = 1;
        pczt.transparent.pq_outputs.push(pq_output());
        pczt.transparent.pq_outputs[0].format = 2;
        assert_eq!(pczt.validate(), Err(ValidationError::UnsupportedPqProtocol));
        pczt.transparent.pq_outputs[0].format = 0;
        pczt.transparent.pq_outputs[0].scheme = 2;
        assert_eq!(pczt.validate(), Err(ValidationError::UnsupportedPqProtocol));
    }

    #[test]
    fn v7_shielded_deltas_are_bounded_and_sapling_orchard_nonnegative() {
        let mut pczt = v7();
        for pool in [PoolType::SAPLING, PoolType::ORCHARD, PoolType::IRONWOOD] {
            for magnitude in [MAX_MONEY, MAX_MONEY + 1, u64::MAX] {
                for negative in [false, true] {
                    pczt.sapling.value_sum = 0;
                    pczt.orchard.value_sum = (0, false);
                    pczt.ironwood.value_sum = (0, false);
                    match pool {
                        PoolType::SAPLING => {
                            pczt.sapling.value_sum = if negative {
                                -i128::from(magnitude)
                            } else {
                                i128::from(magnitude)
                            };
                        }
                        PoolType::ORCHARD => pczt.orchard.value_sum = (magnitude, negative),
                        PoolType::IRONWOOD => pczt.ironwood.value_sum = (magnitude, negative),
                        _ => unreachable!(),
                    }
                    let expected = if magnitude > MAX_MONEY {
                        Err(ValidationError::ValueOutOfRange(pool))
                    } else if negative && pool != PoolType::IRONWOOD {
                        Err(ValidationError::NegativeShieldedBalance(pool))
                    } else {
                        Ok(())
                    };
                    assert_eq!(pczt.validate_v7_shielded_deltas(), expected);
                }
            }
        }
    }

    #[cfg(all(
        feature = "unstable-pczt-v3",
        feature = "orchard",
        any(feature = "io-finalizer", feature = "prover", feature = "signer")
    ))]
    #[test]
    fn low_level_signer_checks_shielded_ranges_before_signing() {
        let mut pczt = v7();
        pczt.orchard
            .actions
            .push(crate::orchard::testing::dummy_action());
        pczt.orchard.value_sum = (1, true);
        assert!(matches!(
            crate::roles::low_level_signer::Signer::new(pczt.clone()),
            Err(ValidationError::NegativeShieldedBalance(PoolType::ORCHARD))
        ));
        pczt.orchard.value_sum = (MAX_MONEY + 1, false);
        assert!(matches!(
            crate::roles::low_level_signer::Signer::new(pczt),
            Err(ValidationError::ValueOutOfRange(PoolType::ORCHARD))
        ));
    }
}
