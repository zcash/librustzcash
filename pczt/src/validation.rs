//! Checks of the rules for the whole transaction in a PCZT.
//!
//! The functions in this module read the global fields and the bundle structs of a PCZT,
//! and call no protocol crate. Every check that needs the types of a protocol crate
//! belongs in that crate. The "Scope" section of the crate documentation lists which crate
//! provides each operation.

use alloc::collections::BTreeSet;

use zcash_protocol::{
    PoolType,
    consensus::{BlockHeight, BranchId, MAX_TX_EXPIRY_HEIGHT},
    constants::V7_VERSION_GROUP_ID,
    value::MAX_MONEY,
};

use crate::{Pczt, common::MAX_V7_SIGNATURE_COUNT};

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
        }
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
    use zcash_protocol::{
        PoolType,
        consensus::{BlockHeight, BranchId},
        value::MAX_MONEY,
    };

    use super::{V7HeaderError, check_v7_pq_signature_count};
    use crate::{Pczt, ValidationError, common::MAX_V7_SIGNATURE_COUNT, roles::creator::Creator};

    #[cfg(feature = "transparent")]
    use {
        crate::transparent::{PqInput, PqKeyOrigin, PqOutput},
        alloc::{collections::BTreeMap, vec},
    };

    #[cfg(feature = "transparent")]
    use ::transparent::bundle::pq::{Commitment, bonsai};

    fn v7() -> Pczt {
        Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(0), 133)
            .unwrap()
            .build()
            .unwrap()
    }

    #[cfg(feature = "transparent")]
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

    #[cfg(feature = "transparent")]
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

    /// A key origin whose path names the coin type `coin_type`.
    #[cfg(feature = "transparent")]
    fn key_origin(coin_type: u32) -> PqKeyOrigin {
        PqKeyOrigin {
            seed_fingerprint: [3; 32],
            zip_number: 333,
            path: vec![coin_type, 0, 0, 0],
            scheme: 1,
            mode: 0,
        }
    }

    /// A V7 PCZT with one PQ input and one PQ output, whose fields no protocol crate
    /// accepts: an unsupported format, a body that is not committed to, a key origin for
    /// another coin type, and a key origin whose key is not in the body.
    #[cfg(feature = "transparent")]
    fn pczt_with_uninterpreted_pq_fields() -> Pczt {
        /// A coin type that differs from the coin type of the PCZT.
        const OTHER_COIN_TYPE: u32 = 1;
        /// A format that no PCZT role supports.
        const UNSUPPORTED_FORMAT: u8 = 2;
        let mut pczt = v7();
        let mut input = pq_input();
        input.format = UNSUPPORTED_FORMAT;
        input.body = Some(vec![0x51]);
        input
            .key_origins
            .insert([4; 40], key_origin(OTHER_COIN_TYPE));
        let mut output = pq_output();
        output.body = Some(vec![0x51]);
        output
            .key_origins
            .insert([4; 40], key_origin(OTHER_COIN_TYPE));
        pczt.transparent.pq_inputs.push(input);
        pczt.transparent.pq_outputs.push(output);
        pczt
    }

    #[cfg(feature = "transparent")]
    #[test]
    fn encoding_round_trips_pq_fields_without_interpreting_them() {
        let exp_pczt = pczt_with_uninterpreted_pq_fields();

        let validated = exp_pczt.validate();
        let encoded = exp_pczt.clone().serialize().unwrap();
        let decoded = Pczt::parse(&encoded).unwrap();

        assert_eq!(validated, Ok(()));
        assert_eq!(decoded.transparent, exp_pczt.transparent);
    }

    #[cfg(any(feature = "io-finalizer", feature = "signer"))]
    #[test]
    fn roles_reject_pq_coins_that_the_transparent_protocol_does_not_accept() {
        let unsupported = pczt_with_uninterpreted_pq_fields();
        let mut wrong_body = unsupported.clone();
        wrong_body.transparent.pq_inputs[0].format = 0;

        let unsupported_effects = unsupported.into_effects();
        let wrong_body_effects = wrong_body.into_effects();

        assert!(matches!(
            unsupported_effects,
            Err(crate::ExtractError::TransparentParse(
                ::transparent::pczt::ParseError::InvalidPqFormat
            ))
        ));
        assert!(matches!(
            wrong_body_effects,
            Err(crate::ExtractError::TransparentParse(
                ::transparent::pczt::ParseError::WrongPqBody
            ))
        ));
    }

    #[cfg(feature = "transparent")]
    #[test]
    fn roles_accept_key_origins_of_another_coin_type_or_absent_keys() {
        let key = bonsai::PublicKey::from_array([6; 40]);
        let body = key.single_key_body();
        let mut pczt = pczt_with_uninterpreted_pq_fields();
        for input in &mut pczt.transparent.pq_inputs {
            input.format = 0;
            input.commitment = *Commitment::from_body(&body).as_bytes();
            input.body = Some(body.to_vec());
        }
        for output in &mut pczt.transparent.pq_outputs {
            output.commitment = *Commitment::from_body(&body).as_bytes();
            output.body = Some(body.to_vec());
        }

        let parsed = pczt.transparent.clone().into_parsed();

        assert!(parsed.is_ok());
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
