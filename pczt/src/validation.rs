//! Transaction-wide checks that do not require payment-protocol dependencies.

use alloc::collections::BTreeSet;

use zcash_protocol::{PoolType, consensus::BranchId, constants::V7_VERSION_GROUP_ID};

use crate::{
    Pczt,
    common::{MAX_V7_EXPIRY_HEIGHT, MAX_V7_SIGNATURE_COUNT},
};

/// Errors in the transaction-wide invariants of a PCZT.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValidationError {
    /// Reserved transaction-modification flags, or V7's SIGHASH_SINGLE flag, are set.
    InvalidFlags,
    /// Two transparent inputs spend the same outpoint.
    RepeatedOutpoint,
    /// An empty shielded bundle carries a nonzero value sum.
    NonzeroEmptyBundle(PoolType),
    /// A transparent coin or value-pool delta is outside its permitted range.
    ValueOutOfRange(PoolType),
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
}

impl core::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidFlags => f.write_str("invalid transaction modification flags"),
            Self::RepeatedOutpoint => f.write_str("repeated transparent outpoint"),
            Self::NonzeroEmptyBundle(pool) => {
                write!(f, "empty {pool} bundle has a nonzero value sum")
            }
            Self::ValueOutOfRange(pool) => write!(f, "{pool} value is out of range"),
            Self::MissingFee => f.write_str("V7 PCZT has no explicit fee"),
            Self::ValueImbalance => f.write_str("V7 PCZT value-pool deltas do not balance"),
            Self::DummySpendKey => f.write_str("PCZT contains a dummy spend secret key"),
            Self::NonAllSighash => f.write_str("V7 transparent input requests a non-ALL sighash"),
            Self::InvalidV7Header => f.write_str("invalid V7 transaction header"),
            Self::TooManySignatures { pool, count } => {
                write!(f, "{pool} has too many V7 signature indices: {count}")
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
}

/// Whether `branch` permits V7 transactions.
///
/// This restates `TxVersion::V7.valid_in_branch` for builds without
/// `zcash_primitives`; a test keeps the two equal. The match is exhaustive so that a
/// new branch must be classified here.
pub(crate) fn v7_valid_in_branch(branch: BranchId) -> bool {
    match branch {
        BranchId::Sprout
        | BranchId::Overwinter
        | BranchId::Sapling
        | BranchId::Blossom
        | BranchId::Heartwood
        | BranchId::Canopy
        | BranchId::Nu5
        | BranchId::Nu6
        | BranchId::Nu6_1
        | BranchId::Nu6_2
        | BranchId::Nu6_3
        | BranchId::Nu7 => false,
        BranchId::Nu8 => true,
        #[cfg(zcash_unstable = "nutachyon")]
        BranchId::NuTachyon => true,
    }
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
        let transparent =
            i128::from(i64::from(self.transparent.value_balance().map_err(
                |_| ValidationError::ValueOutOfRange(PoolType::TRANSPARENT),
            )?));
        let signed = |(magnitude, negative): (u64, bool)| {
            let value = i128::from(magnitude);
            if negative { -value } else { value }
        };
        let deltas = [
            (PoolType::TRANSPARENT, transparent),
            (PoolType::SAPLING, self.sapling.value_sum),
            (PoolType::ORCHARD, signed(self.orchard.value_sum)),
            (PoolType::IRONWOOD, signed(self.ironwood.value_sum)),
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
                V7HeaderError::UnsupportedBranch | V7HeaderError::InvalidExpiryHeight => {
                    ValidationError::InvalidV7Header
                }
            })?;
            #[cfg(feature = "transparent")]
            self.validate_v7_sighashes()?;
            // Without `unstable-pczt-v3` a PCZT stores no fee, and the fee is the
            // balance of its deltas, as for the high-level Signer.
            self.validate_empty_balances()?;
        }
        #[cfg(feature = "unstable-pczt-v3")]
        self.validate_v7_balance()?;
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
        if !v7_valid_in_branch(branch) {
            return Err(V7HeaderError::UnsupportedBranch);
        }
        if self.global.expiry_height > MAX_V7_EXPIRY_HEIGHT {
            return Err(V7HeaderError::InvalidExpiryHeight);
        }
        check_v7_signature_counts([
            (PoolType::TRANSPARENT, self.transparent.inputs.len()),
            (PoolType::SAPLING, self.sapling.spends.len()),
            (PoolType::ORCHARD, self.orchard.actions.len()),
            (PoolType::IRONWOOD, self.ironwood.actions.len()),
        ])
    }
}
