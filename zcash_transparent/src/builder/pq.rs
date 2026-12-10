//! Unsigned records for spending post-quantum transparent outputs.

use core::fmt;

use zcash_script::{
    pq::{MAX_BODY_BYTES, check_body},
    script,
};

use crate::bundle::{
    OutPoint,
    pq::{self, bonsai},
};

/// An error constructing an unsigned PQ input record.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqInputError {
    /// The input spends [`OutPoint::NULL`].
    NullPrevout,
    /// The spending body exceeds [`MAX_BODY_BYTES`].
    BodyTooLong {
        /// The body length in bytes.
        actual: usize,
        /// The maximum body length in bytes.
        limit: usize,
    },
    /// The body does not match the spent coin's commitment.
    CommitmentMismatch,
    /// The body fails [`zcash_script::pq::check_body`].
    InvalidBody(zcash_script::pq::Error),
}

impl fmt::Display for PqInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NullPrevout => f.write_str("null PQ prevout"),
            Self::BodyTooLong { actual, limit } => {
                write!(
                    f,
                    "PQ body is {actual} bytes, exceeding the limit of {limit}"
                )
            }
            Self::CommitmentMismatch => f.write_str("PQ body does not match the coin's commitment"),
            Self::InvalidBody(error) => write!(f, "invalid PQ body: {error}"),
        }
    }
}

impl core::error::Error for PqInputError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InvalidBody(error) => Some(error),
            _ => None,
        }
    }
}

/// The outpoint, spent coin, and committed body of an unsigned PQ input.
///
/// The body matches the coin's commitment and passes [`zcash_script::pq::check_body`].
/// These structural checks do not guarantee that a spend can satisfy the body.
#[derive(Clone, Debug)]
pub struct PqInputInfo<V> {
    outpoint: OutPoint,
    coin: pq::Output<V>,
    body: script::Code,
}

impl<V> PqInputInfo<V> {
    /// Constructs a record without restricting the coin's signature scheme or body template.
    ///
    /// # Errors
    ///
    /// Returns [`PqInputError::NullPrevout`] for a null outpoint,
    /// [`PqInputError::BodyTooLong`] for a body exceeding [`MAX_BODY_BYTES`],
    /// [`PqInputError::CommitmentMismatch`] for a body not committed to by `coin`,
    /// or [`PqInputError::InvalidBody`] if [`zcash_script::pq::check_body`] rejects it.
    /// The outpoint and length checks precede hashing and structural validation.
    pub fn from_parts(
        outpoint: OutPoint,
        coin: pq::Output<V>,
        body: script::Code,
    ) -> Result<Self, PqInputError> {
        if outpoint == OutPoint::NULL {
            return Err(PqInputError::NullPrevout);
        }
        if body.0.len() > MAX_BODY_BYTES {
            return Err(PqInputError::BodyTooLong {
                actual: body.0.len(),
                limit: MAX_BODY_BYTES,
            });
        }
        if pq::Commitment::from_body(&body.0) != *coin.commitment() {
            return Err(PqInputError::CommitmentMismatch);
        }
        check_body(&body).map_err(PqInputError::InvalidBody)?;

        Ok(Self {
            outpoint,
            coin,
            body,
        })
    }

    /// Returns the outpoint of the PQ coin being spent.
    pub fn outpoint(&self) -> &OutPoint {
        &self.outpoint
    }

    /// Returns the original PQ coin data.
    pub fn coin(&self) -> &pq::Output<V> {
        &self.coin
    }

    /// Returns the complete committed spending body.
    pub fn body(&self) -> &script::Code {
        &self.body
    }

    /// Returns the key whose single-key body of [ZIP 273] is this record's body, or `None`
    /// if the body is not a single-key body. The coin's signature scheme is not consulted.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273#single-key-body
    pub fn single_key_public_key(&self) -> Option<bonsai::PublicKey> {
        self.body
            .0
            .get(1..=bonsai::PUBLIC_KEY_BYTES)
            .and_then(|key| bonsai::PublicKey::from_bytes(key).ok())
            .filter(|key| key.single_key_body()[..] == self.body.0[..])
    }

    /// Returns whether the body is a single-key body of [ZIP 273], as
    /// [`Self::single_key_public_key`] determines.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273#single-key-body
    pub fn is_single_key(&self) -> bool {
        self.single_key_public_key().is_some()
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::ToString, vec, vec::Vec};
    use core::error::Error;

    use zcash_script::{
        opcode::{
            Control, Operation,
            push_value::{LargeValue, SmallValue},
        },
        pq::{MAX_BODY_BYTES, OP_CHECKPQSIG, OP_CHECKPQSIGADD, OP_CHECKPQSIGVERIFY},
        script,
    };

    use proptest::prelude::*;

    use super::{PqInputError, PqInputInfo};
    use crate::bundle::{
        OutPoint,
        pq::{
            self,
            bonsai::{PUBLIC_KEY_BYTES as SINGLE_KEY_BYTES, PublicKey, SINGLE_KEY_BODY_BYTES},
        },
    };

    /// The direct push of a 40-byte public key, which opens a single-key body.
    const PUSH_SINGLE_KEY: u8 = 0x28;
    /// Arbitrary bytes in the public-key slot; structural checks do not validate keys.
    const TEST_KEY: [u8; SINGLE_KEY_BYTES] = [0xab; SINGLE_KEY_BYTES];

    fn single_key_body() -> script::Code {
        script::Code(PublicKey::from_array(TEST_KEY).single_key_body().to_vec())
    }

    proptest! {
        #[test]
        fn single_key_public_key_inverts_single_key_body(key in any::<[u8; SINGLE_KEY_BYTES]>()) {
            let key = PublicKey::from_array(key);
            let input = record(script::Code(key.single_key_body().to_vec()));
            prop_assert_eq!(input.single_key_public_key(), Some(key));
        }
    }

    fn coin(body: &script::Code) -> pq::Output<()> {
        pq::Output::new((), pq::Scheme::BONSAI, pq::Commitment::from_body(&body.0))
    }

    fn record(body: script::Code) -> PqInputInfo<()> {
        PqInputInfo::from_parts(OutPoint::fake(), coin(&body), body).unwrap()
    }

    #[test]
    fn rejects_null_prevout() {
        let body = single_key_body();
        assert_eq!(
            PqInputInfo::from_parts(OutPoint::NULL, coin(&body), body).unwrap_err(),
            PqInputError::NullPrevout
        );
    }

    #[test]
    fn rejects_oversized_body_before_commitment_validation() {
        let valid_body = single_key_body();
        let body = script::Code(vec![0; MAX_BODY_BYTES + 1]);
        let error = PqInputInfo::from_parts(OutPoint::fake(), coin(&valid_body), body).unwrap_err();
        assert_eq!(
            error,
            PqInputError::BodyTooLong {
                actual: MAX_BODY_BYTES + 1,
                limit: MAX_BODY_BYTES,
            }
        );
    }

    #[test]
    fn rejects_commitment_mismatch() {
        let body = single_key_body();
        let mut different_body = body.clone();
        different_body.0[1] ^= u8::MAX;
        assert_eq!(
            PqInputInfo::from_parts(OutPoint::fake(), coin(&different_body), body).unwrap_err(),
            PqInputError::CommitmentMismatch
        );
    }

    #[test]
    fn rejects_invalid_committed_body_with_error_source() {
        let bodies = [
            script::Code(vec![Operation::OP_CHECKSIG as u8]),
            script::Code(vec![PUSH_SINGLE_KEY]),
            script::Code(vec![Control::OP_IF as u8]),
        ];
        for body in bodies {
            let expected = zcash_script::pq::check_body(&body).unwrap_err();
            let error = PqInputInfo::from_parts(OutPoint::fake(), coin(&body), body).unwrap_err();
            assert_eq!(error, PqInputError::InvalidBody(expected.clone()));
            assert_eq!(error.source().unwrap().to_string(), expected.to_string());
            assert_eq!(error.to_string(), format!("invalid PQ body: {expected}"));
        }
    }

    #[test]
    fn checks_null_prevout_before_length() {
        let valid_body = single_key_body();
        assert_eq!(
            PqInputInfo::from_parts(
                OutPoint::NULL,
                coin(&valid_body),
                script::Code(vec![0; MAX_BODY_BYTES + 1]),
            )
            .unwrap_err(),
            PqInputError::NullPrevout
        );
    }

    #[test]
    fn accessors_and_clone_preserve_parts() {
        let outpoint = OutPoint::fake();
        let body = single_key_body();
        let coin = pq::Output::new(
            123u64,
            pq::Scheme::BONSAI,
            pq::Commitment::from_body(&body.0),
        );
        let original =
            PqInputInfo::from_parts(outpoint.clone(), coin.clone(), body.clone()).unwrap();
        for input in [original.clone(), original] {
            assert_eq!(input.outpoint(), &outpoint);
            assert_eq!(input.coin(), &coin);
            assert_eq!(input.body().0, body.0);
            assert!(input.is_single_key());
        }
    }

    #[test]
    fn construction_and_accessors_do_not_require_value_traits() {
        struct Value;
        let body = single_key_body();
        let coin = pq::Output::new(
            Value,
            pq::Scheme::BONSAI,
            pq::Commitment::from_body(&body.0),
        );
        let input = PqInputInfo::from_parts(OutPoint::fake(), coin, body)
            .ok()
            .unwrap();
        assert_eq!(input.outpoint(), &OutPoint::fake());
        assert_eq!(input.coin().scheme(), pq::Scheme::BONSAI);
        assert!(input.is_single_key());
        assert_eq!(input.body().0.len(), SINGLE_KEY_BODY_BYTES);
    }

    #[test]
    fn recognizes_single_key_independently_of_scheme_and_key_bytes() {
        for byte in u8::MIN..=u8::MAX {
            let mut body = single_key_body();
            body.0[1..=SINGLE_KEY_BYTES].fill(byte);
            let coin = pq::Output::new(
                (),
                pq::Scheme::from_byte(byte),
                pq::Commitment::from_body(&body.0),
            );
            let input = PqInputInfo::from_parts(OutPoint::fake(), coin, body).unwrap();
            assert!(input.is_single_key());
        }
    }

    #[test]
    fn accepts_multikey_body_without_single_key_classification() {
        let mut body = single_key_body().0;
        body.extend_from_slice(&single_key_body().0);
        *body.last_mut().unwrap() = OP_CHECKPQSIGADD;
        body.push(SmallValue::OP_2 as u8);
        body.push(Operation::OP_NUMEQUAL as u8);
        let body = script::Code(body);
        let input = record(body.clone());
        assert_eq!(input.body().0, body.0);
        assert!(!input.is_single_key());
    }

    #[test]
    fn accepts_other_structural_bodies_without_guaranteeing_spendability() {
        let bodies = [
            script::Code(Vec::new()),
            script::Code(vec![SmallValue::OP_1 as u8]),
            script::Code(vec![SmallValue::OP_0 as u8]),
            script::Code(vec![Operation::OP_RETURN as u8]),
            script::Code(vec![OP_CHECKPQSIG]),
        ];
        for body in bodies {
            assert!(!record(body).is_single_key());
        }
    }

    #[test]
    fn single_key_recognition_rejects_near_misses() {
        // Preserve parseability when changing the key's direct-push length.
        for key_len in [SINGLE_KEY_BYTES - 1, SINGLE_KEY_BYTES + 1] {
            let mut body = vec![u8::try_from(key_len).unwrap()];
            body.extend(vec![TEST_KEY[0]; key_len]);
            body.push(OP_CHECKPQSIG);
            assert!(!record(script::Code(body)).is_single_key());
        }

        let mut alternate_check = single_key_body();
        alternate_check.0[SINGLE_KEY_BODY_BYTES - 1] = OP_CHECKPQSIGVERIFY;
        assert!(!record(alternate_check).is_single_key());

        let mut no_key_push = vec![SmallValue::OP_0 as u8; SINGLE_KEY_BODY_BYTES];
        no_key_push[SINGLE_KEY_BODY_BYTES - 1] = OP_CHECKPQSIG;
        assert!(!record(script::Code(no_key_push)).is_single_key());

        let mut no_check = single_key_body();
        no_check.0.pop();
        assert!(!record(no_check).is_single_key());

        let mut trailing_opcode = single_key_body();
        trailing_opcode.0.push(SmallValue::OP_1 as u8);
        assert!(!record(trailing_opcode).is_single_key());

        let mut leading_opcode = vec![SmallValue::OP_1 as u8];
        leading_opcode.extend(single_key_body().0);
        assert!(!record(script::Code(leading_opcode)).is_single_key());

        let mut opcode_in_key = single_key_body();
        opcode_in_key.0[1] = OP_CHECKPQSIG;
        opcode_in_key.0[SINGLE_KEY_BODY_BYTES - 1] = SmallValue::OP_1 as u8;
        assert!(!record(opcode_in_key).is_single_key());

        let nonminimal_push = LargeValue::OP_PUSHDATA1(TEST_KEY.to_vec().try_into().unwrap());
        let mut body = Vec::<u8>::from(&nonminimal_push);
        body.push(OP_CHECKPQSIG);
        assert!(!record(script::Code(body)).is_single_key());
    }

    #[test]
    fn accepts_maximum_body_length_and_rejects_one_more_byte() {
        let body = script::Code(vec![0; MAX_BODY_BYTES]);
        let input = record(body.clone());
        assert_eq!(input.body().0, body.0);
        assert!(!input.is_single_key());

        let mut oversized = body;
        oversized.0.push(0);
        assert_eq!(
            PqInputInfo::from_parts(OutPoint::fake(), coin(&oversized), oversized).unwrap_err(),
            PqInputError::BodyTooLong {
                actual: MAX_BODY_BYTES + 1,
                limit: MAX_BODY_BYTES,
            }
        );
    }

    #[test]
    fn unwrapped_errors_have_no_source() {
        for error in [
            PqInputError::NullPrevout,
            PqInputError::BodyTooLong {
                actual: MAX_BODY_BYTES + 1,
                limit: MAX_BODY_BYTES,
            },
            PqInputError::CommitmentMismatch,
        ] {
            assert!(error.source().is_none());
            assert!(!error.to_string().is_empty());
        }
    }
}
