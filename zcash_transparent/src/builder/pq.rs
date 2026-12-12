//! Unsigned records for spending post-quantum transparent outputs.

use core::fmt;

use zcash_script::{
    pq::{MAX_BODY_BYTES, check_body},
    script,
};

use crate::bundle::{
    EffectsOnly, OutPoint,
    pq::{self, bonsai},
};

/// The scheme and encoded public key of a recognized single-key spending body.
///
/// Recognition checks the body template and key length, not the key's validity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SingleKeyBody<'a> {
    scheme: pq::Scheme,
    public_key: &'a [u8],
}

impl<'a> SingleKeyBody<'a> {
    /// Returns the signature scheme committed to by the spent coin.
    pub fn scheme(&self) -> pq::Scheme {
        self.scheme
    }

    /// Returns the public-key encoding pushed by the body.
    pub fn public_key(&self) -> &'a [u8] {
        self.public_key
    }
}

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
            Self::BodyTooLong { actual } => {
                write!(
                    f,
                    "PQ body is {actual} bytes, exceeding the limit of {MAX_BODY_BYTES}"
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
    input: pq::Input<EffectsOnly>,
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
    /// If several checks fail, returns the first error in the order listed above.
    pub fn from_parts(
        outpoint: OutPoint,
        coin: pq::Output<V>,
        body: script::Code,
    ) -> Result<Self, PqInputError> {
        let input = pq::Input::new(outpoint, (), u32::MAX).map_err(|error| match error {
            pq::Error::NullPrevout => PqInputError::NullPrevout,
        })?;
        if body.0.len() > MAX_BODY_BYTES {
            return Err(PqInputError::BodyTooLong {
                actual: body.0.len(),
            });
        }
        if pq::Commitment::from_body(&body.0) != *coin.commitment() {
            return Err(PqInputError::CommitmentMismatch);
        }
        check_body(&body).map_err(PqInputError::InvalidBody)?;

        Ok(Self { input, coin, body })
    }

    /// Returns the outpoint of the PQ coin being spent.
    pub fn outpoint(&self) -> &OutPoint {
        self.input.prevout()
    }

    /// Returns the original PQ coin data.
    pub fn coin(&self) -> &pq::Output<V> {
        &self.coin
    }

    /// Returns the complete committed spending body.
    pub fn body(&self) -> &script::Code {
        &self.body
    }

    /// Returns the scheme and key if the body is a minimal public-key push followed by
    /// `OP_CHECKPQSIG` for a known signature scheme, or `None` otherwise.
    ///
    /// Currently recognizes only [`pq::Scheme::BONSAI`]. The key bytes are not validated.
    pub fn single_key_body(&self) -> Option<SingleKeyBody<'_>> {
        let scheme = self.coin.scheme();
        let public_key = match scheme {
            pq::Scheme::BONSAI => bonsai::parse_single_key_body(&self.body.0)?,
            _ => return None,
        };
        Some(SingleKeyBody { scheme, public_key })
    }

    /// Returns whether [`Self::single_key_body`] recognizes this coin and body.
    pub fn is_single_key(&self) -> bool {
        self.single_key_body().is_some()
    }

    pub(super) fn input(&self) -> &pq::Input<EffectsOnly> {
        &self.input
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::ToString, vec, vec::Vec};
    use core::error::Error;

    use proptest::prelude::*;
    use zcash_script::{
        opcode::{
            Control, Operation,
            push_value::{LargeValue, SmallValue},
        },
        pq::{MAX_BODY_BYTES, OP_CHECKPQSIG, OP_CHECKPQSIGADD, OP_CHECKPQSIGVERIFY},
        script,
    };

    use super::{PqInputError, PqInputInfo};
    use crate::bundle::{
        OutPoint,
        pq::{
            self,
            bonsai::{self, PUBLIC_KEY_BYTES, SINGLE_KEY_BODY_BYTES, testing::arb_public_key},
        },
    };

    /// Arbitrary bytes in the public-key slot; structural checks do not validate keys.
    const TEST_KEY: [u8; PUBLIC_KEY_BYTES] = [0xab; PUBLIC_KEY_BYTES];

    fn single_key_body() -> script::Code {
        script::Code(
            bonsai::PublicKey::from_array(TEST_KEY)
                .single_key_body()
                .to_vec(),
        )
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
            }
        );
    }

    proptest! {
        /// A coin and a body form a record exactly when the coin commits to the body:
        /// changing any byte of a committed body makes it a commitment mismatch.
        #[test]
        fn accepts_a_body_exactly_when_the_coin_commits_to_it(
            exp_public_key in arb_public_key(),
            index in 0..SINGLE_KEY_BODY_BYTES,
            mask in prop_oneof![Just(0), 1..=u8::MAX],
        ) {
            let exp_body = script::Code(exp_public_key.single_key_body().to_vec());
            let mut body = exp_body.clone();
            body.0[index] ^= mask;
            let result = PqInputInfo::from_parts(OutPoint::fake(), coin(&exp_body), body);
            if mask == 0 {
                let input = result.unwrap();
                prop_assert_eq!(&input.body().0, &exp_body.0);
            } else {
                prop_assert_eq!(result.unwrap_err(), PqInputError::CommitmentMismatch);
            }
        }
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
            // The push of a key, without the key.
            script::Code(single_key_body().0[..1].to_vec()),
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
    fn checks_commitment_before_body_structure() {
        let valid_body = single_key_body();
        assert_eq!(
            PqInputInfo::from_parts(
                OutPoint::fake(),
                coin(&valid_body),
                script::Code(vec![Operation::OP_CHECKSIG as u8]),
            )
            .unwrap_err(),
            PqInputError::CommitmentMismatch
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

    proptest! {
        /// Recognition dispatches on the coin's scheme: under every scheme byte, the body
        /// of a Bonsai key is recognized, with that key, exactly when the scheme is
        /// Bonsai.
        #[test]
        fn recognizes_the_single_key_body_of_any_bonsai_key_only_for_bonsai(
            exp_public_key in arb_public_key(),
        ) {
            let body = script::Code(exp_public_key.single_key_body().to_vec());
            for byte in u8::MIN..=u8::MAX {
                let scheme = pq::Scheme::from_byte(byte);
                let coin = pq::Output::new((), scheme, pq::Commitment::from_body(&body.0));
                let input = PqInputInfo::from_parts(OutPoint::fake(), coin, body.clone()).unwrap();
                let exp_recognized = (scheme == pq::Scheme::BONSAI)
                    .then_some(&exp_public_key.as_bytes()[..]);
                let single_key = input.single_key_body();
                prop_assert_eq!(single_key.map(|k| k.public_key()), exp_recognized);
                prop_assert!(single_key.is_none_or(|k| k.scheme() == scheme));
                prop_assert_eq!(input.is_single_key(), single_key.is_some());
            }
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
        for key_len in [PUBLIC_KEY_BYTES - 1, PUBLIC_KEY_BYTES + 1] {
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
            }
        );
    }

    #[test]
    fn unwrapped_errors_have_no_source() {
        for error in [
            PqInputError::NullPrevout,
            PqInputError::BodyTooLong {
                actual: MAX_BODY_BYTES + 1,
            },
            PqInputError::CommitmentMismatch,
        ] {
            assert!(error.source().is_none());
            assert!(!error.to_string().is_empty());
        }
    }
}
