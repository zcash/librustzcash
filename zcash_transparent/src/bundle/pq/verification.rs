//! Verification of spends of post-quantum transparent outputs, as specified in
//! [ZIP 273], with the Bonsai signature scheme of [ZIP 274].
//!
//! ZIP 274 is a draft, and the Bonsai scheme has not been independently reviewed.
//!
//! [ZIP 273]: https://zips.z.cash/zip-0273
//! [ZIP 274]: https://zips.z.cash/zip-0274

use core::{fmt, num::NonZeroUsize};

use zcash_script::{
    interpreter::{self, CallbackTransactionSignatureChecker},
    pq::{self, SchemeSizes, SpendingInput},
    script, signature,
};

use super::{BONSAI_PUBLIC_KEY_BYTES, Output, SIGNING_CONTEXT, Scheme};
use crate::address::Script;

/// The size of the signature digest that a PQ input's signatures sign.
const SIGNATURE_DIGEST_BYTES: usize = 32;

/// The sequence number that marks an input as final, which disables
/// `OP_CHECKLOCKTIMEVERIFY` for it.
const SEQUENCE_FINAL: u32 = u32::MAX;

/// The key and signature sizes of Bonsai, ZIP 273's `PublicKeyBytes` and `SignatureBytes`.
const BONSAI_SIZES: SchemeSizes = SchemeSizes {
    public_key_bytes: BONSAI_PUBLIC_KEY_BYTES,
    signature_bytes: NonZeroUsize::new(zpq_blake2_160::SIGNATURE_BYTES)
        .expect("a Bonsai signature is not empty"),
};

// The evaluator bounds every argument of an input script by the largest signature of a
// defined scheme. Bonsai is the only one, so the bound must be exactly its signature size.
const _: () = assert!(pq::MAX_ARGUMENT_BYTES == zpq_blake2_160::SIGNATURE_BYTES);

/// Returns the key and signature sizes of `scheme` within format 0, or `None` if format 0
/// defines no such scheme.
fn scheme_sizes(scheme: Scheme) -> Option<SchemeSizes> {
    (scheme == Scheme::BONSAI).then_some(BONSAI_SIZES)
}

/// Checks the Bonsai signatures and absolute lock times of one PQ input, as specified in
/// [ZIP 273].
///
/// [ZIP 273]: https://zips.z.cash/zip-0273#signature-checks
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BonsaiSignatureChecker {
    signature_digest: [u8; SIGNATURE_DIGEST_BYTES],
    lock_time: u32,
    sequence: u32,
}

impl BonsaiSignatureChecker {
    /// Constructs a checker for one PQ input of a transaction.
    ///
    /// Inputs:
    /// - `signature_digest`: the input's [ZIP 248] variant 0 signature digest, computed with
    ///   the PQ input context of S.7.
    /// - `lock_time`: the transaction's lock time.
    /// - `sequence`: the input's sequence number.
    ///
    /// [ZIP 248]: https://zips.z.cash/zip-0248
    pub fn new(
        signature_digest: [u8; SIGNATURE_DIGEST_BYTES],
        lock_time: u32,
        sequence: u32,
    ) -> Self {
        Self {
            signature_digest,
            lock_time,
            sequence,
        }
    }
}

/// The legacy signature digest callback, which no PQ check uses.
fn no_legacy_sighash(
    _: &script::Code,
    _: &signature::HashType,
) -> Option<[u8; SIGNATURE_DIGEST_BYTES]> {
    None
}

impl pq::SignatureChecker for BonsaiSignatureChecker {
    /// Applies the checks of ZIP 273 to `signature` under `public_key`, with the input's
    /// signature digest as the message and [`SIGNING_CONTEXT`] as the context.
    ///
    /// Outputs:
    /// - `Err(PubKeyType)` if `public_key` is not a Bonsai public key's size, whether or
    ///   not `signature` is empty.
    /// - `Ok(false)` if `signature` is empty.
    /// - `Err(PqSignatureSize)` if `signature` is neither empty nor a Bonsai signature's
    ///   size.
    /// - Otherwise, whether `signature` is a valid Bonsai signature.
    fn check_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<bool, interpreter::Error> {
        if public_key.len() != BONSAI_SIZES.public_key_bytes {
            Err(interpreter::Error::PubKeyType)
        } else if signature.is_empty() {
            Ok(false)
        } else if signature.len() != BONSAI_SIZES.signature_bytes.get() {
            Err(interpreter::Error::PqSignatureSize)
        } else {
            Ok(zpq_blake2_160::verify(
                public_key,
                &self.signature_digest,
                SIGNING_CONTEXT,
                signature,
            ))
        }
    }

    /// Returns whether the transaction satisfies an `OP_CHECKLOCKTIMEVERIFY` argument of
    /// `lock_time`, by the rule of [BIP 65]: the transaction's lock time is of the same
    /// kind (height or time) and at least `lock_time`, and the input is not final.
    ///
    /// [BIP 65]: https://github.com/bitcoin/bips/blob/master/bip-0065.mediawiki
    fn check_lock_time(&self, lock_time: i64) -> bool {
        CallbackTransactionSignatureChecker {
            sighash: &no_legacy_sighash,
            lock_time: i64::from(self.lock_time),
            is_final: self.sequence == SEQUENCE_FINAL,
        }
        .check_lock_time(lock_time)
    }
}

/// An error verifying the spend of a PQ output.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpendError {
    /// Format 0 defines no signature scheme with this scheme byte.
    UnsupportedScheme(Scheme),
    /// The input script is malformed, its body does not match the output's commitment, or
    /// the body's evaluation aborted.
    Script(pq::Error),
    /// The body's evaluation completed with a false result.
    EvaluatedFalse,
}

impl fmt::Display for SpendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedScheme(scheme) => {
                write!(f, "unsupported PQ signature scheme {}", scheme.to_byte())
            }
            Self::Script(e) => write!(f, "invalid PQ spend: {e}"),
            Self::EvaluatedFalse => f.write_str("PQ spend evaluated to false"),
        }
    }
}

impl core::error::Error for SpendError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Script(e) => Some(e),
            Self::UnsupportedScheme(_) | Self::EvaluatedFalse => None,
        }
    }
}

impl<V> Output<V> {
    /// Verifies that `script_sig`, the input script of a PQ input, spends this output, as
    /// specified in [ZIP 273].
    ///
    /// Inputs:
    /// - `script_sig`: the PQ input's input script.
    /// - `checker`: the checker for the same PQ input.
    ///
    /// Outputs: `Ok(())` if the input script reveals the body that this output commits
    /// to, and the body's evaluation on the input's arguments succeeds.
    ///
    /// # Errors
    ///
    /// - [`SpendError::UnsupportedScheme`] if this output's scheme is not
    ///   [`Scheme::BONSAI`].
    /// - [`SpendError::Script`] if the input script is malformed, its body does not match
    ///   this output's commitment, or the evaluation aborts.
    /// - [`SpendError::EvaluatedFalse`] if the evaluation completes with a false result.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273#spending-a-pq-output
    pub fn verify_spend(
        &self,
        script_sig: &Script,
        checker: &BonsaiSignatureChecker,
    ) -> Result<(), SpendError> {
        let sizes = scheme_sizes(self.scheme).ok_or(SpendError::UnsupportedScheme(self.scheme))?;
        let spend = SpendingInput::scan(&script_sig.0.0).map_err(SpendError::Script)?;
        if pq::eval_script(&spend, self.commitment.as_bytes(), sizes, checker)
            .map_err(SpendError::Script)?
        {
            Ok(())
        } else {
            Err(SpendError::EvaluatedFalse)
        }
    }

    /// Returns what a PQ input spending this output with `script_sig` adds to its block's
    /// signature operation count, as specified in [ZIP 273].
    ///
    /// The count does not depend on whether the spend is valid; it requires only that
    /// `script_sig` has the encoding of a PQ input script.
    ///
    /// # Errors
    ///
    /// - [`SpendError::UnsupportedScheme`] if this output's scheme is not
    ///   [`Scheme::BONSAI`].
    /// - [`SpendError::Script`] if `script_sig` is not a well-formed PQ input script.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273#signature-operation-count
    pub fn spend_sigop_count(&self, script_sig: &Script) -> Result<u32, SpendError> {
        let sizes = scheme_sizes(self.scheme).ok_or(SpendError::UnsupportedScheme(self.scheme))?;
        SpendingInput::scan(&script_sig.0.0)
            .map(|spend| spend.sigop_count(sizes))
            .map_err(SpendError::Script)
    }
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use zcash_script::{
        Opcode, interpreter, op, pattern,
        pq::{self, OP_CHECKPQSIG, SignatureChecker as _},
        script::{self, Evaluable as _},
    };
    use zpq_blake2_160::{KeyMode, SigningKey, params::N};

    use super::{BonsaiSignatureChecker, SEQUENCE_FINAL, SpendError};
    use crate::{
        address::Script,
        bundle::pq::{Commitment, Output, SIGNING_CONTEXT, Scheme},
    };

    /// The largest item that a single opcode byte pushes directly.
    const MAX_DIRECT_PUSH: usize = 0x4b;
    /// `OP_0`, which pushes an empty item.
    const OP_0: u8 = 0x00;
    /// `OP_PUSHDATA1`, followed by a one-byte length.
    const OP_PUSHDATA1: u8 = 0x4c;
    /// `OP_PUSHDATA2`, followed by a two-byte little-endian length.
    const OP_PUSHDATA2: u8 = 0x4d;

    /// The signature digest that the tests sign.
    const DIGEST: [u8; 32] = [0x5a; 32];
    /// A transaction lock time, as a block height.
    const LOCK_HEIGHT: u32 = 1_000;
    /// A sequence number that leaves an input's lock time enforced.
    const SEQUENCE_NOT_FINAL: u32 = 0;
    /// The value of the outputs that the tests spend; it is arbitrary.
    const VALUE: u64 = 1;

    /// Returns the minimal push of `data`, for items too long for `op::push_value`.
    fn push(data: &[u8]) -> Vec<u8> {
        let len = data.len();
        let mut out = match len {
            0 => vec![OP_0],
            1..=MAX_DIRECT_PUSH => vec![u8::try_from(len).unwrap()],
            _ => match u8::try_from(len) {
                Ok(len) => vec![OP_PUSHDATA1, len],
                Err(_) => {
                    let mut out = vec![OP_PUSHDATA2];
                    out.extend_from_slice(&u16::try_from(len).unwrap().to_le_bytes());
                    out
                }
            },
        };
        out.extend_from_slice(data);
        out
    }

    /// The single-key body of ZIP 273: a push of `public_key`, then `OP_CHECKPQSIG`.
    fn single_key_body(public_key: &[u8]) -> Vec<u8> {
        let mut body = push(public_key);
        body.push(OP_CHECKPQSIG);
        body
    }

    /// A body that requires a lock time of at least `height`, then a signature under
    /// `public_key`.
    fn locked_body(height: i64, public_key: &[u8]) -> Vec<u8> {
        let mut body = script::Component(vec![
            Opcode::PushValue(pattern::push_num(height)),
            op::CHECKLOCKTIMEVERIFY,
            op::DROP,
        ])
        .to_bytes();
        body.extend(single_key_body(public_key));
        body
    }

    /// An input script pushing each of `arguments`, then `body`.
    fn input_script(arguments: &[&[u8]], body: &[u8]) -> Script {
        let mut bytes = arguments
            .iter()
            .flat_map(|argument| push(argument))
            .collect::<Vec<_>>();
        bytes.extend(push(body));
        Script(script::Code(bytes))
    }

    /// A Bonsai key determined by `seed`.
    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_seed(KeyMode::Regular, [seed; 2 * N], [seed.wrapping_add(1); N])
    }

    /// The Bonsai output that commits to `body`.
    fn output(body: &[u8]) -> Output<u64> {
        Output::new(VALUE, Scheme::BONSAI, Commitment::from_body(body))
    }

    fn checker(digest: [u8; 32]) -> BonsaiSignatureChecker {
        BonsaiSignatureChecker::new(digest, LOCK_HEIGHT, SEQUENCE_NOT_FINAL)
    }

    /// The error of an evaluation that aborted with `error`.
    fn aborted(error: &SpendError) -> Option<&interpreter::Error> {
        match error {
            SpendError::Script(pq::Error::Script(script::Error::Interpreter(_, e))) => Some(e),
            _ => None,
        }
    }

    #[test]
    fn commitment_matches_the_zip_273_worked_example() {
        let public_key = hex::decode(
            "c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07",
        )
        .unwrap();
        let body = single_key_body(&public_key);
        assert_eq!(
            hex::encode(&body),
            "28c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07ba"
        );
        assert_eq!(
            hex::encode(Commitment::from_body(&body).as_bytes()),
            "40ea1dc25507b3479d9b268a47f3fd5b69abab599f6291780fb799d9ea5f1303"
        );
    }

    #[test]
    fn single_key_spend_verifies() {
        let key = signing_key(1);
        let body = single_key_body(&key.public_key());
        let signature = key.sign(&DIGEST, SIGNING_CONTEXT).unwrap();
        let script_sig = input_script(&[&signature], &body);
        // ZIP 273 gives the size of this input script.
        assert_eq!(script_sig.0.0.len(), 7_858);

        let output = output(&body);
        assert_eq!(output.verify_spend(&script_sig, &checker(DIGEST)), Ok(()));
        assert_eq!(output.spend_sigop_count(&script_sig), Ok(1));
    }

    #[test]
    fn spend_with_a_signature_of_another_digest_fails() {
        let key = signing_key(1);
        let body = single_key_body(&key.public_key());
        let signature = key.sign(&[0xa5; 32], SIGNING_CONTEXT).unwrap();
        let result =
            output(&body).verify_spend(&input_script(&[&signature], &body), &checker(DIGEST));
        assert_eq!(
            result.as_ref().err().and_then(aborted),
            Some(&interpreter::Error::PqNullFail)
        );
    }

    #[test]
    fn spend_with_a_signature_under_another_context_fails() {
        let key = signing_key(1);
        let body = single_key_body(&key.public_key());
        let signature = key.sign(&DIGEST, b"ZcashX").unwrap();
        let result =
            output(&body).verify_spend(&input_script(&[&signature], &body), &checker(DIGEST));
        assert_eq!(
            result.as_ref().err().and_then(aborted),
            Some(&interpreter::Error::PqNullFail)
        );
    }

    #[test]
    fn spend_with_a_signature_by_another_key_fails() {
        let body = single_key_body(&signing_key(1).public_key());
        let signature = signing_key(2).sign(&DIGEST, SIGNING_CONTEXT).unwrap();
        let result =
            output(&body).verify_spend(&input_script(&[&signature], &body), &checker(DIGEST));
        assert_eq!(
            result.as_ref().err().and_then(aborted),
            Some(&interpreter::Error::PqNullFail)
        );
    }

    #[test]
    fn spend_revealing_another_body_fails() {
        let key = signing_key(1);
        let body = single_key_body(&key.public_key());
        let signature = key.sign(&DIGEST, SIGNING_CONTEXT).unwrap();
        let other = output(&single_key_body(&signing_key(2).public_key()));
        assert_eq!(
            other.verify_spend(&input_script(&[&signature], &body), &checker(DIGEST)),
            Err(SpendError::Script(pq::Error::Commitment))
        );
    }

    #[test]
    fn spend_of_an_unsupported_scheme_fails() {
        let key = signing_key(1);
        let body = single_key_body(&key.public_key());
        let signature = key.sign(&DIGEST, SIGNING_CONTEXT).unwrap();
        let script_sig = input_script(&[&signature], &body);
        for scheme in (u8::MIN..=u8::MAX)
            .map(Scheme::from_byte)
            .filter(|scheme| *scheme != Scheme::BONSAI)
        {
            let output = Output::new(VALUE, scheme, Commitment::from_body(&body));
            assert_eq!(
                output.verify_spend(&script_sig, &checker(DIGEST)),
                Err(SpendError::UnsupportedScheme(scheme))
            );
            assert_eq!(
                output.spend_sigop_count(&script_sig),
                Err(SpendError::UnsupportedScheme(scheme))
            );
        }
    }

    #[test]
    fn spend_with_a_truncated_signature_fails() {
        let key = signing_key(1);
        let body = single_key_body(&key.public_key());
        let signature = key.sign(&DIGEST, SIGNING_CONTEXT).unwrap();
        // The input script is still long enough to pay for one check, so the size check
        // is reached.
        let result = output(&body).verify_spend(
            &input_script(&[&signature[..signature.len() - 1]], &body),
            &checker(DIGEST),
        );
        assert_eq!(
            result.as_ref().err().and_then(aborted),
            Some(&interpreter::Error::PqSignatureSize)
        );
    }

    #[test]
    fn spend_with_an_oversized_signature_fails() {
        let key = signing_key(1);
        let body = single_key_body(&key.public_key());
        let mut signature = key.sign(&DIGEST, SIGNING_CONTEXT).unwrap().to_vec();
        signature.push(0);
        assert_eq!(
            output(&body).verify_spend(&input_script(&[&signature], &body), &checker(DIGEST)),
            Err(SpendError::Script(pq::Error::PushSize))
        );
    }

    #[test]
    fn spend_with_an_empty_signature_evaluates_to_false() {
        let body = single_key_body(&signing_key(1).public_key());
        assert_eq!(
            output(&body).verify_spend(&input_script(&[&[]], &body), &checker(DIGEST)),
            Err(SpendError::EvaluatedFalse)
        );
    }

    #[test]
    fn check_signature_follows_the_zip_273_rules() {
        let key = signing_key(1);
        let public_key = key.public_key();
        let signature = key.sign(&DIGEST, SIGNING_CONTEXT).unwrap();
        let checker = checker(DIGEST);

        assert_eq!(checker.check_signature(&signature, &public_key), Ok(true));
        assert_eq!(checker.check_signature(&[], &public_key), Ok(false));
        assert_eq!(
            checker.check_signature(&[], &public_key[1..]),
            Err(interpreter::Error::PubKeyType)
        );
        assert_eq!(
            checker.check_signature(&signature, &public_key[1..]),
            Err(interpreter::Error::PubKeyType)
        );
        assert_eq!(
            checker.check_signature(&signature[1..], &public_key),
            Err(interpreter::Error::PqSignatureSize)
        );
        let mut tampered = signature;
        tampered[0] ^= 1;
        assert_eq!(checker.check_signature(&tampered, &public_key), Ok(false));
    }

    #[test]
    fn check_lock_time_follows_bip_65() {
        /// The first lock time that is a time rather than a height.
        const LOCKTIME_THRESHOLD: u32 = 500_000_000;
        let at = |lock_time, sequence| BonsaiSignatureChecker::new(DIGEST, lock_time, sequence);
        let required = i64::from(LOCK_HEIGHT);

        assert!(at(LOCK_HEIGHT, SEQUENCE_NOT_FINAL).check_lock_time(required));
        assert!(at(LOCK_HEIGHT + 1, SEQUENCE_NOT_FINAL).check_lock_time(required));
        assert!(!at(LOCK_HEIGHT - 1, SEQUENCE_NOT_FINAL).check_lock_time(required));
        // A final input disables the lock time.
        assert!(!at(LOCK_HEIGHT, SEQUENCE_FINAL).check_lock_time(required));
        // A height and a time are not comparable.
        assert!(!at(LOCKTIME_THRESHOLD, SEQUENCE_NOT_FINAL).check_lock_time(required));
        assert!(
            at(LOCKTIME_THRESHOLD, SEQUENCE_NOT_FINAL)
                .check_lock_time(i64::from(LOCKTIME_THRESHOLD))
        );
    }

    #[test]
    fn locked_spend_requires_its_lock_time() {
        let key = signing_key(1);
        let body = locked_body(i64::from(LOCK_HEIGHT), &key.public_key());
        let signature = key.sign(&DIGEST, SIGNING_CONTEXT).unwrap();
        let script_sig = input_script(&[&signature], &body);
        let output = output(&body);
        let verify = |lock_time, sequence| {
            output.verify_spend(
                &script_sig,
                &BonsaiSignatureChecker::new(DIGEST, lock_time, sequence),
            )
        };

        assert_eq!(verify(LOCK_HEIGHT, SEQUENCE_NOT_FINAL), Ok(()));
        for (lock_time, sequence) in [
            (LOCK_HEIGHT - 1, SEQUENCE_NOT_FINAL),
            (LOCK_HEIGHT, SEQUENCE_FINAL),
        ] {
            assert_eq!(
                verify(lock_time, sequence).as_ref().err().and_then(aborted),
                Some(&interpreter::Error::UnsatisfiedLockTime)
            );
        }
    }
}
