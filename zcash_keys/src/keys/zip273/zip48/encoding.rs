//! ZIP 48 Revision 1 interchange. Decoding checks structure, never provenance.

use alloc::{collections::BTreeSet, vec::Vec};
use core::{fmt, ops::RangeInclusive};

use corez::io::ErrorKind;
use nonempty::NonEmpty;
use transparent::bundle::pq::{
    Format, PqKeyIndex, Scheme,
    bonsai::{KeyMode, PUBLIC_KEY_BYTES, PublicKey},
    threshold::ThresholdBody,
};
use zcash_encoding::VarInt;
use zcash_protocol::consensus::NetworkType;
use zip32::fingerprint::SeedFingerprint;

use super::{
    CosignerId, KeyBatch, KeyOrigin, MAX_COSIGNERS, MIN_COSIGNERS, WalletPolicy, canonical_network,
    valid_batch_range,
};

const BATCH_HEADER: &[u8; 8] = b"Z48B\x01\0\0\0";
const POLICY_HEADER: &[u8; 8] = b"Z48P\x01\0\0\0";
const PATH_LEN: usize = 5;

/// An invalid ZIP 48 export or a range that cannot be exported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExportError {
    /// Wrong magic or unsupported version.
    Header,
    /// Wrong network for the importing wallet.
    Network,
    /// Unsupported output format or signature scheme.
    Unsupported,
    /// A field ends prematurely.
    Truncated,
    /// Bytes remain after the last key.
    TrailingData,
    /// A ZIP 374 integer overflows or uses a non-minimal encoding.
    Varint,
    /// Invalid option tag, origin or derivation path.
    Origin,
    /// A list is empty, exceeds the child space or has a different start.
    Range,
    /// A requested child is missing a contribution.
    MissingKey(PqKeyIndex),
    /// Invalid threshold or number of cosigners.
    Threshold,
    /// Two disclosed origins identify the same cosigner.
    DuplicateOrigin,
    /// A public key occurs more than once.
    DuplicateKey,
}

impl fmt::Display for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self {
            Self::Header => "incorrect header or version",
            Self::Network => "wrong network",
            Self::Unsupported => "unsupported format or scheme",
            Self::Truncated => "truncated field",
            Self::TrailingData => "trailing data",
            Self::Varint => "invalid variable-length integer",
            Self::Origin => "invalid key origin",
            Self::Range => "invalid key range",
            Self::MissingKey(i) => return write!(f, "missing ZIP 48 key at child {}", i.to_u32()),
            Self::Threshold => "invalid threshold or cosigner count",
            Self::DuplicateOrigin => "duplicate cosigner origin",
            Self::DuplicateKey => "duplicate public key",
        };
        write!(f, "invalid ZIP 48 export: {reason}")
    }
}

impl core::error::Error for ExportError {}

/// A reason that an export cannot contribute keys to a [`WalletPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyMismatch {
    /// The export and the policy have different networks.
    Network,
    /// The export and the policy require different numbers of signatures.
    Threshold {
        /// The number that the export requires.
        export: u8,
        /// The number that the policy requires.
        policy: u8,
    },
    /// The export and the policy have different numbers of cosigners.
    CosignerCount {
        /// The number of cosigners of the export.
        export: usize,
        /// The number of cosigners of the policy.
        policy: usize,
    },
    /// A key list has no origin. The value is the zero-based position of the list in the
    /// export, which is 0 for a standalone batch.
    MissingOrigin(usize),
    /// The origin at this zero-based position does not identify the cosigner that the
    /// policy has there.
    Cosigner(usize),
}

impl fmt::Display for PolicyMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Network => f.write_str("the ZIP 48 export is for a different network"),
            Self::Threshold { export, policy } => write!(
                f,
                "the ZIP 48 export requires {export} signatures, but the policy requires {policy}"
            ),
            Self::CosignerCount { export, policy } => write!(
                f,
                "the ZIP 48 export has {export} cosigners, but the policy has {policy}"
            ),
            Self::MissingOrigin(position) => {
                write!(
                    f,
                    "the ZIP 48 key list at position {position} has no origin"
                )
            }
            Self::Cosigner(position) => write!(
                f,
                "the ZIP 48 export and the policy have different cosigners at position {position}"
            ),
        }
    }
}

impl core::error::Error for PolicyMismatch {}

fn network_id(network: NetworkType) -> u8 {
    u8::from(network != NetworkType::Main)
}

fn write_varint(out: &mut Vec<u8>, value: u32) {
    VarInt::write_u32(out, value).expect("writing to a Vec cannot fail");
}

pub(super) fn write_origin(
    id: &CosignerId,
    network: NetworkType,
    start: PqKeyIndex,
    out: &mut Vec<u8>,
) {
    let origin = id.origin(network, start);
    out.extend_from_slice(&id.seed_fingerprint().to_bytes());
    write_varint(out, u32::from(origin.tree().zip_number()));
    let path = origin.registered_path();
    let len = u32::try_from(path.len()).expect("ZIP 48 paths have five elements");
    write_varint(out, len);
    for child in path {
        write_varint(out, child);
    }
    out.extend([origin.scheme().to_byte(), origin.mode().to_byte()]);
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], ExportError> {
        let (bytes, rest) = self.0.split_first_chunk().ok_or(ExportError::Truncated)?;
        self.0 = rest;
        Ok(*bytes)
    }

    fn byte(&mut self) -> Result<u8, ExportError> {
        Ok(self.take::<1>()?[0])
    }

    fn varint(&mut self) -> Result<u32, ExportError> {
        VarInt::read_u32(&mut self.0).map_err(|error| match error.kind() {
            ErrorKind::UnexpectedEof => ExportError::Truncated,
            _ => ExportError::Varint,
        })
    }

    /// Reads the header of an export, and returns the network that the header names, with
    /// Regtest represented by Testnet.
    fn header(&mut self, magic: &[u8; 8]) -> Result<NetworkType, ExportError> {
        if &self.take()? != magic {
            return Err(ExportError::Header);
        }
        let id = self.byte()?;
        let network = [NetworkType::Main, NetworkType::Test]
            .into_iter()
            .find(|network| network_id(*network) == id)
            .ok_or(ExportError::Network)?;
        if self.take()? != [Format::V0.to_byte(), Scheme::BONSAI.to_byte()] {
            return Err(ExportError::Unsupported);
        }
        Ok(network)
    }

    /// Reads the header of an export for `network`.
    fn header_for(
        &mut self,
        magic: &[u8; 8],
        network: NetworkType,
    ) -> Result<NetworkType, ExportError> {
        let actual = self.header(magic)?;
        if actual == canonical_network(network) {
            Ok(actual)
        } else {
            Err(ExportError::Network)
        }
    }

    fn start(&mut self) -> Result<PqKeyIndex, ExportError> {
        PqKeyIndex::from_u32(self.varint()?).ok_or(ExportError::Range)
    }

    fn origin(
        &mut self,
        network: NetworkType,
        start: PqKeyIndex,
    ) -> Result<Option<CosignerId>, ExportError> {
        match self.byte()? {
            0 => return Ok(None),
            1 => (),
            _ => return Err(ExportError::Origin),
        }
        let fingerprint = SeedFingerprint::from_bytes(self.take()?);
        let zip = self.varint()?;
        if zip != u32::from(super::super::ZIP_48_NUMBER) || self.varint()? != PATH_LEN as u32 {
            return Err(ExportError::Origin);
        }
        let mut path = [0; PATH_LEN];
        for child in &mut path {
            *child = self.varint()?;
        }
        if self.byte()? != Scheme::BONSAI.to_byte() {
            return Err(ExportError::Origin);
        }
        let mode = KeyMode::from_byte(self.byte()?).ok_or(ExportError::Origin)?;
        let origin = KeyOrigin::from_registered_path(network, zip, &path, Scheme::BONSAI, mode)
            .map_err(|_| ExportError::Origin)?;
        if origin.index() != start {
            return Err(ExportError::Origin);
        }
        Ok(Some(CosignerId::new(fingerprint, origin.account(), mode)))
    }

    fn list(
        &mut self,
        network: NetworkType,
        start: PqKeyIndex,
    ) -> Result<BatchExport, ExportError> {
        let cosigner = self.origin(network, start)?;
        let count = self.varint()?;
        if !valid_batch_range(start, count) {
            return Err(ExportError::Range);
        }
        let count = usize::try_from(count).map_err(|_| ExportError::Range)?;
        if count > self.0.len() / PUBLIC_KEY_BYTES {
            return Err(ExportError::Truncated);
        }
        let mut keys = NonEmpty::new(PublicKey::from_array(self.take()?));
        for _ in 1..count {
            keys.push(PublicKey::from_array(self.take()?));
        }
        Ok(BatchExport {
            network,
            start,
            cosigner,
            keys,
        })
    }

    fn finish(self) -> Result<(), ExportError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(ExportError::TrailingData)
        }
    }
}

fn unique_keys<'a>(keys: impl Iterator<Item = &'a PublicKey>) -> Result<(), ExportError> {
    let mut seen = BTreeSet::new();
    for key in keys {
        if !seen.insert(key.as_bytes()) {
            return Err(ExportError::DuplicateKey);
        }
    }
    Ok(())
}

/// A standalone Z48B batch or one cosigner's range within a Z48P export.
///
/// A disclosed origin identifies a claimed source. Authenticate the contribution
/// independently before using it to update a signing policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchExport {
    network: NetworkType,
    start: PqKeyIndex,
    cosigner: Option<CosignerId>,
    keys: NonEmpty<PublicKey>,
}

impl BatchExport {
    /// Constructs a range, rejecting child overflow and repeated public keys.
    pub fn new(
        network: NetworkType,
        start: PqKeyIndex,
        cosigner: Option<CosignerId>,
        keys: NonEmpty<PublicKey>,
    ) -> Result<Self, ExportError> {
        let count = u32::try_from(keys.len()).map_err(|_| ExportError::Range)?;
        if !valid_batch_range(start, count) {
            return Err(ExportError::Range);
        }
        unique_keys(keys.iter())?;
        Ok(Self {
            network: canonical_network(network),
            start,
            cosigner,
            keys,
        })
    }

    /// Decodes one canonical Z48B batch, rejecting malformed data or a network mismatch.
    pub fn decode(network: NetworkType, bytes: &[u8]) -> Result<Self, ExportError> {
        let mut reader = Reader(bytes);
        let network = reader.header_for(BATCH_HEADER, network)?;
        let start = reader.start()?;
        let batch = reader.list(network, start)?;
        reader.finish()?;
        unique_keys(batch.keys.iter())?;
        Ok(batch)
    }

    fn header(&self, magic: &[u8; 8]) -> Vec<u8> {
        let mut out = magic.to_vec();
        out.extend([
            network_id(self.network),
            Format::V0.to_byte(),
            Scheme::BONSAI.to_byte(),
        ]);
        out
    }

    fn write_list(&self, out: &mut Vec<u8>) {
        out.push(u8::from(self.cosigner.is_some()));
        if let Some(id) = self.cosigner {
            write_origin(&id, self.network, self.start, out);
        }
        let count = u32::try_from(self.keys.len()).expect("child range fits in u32");
        write_varint(out, count);
        for key in &self.keys {
            out.extend_from_slice(key.as_bytes());
        }
    }

    /// Encodes this range as a standalone Z48B batch.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.header(BATCH_HEADER);
        write_varint(&mut out, self.start.to_u32());
        self.write_list(&mut out);
        out
    }

    /// The network, with Regtest represented by Testnet.
    pub fn network(&self) -> NetworkType {
        self.network
    }

    /// The absolute external child number of the first key.
    pub fn start(&self) -> PqKeyIndex {
        self.start
    }

    /// The cosigner metadata, if disclosed.
    pub fn cosigner(&self) -> Option<&CosignerId> {
        self.cosigner.as_ref()
    }

    /// Consecutive keys in derivation order.
    pub fn keys(&self) -> &NonEmpty<PublicKey> {
        &self.keys
    }

    /// Extracts the contribution, for use with [`WalletPolicy::extend`] on `policy`.
    ///
    /// This does not authenticate the contribution. [`WalletPolicy::extend`] checks that
    /// its cosigner belongs to the policy.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyMismatch::Network`] if the policy has a different network, or
    /// [`PolicyMismatch::MissingOrigin`] if the batch has no origin.
    pub fn into_batch(self, policy: &WalletPolicy) -> Result<KeyBatch, PolicyMismatch> {
        if self.network != policy.network {
            return Err(PolicyMismatch::Network);
        }
        self.into_key_batch()
            .ok_or(PolicyMismatch::MissingOrigin(0))
    }

    fn into_key_batch(self) -> Option<KeyBatch> {
        Some(KeyBatch {
            cosigner: self.cosigner?,
            start: self.start,
            keys: self.keys,
        })
    }
}

fn check_threshold(required: u8, n: usize) -> Result<(), ExportError> {
    if !(MIN_COSIGNERS..=MAX_COSIGNERS).contains(&n) || !(1..=n).contains(&usize::from(required)) {
        Err(ExportError::Threshold)
    } else {
        Ok(())
    }
}

/// A ZIP 48 Z48P viewing export, retaining any extra keys beyond the shortest list.
///
/// Authenticate the source before using the export to identify payments. A standalone
/// export does not authorize the wallet to issue addresses.
///
/// Before restoring a wallet, verify the authenticity of each contribution and check
/// backup coverage, even if the range starts at zero and includes every origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyExport {
    required: u8,
    batches: Vec<BatchExport>,
}

impl PolicyExport {
    /// Combines batches in policy order. Rejects an invalid threshold or cosigner count,
    /// inconsistent networks or starts, duplicate disclosed origins and repeated keys.
    pub fn new(required: u8, batches: Vec<BatchExport>) -> Result<Self, ExportError> {
        check_threshold(required, batches.len())?;
        for (i, batch) in batches.iter().enumerate() {
            if batch.network != batches[0].network {
                return Err(ExportError::Network);
            }
            if batch.start != batches[0].start {
                return Err(ExportError::Range);
            }
            if batch.cosigner.is_some() && batches[..i].iter().any(|b| b.cosigner == batch.cosigner)
            {
                return Err(ExportError::DuplicateOrigin);
            }
        }
        unique_keys(batches.iter().flat_map(|batch| batch.keys.iter()))?;
        Ok(Self { required, batches })
    }

    /// Decodes one canonical Z48P export, rejecting malformed data, a network mismatch
    /// or any violation of the invariants of [`Self::new`].
    pub fn decode(network: NetworkType, bytes: &[u8]) -> Result<Self, ExportError> {
        let mut reader = Reader(bytes);
        let network = reader.header_for(POLICY_HEADER, network)?;
        Self::read_body(reader, network)
    }

    /// Decodes one canonical Z48P export for the network that its header names.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `bytes`: the encoded export.
    ///
    /// Outputs: the export. The caller compares its [`Self::network`] with the network that the
    /// caller expects. Returns an error if the data is malformed or violates an invariant of
    /// [`Self::new`].
    ///
    /// Side effects: None.
    pub(in crate::keys::zip273) fn decode_any_network(bytes: &[u8]) -> Result<Self, ExportError> {
        let mut reader = Reader(bytes);
        let network = reader.header(POLICY_HEADER)?;
        Self::read_body(reader, network)
    }

    /// Reads the part of a Z48P export that follows the header.
    fn read_body(mut reader: Reader<'_>, network: NetworkType) -> Result<Self, ExportError> {
        let required = reader.byte()?;
        let start = reader.start()?;
        let n = usize::try_from(reader.varint()?).map_err(|_| ExportError::Threshold)?;
        check_threshold(required, n)?;
        let mut batches = Vec::with_capacity(n);
        for _ in 0..n {
            batches.push(reader.list(network, start)?);
        }
        reader.finish()?;
        Self::new(required, batches)
    }

    /// Encodes the full export, including keys beyond the last complete receiver.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.batches[0].header(POLICY_HEADER);
        out.push(self.required);
        write_varint(&mut out, self.start().to_u32());
        out.push(u8::try_from(self.batches.len()).expect("at most 20 cosigners"));
        for batch in &self.batches {
            batch.write_list(&mut out);
        }
        out
    }

    /// The shared network, with Regtest represented by Testnet.
    pub fn network(&self) -> NetworkType {
        self.batches[0].network
    }

    /// The number of signatures required.
    pub fn required(&self) -> u8 {
        self.required
    }

    /// The absolute external child number shared by the first key in every list.
    pub fn start(&self) -> PqKeyIndex {
        self.batches[0].start
    }

    /// All contributions in policy order, including those without origins.
    pub fn batches(&self) -> &[BatchExport] {
        &self.batches
    }

    /// The number of consecutive children covered by every cosigner.
    pub fn address_count(&self) -> usize {
        self.batches
            .iter()
            .map(|b| b.keys.len())
            .min()
            .expect("at least two cosigners")
    }

    /// The threshold body at an absolute child, or `None` outside the shared range.
    pub fn threshold_body(&self, index: PqKeyIndex) -> Option<ThresholdBody> {
        let offset = usize::try_from(index.to_u32().checked_sub(self.start().to_u32())?).ok()?;
        let keys = self
            .batches
            .iter()
            .map(|b| b.keys.get(offset).copied())
            .collect::<Option<Vec<_>>>()?;
        Some(ThresholdBody::new(self.required, keys).expect("validated threshold and unique keys"))
    }

    /// Extracts the contributions in policy order, for use with [`WalletPolicy::extend`]
    /// on `policy`.
    ///
    /// `policy` holds the parameters that the cosigners agreed on. This does not
    /// authenticate the contributions.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyMismatch::Network`], [`PolicyMismatch::Threshold`] or
    /// [`PolicyMismatch::CosignerCount`] if that parameter differs from the policy's,
    /// [`PolicyMismatch::MissingOrigin`] if a key list has no origin, or
    /// [`PolicyMismatch::Cosigner`] if an origin does not identify the cosigner at the same
    /// position of the policy.
    pub fn into_batches(self, policy: &WalletPolicy) -> Result<Vec<KeyBatch>, PolicyMismatch> {
        if self.network() != policy.network {
            return Err(PolicyMismatch::Network);
        }
        if self.required != policy.required {
            return Err(PolicyMismatch::Threshold {
                export: self.required,
                policy: policy.required,
            });
        }
        if self.batches.len() != policy.cosigners.len() {
            return Err(PolicyMismatch::CosignerCount {
                export: self.batches.len(),
                policy: policy.cosigners.len(),
            });
        }
        self.batches
            .into_iter()
            .zip(&policy.cosigners)
            .enumerate()
            .map(|(position, (batch, cosigner))| {
                let batch = batch
                    .into_key_batch()
                    .ok_or(PolicyMismatch::MissingOrigin(position))?;
                if batch.cosigner == cosigner.id {
                    Ok(batch)
                } else {
                    Err(PolicyMismatch::Cosigner(position))
                }
            })
            .collect()
    }
}

impl WalletPolicy {
    /// Exports exactly the requested children in policy order. Supply `|_| false`
    /// for viewing only, or select the cosigners whose origins should be disclosed.
    ///
    /// Returns [`ExportError::Range`] for an empty range or [`ExportError::MissingKey`]
    /// if any cosigner lacks a requested key.
    pub fn export_range(
        &self,
        range: RangeInclusive<PqKeyIndex>,
        disclose: impl Fn(&CosignerId) -> bool,
    ) -> Result<PolicyExport, ExportError> {
        if range.is_empty() {
            return Err(ExportError::Range);
        }
        let start = *range.start();
        let mut batches = Vec::with_capacity(self.cosigners.len());
        for cosigner in &self.cosigners {
            let key = |index| {
                cosigner
                    .key(index)
                    .copied()
                    .ok_or(ExportError::MissingKey(index))
            };
            let mut keys = NonEmpty::new(key(start)?);
            for child in start.to_u32() + 1..=range.end().to_u32() {
                keys.push(key(
                    PqKeyIndex::from_u32(child).expect("bounded by the final child")
                )?);
            }
            batches.push(BatchExport {
                network: self.network,
                start,
                keys,
                cosigner: disclose(cosigner.id()).then_some(*cosigner.id()),
            });
        }
        Ok(PolicyExport {
            required: self.required,
            batches,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::testing::arb_wallet_policy;
    use super::{
        BatchExport, CosignerId, ExportError, PolicyExport, PolicyMismatch, PqKeyIndex,
        WalletPolicy,
    };
    use alloc::vec::Vec;
    use proptest::prelude::*;
    use zcash_protocol::consensus::NetworkType::{Main, Regtest, Test};

    // ZIP 48 Revision 1 Testnet examples, in specification order.
    const BATCH: &str = concat!(
        "5a34384201000000",
        "01000109",
        "01",
        "0909090909090909090909090909090909090909090909090909090909090909",
        "3005010399910800090100",
        "02",
        "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
    );
    const ANONYMOUS_BATCH: &str = concat!(
        "5a34384201000000",
        "01000109",
        "00",
        "02",
        "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
    );
    pub(crate) const POLICY: &str = concat!(
        "5a34385001000000",
        "010001010002",
        "01",
        "0707070707070707070707070707070707070707070707070707070707070707",
        "3005010399910800000100",
        "02",
        "03030303030303030303030303030303030303030303030303030303030303030303030303030303",
        "02020202020202020202020202020202020202020202020202020202020202020202020202020202",
        "01",
        "0606060606060606060606060606060606060606060606060606060606060606",
        "3005010399910800000101",
        "01",
        "01010101010101010101010101010101010101010101010101010101010101010101010101010101",
    );
    pub(crate) const REDACTED: &str = concat!(
        "5a34385001000000",
        "010001010002",
        "01",
        "0707070707070707070707070707070707070707070707070707070707070707",
        "3005010399910800000100",
        "02",
        "03030303030303030303030303030303030303030303030303030303030303030303030303030303",
        "02020202020202020202020202020202020202020202020202020202020202020202020202020202",
        "00",
        "01",
        "01010101010101010101010101010101010101010101010101010101010101010101010101010101",
    );
    pub(crate) const PARTIAL: &str = concat!(
        "5a34385001000000",
        "010001010902",
        "01",
        "0808080808080808080808080808080808080808080808080808080808080808",
        "3005010399910800090100",
        "01",
        "04040404040404040404040404040404040404040404040404040404040404040404040404040404",
        "00",
        "01",
        "05050505050505050505050505050505050505050505050505050505050505050505050505050505",
    );

    fn child(n: u32) -> PqKeyIndex {
        PqKeyIndex::from_u32(n).unwrap()
    }

    /// The cosigners of the `POLICY` example, in policy order.
    fn policy_ids() -> Vec<CosignerId> {
        PolicyExport::decode(Test, &hex::decode(POLICY).unwrap())
            .unwrap()
            .batches()
            .iter()
            .map(|b| *b.cosigner().unwrap())
            .collect()
    }

    #[test]
    fn testnet_batches() {
        let batch = BatchExport::decode(Test, &hex::decode(BATCH).unwrap()).unwrap();
        assert_eq!(batch.start(), child(9));
        assert_eq!(batch.keys().len(), 2);
        assert_eq!(hex::encode(batch.encode()), BATCH);
        let anonymous = BatchExport::new(Regtest, child(9), None, batch.keys().clone()).unwrap();
        assert_eq!(hex::encode(anonymous.encode()), ANONYMOUS_BATCH);
        assert_eq!(
            BatchExport::decode(Test, &anonymous.encode()).unwrap(),
            anonymous
        );
        let mut ids = policy_ids();
        ids.push(*batch.cosigner().unwrap());
        let policy = WalletPolicy::new(Regtest, 1, &ids).unwrap();
        assert_eq!(
            anonymous.into_batch(&policy),
            Err(PolicyMismatch::MissingOrigin(0))
        );
        let mainnet_policy = WalletPolicy::new(Main, 1, &ids).unwrap();
        assert_eq!(
            batch.clone().into_batch(&mainnet_policy),
            Err(PolicyMismatch::Network)
        );
        let contribution = batch.into_batch(&policy).unwrap();
        assert_eq!(contribution.start(), child(9));
        assert_eq!(u32::from(contribution.cosigner().account()), 3);
    }

    #[test]
    fn testnet_exports() {
        let policy = WalletPolicy::new(Test, 1, &policy_ids()).unwrap();
        for (vector, start, commitment) in [
            (
                POLICY,
                0,
                "c28458ae25ccf2396aa9561e4c9d90a14944ada2d964ce761f5497c51c144a60",
            ),
            (
                REDACTED,
                0,
                "c28458ae25ccf2396aa9561e4c9d90a14944ada2d964ce761f5497c51c144a60",
            ),
            (
                PARTIAL,
                9,
                "87a47f165b3028c1134f11ecf67c3746c32abfd2608f4e52f89f9ac7b164dd7a",
            ),
        ] {
            let bytes = hex::decode(vector).unwrap();
            let export = PolicyExport::decode(Test, &bytes).unwrap();
            assert_eq!(export, PolicyExport::decode(Regtest, &bytes).unwrap());
            assert_eq!(export.encode(), bytes);
            assert_eq!(export.address_count(), 1);
            assert_eq!(export.start(), child(start));
            assert_eq!(
                export.batches()[0].keys().len(),
                if start == 0 { 2 } else { 1 }
            );
            assert!(export.threshold_body(child(start + 1)).is_none());
            assert_eq!(
                hex::encode(
                    export
                        .threshold_body(child(start))
                        .unwrap()
                        .commitment()
                        .as_bytes()
                ),
                commitment
            );
            assert_eq!(export.into_batches(&policy).is_ok(), vector == POLICY);
        }
    }

    #[test]
    fn framing() {
        for vector in [BATCH, ANONYMOUS_BATCH, POLICY, REDACTED, PARTIAL] {
            let mut bytes = hex::decode(vector).unwrap();
            let decode = |input: &[u8], network| {
                if vector == BATCH || vector == ANONYMOUS_BATCH {
                    BatchExport::decode(network, input).map(drop)
                } else {
                    PolicyExport::decode(network, input).map(drop)
                }
            };
            assert_eq!(decode(&bytes, Main), Err(ExportError::Network));
            for end in 0..bytes.len() {
                assert!(decode(&bytes[..end], Test).is_err());
            }
            for offset in 0..11 {
                bytes[offset] ^= 0xff;
                assert!(decode(&bytes, Test).is_err());
                bytes[offset] ^= 0xff;
            }
            bytes.push(0);
            assert_eq!(decode(&bytes, Test), Err(ExportError::TrailingData));
        }
    }

    #[test]
    fn invalid_batch_fields() {
        let batch = hex::decode(BATCH).unwrap();
        // Start, presence, ZIP, path length, coin type, script type, scope, child,
        // scheme, mode and key count in the Testnet vector.
        for (offset, value) in [
            (11, 8),
            (12, 2),
            (45, 49),
            (46, 4),
            (47, 2),
            (49, 1),
            (52, 1),
            (53, 8),
            (54, 0),
            (55, 2),
            (56, 0),
        ] {
            let mut bytes = batch.clone();
            bytes[offset] = value;
            assert!(
                BatchExport::decode(Test, &bytes).is_err(),
                "offset {offset}"
            );
        }
        for offset in [11, 45, 46, 47, 48, 51, 52, 53, 56] {
            let mut bytes = batch.clone();
            bytes[offset] |= 128;
            bytes.insert(offset + 1, 0);
            assert_eq!(BatchExport::decode(Test, &bytes), Err(ExportError::Varint));
        }
        let mut bytes = batch;
        bytes.copy_within(57..97, 97);
        assert_eq!(
            BatchExport::decode(Test, &bytes),
            Err(ExportError::DuplicateKey)
        );
    }

    #[test]
    fn child_and_length_limits() {
        let batch = hex::decode(ANONYMOUS_BATCH).unwrap();
        // Hardened start, last child plus two keys, overflow in the fifth byte,
        // large legal count with insufficient bytes, and a hardened account.
        for (vector, offset, last, error) in [
            (ANONYMOUS_BATCH, 11, 8, ExportError::Range),
            (ANONYMOUS_BATCH, 11, 7, ExportError::Range),
            (ANONYMOUS_BATCH, 11, 16, ExportError::Varint),
            (ANONYMOUS_BATCH, 13, 7, ExportError::Truncated),
            (BATCH, 48, 8, ExportError::Origin),
        ] {
            let mut bytes = hex::decode(vector).unwrap();
            if offset == 13 {
                bytes[11] = 0;
            }
            bytes.splice(offset..=offset, [0xff, 0xff, 0xff, 0xff, last]);
            assert_eq!(BatchExport::decode(Test, &bytes), Err(error));
        }
        let keys = BatchExport::decode(Test, &batch).unwrap().keys;
        let export = BatchExport::new(Main, child((1 << 31) - 2), None, keys).unwrap();
        assert_eq!(BatchExport::decode(Main, &export.encode()).unwrap(), export);
    }

    #[test]
    fn invalid_policy_fields() {
        let policy = hex::decode(POLICY).unwrap();
        for (offset, value) in [(11, 0), (11, 3), (13, 1), (13, 21)] {
            let mut bytes = policy.clone();
            bytes[offset] = value;
            assert_eq!(
                PolicyExport::decode(Test, &bytes),
                Err(ExportError::Threshold)
            );
        }
        for offset in [12, 13, 58, 183] {
            let mut bytes = policy.clone();
            bytes[offset] |= 128;
            bytes.insert(offset + 1, 0);
            assert_eq!(PolicyExport::decode(Test, &bytes), Err(ExportError::Varint));
        }
        let mut bytes = policy.clone();
        bytes.copy_within(14..58, 139);
        assert_eq!(
            PolicyExport::decode(Test, &bytes),
            Err(ExportError::DuplicateOrigin)
        );
        let mut bytes = policy;
        bytes.copy_within(99..139, 184);
        assert_eq!(
            PolicyExport::decode(Test, &bytes),
            Err(ExportError::DuplicateKey)
        );
    }

    #[test]
    fn mismatched_batches() {
        let export = PolicyExport::decode(Test, &hex::decode(POLICY).unwrap()).unwrap();
        let mut batches = export.batches().to_vec();
        batches[1].start = child(1);
        assert_eq!(
            PolicyExport::new(1, batches.clone()),
            Err(ExportError::Range)
        );
        batches[1].start = child(0);
        batches[1].network = Main;
        assert_eq!(PolicyExport::new(1, batches), Err(ExportError::Network));
    }

    #[test]
    fn mismatched_policy() {
        let export = PolicyExport::decode(Test, &hex::decode(POLICY).unwrap()).unwrap();
        let ids = policy_ids();
        let reversed = ids.iter().rev().copied().collect::<Vec<_>>();
        let batch = BatchExport::decode(Test, &hex::decode(BATCH).unwrap()).unwrap();
        let mut extra = ids.clone();
        extra.push(*batch.cosigner().unwrap());
        for (network, required, ids, exp_mismatch) in [
            (Main, 1, &ids, PolicyMismatch::Network),
            (
                Test,
                2,
                &ids,
                PolicyMismatch::Threshold {
                    export: 1,
                    policy: 2,
                },
            ),
            (
                Test,
                1,
                &extra,
                PolicyMismatch::CosignerCount {
                    export: 2,
                    policy: 3,
                },
            ),
            (Test, 1, &reversed, PolicyMismatch::Cosigner(0)),
        ] {
            let policy = WalletPolicy::new(network, required, ids).unwrap();
            assert_eq!(export.clone().into_batches(&policy), Err(exp_mismatch));
        }
    }

    // Applies every single-byte substitution, insertion and deletion to one example of each
    // encoding. Each input that decodes must be the canonical encoding of its value.
    #[test]
    fn decoding_is_canonical() {
        let batch = |input: &[u8]| BatchExport::decode(Test, input).ok().map(|b| b.encode());
        let policy = |input: &[u8]| PolicyExport::decode(Test, input).ok().map(|p| p.encode());
        let check = |vector: &str, reencode: &dyn Fn(&[u8]) -> Option<Vec<u8>>| {
            let original = hex::decode(vector).unwrap();
            for offset in 0..original.len() {
                let (head, tail) = original.split_at(offset);
                let substitutions = (0..=u8::MAX).map(|byte| [head, &[byte], &tail[1..]].concat());
                let insertions = (0..=u8::MAX).map(|byte| [head, &[byte], tail].concat());
                let deletion = [head, &tail[1..]].concat();
                for input in substitutions.chain(insertions).chain([deletion]) {
                    if let Some(encoded) = reencode(&input) {
                        assert_eq!(encoded, input);
                    }
                }
            }
        };
        check(BATCH, &batch);
        // This example has one list with an origin and one without.
        check(PARTIAL, &policy);
    }

    #[test]
    fn origin_free_policy() {
        let mut export = PolicyExport::decode(Test, &hex::decode(POLICY).unwrap()).unwrap();
        let exp_commitment = export.threshold_body(child(0)).unwrap().commitment();
        for batch in &mut export.batches {
            batch.cosigner = None;
        }
        let bytes = export.encode();
        assert_eq!(bytes.len(), 138);
        let decoded = PolicyExport::decode(Test, &bytes).unwrap();
        assert_eq!(decoded, export);
        assert_eq!(
            decoded.threshold_body(child(0)).unwrap().commitment(),
            exp_commitment
        );
        let policy = WalletPolicy::new(Test, 1, &policy_ids()).unwrap();
        assert_eq!(
            decoded.into_batches(&policy),
            Err(PolicyMismatch::MissingOrigin(0))
        );
    }

    #[test]
    fn disjoint_ranges() {
        let export = PolicyExport::decode(Test, &hex::decode(POLICY).unwrap()).unwrap();
        let ids = policy_ids();
        let policy = WalletPolicy::new(Test, 1, &ids).unwrap();
        let start = child(128);
        let batches = export
            .into_batches(&policy)
            .unwrap()
            .into_iter()
            .map(|mut b| {
                b.start = start;
                b
            })
            .collect::<Vec<_>>();
        let policy = policy.extend(&batches).unwrap();
        assert_eq!(
            policy.export_range(child(127)..=start, |_| false),
            Err(ExportError::MissingKey(child(127)))
        );
        assert_eq!(
            policy.export_range(start..=child(129), |_| false),
            Err(ExportError::MissingKey(child(129)))
        );
        assert_eq!(
            policy.export_range(start..=child(0), |_| false),
            Err(ExportError::Range)
        );
        let range = policy
            .export_range(start..=start, |id| id == &ids[1])
            .unwrap();
        assert_eq!(range, PolicyExport::decode(Test, &range.encode()).unwrap());
        assert_eq!(range.batches()[0].keys().len(), 1);
        assert!(range.batches()[0].cosigner().is_none());
        assert_eq!(range.batches()[1].cosigner(), Some(&ids[1]));
        assert!(range.threshold_body(child(0)).is_none());
        assert_eq!(
            range.threshold_body(start).unwrap().commitment(),
            policy.commitment(start).unwrap()
        );
    }

    proptest! {
        #[test]
        fn round_trip(policy in arb_wallet_policy(), mask in any::<u32>()) {
            let end = policy.address_indices().last().unwrap();
            let export = policy.export_range(child(0)..=end, |id| {
                let pos = policy.cosigners().iter().position(|c| c.id() == id).unwrap();
                mask & (1 << pos) != 0
            }).unwrap();
            let decoded = PolicyExport::decode(Regtest, &export.encode()).unwrap();
            prop_assert_eq!(&decoded, &export);
            for index in policy.address_indices() {
                prop_assert_eq!(decoded.threshold_body(index).unwrap().commitment(),policy.commitment(index).unwrap());
            }
            for batch in decoded.batches() {
                prop_assert_eq!(&BatchExport::decode(Test, &batch.encode()).unwrap(),batch);
            }
        }
    }
}
