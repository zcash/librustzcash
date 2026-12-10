//! Structs and methods for handling Zcash blocks and block headers.

// MSRV lints do not recognize the `clippy::io_other_error` lint
#![allow(unknown_lints)]
// beta lints attempt to rewrite `corez::io::Error::new` calls to `std::io::Error::other`
#![allow(clippy::io_other_error)]

use alloc::{string::ToString, vec::Vec};
use core::{fmt, ops::Deref};

use blake2b_simd::Hash as Blake2bHash;
use corez::io::{self, ErrorKind, Read, Write};
use memuse::DynamicUsage;
use nonempty::NonEmpty;
use sha2::{Digest, Sha256};
use transparent::bundle::OutPoint;
use zcash_encoding::{Array, CompactSize, ReverseHex, ReverseHexError, Vector};
use zcash_protocol::consensus::{self, BlockHeight};
use zcash_script::{Opcode, opcode::PossiblyBad};

use crate::{
    encoding::{ReadBytesExt, WriteBytesExt},
    transaction::{
        Transaction, TransactionDigest, TxVersion, Zip244Digests,
        coinbase::is_coinbase,
        parts::{
            Absent, Bundles, ByteBundles, ByteTransparent, CheckV7Effects, DecodeBundle,
            DecodeSprout, EncodeBundle, EncodeSprout, IronwoodPart, OrchardPart, OrchardWire,
            SaplingPart, SaplingWire, ShieldedBalance, Transparent, TransparentAccounting,
            TransparentInputEffects, TransparentPart, TransparentWire, WriteBundle, WriteSprout,
            WriteV4Sapling,
        },
        txid::TxIdDigester,
    },
};

#[cfg(all(feature = "sapling", feature = "orchard"))]
use crate::transaction::{Authorized, parts::NativeBundles};

pub use equihash;

/// The identifier for a Zcash block.
///
/// This is the SHA-256d hash of the encoded [`BlockHeader`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockHash(pub [u8; 32]);

memuse::impl_no_dynamic_usage!(BlockHash);

impl fmt::Debug for BlockHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The (byte-flipped) hex string is more useful than the raw bytes, because we can
        // look that up in RPC methods and block explorers.
        let block_hash_str = self.to_string();
        f.debug_tuple("BlockHash").field(&block_hash_str).finish()
    }
}

impl fmt::Display for BlockHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&ReverseHex::encode(&self.0))
    }
}

impl BlockHash {
    /// Parses a block hash from its byte-reversed hexadecimal representation, as produced by
    /// this type's [`Display`](fmt::Display) impl and by node RPCs.
    ///
    /// # Errors
    ///
    /// Returns a [`ReverseHexError`] if the input is not exactly 64 hexadecimal digits.
    pub fn from_hex(s: &str) -> Result<Self, ReverseHexError> {
        ReverseHex::decode(s).map(BlockHash)
    }

    /// Constructs a [`BlockHash`] from the given slice.
    ///
    /// # Panics
    ///
    /// This function will panic if the slice is not exactly 32 bytes.
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self::try_from_slice(bytes).unwrap()
    }

    /// Constructs a [`BlockHash`] from the given slice.
    ///
    /// Returns `None` if `bytes` has any length other than 32
    pub fn try_from_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() == 32 {
            let mut hash = [0; 32];
            hash.copy_from_slice(bytes);
            Some(BlockHash(hash))
        } else {
            None
        }
    }
}

/// A Zcash block header.
#[derive(Debug)]
pub struct BlockHeader {
    hash: BlockHash,
    data: BlockHeaderData,
}

impl Deref for BlockHeader {
    type Target = BlockHeaderData;

    fn deref(&self) -> &BlockHeaderData {
        &self.data
    }
}

/// The information contained in a Zcash block header.
#[derive(Debug)]
pub struct BlockHeaderData {
    pub version: i32,
    pub prev_block: BlockHash,
    pub merkle_root: [u8; 32],
    pub final_sapling_root: [u8; 32],
    pub time: u32,
    pub bits: u32,
    pub nonce: [u8; 32],
    pub solution: Vec<u8>,
}

impl BlockHeaderData {
    pub fn freeze(self) -> io::Result<BlockHeader> {
        BlockHeader::from_data(self)
    }
}

impl BlockHeader {
    fn from_data(data: BlockHeaderData) -> io::Result<Self> {
        let mut header = BlockHeader {
            hash: BlockHash([0; 32]),
            data,
        };
        let mut raw = vec![];
        header.write(&mut raw)?;
        header
            .hash
            .0
            .copy_from_slice(&Sha256::digest(Sha256::digest(&raw)));
        Ok(header)
    }

    /// Returns the hash of this header.
    pub fn hash(&self) -> BlockHash {
        self.hash
    }

    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let version = reader.read_i32_le()?;

        let mut prev_block = BlockHash([0; 32]);
        reader.read_exact(&mut prev_block.0)?;

        let mut merkle_root = [0; 32];
        reader.read_exact(&mut merkle_root)?;

        let mut final_sapling_root = [0; 32];
        reader.read_exact(&mut final_sapling_root)?;

        let time = reader.read_u32_le()?;
        let bits = reader.read_u32_le()?;

        let mut nonce = [0; 32];
        reader.read_exact(&mut nonce)?;

        let solution = Vector::read_bytes(&mut reader)?;

        BlockHeader::from_data(BlockHeaderData {
            version,
            prev_block,
            merkle_root,
            final_sapling_root,
            time,
            bits,
            nonce,
            solution,
        })
    }

    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        writer.write_i32_le(self.version)?;
        writer.write_all(&self.prev_block.0)?;
        writer.write_all(&self.merkle_root)?;
        writer.write_all(&self.final_sapling_root)?;
        writer.write_u32_le(self.time)?;
        writer.write_u32_le(self.bits)?;
        writer.write_all(&self.nonce)?;
        Vector::write_bytes(&mut writer, &self.solution)?;

        Ok(())
    }
}

/// A Zcash block.
///
/// [`Block::read`] retains transaction bundles in their wire representation.
/// `B` selects the bundle representations for the transactions in the block.
pub struct Block<B: Bundles = ByteBundles> {
    header: BlockHeader,
    vtx: NonEmpty<Transaction<B>>,
    claimed_height: BlockHeight,
}

impl<B: Bundles> fmt::Debug for Block<B>
where
    Transaction<B>: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Block")
            .field("header", &self.header)
            .field("vtx", &self.vtx)
            .field("claimed_height", &self.claimed_height)
            .finish()
    }
}

/// Provides the legacy coinbase height script for a selected transparent representation.
///
/// The returned script must belong to the first legacy input exposed by
/// [`TransparentInputEffects::legacy_input_effects`]. The block reader uses this only
/// for pre-V7 coinbase transactions.
pub trait LegacyCoinbaseScript: TransparentInputEffects {
    /// The script of the first transparent input in the legacy format.
    fn first_script_sig(bundle: &Self::Bundle) -> Option<&[u8]>;
}

impl LegacyCoinbaseScript for ByteTransparent {
    fn first_script_sig(bundle: &Self::Bundle) -> Option<&[u8]> {
        let TransparentWire::Legacy(bundle) = bundle.wire() else {
            return None;
        };
        bundle
            .inputs()
            .first()
            .map(|input| input.script_sig().as_bytes())
    }
}

impl LegacyCoinbaseScript for Transparent<::transparent::bundle::Authorized> {
    fn first_script_sig(bundle: &Self::Bundle) -> Option<&[u8]> {
        bundle
            .vin()
            .first()
            .map(|input| input.script_sig().0.0.as_slice())
    }
}

impl LegacyCoinbaseScript for Absent {
    fn first_script_sig(bundle: &Self::Bundle) -> Option<&[u8]> {
        match *bundle {}
    }
}

impl Block<ByteBundles> {
    /// Parses a block from bytes.
    ///
    /// The transactions retain their bundle wire encodings. This does not validate the
    /// shielded bundle contents or verify that the block is valid in any chain.
    ///
    /// A null transparent input is accepted only in the first transaction of
    /// a block when that transaction uses the pre-V7 coinbase format.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid wire encodings, invalid coinbase placement or
    /// height, or I/O errors. This includes the genesis block, whose coinbase does
    /// not encode a height.
    pub fn read<R: Read, P: consensus::Parameters>(reader: R, params: &P) -> io::Result<Self> {
        Self::read_selected(reader, params)
    }
}

#[cfg(all(feature = "sapling", feature = "orchard"))]
impl Block<NativeBundles<Authorized>> {
    /// Parses a block from bytes, decoding the transactions into native bundles.
    ///
    /// Returns the same structural errors as [`Block::read`], and an error if a
    /// transaction cannot be decoded into native bundles.
    pub fn read_native<R: Read, P: consensus::Parameters>(
        reader: R,
        params: &P,
    ) -> io::Result<Self> {
        Self::read_selected(reader, params)
    }
}

type TransparentBundle<B> = <<B as Bundles>::Transparent as TransparentPart>::Bundle;
type SaplingBundle<B> = <<B as Bundles>::Sapling as SaplingPart>::Bundle;
type OrchardBundle<B> = <<B as Bundles>::Orchard as OrchardPart>::Bundle;
type IronwoodBundle<B> = <<B as Bundles>::Ironwood as IronwoodPart>::Bundle;

impl<B: Bundles> Block<B>
where
    B::Transparent: TransparentAccounting
        + CheckV7Effects<TransparentBundle<B>>
        + EncodeBundle<TransparentWire, TransparentBundle<B>>
        + WriteBundle<TransparentWire, TransparentBundle<B>>,
    B::Sprout: EncodeSprout + WriteSprout,
    B::Sapling: ShieldedBalance<SaplingBundle<B>>
        + CheckV7Effects<SaplingBundle<B>>
        + EncodeBundle<SaplingWire, SaplingBundle<B>>
        + WriteBundle<SaplingWire, SaplingBundle<B>>
        + WriteV4Sapling<SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>>
        + CheckV7Effects<OrchardBundle<B>>
        + EncodeBundle<OrchardWire, OrchardBundle<B>>
        + WriteBundle<OrchardWire, OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>>
        + CheckV7Effects<IronwoodBundle<B>>
        + EncodeBundle<OrchardWire, IronwoodBundle<B>>
        + WriteBundle<OrchardWire, IronwoodBundle<B>>,
{
    /// Writes the complete block in its wire format.
    ///
    /// Returns an error if a transaction cannot be encoded or if writing fails.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.header.write(&mut writer)?;
        Vector::write_nonempty(writer, &self.vtx, |w, tx| tx.write(w))
    }
}

impl<B: Bundles> Block<B>
where
    B::Transparent: LegacyCoinbaseScript
        + TransparentAccounting
        + CheckV7Effects<TransparentBundle<B>>
        + DecodeBundle<TransparentWire, TransparentBundle<B>>,
    B::Sprout: DecodeSprout,
    B::Sapling: ShieldedBalance<SaplingBundle<B>>
        + CheckV7Effects<SaplingBundle<B>>
        + DecodeBundle<SaplingWire, SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>>
        + CheckV7Effects<OrchardBundle<B>>
        + DecodeBundle<OrchardWire, OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>>
        + CheckV7Effects<IronwoodBundle<B>>
        + DecodeBundle<OrchardWire, IronwoodBundle<B>>,
    TxIdDigester: TransactionDigest<B, Digest = Zip244Digests<Blake2bHash>>,
{
    /// Parses a block using the selected transaction bundle representations.
    ///
    /// Checks the same coinbase placement, height, and branch rules as [`Block::read`].
    /// Bundle decoding checks depend on the selected representations; byte-backed
    /// shielded bundles do not establish native field validity. No proofs or
    /// signatures are verified.
    ///
    /// Returns an error for invalid framing, unavailable selected bundles, invalid
    /// interpreted fields, coinbase placement or height, branch mismatches, or I/O.
    pub fn read_selected<R: Read, P: consensus::Parameters>(
        reader: R,
        params: &P,
    ) -> io::Result<Self> {
        Self::read_with(
            reader,
            params,
            |r, branch| Transaction::<B>::read(r, branch),
            |tx, branch| Ok(tx.fix_consensus_branch_id(branch)),
        )
    }
}

impl<B: Bundles> Block<B> {
    fn read_with<R: Read, P: consensus::Parameters>(
        mut reader: R,
        params: &P,
        read_transaction: impl Fn(&mut R, consensus::BranchId) -> io::Result<Transaction<B>>,
        rebranch: impl FnOnce(Transaction<B>, consensus::BranchId) -> io::Result<Transaction<B>>,
    ) -> io::Result<Self>
    where
        B::Transparent: LegacyCoinbaseScript,
    {
        let header = BlockHeader::read(&mut reader)?;

        // Instead of using `Vector::read`, we manually read the length, so we can then
        // individually read the coinbase transaction before the rest.
        let n_tx: usize = CompactSize::read_t(&mut reader)?;
        if n_tx == 0 {
            return Err(corez::io::Error::new(
                ErrorKind::Other,
                "block has no coinbase tx",
            ));
        }

        // Parse with an arbitrary consensus branch ID initially; we will fix it later.
        let coinbase = read_transaction(&mut reader, consensus::BranchId::Sprout)?;

        // Verify some simple structural consensus rules on the coinbase transaction.
        if coinbase.sprout_bundle().is_some() {
            return Err(corez::io::Error::new(
                ErrorKind::Other,
                "coinbase tx has sprout data",
            ));
        }

        // Extract the claimed block height from the coinbase transaction. A v7
        // coinbase carries it in its coinbase bundle; earlier versions carry it
        // in the scriptSig of an otherwise unspendable input, so a v7 coinbase
        // need not have a transparent bundle at all.
        let claimed_height = match coinbase.coinbase_bundle() {
            Some(coinbase_bundle) => coinbase_bundle.block_height(),
            None => {
                let script_sig = coinbase
                    .transparent_bundle()
                    .filter(|_| coinbase.version() != TxVersion::V7 && is_coinbase(&coinbase))
                    .and_then(B::Transparent::first_script_sig)
                    .ok_or_else(|| {
                        corez::io::Error::new(ErrorKind::Other, "first tx of block is not coinbase")
                    })?;

                match PossiblyBad::parse(script_sig).0 {
                    Ok(PossiblyBad::Good(Opcode::PushValue(height))) => height
                        .to_num()
                        .map_err(|_| {
                            corez::io::Error::new(
                                ErrorKind::Other,
                                "coinbase input specifies an invalid block height",
                            )
                        })
                        .and_then(|h| {
                            BlockHeight::try_from(h).map_err(|_| {
                                corez::io::Error::new(
                                    ErrorKind::Other,
                                    "coinbase input specifies an invalid block height",
                                )
                            })
                        }),
                    // TODO: Permit missing height in genesis blocks by matching their block
                    // hash against the provided params.
                    _ => Err(corez::io::Error::new(
                        ErrorKind::Other,
                        "coinbase scriptSig missing height",
                    )),
                }?
            }
        };

        // Fix the coinbase tx's consensus branch ID if necessary.
        let consensus_branch_id = consensus::BranchId::for_height(params, claimed_height);
        let coinbase = match coinbase.version() {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => {
                rebranch(coinbase, consensus_branch_id)?
            }
            // All later tx versions directly commit to the consensus branch ID.
            _ => {
                if coinbase.consensus_branch_id() != consensus_branch_id {
                    return Err(corez::io::Error::new(
                        ErrorKind::Other,
                        "coinbase tx's claimed height doesn't match its consensus branch ID for given network parameters",
                    ));
                }
                coinbase
            }
        };

        // Now parse the rest of the transactions with the expected consensus branch ID.
        let mut non_coinbase = Array::read(reader, n_tx - 1, |r| {
            read_transaction(r, consensus_branch_id)
        })?;

        // Only a pre-v7 coinbase uses a null transparent input to mark coinbase
        // status. A v7 coinbase is marked by its coinbase bundle instead.
        for (index, tx) in core::iter::once(&coinbase).chain(&non_coinbase).enumerate() {
            let is_v7 = tx.version() == TxVersion::V7;
            if index != 0 && is_v7 && is_coinbase(tx) {
                return Err(corez::io::Error::new(
                    ErrorKind::Other,
                    "non-first tx of block has coinbase bundle",
                ));
            }
            if (is_v7 || index != 0)
                && tx.transparent_bundle().is_some_and(|bundle| {
                    B::Transparent::legacy_input_effects(bundle)
                        .any(|input| *input.prevout() == (&OutPoint::NULL).into())
                })
            {
                return Err(corez::io::Error::new(
                    ErrorKind::Other,
                    if is_v7 {
                        "v7 tx has null transparent input"
                    } else {
                        "non-coinbase tx has null transparent input"
                    },
                ));
            }
        }

        let mut vtx = NonEmpty::singleton(coinbase);
        vtx.append(&mut non_coinbase);

        Ok(Self {
            header,
            vtx,
            claimed_height,
        })
    }

    /// Constructs a block from its component parts.
    ///
    /// This does not validate any consensus rules; in particular, `claimed_height` is not
    /// checked against the height encoded in the coinbase transaction. It is intended for
    /// use in constructing test blocks.
    #[cfg(feature = "test-dependencies")]
    pub fn from_parts(
        header: BlockHeader,
        vtx: NonEmpty<Transaction<B>>,
        claimed_height: BlockHeight,
    ) -> Self {
        Block {
            header,
            vtx,
            claimed_height,
        }
    }

    /// Breaks this block into its component parts for further processing.
    pub fn into_parts(self) -> (BlockHeader, NonEmpty<Transaction<B>>) {
        (self.header, self.vtx)
    }

    /// Returns the block's header.
    pub fn header(&self) -> &BlockHeader {
        &self.header
    }

    /// Returns the block's transactions, in consensus order (the order they are encoded
    /// in the block and applied to chain state).
    ///
    /// The first transaction is always the coinbase transaction.
    pub fn vtx(&self) -> &NonEmpty<Transaction<B>> {
        &self.vtx
    }

    /// Returns the claimed height of this block.
    ///
    /// This is a "claimed height" for two reasons:
    /// - It is the value recorded in the coinbase transaction, either in its
    ///   coinbase bundle (v7) or in the `scriptSig` of its null transparent
    ///   input (earlier versions), and thus can only be trusted if the block has
    ///   been fully validated in the context of a chain.
    /// - Blocks not in the main chain **do not have heights** (because heights are by
    ///   definition measured with respect to the longest chain). This value can only be
    ///   used as a "height" if the block is verified to be currently in the main chain.
    pub fn claimed_height(&self) -> BlockHeight {
        self.claimed_height
    }
}

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use proptest::prelude::*;

    use super::BlockHash;

    /// Generates arbitrary block hashes.
    pub fn arb_block_hash() -> impl Strategy<Value = BlockHash> {
        any::<[u8; 32]>().prop_map(BlockHash)
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec::Vec;

    use proptest::prelude::*;
    use zcash_encoding::CompactSize;
    use zcash_protocol::{
        consensus::{BlockHeight, BranchId, MAIN_NETWORK},
        local_consensus::LocalNetwork,
    };

    use super::{Block, BlockHash, BlockHeader, BlockHeaderData, testing::arb_block_hash};
    use crate::transaction::bytes::{
        CoinbaseBundleBytes, TransactionBytes, V7EffectBundleBytes, V7TransactionBodyBytes,
    };

    const BLOCK_MAINNET_415000: [u8; 1640] = [
        0x04, 0x00, 0x00, 0x00, 0x52, 0x74, 0xb4, 0x3b, 0x9e, 0x4a, 0xd8, 0xf4, 0x3e, 0x93, 0xf7,
        0x84, 0x63, 0xd2, 0x4d, 0xcf, 0xe5, 0x31, 0xae, 0xb4, 0x71, 0x98, 0x19, 0xf4, 0xf9, 0x7f,
        0x7e, 0x03, 0x00, 0x00, 0x00, 0x00, 0x66, 0x30, 0x73, 0xbc, 0x4b, 0xfa, 0x95, 0xc9, 0xbe,
        0xc3, 0x6a, 0xad, 0x72, 0x68, 0xa5, 0x73, 0x04, 0x97, 0x97, 0xbd, 0xfc, 0x5a, 0xa4, 0xc7,
        0x43, 0xfb, 0xe4, 0x82, 0x0a, 0xa3, 0x93, 0xce, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa8, 0xbe, 0xcc, 0x5b, 0xe1,
        0xab, 0x03, 0x1c, 0xc2, 0xfd, 0x60, 0x7c, 0x77, 0x6a, 0x7a, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x3e, 0xb2, 0x18, 0x19, 0xfd, 0x40, 0x05, 0x00, 0x94, 0x9d, 0x55, 0xde, 0x0c, 0xc6,
        0x33, 0xe0, 0xcc, 0xe4, 0x1e, 0x46, 0x49, 0xef, 0x4a, 0xa3, 0x34, 0x9f, 0x01, 0x00, 0x29,
        0x0f, 0xfe, 0x28, 0x1b, 0x94, 0x7b, 0x3b, 0x53, 0xfb, 0xd2, 0xf3, 0x5b, 0x1c, 0xe2, 0x92,
        0x64, 0x9b, 0x96, 0xac, 0x6e, 0x08, 0x83, 0xaf, 0x3a, 0x68, 0x44, 0xb9, 0x55, 0x92, 0xe7,
        0x45, 0x56, 0xda, 0x34, 0x4b, 0x47, 0x01, 0x96, 0x1c, 0xd4, 0x13, 0x0c, 0x68, 0x21, 0x9c,
        0xfa, 0x13, 0x41, 0xd5, 0xaf, 0xb5, 0x04, 0x9e, 0xb0, 0xe8, 0xbe, 0x4a, 0x2d, 0x92, 0xd6,
        0x78, 0xc4, 0x07, 0x85, 0xe3, 0x37, 0x05, 0x54, 0x8b, 0x5f, 0x3a, 0x54, 0xf0, 0xa4, 0xc3,
        0x9a, 0x2f, 0x58, 0xee, 0x78, 0x4a, 0x24, 0x16, 0x3c, 0xd8, 0x6f, 0x54, 0x81, 0x23, 0x27,
        0xdf, 0x55, 0xe1, 0xd5, 0x5c, 0xa8, 0x4b, 0x6e, 0x7b, 0x88, 0x7a, 0x7c, 0xbf, 0xb9, 0x09,
        0x1a, 0x58, 0x5b, 0xdb, 0x8e, 0xa4, 0x75, 0x93, 0x07, 0xc5, 0x6c, 0x1b, 0x3d, 0xaf, 0xc6,
        0x69, 0x24, 0x5a, 0x6f, 0x65, 0x4b, 0x6f, 0x73, 0x00, 0x52, 0x26, 0x6a, 0x01, 0xad, 0x4f,
        0x9c, 0x0b, 0x59, 0xed, 0x4e, 0x17, 0x71, 0x2b, 0x3e, 0x72, 0xdf, 0x04, 0x98, 0xaa, 0x8d,
        0xe4, 0x88, 0x8f, 0x99, 0x35, 0x31, 0xc6, 0x0a, 0xcd, 0xed, 0x1d, 0x4b, 0x66, 0xe8, 0x9d,
        0xe0, 0xb6, 0x48, 0x2c, 0xcc, 0xd4, 0xa7, 0x12, 0xf5, 0xcf, 0x9d, 0x4c, 0xa8, 0x3b, 0xe0,
        0xf9, 0x22, 0xde, 0x2c, 0x1d, 0xbb, 0x3a, 0x14, 0x07, 0x48, 0x0d, 0xbe, 0x87, 0x95, 0x99,
        0x3d, 0x8b, 0xe6, 0x40, 0x98, 0x8a, 0xbf, 0xe7, 0xa8, 0xa1, 0xb3, 0x3a, 0x12, 0x13, 0x1c,
        0x45, 0x1e, 0x1a, 0xbc, 0x0d, 0x83, 0xfb, 0x85, 0x18, 0x62, 0xc6, 0x37, 0xce, 0x72, 0x4d,
        0x5f, 0xe9, 0x7a, 0xa9, 0xa8, 0x06, 0xcf, 0x34, 0xba, 0xb5, 0x09, 0xf4, 0x55, 0x4b, 0x0c,
        0xd1, 0x0a, 0x7d, 0xdf, 0xd5, 0x82, 0x1b, 0x09, 0x1a, 0xd2, 0xc9, 0x0c, 0x1a, 0xa1, 0xd8,
        0x1e, 0xb3, 0xd7, 0x2d, 0xb4, 0x19, 0x93, 0xb6, 0x48, 0xf4, 0x1e, 0x21, 0x38, 0xff, 0x95,
        0x31, 0xa3, 0x0f, 0xf7, 0x3b, 0x22, 0x14, 0x0e, 0x4e, 0xbd, 0x7b, 0xaa, 0x33, 0x84, 0x8e,
        0x51, 0x2d, 0x99, 0x30, 0x0c, 0x5c, 0x13, 0x1c, 0x6e, 0x75, 0xf5, 0x71, 0x4a, 0x5c, 0x6d,
        0xcb, 0x17, 0x8b, 0x4a, 0x49, 0x78, 0xda, 0xc8, 0x3a, 0xd4, 0x12, 0xfb, 0xd6, 0x92, 0x01,
        0x92, 0x50, 0xc5, 0x53, 0x04, 0x9a, 0xad, 0x45, 0x79, 0x84, 0xbe, 0xdf, 0xc9, 0x6a, 0xe7,
        0x01, 0xc6, 0x59, 0xbc, 0x70, 0x07, 0xa9, 0x7d, 0x0a, 0x90, 0x02, 0xb9, 0x45, 0xbd, 0xec,
        0x45, 0xa9, 0x45, 0xef, 0x62, 0x85, 0xb2, 0xcd, 0x55, 0x3b, 0x4c, 0x09, 0xd9, 0x07, 0xc6,
        0x27, 0x86, 0x3f, 0x03, 0x99, 0xe8, 0x72, 0x5b, 0x4f, 0xf7, 0xfc, 0x59, 0x79, 0xe3, 0xcf,
        0xf2, 0x28, 0x14, 0x50, 0x84, 0x48, 0xef, 0x8b, 0x98, 0x31, 0xc2, 0x85, 0x95, 0x93, 0x33,
        0x39, 0x6a, 0xa3, 0x62, 0xa5, 0x1c, 0xf2, 0x05, 0x09, 0x7a, 0xfa, 0xbe, 0xc1, 0x5e, 0x41,
        0xfb, 0x6e, 0x30, 0xb6, 0x22, 0x37, 0x4b, 0xf5, 0x8b, 0x37, 0xef, 0x9d, 0x1b, 0x24, 0x1e,
        0xad, 0x5a, 0x68, 0x2b, 0x98, 0xb6, 0x57, 0x49, 0xa5, 0x75, 0x68, 0xe2, 0x38, 0xd5, 0x0a,
        0xfd, 0x41, 0x7e, 0x1e, 0x96, 0x0e, 0x7b, 0x5a, 0x06, 0x4f, 0xd9, 0xf6, 0x94, 0xd7, 0x83,
        0xa2, 0xcb, 0xcd, 0x58, 0x55, 0x2d, 0xed, 0xbb, 0x9e, 0x5e, 0x11, 0x23, 0x67, 0x4e, 0xf7,
        0x3a, 0x52, 0x41, 0x96, 0xcf, 0x05, 0xd3, 0xe5, 0x24, 0x66, 0x05, 0x49, 0xff, 0xe7, 0xbd,
        0x65, 0x68, 0x05, 0x71, 0x35, 0xff, 0xd5, 0xaf, 0xd9, 0x43, 0xf6, 0xda, 0x11, 0xcb, 0xb5,
        0x97, 0xe8, 0xcc, 0xec, 0xd7, 0x7e, 0xcb, 0xe9, 0x09, 0xde, 0x06, 0x31, 0xbf, 0xa2, 0x9c,
        0xd3, 0xe3, 0xd5, 0x54, 0x46, 0x71, 0xba, 0x80, 0x25, 0x61, 0x53, 0xd6, 0xe9, 0x99, 0x0b,
        0x88, 0xad, 0x8e, 0x0c, 0xf4, 0x98, 0x9b, 0xef, 0x4b, 0xe4, 0x57, 0xf9, 0xc7, 0xb0, 0xf1,
        0xaa, 0xcd, 0x6e, 0x0e, 0xf3, 0x20, 0x60, 0x5c, 0x29, 0xed, 0x0c, 0xd2, 0xeb, 0x6c, 0xfc,
        0xe2, 0x16, 0xc5, 0x2a, 0x31, 0x75, 0x80, 0x20, 0x1c, 0xad, 0x7a, 0x09, 0x43, 0xd2, 0x4b,
        0x7b, 0x06, 0xd5, 0xbf, 0x75, 0x87, 0x61, 0xdd, 0x96, 0xe1, 0x19, 0x70, 0xb5, 0xde, 0xd6,
        0x97, 0x22, 0x2b, 0x2c, 0x77, 0xe7, 0xf2, 0x56, 0xa6, 0x05, 0xac, 0x75, 0x55, 0x49, 0xc1,
        0x65, 0x1f, 0x25, 0xad, 0xfc, 0x9d, 0x53, 0xd9, 0x11, 0x7e, 0x3a, 0x0b, 0xb4, 0x09, 0xee,
        0xe4, 0xa6, 0x00, 0x12, 0x04, 0x72, 0x94, 0x9c, 0x7d, 0xda, 0x1c, 0x2e, 0xdb, 0x3c, 0x33,
        0x0c, 0x7f, 0x96, 0x17, 0x99, 0x82, 0x91, 0x64, 0x57, 0xd3, 0x31, 0xe9, 0x63, 0x09, 0xdd,
        0x24, 0xdf, 0x74, 0xee, 0xdd, 0x00, 0xe7, 0xdb, 0x49, 0x7e, 0xe1, 0x30, 0xf7, 0x7d, 0xe6,
        0x66, 0xeb, 0x55, 0x7f, 0xb3, 0x16, 0xe8, 0x7a, 0xda, 0xf1, 0x81, 0x3c, 0xe4, 0x26, 0xa4,
        0x58, 0xa6, 0xee, 0xe3, 0xa8, 0x5b, 0x2a, 0xb8, 0x8f, 0x65, 0x53, 0xaa, 0xda, 0xe8, 0xde,
        0x65, 0x2e, 0x21, 0x1a, 0x1d, 0x9f, 0x33, 0x4d, 0x59, 0x6b, 0x5e, 0xb6, 0x17, 0x34, 0x07,
        0xef, 0xcc, 0x2e, 0x81, 0x54, 0xbb, 0x9c, 0xa1, 0x21, 0x2a, 0xa9, 0xa1, 0xa1, 0x12, 0x1d,
        0x2f, 0x5a, 0x77, 0x12, 0xcf, 0x25, 0xcc, 0x81, 0x48, 0xb8, 0x05, 0x2e, 0x0d, 0x2e, 0x09,
        0xf2, 0x0e, 0x5b, 0xa2, 0xa9, 0x82, 0x77, 0xe9, 0x75, 0xb0, 0xee, 0xd9, 0xa8, 0x92, 0x06,
        0x96, 0x63, 0x37, 0x16, 0x3f, 0x21, 0x5c, 0x9d, 0x04, 0xa6, 0x59, 0x8b, 0x09, 0x58, 0xd3,
        0x33, 0xd8, 0x46, 0x77, 0x3c, 0x69, 0xe5, 0xab, 0xfd, 0x0a, 0x04, 0x27, 0xf3, 0x66, 0x06,
        0x14, 0xdd, 0x82, 0xb7, 0x9a, 0xdb, 0x85, 0x1a, 0x0d, 0x58, 0xb6, 0x2d, 0xf5, 0xf0, 0xb3,
        0xac, 0x83, 0x6e, 0x6e, 0x25, 0xf3, 0xa5, 0x1f, 0x49, 0xa9, 0x9a, 0xde, 0x57, 0x79, 0x6f,
        0xe9, 0xfc, 0xc2, 0x6f, 0x0a, 0x1f, 0x94, 0xff, 0x08, 0x19, 0xfe, 0x52, 0xb7, 0x50, 0x87,
        0xed, 0xbe, 0xd3, 0xa8, 0x16, 0x26, 0xeb, 0x54, 0x16, 0xc6, 0x65, 0x57, 0xf1, 0x1c, 0x0f,
        0xce, 0xdf, 0xf2, 0x23, 0xd6, 0xaa, 0x8c, 0xd5, 0xc3, 0x53, 0x86, 0xe5, 0xb4, 0xb9, 0x5a,
        0x0f, 0x03, 0x92, 0xca, 0x30, 0x1a, 0x38, 0xb3, 0x68, 0x7d, 0x09, 0x44, 0x93, 0xb9, 0xe9,
        0xd2, 0x64, 0xd0, 0x7a, 0x19, 0x0c, 0xe5, 0x7d, 0x11, 0x68, 0x04, 0x38, 0x2a, 0x3f, 0xab,
        0xe1, 0x5a, 0xf4, 0xdf, 0x4f, 0xa0, 0x43, 0xf0, 0x28, 0x7a, 0xa1, 0xed, 0x55, 0x68, 0xd9,
        0xef, 0x5d, 0x12, 0x51, 0x0d, 0x01, 0x0c, 0xcd, 0xab, 0x4e, 0xb6, 0x16, 0xf6, 0xdf, 0x13,
        0xbb, 0x31, 0x26, 0xef, 0x43, 0xd9, 0xd6, 0x57, 0x35, 0xe4, 0xe4, 0xc0, 0x4b, 0x57, 0x63,
        0x48, 0xd0, 0x40, 0xb5, 0x35, 0x05, 0x5a, 0x3d, 0x5a, 0xe1, 0x91, 0xb7, 0x5f, 0x06, 0x12,
        0xf3, 0xb2, 0x40, 0x66, 0xa0, 0x52, 0x45, 0xf2, 0x7f, 0xe5, 0x7b, 0xda, 0x66, 0xbd, 0x6d,
        0xec, 0x7e, 0x4f, 0xc9, 0xcb, 0x23, 0x68, 0x02, 0x06, 0x2a, 0xdd, 0xe3, 0xcd, 0x0e, 0x31,
        0x34, 0x82, 0xc9, 0x2a, 0x0c, 0x72, 0x11, 0x02, 0xb1, 0xf3, 0x8b, 0x01, 0x5a, 0xb8, 0xd0,
        0x15, 0x59, 0xcb, 0xcb, 0x40, 0xf6, 0x74, 0xe9, 0xef, 0xad, 0x5e, 0xe9, 0xc2, 0xfe, 0x13,
        0x3f, 0xaa, 0x55, 0xca, 0x1d, 0xd0, 0xff, 0x26, 0x71, 0x0f, 0x9d, 0xa8, 0x19, 0xcc, 0x14,
        0x59, 0xcb, 0x7e, 0xd2, 0x60, 0xda, 0xd3, 0xdb, 0x05, 0x96, 0x25, 0x8d, 0x47, 0xc7, 0x4c,
        0x32, 0xa8, 0xb8, 0x52, 0xb6, 0x71, 0xc5, 0xa0, 0xca, 0xa2, 0x00, 0x16, 0x03, 0xd9, 0x0c,
        0x91, 0xa7, 0xdf, 0x2e, 0x2d, 0x4e, 0xe9, 0xae, 0x9b, 0xf1, 0xa6, 0xb1, 0xec, 0x88, 0x15,
        0x1c, 0x62, 0x36, 0x0d, 0x03, 0x02, 0x4d, 0x2e, 0x2d, 0x01, 0x14, 0x08, 0x4f, 0x6b, 0x88,
        0xc5, 0xbb, 0xa2, 0x4a, 0xa7, 0xce, 0xcf, 0xac, 0x16, 0xe9, 0x1e, 0x0b, 0xaf, 0x3d, 0x86,
        0x53, 0xe2, 0x18, 0x09, 0x3e, 0x81, 0xd2, 0xa6, 0x3c, 0x32, 0xef, 0xf1, 0xd9, 0x03, 0x0f,
        0x9e, 0x14, 0x14, 0xec, 0xe4, 0x20, 0xda, 0xa2, 0x4e, 0x0d, 0xd5, 0xb8, 0x45, 0xb3, 0x27,
        0x4b, 0xb8, 0x39, 0xca, 0x1c, 0x53, 0xbc, 0xc0, 0x19, 0x42, 0x42, 0xd7, 0x4b, 0x26, 0x31,
        0xb9, 0x49, 0x5a, 0x65, 0x4f, 0xbb, 0xdc, 0xbf, 0xad, 0x77, 0x9f, 0x73, 0x22, 0xb6, 0x07,
        0x36, 0x24, 0x98, 0x80, 0x60, 0x48, 0x21, 0xd9, 0x69, 0x24, 0xe3, 0xfa, 0x39, 0x7f, 0x35,
        0x4a, 0x5e, 0xcc, 0xa3, 0x4f, 0x61, 0x4d, 0xa5, 0x45, 0x6f, 0x9b, 0x36, 0x33, 0x8c, 0x37,
        0xd8, 0xf6, 0xfb, 0xf6, 0x26, 0xbe, 0x98, 0x34, 0x77, 0x76, 0x60, 0x22, 0x87, 0x27, 0x46,
        0xda, 0x10, 0xa1, 0x77, 0x1c, 0xeb, 0x02, 0xdd, 0x8a, 0xac, 0x01, 0xba, 0x18, 0x6b, 0xf1,
        0x48, 0x86, 0x30, 0x47, 0x9e, 0x12, 0x84, 0xda, 0x01, 0x90, 0xfc, 0xe8, 0xb5, 0x9a, 0xc6,
        0xb0, 0xfd, 0x41, 0x6b, 0xee, 0x56, 0xb7, 0x2f, 0x0a, 0x58, 0x45, 0x15, 0x35, 0x57, 0xff,
        0x0f, 0x49, 0x50, 0xa0, 0xdc, 0x5b, 0xe6, 0x5c, 0xe9, 0x42, 0xd2, 0x2e, 0x18, 0x53, 0x4c,
        0x4e, 0x0e, 0xfa, 0xbb, 0x2d, 0x15, 0x25, 0xdc, 0x48, 0x58, 0xb9, 0xb0, 0xf7, 0x7d, 0x47,
        0x4a, 0x12, 0x5e, 0xbc, 0x25, 0x0e, 0x08, 0xfe, 0xdb, 0xfa, 0xa6, 0x6f, 0x45, 0x3d, 0x90,
        0x93, 0x2c, 0xab, 0x3f, 0xf4, 0x52, 0x21, 0x90, 0x99, 0x68, 0xe5, 0x1e, 0x6b, 0xc2, 0x54,
        0xd5, 0x09, 0xad, 0xeb, 0x75, 0xcb, 0xa7, 0x6d, 0x48, 0xfe, 0x02, 0x4e, 0x3e, 0x66, 0xd8,
        0xdf, 0x5e, 0x01, 0x03, 0x00, 0x00, 0x80, 0x70, 0x82, 0xc4, 0x03, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff,
        0xff, 0xff, 0xff, 0x1a, 0x03, 0x18, 0x55, 0x06, 0x15, 0x2f, 0x56, 0x69, 0x61, 0x42, 0x54,
        0x43, 0x2f, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x20, 0x77, 0x6f, 0x72, 0x6c, 0x64, 0x21, 0x2f,
        0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0xca, 0x9a, 0x3b, 0x00, 0x00, 0x00, 0x00, 0x19, 0x76,
        0xa9, 0x14, 0xfb, 0x8a, 0x6a, 0x4c, 0x11, 0xcb, 0x21, 0x6c, 0xe2, 0x1f, 0x9f, 0x37, 0x1d,
        0xfc, 0x92, 0x71, 0xa4, 0x69, 0xbd, 0x6d, 0x88, 0xac, 0x80, 0xb2, 0xe6, 0x0e, 0x00, 0x00,
        0x00, 0x00, 0x17, 0xa9, 0x14, 0xe0, 0xa5, 0xea, 0x13, 0x40, 0xcc, 0x6b, 0x1d, 0x6a, 0x82,
        0xc0, 0x6c, 0x0a, 0x9c, 0x60, 0xb9, 0x89, 0x8b, 0x6a, 0xe9, 0x87, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn header_read_write() {
        let header_mainnet_415000 = &BLOCK_MAINNET_415000[..1487];

        let header = BlockHeader::read(header_mainnet_415000).unwrap();
        assert_eq!(
            format!("{}", header.hash()),
            "0000000001ab37793ce771262b2ffa082519aa3fe891250a1adb43baaf856168"
        );
        let mut encoded = Vec::with_capacity(header_mainnet_415000.len());
        header.write(&mut encoded).unwrap();
        assert_eq!(header_mainnet_415000, &encoded[..]);
    }

    #[test]
    fn block_read_write() {
        let block = Block::read(&BLOCK_MAINNET_415000[..], &MAIN_NETWORK).unwrap();
        assert_eq!(
            format!("{}", block.header().hash()),
            "0000000001ab37793ce771262b2ffa082519aa3fe891250a1adb43baaf856168"
        );
        assert_eq!(block.claimed_height(), 415000.into());
        assert_eq!(block.vtx().len(), 1);
        assert_eq!(
            block.vtx().first().consensus_branch_id(),
            BranchId::Overwinter
        );

        let mut encoded = Vec::with_capacity(BLOCK_MAINNET_415000.len());
        Block::write(&block, &mut encoded).unwrap();
        assert_eq!(&BLOCK_MAINNET_415000[..], &encoded[..]);
    }

    #[test]
    fn selected_native_transparent_block_read_write() {
        type Selected = crate::transaction::parts::BundleSet<
            crate::transaction::parts::Transparent<transparent::bundle::Authorized>,
            crate::transaction::parts::ByteSprout,
            crate::transaction::parts::ByteSapling,
            crate::transaction::parts::ByteOrchard,
            crate::transaction::parts::ByteIronwood,
        >;
        let block =
            Block::<Selected>::read_selected(&BLOCK_MAINNET_415000[..], &MAIN_NETWORK).unwrap();
        assert_eq!(block.claimed_height(), BlockHeight::from_u32(415_000));
        assert_eq!(
            block.vtx().first().consensus_branch_id(),
            BranchId::Overwinter
        );
        let mut encoded = Vec::new();
        block.write(&mut encoded).unwrap();
        assert_eq!(encoded, BLOCK_MAINNET_415000);
    }

    #[test]
    fn block_hash_from_hex() {
        /// The byte-reversed hex hash of [`BLOCK_MAINNET_415000`], as reported by node RPCs.
        const BLOCK_MAINNET_415000_HASH_HEX: &str =
            "0000000001ab37793ce771262b2ffa082519aa3fe891250a1adb43baaf856168";

        let header = BlockHeader::read(&BLOCK_MAINNET_415000[..]).unwrap();
        assert_eq!(
            BlockHash::from_hex(BLOCK_MAINNET_415000_HASH_HEX),
            Ok(header.hash())
        );
        assert_eq!(
            BlockHash::from_hex(&BLOCK_MAINNET_415000_HASH_HEX.to_uppercase()),
            Ok(header.hash())
        );
        assert!(BlockHash::from_hex(&BLOCK_MAINNET_415000_HASH_HEX[1..]).is_err());
        assert!(BlockHash::from_hex(&"zz".repeat(32)).is_err());
    }

    proptest! {
        #[test]
        fn block_hash_from_hex_inverts_display(hash in arb_block_hash()) {
            prop_assert_eq!(BlockHash::from_hex(&hash.to_string()), Ok(hash));
        }
    }

    /// A height in the test network's NU8 epoch.
    const TEST_HEIGHT: BlockHeight = BlockHeight::from_u32(500_000);

    /// A regtest network with NU8 active from height 1 and no later upgrades.
    fn nu8_test_network() -> LocalNetwork {
        let height = || Some(1u32.into());
        let network = LocalNetwork {
            overwinter: height(),
            sapling: height(),
            blossom: height(),
            heartwood: height(),
            canopy: height(),
            nu5: height(),
            nu6: height(),
            nu6_1: height(),
            nu6_2: height(),
            nu6_3: height(),
            nu7: height(),
            nu8: height(),
            #[cfg(zcash_unstable = "nutachyon")]
            nu_tachyon: None,
        };
        assert_eq!(BranchId::for_height(&network, TEST_HEIGHT), BranchId::Nu8);
        network
    }

    fn block_prefix(n_tx: usize) -> Vec<u8> {
        let header = BlockHeaderData {
            version: 4,
            prev_block: BlockHash([0; 32]),
            merkle_root: [0; 32],
            final_sapling_root: [0; 32],
            time: 0,
            bits: 0,
            nonce: [0; 32],
            solution: vec![],
        }
        .freeze()
        .unwrap();

        let mut buf = Vec::new();
        header.write(&mut buf).unwrap();
        CompactSize::write(&mut buf, n_tx).unwrap();
        buf
    }

    #[test]
    fn v7_coinbase_wire_round_trips_without_a_transparent_bundle() {
        let coinbase =
            CoinbaseBundleBytes::from_parts(TEST_HEIGHT, 0, vec![], vec![], None).unwrap();
        let body = V7TransactionBodyBytes::from_parts(
            vec![],
            vec![V7EffectBundleBytes::Coinbase(coinbase)],
            vec![],
        )
        .unwrap();
        let transaction =
            TransactionBytes::from_v7_parts(BranchId::Nu8.into(), TEST_HEIGHT, body).unwrap();
        let mut encoded = block_prefix(1);
        transaction.write(&mut encoded).unwrap();

        let block = Block::read(&encoded[..], &nu8_test_network()).unwrap();
        assert_eq!(block.claimed_height(), TEST_HEIGHT);
        assert!(block.vtx().first().transparent_bundle().is_none());

        let mut reencoded = Vec::new();
        block.write(&mut reencoded).unwrap();
        assert_eq!(reencoded, encoded);
    }

    #[cfg(all(feature = "sapling", feature = "orchard"))]
    mod nu8 {
        use alloc::vec::Vec;

        use ::transparent::{
            address::Script,
            bundle::{Authorized as TransparentAuthorized, Bundle, OutPoint, TxIn, TxOut},
        };
        use zcash_protocol::{
            consensus::{BlockHeight, BranchId},
            value::{ZatBalance, Zatoshis},
        };

        use super::{Block, TEST_HEIGHT, block_prefix, nu8_test_network};
        use crate::transaction::{
            Authorized, Transaction, TransactionData, TxVersion,
            coinbase::coinbase_input,
            parts::NativeBundles,
            zip248::{self, ValuePoolDeltasBuilder},
        };

        type NativeTransaction = Transaction<NativeBundles<Authorized>>;

        /// The transparent output value used by the test transactions.
        const TEST_OUTPUT_VALUE: Zatoshis = Zatoshis::const_from_u64(1_000);

        fn block_bytes(txs: &[NativeTransaction]) -> Vec<u8> {
            let mut buf = block_prefix(txs.len());
            for tx in txs {
                tx.write(&mut buf).unwrap();
            }
            buf
        }

        /// A v7 coinbase transaction with transparent outputs, no transparent inputs, and
        /// balanced value pool deltas.
        fn v7_coinbase(height: BlockHeight) -> NativeTransaction {
            v7_coinbase_with_inputs(height, vec![])
        }

        fn v7_coinbase_with_inputs(
            height: BlockHeight,
            vin: Vec<TxIn<TransparentAuthorized>>,
        ) -> NativeTransaction {
            let coinbase =
                zip248::CoinbaseBundle::from_parts(height, TEST_OUTPUT_VALUE, vec![], vec![], None)
                    .unwrap();

            let mut vp = ValuePoolDeltasBuilder::new();
            vp.set(
                zip248::BundleId::new(zip248::BundleType::COINBASE, zip248::BundleVariant::DEFAULT),
                coinbase.value_pool_delta(Zatoshis::ZERO),
            )
            .unwrap();
            vp.set(
                zip248::BundleId::new(
                    zip248::BundleType::TRANSPARENT,
                    zip248::BundleVariant::DEFAULT,
                ),
                -ZatBalance::from(TEST_OUTPUT_VALUE),
            )
            .unwrap();

            TransactionData::<NativeBundles<Authorized>>::from_parts_with_value_pool_deltas(
                TxVersion::V7,
                BranchId::Nu8,
                0,
                height,
                vp.build(),
                Some(Bundle::from_legacy_parts(
                    vin,
                    transparent_outputs_only().vout().to_vec(),
                    TransparentAuthorized,
                )),
                None,
                None,
                None,
                None,
                Some(coinbase),
                Default::default(),
            )
            .unwrap()
            .freeze()
            .unwrap()
        }

        fn transparent_outputs_only() -> Bundle<TransparentAuthorized, Zatoshis> {
            Bundle::from_legacy_parts(
                vec![],
                vec![TxOut::new(TEST_OUTPUT_VALUE, Script::default())],
                TransparentAuthorized,
            )
        }

        fn transparent_transaction(
            version: TxVersion,
            vin: Vec<TxIn<TransparentAuthorized>>,
        ) -> NativeTransaction {
            let funded_prevout = vin.first().map(|input| input.prevout().clone());
            let transparent_bundle = Some(Bundle::from_legacy_parts(
                vin,
                transparent_outputs_only().vout().to_vec(),
                TransparentAuthorized,
            ));
            let data = if version == TxVersion::V7 {
                TransactionData::<NativeBundles<Authorized>>::from_parts_v7(
                    BranchId::Nu8,
                    0,
                    TEST_HEIGHT,
                    ZatBalance::zero(),
                    |prevout| {
                        Some(if Some(prevout) == funded_prevout.as_ref() {
                            TEST_OUTPUT_VALUE
                        } else {
                            Zatoshis::ZERO
                        })
                    },
                    Zatoshis::ZERO,
                    Zatoshis::ZERO,
                    transparent_bundle,
                    None,
                    None,
                    None,
                )
            } else {
                TransactionData::<NativeBundles<Authorized>>::from_parts(
                    version,
                    BranchId::Nu8,
                    0,
                    TEST_HEIGHT,
                    transparent_bundle,
                    None,
                    None,
                    None,
                )
            };
            data.unwrap().freeze().unwrap()
        }

        fn spending_input(prevout: OutPoint) -> TxIn<TransparentAuthorized> {
            TxIn::from_parts(prevout, Script::default(), u32::MAX)
        }

        fn legacy_coinbase() -> NativeTransaction {
            let input = coinbase_input(TEST_HEIGHT, None).unwrap();
            transparent_transaction(
                TxVersion::V5,
                vec![TxIn::from_parts(
                    input.prevout().clone(),
                    input.script_sig().into(),
                    input.sequence(),
                )],
            )
        }

        /// A v7 coinbase carries its height in the coinbase bundle and has no transparent
        /// inputs, so the block parser must not read its height from a `scriptSig`.
        #[test]
        fn v7_coinbase_without_transparent_inputs_round_trips() {
            let height = TEST_HEIGHT;
            let bytes = block_bytes(&[v7_coinbase(height)]);

            let block = Block::read(&bytes[..], &nu8_test_network()).unwrap();
            assert_eq!(block.claimed_height(), height);
            assert!(block.vtx().first().coinbase_bundle().is_some());

            let native = Block::read_native(&bytes[..], &nu8_test_network()).unwrap();
            assert_eq!(native.claimed_height(), height);
            assert_eq!(native.vtx().first().txid(), block.vtx().first().txid());

            let mut reencoded = Vec::new();
            block.write(&mut reencoded).unwrap();
            assert_eq!(reencoded, bytes);

            let mut native_encoded = Vec::new();
            native.write(&mut native_encoded).unwrap();
            assert_eq!(native_encoded, bytes);
        }

        /// The first transaction of a block must be a coinbase transaction, which for v7
        /// means it must have a coinbase bundle.
        #[test]
        fn v7_non_coinbase_first_transaction_is_rejected() {
            let tx = transparent_transaction(TxVersion::V7, vec![spending_input(OutPoint::fake())]);
            let bytes = block_bytes(&[tx]);

            let error = Block::read(&bytes[..], &nu8_test_network()).unwrap_err();
            assert!(alloc::format!("{error}").contains("not coinbase"));
        }

        #[test]
        fn later_v7_coinbase_is_rejected() {
            for first in [v7_coinbase(TEST_HEIGHT), legacy_coinbase()] {
                let bytes = block_bytes(&[first, v7_coinbase(TEST_HEIGHT)]);
                let error = Block::read(&bytes[..], &nu8_test_network()).unwrap_err();
                assert!(
                    alloc::format!("{error}").contains("non-first tx of block has coinbase bundle")
                );
            }
        }

        #[test]
        fn later_legacy_null_input_is_rejected() {
            // Reject both a legacy coinbase and a non-coinbase with a null input
            // alongside an ordinary input.
            for later in [
                legacy_coinbase(),
                transparent_transaction(
                    TxVersion::V5,
                    vec![
                        spending_input(OutPoint::fake()),
                        spending_input(OutPoint::NULL),
                    ],
                ),
            ] {
                let bytes = block_bytes(&[v7_coinbase(TEST_HEIGHT), later]);
                let error = Block::read(&bytes[..], &nu8_test_network()).unwrap_err();
                assert!(
                    alloc::format!("{error}")
                        .contains("non-coinbase tx has null transparent input")
                );
            }
        }

        #[test]
        fn first_v7_null_input_is_rejected() {
            let bytes = block_bytes(&[v7_coinbase_with_inputs(
                TEST_HEIGHT,
                vec![spending_input(OutPoint::NULL)],
            )]);
            let error = Block::read(&bytes[..], &nu8_test_network()).unwrap_err();
            assert!(alloc::format!("{error}").contains("v7 tx has null transparent input"));
            let error = Block::read_native(&bytes[..], &nu8_test_network()).unwrap_err();
            assert!(alloc::format!("{error}").contains("v7 tx has null transparent input"));
        }

        #[test]
        fn later_v7_null_input_is_rejected() {
            let bytes = block_bytes(&[
                legacy_coinbase(),
                transparent_transaction(
                    TxVersion::V7,
                    vec![
                        spending_input(OutPoint::fake()),
                        spending_input(OutPoint::NULL),
                    ],
                ),
            ]);
            let error = Block::read(&bytes[..], &nu8_test_network()).unwrap_err();
            assert!(alloc::format!("{error}").contains("v7 tx has null transparent input"));
        }

        #[test]
        fn mixed_block_round_trips() {
            for first in [v7_coinbase(TEST_HEIGHT), legacy_coinbase()] {
                let bytes = block_bytes(&[
                    first,
                    transparent_transaction(TxVersion::V5, vec![spending_input(OutPoint::fake())]),
                    transparent_transaction(TxVersion::V7, vec![spending_input(OutPoint::fake())]),
                ]);
                let block = Block::read(&bytes[..], &nu8_test_network()).unwrap();
                assert_eq!(block.claimed_height(), TEST_HEIGHT);
                assert_eq!(block.vtx().len(), 3);
                let mut reencoded = Vec::new();
                block.write(&mut reencoded).unwrap();
                assert_eq!(reencoded, bytes);
            }
        }

        #[test]
        fn non_coinbase_first_transaction_is_rejected() {
            for version in [TxVersion::V5, TxVersion::V7] {
                let bytes = block_bytes(&[transparent_transaction(
                    version,
                    vec![spending_input(OutPoint::fake())],
                )]);
                let error = Block::read(&bytes[..], &nu8_test_network()).unwrap_err();
                assert!(alloc::format!("{error}").contains("first tx of block is not coinbase"));
            }

            // A null outpoint does not identify a v7 transaction as a coinbase.
            let bytes = block_bytes(&[transparent_transaction(
                TxVersion::V7,
                vec![spending_input(OutPoint::NULL)],
            )]);
            let error = Block::read(&bytes[..], &nu8_test_network()).unwrap_err();
            assert!(alloc::format!("{error}").contains("first tx of block is not coinbase"));
        }

        #[test]
        fn empty_block_is_rejected() {
            let bytes = block_bytes(&[]);
            let error = Block::read(&bytes[..], &nu8_test_network()).unwrap_err();
            assert!(alloc::format!("{error}").contains("block has no coinbase tx"));
        }
    }
}
