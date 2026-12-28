//! Recovering, from a migration's own stored artifacts, the notes its transactions mint, for test
//! wallets that model a mined producer without scanning a chain.

use core::convert::Infallible;

use orchard::{
    Address, Note, NoteVersion,
    note::{ExtractedNoteCommitment, RandomSeed, Rho},
    value::NoteValue,
};
use pczt::{Pczt, roles::verifier::Verifier};
use sapling::Rseed;
use zcash_protocol::TxId;

use crate::{engine::MigrationState, pools::crossing::Crossing};

/// The transaction `txid` of `state`, as its stored PCZT, or `None` when `state` holds no built
/// transaction with that id.
fn built_pczt<C>(state: &MigrationState<C>, txid: TxId) -> Option<Pczt>
where
    C: Crossing,
{
    let pczt_bytes = state
        .transactions()
        .iter()
        .find(|tx| tx.txid() == Some(txid))?
        .pczt()?;
    Pczt::parse(pczt_bytes).ok()
}

/// The Orchard note that action `position` of the built transaction `txid` of `state` outputs, read
/// back from its stored PCZT: `None` when `state` holds no built transaction with that id, or that
/// action carries no complete output. The note's version is the one its commitment agrees with.
///
/// This is what [`MigrationCrypto::resolve_minted_note`](crate::engine::MigrationCrypto::resolve_minted_note)
/// answers once a wallet has scanned the mined transaction, for a test wallet that holds the
/// migration's state rather than a chain.
pub fn minted_orchard_note<C>(state: &MigrationState<C>, txid: TxId, position: u32) -> Option<Note>
where
    C: Crossing,
{
    let pczt = built_pczt(state, txid)?;
    let index = usize::try_from(position).ok()?;
    let action = pczt.orchard().actions().get(index)?;
    let output = action.output();
    let recipient_bytes = output.recipient().as_ref()?;
    let recipient = Option::from(Address::from_raw_address_bytes(recipient_bytes))?;
    let raw_value = (*output.value())?;
    let value = NoteValue::from_raw(raw_value);
    let rho = Option::from(Rho::from_bytes(action.spend().nullifier()))?;
    let rseed_bytes = (*output.rseed())?;
    let rseed = Option::from(RandomSeed::from_bytes(rseed_bytes, &rho))?;
    let cmx = (*output.cmx())?;
    [NoteVersion::V2, NoteVersion::V3]
        .into_iter()
        .filter_map(|version| {
            Option::<Note>::from(Note::from_parts(recipient, value, rho, rseed, version))
        })
        .find(|note| ExtractedNoteCommitment::from(note.commitment()).to_bytes() == cmx)
}

/// The Sapling note that output `position` of the built transaction `txid` of `state` creates, read
/// back from its stored PCZT: `None` when `state` holds no built transaction with that id, or when
/// the output is not complete or does not match its commitment.
///
/// The counterpart of [`minted_orchard_note`]. The caller knows the position in the note commitment
/// tree at which it models the note as mined.
pub fn minted_sapling_note<C>(
    state: &MigrationState<C>,
    txid: TxId,
    position: u32,
) -> Option<sapling::Note>
where
    C: Crossing,
{
    let pczt = built_pczt(state, txid)?;
    let index = usize::try_from(position).ok()?;
    let mut note = None;
    Verifier::new(pczt)
        .ok()?
        .with_sapling::<Infallible, _>(|bundle| {
            note = bundle.outputs().get(index).and_then(|output| {
                let recipient = (*output.recipient())?;
                let value = (*output.value())?;
                let rseed = Rseed::AfterZip212((*output.rseed())?);
                let note = sapling::Note::from_parts(recipient, value, rseed);
                (note.cmu() == *output.cmu()).then_some(note)
            });
            Ok(())
        })
        .ok()?;
    note
}
