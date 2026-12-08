//! Recovering, from a migration's own stored artifacts, the notes its transactions mint, for test
//! wallets that model a mined producer without scanning a chain.

use crate::engine::MigrationState;
use zcash_protocol::TxId;

/// The Orchard note that action `position` of the built transaction `txid` of `state` outputs, read
/// back from its stored PCZT: `None` when `state` holds no built transaction with that id, or that
/// action carries no complete output. The note's version is the one its commitment agrees with.
///
/// This is what [`MigrationCrypto::resolve_minted_note`](crate::engine::MigrationCrypto::resolve_minted_note)
/// answers once a wallet has scanned the mined transaction, for a test wallet that holds the
/// migration's state rather than a chain.
pub fn minted_orchard_note(
    state: &MigrationState,
    txid: TxId,
    position: u32,
) -> Option<orchard::Note> {
    let pczt_bytes = state
        .transactions()
        .iter()
        .find(|tx| tx.txid() == Some(txid))?
        .pczt()?;
    let pczt = pczt::Pczt::parse(pczt_bytes).ok()?;
    let action = pczt
        .orchard()
        .actions()
        .get(usize::try_from(position).ok()?)?;
    let output = action.output();
    let recipient = Option::from(orchard::Address::from_raw_address_bytes(
        output.recipient().as_ref()?,
    ))?;
    let value = orchard::value::NoteValue::from_raw((*output.value())?);
    let rho = Option::from(orchard::note::Rho::from_bytes(action.spend().nullifier()))?;
    let rseed = Option::from(orchard::note::RandomSeed::from_bytes(
        (*output.rseed())?,
        &rho,
    ))?;
    let cmx = (*output.cmx())?;
    [orchard::NoteVersion::V2, orchard::NoteVersion::V3]
        .into_iter()
        .filter_map(|version| {
            Option::<orchard::Note>::from(orchard::Note::from_parts(
                recipient, value, rho, rseed, version,
            ))
        })
        .find(|note| {
            orchard::note::ExtractedNoteCommitment::from(note.commitment()).to_bytes() == cmx
        })
}
