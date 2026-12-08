use transaction_consumer::{RepresentationOnly, SelectedEffects};
use zcash_primitives::transaction::{
    Authorized, EffectsOnly, Transaction, TransactionData,
    components::MapSaplingAuth,
    parts::{RetainSapling, RetainedOrchardPart, RetainedSaplingPart, RetainedTransparentPart},
    txid::BlockTxCommitmentDigester,
};

type RetainedEffects = EffectsOnly<
    RetainedSaplingPart,
    RetainedOrchardPart,
    RetainedOrchardPart,
    RetainedTransparentPart,
>;

fn cannot_freeze(tx: TransactionData<SelectedEffects>) {
    let _ = tx.freeze(); // error: E0599
}

fn cannot_write(tx: Transaction<SelectedEffects>) {
    let _ = tx.write(Vec::new()); // error: E0599
}

fn cannot_digest_authorization(tx: TransactionData<SelectedEffects>) {
    let _ = tx.digest(BlockTxCommitmentDigester, &()); // error: E0277
}

fn cannot_encode_retained_effects(tx: TransactionData<RetainedEffects>) {
    let _ = tx.to_transaction_bytes(); // error: E0599
}

fn requires_sapling_effects_mapper(_: impl MapSaplingAuth<RetainSapling, RetainedSaplingPart>) {}

fn cannot_project_sapling_with_identity_mapper() {
    requires_sapling_effects_mapper(()); // error: E0277
}

fn cannot_supply_unimplemented_codec(_: TransactionData<Authorized<RepresentationOnly>>) {} // error: E0277

fn main() {}
