import InputSelection.InputClass

/-!
# The transparent sources that a request names

This module defines the transparent sources that a request names (`TransparentSources`): the
transparent input classes that the spend policy of the caller permits, and the numbers of the
transparent receivers that the request names. The checks of a request that concern them do not
depend on the notes or on the transparent outputs that the wallet holds. A permitted class need not
hold a spendable output.

No definition or theorem of this module names a particular transparent input class, a kind of
transparent output or a size slot.
-/

namespace InputSelection

/-- The transparent sources that a request names: the transparent input classes that the spend
policy of the caller permits, the numbers of ephemeral receivers and of other transparent receivers
that the request names, and the transparent input classes whose input size the wallet knows without
an output. An ephemeral receiver is a receiver that the wallet made for the ephemeral output of a
ZIP 320 payment. The ephemeral output of a ZIP 320 payment that the request itself makes is an
output and not a source, so it adds nothing to these numbers. The model takes the fields as given,
and states no relation between the numbers of receivers and the permitted classes. -/
structure TransparentSources where
  /-- For each transparent input class, `true` when the spend policy of the caller permits the
  outputs of the class as inputs, and `false` otherwise. A permitted class need not hold a spendable
  output. -/
  permitted : TransparentClass → Bool
  /-- The number of distinct ephemeral receivers that the request names. Each receiver counts
  once. -/
  ephemeralReceivers : Nat
  /-- The number of distinct transparent receivers that the request names and that are not ephemeral
  receivers. Each receiver counts once. -/
  otherReceivers : Nat
  /-- For each transparent input class, `true` when the wallet knows the size of an input of the
  class without an output of the class. The wallet sets `true` for the size slot of P2PKH inputs,
  for both coinbase statuses, and for no other class. The model takes the value as given, and does
  not know which size slot that is. -/
  sizeKnown : TransparentClass → Bool

/-- The transparent sources of a request that names none: no permitted transparent input class, no
transparent receiver, and no class with a known input size. No class is permitted, so the input
sizes play no part. -/
def TransparentSources.none : TransparentSources :=
  { permitted := fun _ => false, ephemeralReceivers := 0, otherReceivers := 0
    sizeKnown := fun _ => false }

end InputSelection
