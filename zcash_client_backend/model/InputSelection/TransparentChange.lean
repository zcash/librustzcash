import InputSelection.InputClass

/-!
# Transparent change outputs

This module defines a transparent change output (`TransparentChange`) with the input class of an
input that spends it (`TransparentChange.inputClass`), and the relay dust threshold of a transparent
output (`relayDustThreshold`), which is positive (`relayDustThreshold_pos`).

No definition or theorem of this module names a particular kind of transparent output or a
particular size slot.
-/

namespace InputSelection

/-- A transparent change output of a transaction: the serialized size of the output, and the kind
and the size slot of an input that spends the output. The size of that input is the size of its kind
and its size slot, at the transaction version of the search. -/
structure TransparentChange where
  /-- The serialized size of the output in bytes. -/
  size : Nat
  /-- The kind of the output. -/
  kind : TransparentKind
  /-- The size slot of an input that spends the output. -/
  slot : SizeSlot
  deriving DecidableEq, Repr

/-- The input class of an input that spends a transparent change output. The argument `o` is the
change output. A change output is not a coinbase output, so the class has the kind and the size slot
of `o`, and the coinbase status `false`. -/
def TransparentChange.inputClass (o : TransparentChange) : TransparentClass :=
  { kind := o.kind, slot := o.slot, coinbase := false }

/-- The relay dust threshold in zatoshis of a transparent output: nodes do not relay a transaction
with a transparent output that is worth less. The argument `size` is the serialized size of the
output in bytes. The result is `3 * (100 * (size + 148) / 1000)`, with the division rounded down.
The threshold is a policy of the nodes, and not a consensus rule. -/
def relayDustThreshold (size : Nat) : Nat :=
  3 * (100 * (size + 148) / 1000)

/-- The relay dust threshold is positive, for every size of the output. -/
theorem relayDustThreshold_pos (size : Nat) : 0 < relayDustThreshold size := by
  unfold relayDustThreshold
  omega

end InputSelection
