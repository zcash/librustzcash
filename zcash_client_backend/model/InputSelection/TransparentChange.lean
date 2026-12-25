import InputSelection.InputClass

/-!
# Transparent change outputs

This module defines a transparent change output (`TransparentChange`) with the input class of an
input that spends it (`TransparentChange.inputClass`), and the relay dust threshold of a transparent
output (`relayDustThreshold`), which is positive (`relayDustThreshold_pos`). It also defines the
size and the size slot of a post-quantum change output (`PostQuantumChange`), the transparent change
output from them (`PostQuantumChange.toTransparentChange`), and the transparent change outputs of
the kind `postQuantum` (`TransparentChange.IsPostQuantum`).

The definitions `PostQuantumChange.toTransparentChange` and `TransparentChange.IsPostQuantum` name
the kind `postQuantum`. No other definition or theorem of this module names a particular kind of
transparent output, and none names a particular size slot.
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

/-- What the wallet knows of a post-quantum change output: its serialized size, and the size slot of
an input that spends it. The kind is not a field, because it is the same for every such output. -/
structure PostQuantumChange where
  /-- The serialized size of the output in bytes. -/
  size : Nat
  /-- The size slot of an input that spends the output. -/
  slot : SizeSlot
  deriving DecidableEq, Repr

/-- The transparent change output of the kind `postQuantum`. The argument `p` holds its size and its
size slot. The result has the size `p.size`, the kind `postQuantum` and the size slot `p.slot`. -/
def PostQuantumChange.toTransparentChange (p : PostQuantumChange) : TransparentChange :=
  { size := p.size, kind := .postQuantum, slot := p.slot }

/-- A transparent change output of the kind `postQuantum`. The argument `o` is the change output.
The proposition is `o.kind = .postQuantum`. -/
def TransparentChange.IsPostQuantum (o : TransparentChange) : Prop :=
  o.kind = .postQuantum

/-- `IsPostQuantum` is decidable. -/
instance (o : TransparentChange) : Decidable o.IsPostQuantum :=
  inferInstanceAs (Decidable (o.kind = .postQuantum))

/-- The transparent change output from the size and the size slot of a post-quantum change output
has the kind `postQuantum`: `p.toTransparentChange.IsPostQuantum` holds for every `p`. -/
theorem PostQuantumChange.isPostQuantum_toTransparentChange (p : PostQuantumChange) :
    p.toTransparentChange.IsPostQuantum :=
  rfl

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
