import InputSelection.InputClass
import SelectionCases.Pools

/-!
# The JSON form of input classes

This module defines the decoders of the kind of a transparent output (`transparentKind`) and of a
size slot (`sizeSlot`), and two domains of functions: the transparent input classes
(`transparentClassDomain`) and the input classes (`inputClassDomain`).
-/

namespace SelectionCases

open InputSelection

/-- The name of a kind of transparent output: the name of its constructor. The argument is the
kind. -/
def transparentKindName : TransparentKind → String
  | .legacy => "legacy"
  | .postQuantum => "postQuantum"

/-- The decoder of a kind of transparent output. -/
def transparentKind : Decoder TransparentKind :=
  choice ([.legacy, .postQuantum].map fun kind => (transparentKindName kind, kind))

/-- The decoder of a size slot: a natural number less than `sizeSlotCount`. -/
def sizeSlot : Decoder SizeSlot :=
  checked nat (fun n => if h : n < sizeSlotCount then some ⟨n, h⟩ else none)
    fun n => s!"the size slot {n} is not less than {sizeSlotCount}"

/-- The key of a transparent input class, for example `legacy.0.false`. The argument `t` is the
class. The result is the kind, the size slot and the coinbase status of `t`, with a full stop
between two of them. -/
def transparentClassKey (t : TransparentClass) : String :=
  s!"{transparentKindName t.kind}.{t.slot.val}.{t.coinbase}"

/-- The transparent input classes as the domain of a function. The key of a class is
`transparentClassKey`. -/
def transparentClassDomain : Domain TransparentClass where
  key := transparentClassKey
  collect f := do
    let ofKind (kind : TransparentKind) := collectFin fun slot => collectBool fun coinbase =>
      f { kind := kind, slot := slot, coinbase := coinbase }
    let atLegacy ← ofKind .legacy
    let atPostQuantum ← ofKind .postQuantum
    return fun t =>
      match t.kind with
      | .legacy => atLegacy t.slot t.coinbase
      | .postQuantum => atPostQuantum t.slot t.coinbase

/-- The key of an input class, for example `transparent.legacy.0.false`. The argument is the class.
The result is the name of the constructor, a full stop, and the key of the argument of the
constructor. -/
def inputClassKey : InputClass → String
  | .notes x => s!"notes.{poolDomain.key x}"
  | .transparent t => s!"transparent.{transparentClassKey t}"

/-- The input classes as the domain of a function. The key of a class is `inputClassKey`. -/
def inputClassDomain : Domain InputClass where
  key := inputClassKey
  collect f := do
    let ofNotes ← poolDomain.collect fun x => f (.notes x)
    let ofTransparent ← transparentClassDomain.collect fun t => f (.transparent t)
    return InputClass.ofParts ofNotes ofTransparent

end SelectionCases
