import InputSelection.Mode
import SelectionCases.Classes

/-!
# The JSON form of change modes

This module defines the decoder of a change mode (`changeMode`), and the decoders of the types of
its parts: splits, shielded change outputs, transparent change outputs and successors.
-/

namespace SelectionCases

open InputSelection

/-- The decoder of a split. The JSON form is the list of its least values. A list that breaks a
condition of `Split` is an error. -/
def split : Decoder Split :=
  checked (list nat) Split.ofList? fun values =>
    s!"the least values {values} are not two or more positive values, largest first"

/-- The decoder of the shielded change outputs of a change mode. -/
def changeOutputs : Decoder ChangeOutputs :=
  variant
    [("one", return .one),
      ("split", return .split (← field "s" split))]

/-- The decoder of a transparent change output. -/
def transparentChange : Decoder TransparentChange :=
  object do
    return {
      size := ← field "size" nat
      kind := ← field "kind" transparentKind
      slot := ← field "slot" sizeSlot }

/-- The decoder of a successor. -/
def successor : Decoder Successor :=
  variant
    [("shielded", return .shielded (← field "pool" pool)),
      ("transparent", return .transparent (← field "output" transparentChange))]

/-- The decoder of a change mode. -/
def changeMode : Decoder ChangeMode :=
  variant
    [("shielded", return .shielded (← field "pool" pool) (← field "outputs" changeOutputs)),
      ("transparent", return .transparent (← field "output" transparentChange)),
      ("noChangeOutput", return .noChangeOutput (← field "successor?" (option successor)))]

end SelectionCases
