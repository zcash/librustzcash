import InputSelection.Closure

/-!
# The styles of a shielded bundle

This module defines the styles of a shielded bundle (`BundleStyle`): how a builder places the
spends and the outputs of a bundle. It also defines whether a builder pads the outputs of a
non-empty bundle (`BundleStyle.padsOutputs`), and whether a builder must build the bundle of a
value pool with its outputs enabled (`outputsEnabled`).
-/

namespace InputSelection

/-! ## Bundle styles -/

/-- The style of a shielded bundle: how a builder places the spends and the outputs of the
bundle. The style of the bundle of a value pool depends on the value pool and on the
consensus rules at the target height. -/
inductive BundleStyle where
  /-- A bundle with separate spend descriptions and output descriptions. A builder pads the
  outputs of a non-empty bundle, except in a value pool in the second stage of closure,
  and adds no dummy spend. The Sapling bundle has this style. -/
  | spendsAndOutputs
  /-- An action bundle in which a spend and an output can share an action. Each action
  holds one spend and one output. A builder places the spends and the real outputs in
  `max s o` actions, for `s` spends and `o` real outputs. The Orchard bundle before NU6.3
  and the Ironwood bundle have this style. -/
  | sharedActions
  /-- An action bundle in which a spend and a real output never share an action. Each
  action holds one spend and one output. A builder places the spends and the real outputs
  in `s + o` actions, for `s` spends and `o` real outputs. The Orchard bundle from NU6.3
  has this style. -/
  | separateActions
  deriving DecidableEq, Repr

namespace BundleStyle

/-- Whether a builder pads the outputs of a non-empty bundle. The argument `style` is the
style of the bundle, and `closure` is the closure state of its value pool. The result is
`true` for the style `spendsAndOutputs` when the value pool is not in the second stage of
closure, and `false` otherwise. -/
def padsOutputs (style : BundleStyle) (closure : Closure) : Bool :=
  match style with
  | spendsAndOutputs => decide (closure ≠ .secondStage)
  | sharedActions => false
  | separateActions => false

/-- `style.padsOutputs closure` is `true` exactly when `style = .spendsAndOutputs` and
`closure ≠ .secondStage`. -/
theorem padsOutputs_eq_true_iff (style : BundleStyle) (closure : Closure) :
    style.padsOutputs closure = true ↔
      (style = .spendsAndOutputs ∧ closure ≠ .secondStage) := by
  cases style <;> simp [padsOutputs]

end BundleStyle

/-- Whether a builder must build the bundle of a value pool with its outputs enabled. The
argument `closure` is the closure state of the value pool. The result is `false` exactly
for a value pool in the second stage of closure, and `true` otherwise. The wallet must pass
this value as the flag `enableOutputs` to a builder of action bundles that supports the
flag. With the outputs disabled, each action still holds an output, and every such output
is a dummy output. For an action bundle with no real output, the numbers are the same with
either value of the flag (`BundleLayout.ofCounts_closure_of_action`). A bundle with
separate spends and outputs has no such flag: with the outputs disabled, the bundle has
no output at all. -/
def outputsEnabled (closure : Closure) : Bool :=
  decide (closure ≠ .secondStage)

/-- The outputs of the bundle of a value pool are disabled exactly when the value pool is
in the second stage of closure. -/
theorem outputsEnabled_eq_false_iff (closure : Closure) :
    outputsEnabled closure = false ↔ closure = .secondStage := by
  simp [outputsEnabled]

end InputSelection
