import InputSelection.Closure
import InputSelection.BundlePadding

/-!
# The styles of a shielded bundle

This module defines the styles of a shielded bundle (`BundleStyle`): how a builder places the
spends and the outputs of a bundle. It also defines whether a builder pads the outputs of a
non-empty bundle (`BundleStyle.padsOutputs`), and whether a builder must build the bundle of a
value pool with its outputs enabled (`outputsEnabled`). For the padding that a caller passes
(`BundlePadding`), it defines whether a builder takes a padding argument for a style
(`BundleStyle.takesPadding`), whether a padding requires a bundle of a style
(`BundleStyle.requiresBundle`), and the minimum to which a builder pads a bundle of a style
(`BundleStyle.paddingMinimum`).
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

/-- Whether a builder takes a padding argument for a bundle of a style. The argument `style` is
the style of the bundle. The result is `false` for the style `spendsAndOutputs`, and `true` for
both action styles. The builder of `zcash_primitives` takes a padding for the Orchard bundle and
for the Ironwood bundle, and none for the Sapling bundle. -/
def takesPadding (style : BundleStyle) : Bool :=
  match style with
  | spendsAndOutputs => false
  | sharedActions => true
  | separateActions => true

/-- A builder takes a padding argument for a bundle of the style `style` exactly when `style` is
an action style. -/
theorem takesPadding_eq_true_iff (style : BundleStyle) :
    style.takesPadding = true ↔ style ≠ .spendsAndOutputs := by
  cases style <;> simp [takesPadding]

/-- Whether a builder builds a bundle of a style when the bundle has no spend and no real output.
The argument `style` is the style of the bundle, and `padding` is the padding that the caller
passes for its value pool. The result is `true` exactly when the padding requires the bundle and
a builder takes a padding argument for `style`. For `BundlePadding.default` the result is
`false` for every style. -/
def requiresBundle (style : BundleStyle) (padding : BundlePadding) : Bool :=
  padding.bundleRequired && style.takesPadding

/-- A padding requires a bundle of the style `style` exactly when `padding.bundleRequired` is
`true` and `style` is an action style. -/
theorem requiresBundle_eq_true_iff (style : BundleStyle) (padding : BundlePadding) :
    style.requiresBundle padding = true ↔
      (padding.bundleRequired = true ∧ style ≠ .spendsAndOutputs) := by
  rw [requiresBundle, Bool.and_eq_true, takesPadding_eq_true_iff]

/-- For an action style `style`, a padding requires the bundle exactly when
`padding.bundleRequired` is `true`. -/
theorem requiresBundle_of_ne {style : BundleStyle} (hstyle : style ≠ .spendsAndOutputs)
    (padding : BundlePadding) : style.requiresBundle padding = padding.bundleRequired := by
  rw [requiresBundle, (takesPadding_eq_true_iff style).mpr hstyle, Bool.and_true]

/-- No padding requires a bundle with separate spends and outputs. -/
theorem requiresBundle_spendsAndOutputs (padding : BundlePadding) :
    spendsAndOutputs.requiresBundle padding = false :=
  Bool.and_false _

/-- The minimum to which a builder pads a bundle of a style. The argument `style` is the style
of the bundle, and `padding` is the padding that the caller passes for its value pool. For an
action style the result is `padding.minimum`, the least number of actions. For the style
`spendsAndOutputs` the result is `defaultPaddingMinimum`, the least number of outputs of a
bundle whose outputs a builder pads. -/
def paddingMinimum (style : BundleStyle) (padding : BundlePadding) : Nat :=
  if style.takesPadding then padding.minimum else defaultPaddingMinimum

/-- For a style `style` for which a builder takes a padding argument, the padding minimum is the
minimum of the padding. -/
theorem paddingMinimum_of_takesPadding {style : BundleStyle} (h : style.takesPadding = true)
    (padding : BundlePadding) : style.paddingMinimum padding = padding.minimum := by
  rw [paddingMinimum, ite_eq_left h]

/-- For a style `style` for which a builder takes no padding argument, the padding minimum is
`defaultPaddingMinimum`, for every padding. -/
theorem paddingMinimum_of_not_takesPadding {style : BundleStyle}
    (h : style.takesPadding = false) (padding : BundlePadding) :
    style.paddingMinimum padding = defaultPaddingMinimum := by
  rw [paddingMinimum, h]
  rfl

end BundleStyle

/-- Whether a builder must build the bundle of a value pool with its outputs enabled. The
argument `closure` is the closure state of the value pool. The result is `false` exactly
for a value pool in the second stage of closure, and `true` otherwise. The wallet must pass
this value as the flag `enableOutputs` to a builder of action bundles that supports the
flag. With the outputs disabled, each action still holds an output, and every such output
is a dummy output. For an action bundle with no real output, the numbers are the same with
either value of the flag (`BundleLayout.ofCounts_closure_of_action`). A builder of `orchard`
0.17.0 pads an action bundle with its outputs disabled in the same way as with its outputs
enabled. A bundle with separate spends and outputs has no such flag: with the outputs disabled,
the bundle has no output at all. -/
def outputsEnabled (closure : Closure) : Bool :=
  decide (closure ≠ .secondStage)

/-- The outputs of the bundle of a value pool are disabled exactly when the value pool is
in the second stage of closure. -/
theorem outputsEnabled_eq_false_iff (closure : Closure) :
    outputsEnabled closure = false ↔ closure = .secondStage := by
  simp [outputsEnabled]

end InputSelection
