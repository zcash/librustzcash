import InputSelection.Closure
import InputSelection.BundlePadding

/-!
# The styles of a shielded bundle

This module defines the styles of a shielded bundle (`BundleStyle`): how a builder places the spends
and the outputs of a bundle. It defines the form of a bundle (`BundleForm`): whether a builder pads
the bundle to a minimum. The form follows from the style, the closure state of the value pool and
the number of inputs from outside the value pool (`BundleStyle.form`). The module also defines
whether a builder pads the outputs of a non-empty bundle (`BundleStyle.padsOutputs`), whether it
does so whatever the other inputs are (`BundleStyle.alwaysPadsOutputs`), and whether a builder must
build the bundle of a value pool with its outputs enabled (`outputsEnabled`). For the padding that a
caller passes (`BundlePadding`), it defines whether a builder takes a padding argument for a style
(`BundleStyle.takesPadding`), whether a padding requires a bundle of a style
(`BundleStyle.requiresBundle`), and the minimum to which a builder pads a bundle of a style
(`BundleStyle.paddingMinimum`). -/

namespace InputSelection

/-! ## Bundle styles -/

/-- The style of a shielded bundle: how a builder places the spends and the outputs of the
bundle. The style of the bundle of a value pool depends on the value pool and on the
consensus rules at the target height. -/
inductive BundleStyle where
  /-- A bundle with separate spend descriptions and output descriptions. A builder pads the outputs
  of a non-empty bundle in the form `BundleForm.padded`, adds no dummy output in the form
  `BundleForm.realOutputsOnly`, and adds no dummy spend. The Sapling bundle has this style. -/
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

/-- The form of a shielded bundle: whether a builder pads it to a minimum. -/
inductive BundleForm where
  /-- The default form. A builder pads a non-empty bundle to the minimum of its padding, with dummy
  outputs, and an action bundle also with dummy spends. To a bundle with separate spends and outputs
  that has at least that many real outputs, a builder adds no dummy output. -/
  | padded
  /-- The form without dummy outputs, of a bundle with separate spends and outputs. The outputs of
  the bundle are its real outputs: the payments and the change outputs in its value pool. A bundle
  with spends and no real output has no output at all. -/
  | realOutputsOnly
  deriving DecidableEq, Repr

namespace BundleStyle

/-! ## The form of a bundle -/

/-- The form of the bundle of a value pool. The argument `style` is the style of the bundle,
`closure` is the closure state of its value pool, and `outsideCount` is the number of inputs of the
transaction from outside the value pool: its transparent inputs, and its spends of notes of the
other value pools. An action bundle has the form `padded`. For the style `spendsAndOutputs`, the
result is:

* `padded` for an open value pool, whatever the inputs of the transaction are;
* `padded` in the first stage of closure without an input from outside the value pool, and
  `realOutputsOnly` with one;
* `realOutputsOnly` in the second stage of closure and for a value pool that is not active. -/
def form (style : BundleStyle) (closure : Closure) (outsideCount : Nat) : BundleForm :=
  match style with
  | spendsAndOutputs =>
    match closure with
    | .notClosed => .padded
    | .firstStage => if outsideCount = 0 then .padded else .realOutputsOnly
    | .secondStage => .realOutputsOnly
    | .notActive => .realOutputsOnly
  | sharedActions => .padded
  | separateActions => .padded

/-- An action bundle has the form `padded`, for every closure state and every number of inputs from
outside its value pool. -/
theorem form_of_action {style : BundleStyle} (hstyle : style ≠ .spendsAndOutputs)
    (closure : Closure) (outsideCount : Nat) : style.form closure outsideCount = .padded := by
  cases style with
  | spendsAndOutputs => exact absurd rfl hstyle
  | sharedActions => rfl
  | separateActions => rfl

/-- The bundle of an open value pool has the form `padded`, for every style. -/
theorem form_notClosed (style : BundleStyle) (outsideCount : Nat) :
    style.form .notClosed outsideCount = .padded := by
  cases style <;> rfl

/-- Without an input from outside its value pool, the bundle of a value pool in the first stage of
closure has the form `padded`, for every style. -/
theorem form_firstStage_zero (style : BundleStyle) : style.form .firstStage 0 = .padded := by
  cases style <;> rfl

/-- The form depends on the number of inputs from outside the value pool only through whether the
number is positive. -/
theorem form_congr {n n' : Nat} (h : 0 < n ↔ 0 < n') (style : BundleStyle) (closure : Closure) :
    style.form closure n = style.form closure n' := by
  have hzero : n = 0 ↔ n' = 0 := by omega
  cases style <;> cases closure <;> simp only [form, hzero]

/-- With more inputs from outside the value pool, a builder adds dummy outputs only where it also
adds them with fewer. Let `n ≤ n'`. If the form with `n'` inputs from outside the value pool is
`padded`, then so is the form with `n`. -/
theorem form_eq_padded_of_le {style : BundleStyle} {closure : Closure} {n n' : Nat} (hle : n ≤ n')
    (h : style.form closure n' = .padded) : style.form closure n = .padded := by
  cases style with
  | spendsAndOutputs =>
    cases closure with
    | firstStage =>
      by_cases hn : n' = 0
      · rw [show n = 0 by omega]
        rfl
      · simp only [form, ite_eq_right hn] at h
        nomatch h
    | _ => exact h
  | _ => rfl

/-- Whether a builder pads the outputs of a non-empty bundle. The argument `style` is the style of
the bundle, and `form` is its form. The result is `true` for the style `spendsAndOutputs` in the
form `padded`, and `false` otherwise. -/
def padsOutputs (style : BundleStyle) (form : BundleForm) : Bool :=
  match style with
  | spendsAndOutputs => decide (form = .padded)
  | sharedActions => false
  | separateActions => false

/-- `style.padsOutputs form` is `true` exactly when `style = .spendsAndOutputs` and
`form = .padded`. -/
theorem padsOutputs_eq_true_iff (style : BundleStyle) (form : BundleForm) :
    style.padsOutputs form = true ↔ (style = .spendsAndOutputs ∧ form = .padded) := by
  cases style <;> simp [padsOutputs]

/-- Whether a builder pads the outputs of a non-empty bundle in every transaction. The argument
`style` is the style of the bundle, and `closure` is the closure state of its value pool. The result
is `true` for the style `spendsAndOutputs` and an open value pool, and `false` otherwise. -/
def alwaysPadsOutputs (style : BundleStyle) (closure : Closure) : Bool :=
  match style with
  | spendsAndOutputs => decide (closure = .notClosed)
  | sharedActions => false
  | separateActions => false

/-- `style.alwaysPadsOutputs closure` is `true` exactly when a builder pads the outputs of the
bundle for every number of inputs from outside the value pool. -/
theorem alwaysPadsOutputs_eq_true_iff (style : BundleStyle) (closure : Closure) :
    style.alwaysPadsOutputs closure = true ↔
      ∀ outsideCount, style.padsOutputs (style.form closure outsideCount) = true := by
  cases style with
  | spendsAndOutputs =>
    cases closure with
    | notClosed => exact ⟨fun _ _ => rfl, fun _ => rfl⟩
    | firstStage => exact ⟨fun h => (nomatch h), fun h => (nomatch h 1)⟩
    | secondStage => exact ⟨fun h => (nomatch h), fun h => (nomatch h 0)⟩
    | notActive => exact ⟨fun h => (nomatch h), fun h => (nomatch h 0)⟩
  | sharedActions => exact ⟨fun h => (nomatch h), fun h => (nomatch h 0)⟩
  | separateActions => exact ⟨fun h => (nomatch h), fun h => (nomatch h 0)⟩

/-! ## The padding of the caller -/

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

/-- Whether a builder must build the bundle of a value pool with its outputs enabled. The argument
`closure` is the closure state of the value pool. The result is `false` exactly for a value pool in
the second stage of closure, and `true` otherwise. The wallet must pass this value as the flag
`enableOutputs` to a builder of action bundles that supports the flag. With the outputs disabled,
each action still holds an output, and every such output is a dummy output. The numbers of an action
bundle do not depend on the flag. A builder of `orchard` 0.17.0 pads an action bundle with its
outputs disabled in the same way as with its outputs enabled. A bundle with separate spends and
outputs has no such flag. In the first stage of closure the flag is `true`, also beside an input
from outside the value pool. -/
def outputsEnabled (closure : Closure) : Bool :=
  decide (closure ≠ .secondStage)

/-- The outputs of the bundle of a value pool are disabled exactly when the value pool is
in the second stage of closure. -/
theorem outputsEnabled_eq_false_iff (closure : Closure) :
    outputsEnabled closure = false ↔ closure = .secondStage := by
  simp [outputsEnabled]

end InputSelection
