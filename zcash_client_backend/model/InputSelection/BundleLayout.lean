import InputSelection.BundleStyle
import InputSelection.BundlePadding

/-!
# The layout of one shielded bundle

This module defines the layout of one bundle (`BundleLayout`), and the layout of one bundle as a
function of its style, its form, its padding and its counts (`BundleLayout.ofCounts`).

## Real outputs, dummy outputs and padding

The real outputs of a bundle are the payments and the change outputs in its value pool. A dummy
output is an output of the bundle that is not a real output. A builder creates each dummy output
with the value zero. The padding of a bundle is the dummy spends and the dummy outputs that a
builder adds to the bundle. For an action bundle, the builder uses the padding that the caller
passes for its value pool (`BundlePadding`). A non-empty action bundle has at least as many actions
as the minimum of that padding. An action bundle without spends and real outputs has actions only
when the padding requires the bundle. The builder takes no padding argument for a bundle with
separate spends and outputs. In the form `BundleForm.padded`, a non-empty bundle of that style has
at least `defaultPaddingMinimum` outputs. In the form `BundleForm.realOutputsOnly`, its outputs are
its real outputs, and a builder adds no dummy output.

## The numbers of a bundle

Each bundle has two numbers that count toward the transaction. The first is its logical
actions: its part of the logical actions of the ZIP 317 fee. The second is its ZIP 218
number: the number that ZIP 218 bounds for the bundle. An empty bundle has no spend and no
real output. Each number of an empty bundle is 0, except for an action bundle that the padding
requires: both numbers of that bundle are its actions.
-/

namespace InputSelection

/-! ## The layout of one bundle -/

/-- The layout of one shielded bundle: its counts, and its two numbers that count toward a
transaction. -/
structure BundleLayout where
  /-- The number of spends: the notes that the transaction spends from the value pool. A
  dummy spend is not counted. -/
  spends : Nat
  /-- The number of real outputs: the payments and the change outputs in the value
  pool. -/
  realOutputs : Nat
  /-- The number of dummy outputs: the outputs of the bundle that are not real outputs. -/
  dummyOutputs : Nat
  /-- The logical actions of the bundle: its part of the logical actions of the ZIP 317
  fee. -/
  logicalActions : Nat
  /-- The ZIP 218 number of the bundle: the number that ZIP 218 bounds for the bundle. -/
  zip218Count : Nat
  deriving DecidableEq, Repr

namespace BundleLayout

/-- The layout of a bundle that a transaction does not have: every number is 0. -/
def empty : BundleLayout :=
  { spends := 0, realOutputs := 0, dummyOutputs := 0, logicalActions := 0,
    zip218Count := 0 }

/-- The layout of an action bundle. The argument `s` is the number of spends, `o` is the
number of real outputs, and `a` is the number of actions. The result has `a - o` dummy
outputs, and `a` as its logical actions and as its ZIP 218 number. -/
def ofActions (s o a : Nat) : BundleLayout :=
  { spends := s, realOutputs := o, dummyOutputs := a - o, logicalActions := a,
    zip218Count := a }

/-- The layout of one bundle. The argument `style` is the style of the bundle, `form` is its form,
`padding` is the padding that the caller passes for its value pool, `s` is the number of spends, and
`o` is the number of real outputs. The result has `s` spends and `o` real outputs. With
`p = defaultPaddingMinimum`:

* `spendsAndOutputs`, for `s = 0` and `o = 0`: the layout `empty`;
* `spendsAndOutputs`, non-empty, in the form `padded`: `max o p - o` dummy outputs,
  `max s (max o p)` logical actions, and the ZIP 218 number `s + max o p`;
* `spendsAndOutputs`, non-empty, in the form `realOutputsOnly`: no dummy output, `max s o` logical
  actions, and the ZIP 218 number `s + o`;
* `sharedActions`: the layout `ofActions s o (padding.actions (max s o))`;
* `separateActions`: the layout `ofActions s o (padding.actions (s + o))`.

The result depends on the form only for the style `spendsAndOutputs`, and on the padding only for
the action styles. -/
def ofCounts (style : BundleStyle) (form : BundleForm) (padding : BundlePadding) (s o : Nat) :
    BundleLayout :=
  match style with
  | .spendsAndOutputs =>
    if s = 0 ∧ o = 0 then empty
    else
      match form with
      | .padded =>
        { spends := s, realOutputs := o, dummyOutputs := max o defaultPaddingMinimum - o,
          logicalActions := max s (max o defaultPaddingMinimum),
          zip218Count := s + max o defaultPaddingMinimum }
      | .realOutputsOnly =>
        { spends := s, realOutputs := o, dummyOutputs := 0, logicalActions := max s o,
          zip218Count := s + o }
  | .sharedActions => ofActions s o (padding.actions (max s o))
  | .separateActions => ofActions s o (padding.actions (s + o))

/-! ### The numbers of each style -/

/-- An empty bundle that the padding does not require. Let the padding `padding` not require a
bundle of the style `style` (`style.requiresBundle padding = false`). With no spend and no real
output, the layout is `empty`: the bundle has 0 logical actions and the ZIP 218 number 0. -/
theorem ofCounts_empty {style : BundleStyle} {padding : BundlePadding}
    (hreq : style.requiresBundle padding = false) (form : BundleForm) :
    ofCounts style form padding 0 0 = empty := by
  cases style with
  | spendsAndOutputs => rfl
  | sharedActions =>
    rw [BundleStyle.requiresBundle_of_ne (by decide)] at hreq
    simp only [ofCounts, Nat.max_self, BundlePadding.actions_zero_of_not_required hreq]
    rfl
  | separateActions =>
    rw [BundleStyle.requiresBundle_of_ne (by decide)] at hreq
    simp only [ofCounts, Nat.add_zero, BundlePadding.actions_zero_of_not_required hreq]
    rfl

/-- An empty bundle that the padding requires. Let the padding `padding` require a bundle of the
style `style` (`style.requiresBundle padding = true`). With no spend and no real output, the
bundle has `max padding.minimum 1` actions, each with a dummy spend and a dummy output. -/
theorem ofCounts_zero_zero_of_required {style : BundleStyle} {padding : BundlePadding}
    (hbundle : style.requiresBundle padding = true) (form : BundleForm) :
    ofCounts style form padding 0 0 = ofActions 0 0 (max padding.minimum 1) := by
  obtain ⟨hreq, hstyle⟩ := (BundleStyle.requiresBundle_eq_true_iff style padding).mp hbundle
  cases style with
  | spendsAndOutputs => exact absurd rfl hstyle
  | sharedActions =>
    simp only [ofCounts, Nat.max_self, BundlePadding.actions_zero_of_required hreq]
  | separateActions =>
    simp only [ofCounts, Nat.add_zero, BundlePadding.actions_zero_of_required hreq]

/-- A non-empty bundle with separate spends and outputs, in the form `padded`. With `s` spends and
`o` real outputs, the builder pads the outputs to `max o defaultPaddingMinimum`. The logical actions
are `max s (max o defaultPaddingMinimum)`, and the ZIP 218 number is
`s + max o defaultPaddingMinimum`. -/
theorem ofCounts_spendsAndOutputs_padded {s o : Nat} (hne : 0 < s + o)
    (padding : BundlePadding) :
    ofCounts .spendsAndOutputs .padded padding s o =
      { spends := s, realOutputs := o, dummyOutputs := max o defaultPaddingMinimum - o,
        logicalActions := max s (max o defaultPaddingMinimum),
        zip218Count := s + max o defaultPaddingMinimum } := by
  have hnz : ¬ (s = 0 ∧ o = 0) := by omega
  simp only [ofCounts, ite_eq_right hnz]

/-- A bundle with separate spends and outputs, in the form `realOutputsOnly`. With `s` spends and
`o` real outputs, the builder adds no dummy output. The logical actions are `max s o`, and the ZIP
218 number is `s + o`. -/
theorem ofCounts_spendsAndOutputs_realOutputsOnly (padding : BundlePadding) (s o : Nat) :
    ofCounts .spendsAndOutputs .realOutputsOnly padding s o =
      { spends := s, realOutputs := o, dummyOutputs := 0, logicalActions := max s o,
        zip218Count := s + o } := by
  by_cases hz : s = 0 ∧ o = 0
  · obtain ⟨hs, ho⟩ := hz
    subst hs
    subst ho
    rfl
  · simp only [ofCounts, ite_eq_right hz]

/-- A bundle with separate spends and outputs, in the form `realOutputsOnly`, with no real output.
With `s` spends, the logical actions are `s`, the ZIP 218 number is `s`, and the bundle has no
output at all. -/
theorem ofCounts_spendsAndOutputs_realOutputsOnly_noOutputs (padding : BundlePadding) (s : Nat) :
    ofCounts .spendsAndOutputs .realOutputsOnly padding s 0 =
      { spends := s, realOutputs := 0, dummyOutputs := 0, logicalActions := s,
        zip218Count := s } := by
  rw [ofCounts_spendsAndOutputs_realOutputsOnly, Nat.max_zero, Nat.add_zero]

/-- An action bundle in which a spend and an output can share an action. With `s` spends and
`o` real outputs, the bundle has `padding.actions (max s o)` actions. This number is both the
logical actions and the ZIP 218 number. -/
theorem ofCounts_sharedActions_eq_ofActions (form : BundleForm) (padding : BundlePadding)
    (s o : Nat) :
    ofCounts .sharedActions form padding s o = ofActions s o (padding.actions (max s o)) :=
  rfl

/-- An action bundle in which a spend and a real output never share an action. With `s`
spends and `o` real outputs, the bundle has `padding.actions (s + o)` actions. This number is
both the logical actions and the ZIP 218 number. -/
theorem ofCounts_separateActions_eq_ofActions (form : BundleForm) (padding : BundlePadding)
    (s o : Nat) :
    ofCounts .separateActions form padding s o = ofActions s o (padding.actions (s + o)) :=
  rfl

/-- A non-empty action bundle in which a spend and an output can share an action. With `s`
spends and `o` real outputs, the bundle has `max (max s o) padding.minimum` actions. This
number is both the logical actions and the ZIP 218 number. -/
theorem ofCounts_sharedActions (form : BundleForm) (padding : BundlePadding) {s o : Nat}
    (hne : 0 < s + o) :
    ofCounts .sharedActions form padding s o =
      ofActions s o (max (max s o) padding.minimum) := by
  rw [ofCounts_sharedActions_eq_ofActions, BundlePadding.actions_of_pos padding (by omega)]

/-- A non-empty action bundle in which a spend and a real output never share an action.
With `s` spends and `o` real outputs, the bundle has `max (s + o) padding.minimum` actions.
This number is both the logical actions and the ZIP 218 number. -/
theorem ofCounts_separateActions (form : BundleForm) (padding : BundlePadding) {s o : Nat}
    (hne : 0 < s + o) :
    ofCounts .separateActions form padding s o =
      ofActions s o (max (s + o) padding.minimum) := by
  rw [ofCounts_separateActions_eq_ofActions, BundlePadding.actions_of_pos padding hne]

/-- An action bundle with `s` spends and no real output, for `0 < s`. The bundle has
`max s padding.minimum` actions in both action styles. -/
theorem ofCounts_action_noOutputs {style : BundleStyle} {s : Nat}
    (hstyle : style ≠ .spendsAndOutputs) (form : BundleForm) (padding : BundlePadding)
    (hpos : 0 < s) :
    ofCounts style form padding s 0 = ofActions s 0 (max s padding.minimum) := by
  cases style with
  | spendsAndOutputs => exact absurd rfl hstyle
  | sharedActions =>
    rw [ofCounts_sharedActions _ _ (by omega), Nat.max_zero]
  | separateActions =>
    rw [ofCounts_separateActions _ _ (by omega), Nat.add_zero]

/-- An action bundle has the same number as its logical actions and as its ZIP 218 number. If
`style` is not `spendsAndOutputs`, then the ZIP 218 number of the bundle equals its logical
actions. -/
theorem zip218Count_eq_logicalActions_of_action {style : BundleStyle}
    (hstyle : style ≠ .spendsAndOutputs) (form : BundleForm) (padding : BundlePadding)
    (s o : Nat) :
    (ofCounts style form padding s o).zip218Count =
      (ofCounts style form padding s o).logicalActions := by
  cases style with
  | spendsAndOutputs => exact absurd rfl hstyle
  | sharedActions => rfl
  | separateActions => rfl

/-! ### Spends, real outputs and dummy outputs -/

/-- The layout of a bundle with `s` spends and `o` real outputs has `s` spends. -/
@[simp]
theorem spends_ofCounts (style : BundleStyle) (form : BundleForm) (padding : BundlePadding)
    (s o : Nat) : (ofCounts style form padding s o).spends = s := by
  cases style with
  | spendsAndOutputs =>
    by_cases hz : s = 0 ∧ o = 0
    · obtain ⟨hs, ho⟩ := hz
      subst hs
      subst ho
      rfl
    · cases form <;> simp only [ofCounts, ite_eq_right hz]
  | sharedActions => rfl
  | separateActions => rfl

/-- The layout of a bundle with `s` spends and `o` real outputs has `o` real outputs. -/
@[simp]
theorem realOutputs_ofCounts (style : BundleStyle) (form : BundleForm)
    (padding : BundlePadding) (s o : Nat) :
    (ofCounts style form padding s o).realOutputs = o := by
  cases style with
  | spendsAndOutputs =>
    by_cases hz : s = 0 ∧ o = 0
    · obtain ⟨hs, ho⟩ := hz
      subst hs
      subst ho
      rfl
    · cases form <;> simp only [ofCounts, ite_eq_right hz]
  | sharedActions => rfl
  | separateActions => rfl

/-- The outputs of a non-empty bundle with separate spends and outputs, in a form `padded`: the real
outputs plus the dummy outputs are `max o defaultPaddingMinimum`, for `o` real outputs. -/
theorem outputs_ofCounts_spendsAndOutputs_padded {s o : Nat}
    (hne : 0 < s + o) (padding : BundlePadding) :
    (ofCounts .spendsAndOutputs .padded padding s o).realOutputs +
        (ofCounts .spendsAndOutputs .padded padding s o).dummyOutputs =
      max o defaultPaddingMinimum := by
  rw [ofCounts_spendsAndOutputs_padded hne]
  dsimp only
  omega

/-- The spends of an action bundle are at most its actions. For an action style `style`, the
spends `s` of the bundle are at most its logical actions. -/
theorem spends_le_logicalActions_of_action {style : BundleStyle}
    (hstyle : style ≠ .spendsAndOutputs) (form : BundleForm) (padding : BundlePadding)
    (s o : Nat) : s ≤ (ofCounts style form padding s o).logicalActions := by
  cases style with
  | spendsAndOutputs => exact absurd rfl hstyle
  | sharedActions => exact Nat.le_trans (Nat.le_max_left s o) (padding.le_actions _)
  | separateActions => exact Nat.le_trans (Nat.le_add_right s o) (padding.le_actions _)

/-- The real outputs of an action bundle are at most its actions. For an action style `style`,
the real outputs `o` of the bundle are at most its logical actions. -/
theorem realOutputs_le_logicalActions_of_action {style : BundleStyle}
    (hstyle : style ≠ .spendsAndOutputs) (form : BundleForm) (padding : BundlePadding)
    (s o : Nat) : o ≤ (ofCounts style form padding s o).logicalActions := by
  cases style with
  | spendsAndOutputs => exact absurd rfl hstyle
  | sharedActions => exact Nat.le_trans (Nat.le_max_right s o) (padding.le_actions _)
  | separateActions => exact Nat.le_trans (Nat.le_add_left o s) (padding.le_actions _)

/-- The outputs of an action bundle: the real outputs plus the dummy outputs are the
actions, which are the logical actions of the bundle. -/
theorem outputs_ofCounts_action {style : BundleStyle} (hstyle : style ≠ .spendsAndOutputs)
    (form : BundleForm) (padding : BundlePadding) (s o : Nat) :
    (ofCounts style form padding s o).realOutputs +
        (ofCounts style form padding s o).dummyOutputs =
      (ofCounts style form padding s o).logicalActions := by
  have ho := realOutputs_le_logicalActions_of_action hstyle form padding s o
  cases style with
  | spendsAndOutputs => exact absurd rfl hstyle
  | sharedActions =>
    simp only [ofCounts, ofActions] at ho ⊢
    omega
  | separateActions =>
    simp only [ofCounts, ofActions] at ho ⊢
    omega

/-- A bundle with separate spends and outputs, in the form `realOutputsOnly`, has no dummy output.
-/
theorem dummyOutputs_ofCounts_realOutputsOnly (padding : BundlePadding) (s o : Nat) :
    (ofCounts .spendsAndOutputs .realOutputsOnly padding s o).dummyOutputs = 0 := by
  rw [ofCounts_spendsAndOutputs_realOutputsOnly]

/-- The logical actions of a bundle are the larger of its spends and its outputs with padding. For
every style, form, padding, `s` spends and `o` real outputs, the logical actions of the layout are
`max` of its spends and of its real outputs plus its dummy outputs. -/
theorem logicalActions_ofCounts (style : BundleStyle) (form : BundleForm)
    (padding : BundlePadding) (s o : Nat) :
    (ofCounts style form padding s o).logicalActions =
      max (ofCounts style form padding s o).spends
        ((ofCounts style form padding s o).realOutputs +
          (ofCounts style form padding s o).dummyOutputs) := by
  cases style with
  | spendsAndOutputs =>
    by_cases hz : s = 0 ∧ o = 0
    · obtain ⟨hs, ho⟩ := hz
      subst hs
      subst ho
      rfl
    · have hne : 0 < s + o := by omega
      cases form with
      | realOutputsOnly =>
        rw [ofCounts_spendsAndOutputs_realOutputsOnly]
        dsimp only
        omega
      | padded =>
        rw [ofCounts_spendsAndOutputs_padded hne]
        dsimp only
        omega
  | sharedActions =>
    have hs := spends_le_logicalActions_of_action (style := .sharedActions) (by decide) form
      padding s o
    have ho := realOutputs_le_logicalActions_of_action (style := .sharedActions) (by decide)
      form padding s o
    simp only [ofCounts, ofActions] at hs ho ⊢
    omega
  | separateActions =>
    have hs := spends_le_logicalActions_of_action (style := .separateActions) (by decide) form
      padding s o
    have ho := realOutputs_le_logicalActions_of_action (style := .separateActions) (by decide)
      form padding s o
    simp only [ofCounts, ofActions] at hs ho ⊢
    omega

/-! ### Spends and the ZIP 218 number -/

/-- The ZIP 218 number of a bundle is at least its spends: with `s` spends and `o` real
outputs, `s` is at most the ZIP 218 number, for every padding. -/
theorem spends_le_zip218Count_ofCounts (style : BundleStyle) (form : BundleForm)
    (padding : BundlePadding) (s o : Nat) :
    s ≤ (ofCounts style form padding s o).zip218Count := by
  cases style with
  | spendsAndOutputs =>
    by_cases hz : s = 0 ∧ o = 0
    · omega
    · have hne : 0 < s + o := by omega
      cases form with
      | realOutputsOnly =>
        rw [ofCounts_spendsAndOutputs_realOutputsOnly]
        dsimp only
        omega
      | padded =>
        rw [ofCounts_spendsAndOutputs_padded hne]
        dsimp only
        omega
  | sharedActions =>
    rw [zip218Count_eq_logicalActions_of_action (by decide)]
    exact spends_le_logicalActions_of_action (by decide) form padding s o
  | separateActions =>
    rw [zip218Count_eq_logicalActions_of_action (by decide)]
    exact spends_le_logicalActions_of_action (by decide) form padding s o

/-- When a builder pads the outputs of a bundle, the ZIP 218 number of the bundle is at
least its spends plus `defaultPaddingMinimum`, or the bundle is empty. With `s` spends and
`o` real outputs, `s` is at most the ZIP 218 number minus `defaultPaddingMinimum`. -/
theorem spends_le_zip218Count_sub_ofCounts {style : BundleStyle} {form : BundleForm}
    (hpads : style.padsOutputs form = true) (padding : BundlePadding) (s o : Nat) :
    s ≤ (ofCounts style form padding s o).zip218Count - defaultPaddingMinimum := by
  obtain ⟨rfl, rfl⟩ := (BundleStyle.padsOutputs_eq_true_iff style form).mp hpads
  by_cases hz : s = 0 ∧ o = 0
  · omega
  · rw [ofCounts_spendsAndOutputs_padded (by omega)]
    dsimp only
    omega

end BundleLayout

end InputSelection
