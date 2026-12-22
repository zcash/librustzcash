import InputSelection.BundleStyle
import InputSelection.BundlePadding

/-!
# The layout of one shielded bundle

This module defines the layout of one bundle (`BundleLayout`), and the layout of one bundle as
a function of its style and its counts (`BundleLayout.ofCounts`).

## Real outputs, dummy outputs and padding

The real outputs of a bundle are the payments and the change outputs in its value pool.
A dummy output is an output of the bundle that is not a real output. A builder creates
each dummy output with the value zero. The padding of a bundle is the dummy spends and
the dummy outputs that a builder adds to a non-empty bundle. With the padding, a
non-empty action bundle has at least `defaultPaddingMinimum` actions. A non-empty bundle
with separate spends and outputs has at least `defaultPaddingMinimum` outputs, except in a
value pool in the second stage of closure, where a builder adds no dummy output. Every
layout of this module has the default padding of a builder.

## The numbers of a bundle

Each bundle has two numbers that count toward the transaction. The first is its logical
actions: its part of the logical actions of the ZIP 317 fee. The second is its ZIP 218
number: the number that ZIP 218 bounds for the bundle. An empty bundle has no spend and no
real output, and has 0 as each number.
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

/-- The layout of an empty bundle: every number is 0. -/
def empty : BundleLayout :=
  { spends := 0, realOutputs := 0, dummyOutputs := 0, logicalActions := 0,
    zip218Count := 0 }

/-- The layout of an action bundle. The argument `s` is the number of spends, `o` is the
number of real outputs, and `a` is the number of actions. The result has `a - o` dummy
outputs, and `a` as its logical actions and as its ZIP 218 number. -/
def ofActions (s o a : Nat) : BundleLayout :=
  { spends := s, realOutputs := o, dummyOutputs := a - o, logicalActions := a,
    zip218Count := a }

/-- The layout of one bundle with the default padding of a builder. The argument `style` is
the style of the bundle, `closure` is the closure state of its value pool, `s` is the
number of spends, and `o` is the number of real outputs. The result has `s` spends and `o`
real outputs. For `s = 0` and `o = 0` the bundle is empty, and every number of the result
is 0. For a non-empty bundle, with `p = defaultPaddingMinimum`:

* `spendsAndOutputs`, value pool not in the second stage of closure: `max o p - o` dummy
  outputs, `max s (max o p)` logical actions, and the ZIP 218 number `s + max o p`;
* `spendsAndOutputs`, value pool in the second stage of closure: no dummy output,
  `max s o` logical actions, and the ZIP 218 number `s + o`;
* `sharedActions`: the layout `ofActions s o (max (max s o) p)`;
* `separateActions`: the layout `ofActions s o (max (s + o) p)`.

The result depends on the closure state only for the style `spendsAndOutputs`. -/
def ofCounts (style : BundleStyle) (closure : Closure) (s o : Nat) : BundleLayout :=
  if s = 0 ∧ o = 0 then empty
  else
    match style with
    | .spendsAndOutputs =>
      if closure = .secondStage then
        { spends := s, realOutputs := o, dummyOutputs := 0, logicalActions := max s o,
          zip218Count := s + o }
      else
        { spends := s, realOutputs := o, dummyOutputs := max o defaultPaddingMinimum - o,
          logicalActions := max s (max o defaultPaddingMinimum),
          zip218Count := s + max o defaultPaddingMinimum }
    | .sharedActions => ofActions s o (max (max s o) defaultPaddingMinimum)
    | .separateActions => ofActions s o (max (s + o) defaultPaddingMinimum)

/-! ### The numbers of each style -/

/-- An empty bundle: with no spend and no real output, the layout is `empty`. The bundle
has 0 logical actions and the ZIP 218 number 0. -/
@[simp]
theorem ofCounts_empty (style : BundleStyle) (closure : Closure) :
    ofCounts style closure 0 0 = empty :=
  rfl

/-- A non-empty bundle with separate spends and outputs, in a value pool that is not in
the second stage of closure. With `s` spends and `o` real outputs, the builder pads the
outputs to `max o defaultPaddingMinimum`. The logical actions are
`max s (max o defaultPaddingMinimum)`, and the ZIP 218 number is
`s + max o defaultPaddingMinimum`. -/
theorem ofCounts_spendsAndOutputs {closure : Closure} {s o : Nat} (hne : 0 < s + o)
    (hclosure : closure ≠ .secondStage) :
    ofCounts .spendsAndOutputs closure s o =
      { spends := s, realOutputs := o, dummyOutputs := max o defaultPaddingMinimum - o,
        logicalActions := max s (max o defaultPaddingMinimum),
        zip218Count := s + max o defaultPaddingMinimum } := by
  have hnz : ¬ (s = 0 ∧ o = 0) := by omega
  simp only [ofCounts, ite_eq_right hnz, ite_eq_right hclosure]

/-- A bundle with separate spends and outputs, in a value pool in the second stage of
closure. With `s` spends and `o` real outputs, the builder adds no dummy output. The
logical actions are `max s o`, and the ZIP 218 number is `s + o`. -/
theorem ofCounts_spendsAndOutputs_secondStage (s o : Nat) :
    ofCounts .spendsAndOutputs .secondStage s o =
      { spends := s, realOutputs := o, dummyOutputs := 0, logicalActions := max s o,
        zip218Count := s + o } := by
  by_cases hz : s = 0 ∧ o = 0
  · obtain ⟨hs, ho⟩ := hz
    subst hs
    subst ho
    rfl
  · simp only [ofCounts, ite_eq_right hz, ↓reduceIte]

/-- A bundle with separate spends and outputs, in a value pool in the second stage of
closure, with no real output. With `s` spends, the logical actions are `s`, the ZIP 218
number is `s`, and the bundle has no output at all. -/
theorem ofCounts_spendsAndOutputs_secondStage_noOutputs (s : Nat) :
    ofCounts .spendsAndOutputs .secondStage s 0 =
      { spends := s, realOutputs := 0, dummyOutputs := 0, logicalActions := s,
        zip218Count := s } := by
  rw [ofCounts_spendsAndOutputs_secondStage, Nat.max_zero, Nat.add_zero]

/-- A non-empty action bundle in which a spend and an output can share an action. With `s`
spends and `o` real outputs, the bundle has `max (max s o) defaultPaddingMinimum` actions.
This number is both the logical actions and the ZIP 218 number. -/
theorem ofCounts_sharedActions (closure : Closure) {s o : Nat} (hne : 0 < s + o) :
    ofCounts .sharedActions closure s o =
      ofActions s o (max (max s o) defaultPaddingMinimum) := by
  have hnz : ¬ (s = 0 ∧ o = 0) := by omega
  simp only [ofCounts, ite_eq_right hnz]

/-- A non-empty action bundle in which a spend and a real output never share an action.
With `s` spends and `o` real outputs, the bundle has `max (s + o) defaultPaddingMinimum`
actions. This number is both the logical actions and the ZIP 218 number. -/
theorem ofCounts_separateActions (closure : Closure) {s o : Nat} (hne : 0 < s + o) :
    ofCounts .separateActions closure s o =
      ofActions s o (max (s + o) defaultPaddingMinimum) := by
  have hnz : ¬ (s = 0 ∧ o = 0) := by omega
  simp only [ofCounts, ite_eq_right hnz]

/-- The layout of an action bundle does not depend on the closure state of its value pool.
If `style` is not `spendsAndOutputs`, then the layout is the same for every two closure
states `closure` and `closure'`. -/
theorem ofCounts_closure_of_action {style : BundleStyle}
    (hstyle : style ≠ .spendsAndOutputs) (closure closure' : Closure) (s o : Nat) :
    ofCounts style closure s o = ofCounts style closure' s o := by
  cases style with
  | spendsAndOutputs => exact absurd rfl hstyle
  | sharedActions => rfl
  | separateActions => rfl

/-- An action bundle with `s` spends and no real output, for `0 < s`. The bundle has
`max s defaultPaddingMinimum` actions in both action styles. The minimum of the padding
holds also in a value pool in the second stage of closure. -/
theorem ofCounts_action_noOutputs {style : BundleStyle} {s : Nat}
    (hstyle : style ≠ .spendsAndOutputs) (closure : Closure) (hpos : 0 < s) :
    ofCounts style closure s 0 = ofActions s 0 (max s defaultPaddingMinimum) := by
  cases style with
  | spendsAndOutputs => exact absurd rfl hstyle
  | sharedActions =>
    rw [ofCounts_sharedActions _ (by omega), Nat.max_zero]
  | separateActions =>
    rw [ofCounts_separateActions _ (by omega), Nat.add_zero]

/-! ### Spends, real outputs and dummy outputs -/

/-- The layout of a bundle with `s` spends and `o` real outputs has `s` spends. -/
@[simp]
theorem spends_ofCounts (style : BundleStyle) (closure : Closure) (s o : Nat) :
    (ofCounts style closure s o).spends = s := by
  by_cases hz : s = 0 ∧ o = 0
  · obtain ⟨hs, ho⟩ := hz
    subst hs
    subst ho
    rfl
  · cases style <;> by_cases hc : closure = .secondStage <;>
      simp only [ofCounts, ofActions, ite_eq_right hz, hc, ite_true, ite_false]

/-- The layout of a bundle with `s` spends and `o` real outputs has `o` real outputs. -/
@[simp]
theorem realOutputs_ofCounts (style : BundleStyle) (closure : Closure) (s o : Nat) :
    (ofCounts style closure s o).realOutputs = o := by
  by_cases hz : s = 0 ∧ o = 0
  · obtain ⟨hs, ho⟩ := hz
    subst hs
    subst ho
    rfl
  · cases style <;> by_cases hc : closure = .secondStage <;>
      simp only [ofCounts, ofActions, ite_eq_right hz, hc, ite_true, ite_false]

/-- The outputs of a non-empty bundle with separate spends and outputs, in a value pool that
is not in the second stage of closure: the real outputs plus the dummy outputs are
`max o defaultPaddingMinimum`, for `o` real outputs. -/
theorem outputs_ofCounts_spendsAndOutputs {closure : Closure} {s o : Nat}
    (hne : 0 < s + o) (hclosure : closure ≠ .secondStage) :
    (ofCounts .spendsAndOutputs closure s o).realOutputs +
        (ofCounts .spendsAndOutputs closure s o).dummyOutputs =
      max o defaultPaddingMinimum := by
  rw [ofCounts_spendsAndOutputs hne hclosure]
  dsimp only
  omega

/-- The outputs of an action bundle: the real outputs plus the dummy outputs are the
actions, which are the logical actions of the bundle. -/
theorem outputs_ofCounts_action {style : BundleStyle} (hstyle : style ≠ .spendsAndOutputs)
    (closure : Closure) (s o : Nat) :
    (ofCounts style closure s o).realOutputs + (ofCounts style closure s o).dummyOutputs =
      (ofCounts style closure s o).logicalActions := by
  by_cases hz : s = 0 ∧ o = 0
  · obtain ⟨hs, ho⟩ := hz
    subst hs
    subst ho
    rfl
  · have hne : 0 < s + o := by omega
    cases style with
    | spendsAndOutputs => exact absurd rfl hstyle
    | sharedActions =>
      rw [ofCounts_sharedActions _ hne]
      simp only [ofActions]
      omega
    | separateActions =>
      rw [ofCounts_separateActions _ hne]
      simp only [ofActions]
      omega

/-- A bundle with separate spends and outputs, in a value pool in the second stage of
closure, has no dummy output. -/
theorem dummyOutputs_ofCounts_secondStage (s o : Nat) :
    (ofCounts .spendsAndOutputs .secondStage s o).dummyOutputs = 0 := by
  rw [ofCounts_spendsAndOutputs_secondStage]

/-- The logical actions of a bundle are the larger of its spends and its outputs with
padding. For every style, closure state, `s` spends and `o` real outputs, the logical
actions of the layout are `max` of its spends and of its real outputs plus its dummy
outputs. -/
theorem logicalActions_ofCounts (style : BundleStyle) (closure : Closure) (s o : Nat) :
    (ofCounts style closure s o).logicalActions =
      max (ofCounts style closure s o).spends
        ((ofCounts style closure s o).realOutputs + (ofCounts style closure s o).dummyOutputs) := by
  by_cases hz : s = 0 ∧ o = 0
  · obtain ⟨hs, ho⟩ := hz
    subst hs
    subst ho
    rfl
  · have hne : 0 < s + o := by omega
    cases style with
    | spendsAndOutputs =>
      by_cases hc : closure = .secondStage
      · subst hc
        rw [ofCounts_spendsAndOutputs_secondStage]
        dsimp only
        omega
      · rw [ofCounts_spendsAndOutputs hne hc]
        dsimp only
        omega
    | sharedActions =>
      rw [ofCounts_sharedActions _ hne]
      simp only [ofActions]
      omega
    | separateActions =>
      rw [ofCounts_separateActions _ hne]
      simp only [ofActions]
      omega

/-! ### Spends and the ZIP 218 number -/

/-- The ZIP 218 number of a bundle is at least its spends: with `s` spends and `o` real
outputs, `s` is at most the ZIP 218 number. -/
theorem spends_le_zip218Count_ofCounts (style : BundleStyle) (closure : Closure)
    (s o : Nat) : s ≤ (ofCounts style closure s o).zip218Count := by
  by_cases hz : s = 0 ∧ o = 0
  · omega
  · have hne : 0 < s + o := by omega
    cases style with
    | spendsAndOutputs =>
      by_cases hc : closure = .secondStage
      · subst hc
        rw [ofCounts_spendsAndOutputs_secondStage]
        dsimp only
        omega
      · rw [ofCounts_spendsAndOutputs hne hc]
        dsimp only
        omega
    | sharedActions =>
      rw [ofCounts_sharedActions _ hne]
      simp only [ofActions]
      omega
    | separateActions =>
      rw [ofCounts_separateActions _ hne]
      simp only [ofActions]
      omega

/-- When a builder pads the outputs of a bundle, the ZIP 218 number of the bundle is at
least its spends plus `defaultPaddingMinimum`, or the bundle is empty. With `s` spends and
`o` real outputs, `s` is at most the ZIP 218 number minus `defaultPaddingMinimum`. -/
theorem spends_le_zip218Count_sub_ofCounts {style : BundleStyle} {closure : Closure}
    (hpads : style.padsOutputs closure = true) (s o : Nat) :
    s ≤ (ofCounts style closure s o).zip218Count - defaultPaddingMinimum := by
  obtain ⟨hstyle, hc⟩ := (BundleStyle.padsOutputs_eq_true_iff style closure).mp hpads
  subst hstyle
  by_cases hz : s = 0 ∧ o = 0
  · omega
  · rw [ofCounts_spendsAndOutputs (by omega) hc]
    dsimp only
    omega

end BundleLayout
