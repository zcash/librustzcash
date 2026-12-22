import InputSelection.Closure

/-!
# The layout of one shielded bundle

This module defines the styles of a shielded bundle (`BundleStyle`), the layout of one
bundle (`BundleLayout`), and the layout of one bundle as a function of its counts
(`BundleLayout.ofCounts`). It also defines whether a builder must build the bundle of a
value pool with its outputs enabled (`outputsEnabled`).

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

## One more spend

One more spend in a non-empty bundle adds at most one logical action. The first spend of
an empty bundle adds at most `defaultPaddingMinimum` logical actions. It adds exactly
`defaultPaddingMinimum` to a bundle whose outputs a builder pads, and to an action bundle
of either style. It adds one logical action to a bundle with separate spends and outputs
in a value pool in the second stage of closure.
-/

namespace InputSelection

/-! ## Bundle styles -/

/-- The default padding minimum of a builder: 2. A builder with the default padding gives a
non-empty action bundle at least 2 actions. It gives a non-empty bundle with separate
spends and outputs at least 2 outputs, except in a value pool in the second stage of
closure, where the builder adds no dummy output. The first spend of an empty bundle therefore adds
at most 2 logical actions: exactly 2 for a bundle whose outputs a builder pads and for an
action bundle, and 1 for a bundle with separate spends and outputs in the second stage of
closure. The value is `MIN_SHIELDED_OUTPUTS` of `sapling-crypto` and `DEFAULT_MIN_ACTIONS`
of `orchard`. -/
def defaultPaddingMinimum : Nat := 2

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

/-! ### Growth in the counts -/

/-- The numbers of the layout `b'` are at least those of the layout `b`: the spends, the
real outputs, the real outputs plus the dummy outputs, the logical actions and the ZIP 218
number. The dummy outputs alone are not compared. -/
structure NumbersLe (b b' : BundleLayout) : Prop where
  /-- The spends of `b` are at most those of `b'`. -/
  spends_le : b.spends ≤ b'.spends
  /-- The real outputs of `b` are at most those of `b'`. -/
  realOutputs_le : b.realOutputs ≤ b'.realOutputs
  /-- The real outputs plus the dummy outputs of `b` are at most those of `b'`. -/
  outputs_le : b.realOutputs + b.dummyOutputs ≤ b'.realOutputs + b'.dummyOutputs
  /-- The logical actions of `b` are at most those of `b'`. -/
  logicalActions_le : b.logicalActions ≤ b'.logicalActions
  /-- The ZIP 218 number of `b` is at most that of `b'`. -/
  zip218Count_le : b.zip218Count ≤ b'.zip218Count

/-- Every number of `b` that `NumbersLe` compares is at most itself. -/
theorem NumbersLe.refl (b : BundleLayout) : NumbersLe b b :=
  ⟨Nat.le_refl _, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩

/-- `NumbersLe` is transitive: if the numbers of `b'` are at least those of `b`, and the
numbers of `b''` are at least those of `b'`, then the numbers of `b''` are at least those
of `b`. -/
theorem NumbersLe.trans {b b' b'' : BundleLayout} (h : NumbersLe b b')
    (h' : NumbersLe b' b'') : NumbersLe b b'' :=
  ⟨Nat.le_trans h.spends_le h'.spends_le, Nat.le_trans h.realOutputs_le h'.realOutputs_le,
    Nat.le_trans h.outputs_le h'.outputs_le,
    Nat.le_trans h.logicalActions_le h'.logicalActions_le,
    Nat.le_trans h.zip218Count_le h'.zip218Count_le⟩

/-- The numbers of a bundle do not fall when its counts grow. For a fixed style and closure
state, if `s ≤ s'` and `o ≤ o'`, then each number that `NumbersLe` compares is at most the
same number with `s'` spends and `o'` real outputs. -/
theorem numbersLe_ofCounts (style : BundleStyle) (closure : Closure) {s s' o o' : Nat}
    (hs : s ≤ s') (ho : o ≤ o') :
    NumbersLe (ofCounts style closure s o) (ofCounts style closure s' o') := by
  by_cases hz : s = 0 ∧ o = 0
  · obtain ⟨hs0, ho0⟩ := hz
    subst hs0
    subst ho0
    rw [ofCounts_empty]
    exact ⟨Nat.zero_le _, Nat.zero_le _, Nat.zero_le _, Nat.zero_le _, Nat.zero_le _⟩
  · have hne : 0 < s + o := by omega
    have hne' : 0 < s' + o' := by omega
    cases style with
    | spendsAndOutputs =>
      by_cases hc : closure = .secondStage
      · subst hc
        rw [ofCounts_spendsAndOutputs_secondStage, ofCounts_spendsAndOutputs_secondStage]
        constructor <;> dsimp only <;> omega
      · rw [ofCounts_spendsAndOutputs hne hc, ofCounts_spendsAndOutputs hne' hc]
        constructor <;> dsimp only <;> omega
    | sharedActions =>
      rw [ofCounts_sharedActions _ hne, ofCounts_sharedActions _ hne']
      constructor <;> simp only [ofActions] <;> omega
    | separateActions =>
      rw [ofCounts_separateActions _ hne, ofCounts_separateActions _ hne']
      constructor <;> simp only [ofActions] <;> omega

/-! ### One more spend -/

/-- One more spend in a non-empty bundle adds at most one logical action. For every style
and closure state, if `0 < s + o`, then the logical actions with `s + 1` spends and `o`
real outputs are at most the logical actions with `s` spends, plus 1. -/
theorem logicalActions_ofCounts_succ_le (style : BundleStyle) (closure : Closure)
    {s o : Nat} (hne : 0 < s + o) :
    (ofCounts style closure (s + 1) o).logicalActions ≤
      (ofCounts style closure s o).logicalActions + 1 := by
  have hne' : 0 < s + 1 + o := by omega
  cases style with
  | spendsAndOutputs =>
    by_cases hc : closure = .secondStage
    · subst hc
      rw [ofCounts_spendsAndOutputs_secondStage, ofCounts_spendsAndOutputs_secondStage]
      dsimp only
      omega
    · rw [ofCounts_spendsAndOutputs hne hc, ofCounts_spendsAndOutputs hne' hc]
      dsimp only
      omega
  | sharedActions =>
    rw [ofCounts_sharedActions _ hne, ofCounts_sharedActions _ hne']
    simp only [ofActions]
    omega
  | separateActions =>
    rw [ofCounts_separateActions _ hne, ofCounts_separateActions _ hne']
    simp only [ofActions]
    omega

/-- One more spend in a non-empty bundle adds at most one to the ZIP 218 number. For every
style and closure state, if `0 < s + o`, then the ZIP 218 number with `s + 1` spends and
`o` real outputs is at most the ZIP 218 number with `s` spends, plus 1. -/
theorem zip218Count_ofCounts_succ_le (style : BundleStyle) (closure : Closure)
    {s o : Nat} (hne : 0 < s + o) :
    (ofCounts style closure (s + 1) o).zip218Count ≤
      (ofCounts style closure s o).zip218Count + 1 := by
  have hne' : 0 < s + 1 + o := by omega
  cases style with
  | spendsAndOutputs =>
    by_cases hc : closure = .secondStage
    · subst hc
      rw [ofCounts_spendsAndOutputs_secondStage, ofCounts_spendsAndOutputs_secondStage]
      dsimp only
      omega
    · rw [ofCounts_spendsAndOutputs hne hc, ofCounts_spendsAndOutputs hne' hc]
      dsimp only
      omega
  | sharedActions =>
    rw [ofCounts_sharedActions _ hne, ofCounts_sharedActions _ hne']
    simp only [ofActions]
    omega
  | separateActions =>
    rw [ofCounts_separateActions _ hne, ofCounts_separateActions _ hne']
    simp only [ofActions]
    omega

/-- The first spend of an empty bundle adds at most `defaultPaddingMinimum` logical
actions. For every style and closure state, a bundle with 1 spend and no real output has
at most `defaultPaddingMinimum` logical actions. -/
theorem logicalActions_ofCounts_one_zero_le (style : BundleStyle) (closure : Closure) :
    (ofCounts style closure 1 0).logicalActions ≤ defaultPaddingMinimum := by
  cases style <;> by_cases hc : closure = .secondStage <;>
    simp only [ofCounts, ofActions, defaultPaddingMinimum, hc, ite_true, ite_false] <;>
    decide

/-- The first spend of an empty bundle whose outputs a builder pads adds exactly
`defaultPaddingMinimum` logical actions. -/
theorem logicalActions_ofCounts_one_zero_of_padsOutputs {style : BundleStyle}
    {closure : Closure} (hpads : style.padsOutputs closure = true) :
    (ofCounts style closure 1 0).logicalActions = defaultPaddingMinimum := by
  obtain ⟨hstyle, hc⟩ := (BundleStyle.padsOutputs_eq_true_iff style closure).mp hpads
  subst hstyle
  rw [ofCounts_spendsAndOutputs (by decide) hc]
  rfl

/-- The first spend of an empty action bundle adds exactly `defaultPaddingMinimum` logical
actions, in every closure state. -/
theorem logicalActions_ofCounts_one_zero_of_action {style : BundleStyle}
    (hstyle : style ≠ .spendsAndOutputs) (closure : Closure) :
    (ofCounts style closure 1 0).logicalActions = defaultPaddingMinimum := by
  rw [ofCounts_action_noOutputs hstyle closure (by decide)]
  rfl

/-- One more spend adds at most `defaultPaddingMinimum` logical actions, in an empty or a
non-empty bundle. For every style, closure state, `s` and `o`, the logical actions with
`s + 1` spends are at most the logical actions with `s` spends, plus
`defaultPaddingMinimum`. -/
theorem logicalActions_ofCounts_succ_le_padding (style : BundleStyle) (closure : Closure)
    (s o : Nat) :
    (ofCounts style closure (s + 1) o).logicalActions ≤
      (ofCounts style closure s o).logicalActions + defaultPaddingMinimum := by
  by_cases hz : s = 0 ∧ o = 0
  · obtain ⟨hs, ho⟩ := hz
    subst hs
    subst ho
    have h := logicalActions_ofCounts_one_zero_le style closure
    rw [ofCounts_empty]
    exact h
  · have h := logicalActions_ofCounts_succ_le style closure (s := s) (o := o) (by omega)
    have hp : 1 ≤ defaultPaddingMinimum := by decide
    omega

/-- A non-empty bundle outside the second stage of closure has at least
`defaultPaddingMinimum` logical actions. For every style, if `0 < s + o` and the closure
state is not the second stage of closure, then the bundle with `s` spends and `o` real
outputs has at least `defaultPaddingMinimum` logical actions. -/
theorem padding_le_logicalActions_ofCounts {closure : Closure} {s o : Nat}
    (hne : 0 < s + o) (hclosure : closure ≠ .secondStage) (style : BundleStyle) :
    defaultPaddingMinimum ≤ (ofCounts style closure s o).logicalActions := by
  cases style with
  | spendsAndOutputs =>
    rw [ofCounts_spendsAndOutputs hne hclosure]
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

/-- The first spend of an empty bundle adds at most `1 + defaultPaddingMinimum` to the
ZIP 218 number. For every style and closure state, a bundle with 1 spend and no real output
has a ZIP 218 number of at most `1 + defaultPaddingMinimum`. -/
theorem zip218Count_ofCounts_one_zero_le (style : BundleStyle) (closure : Closure) :
    (ofCounts style closure 1 0).zip218Count ≤ 1 + defaultPaddingMinimum := by
  cases style <;> by_cases hc : closure = .secondStage <;>
    simp only [ofCounts, ofActions, defaultPaddingMinimum, hc, ite_true, ite_false] <;>
    decide

/-- With the first spend of an empty bundle whose outputs a builder pads, the ZIP 218
number is `1 + defaultPaddingMinimum`: one spend and `defaultPaddingMinimum` dummy
outputs. -/
theorem zip218Count_ofCounts_one_zero_of_padsOutputs {style : BundleStyle}
    {closure : Closure} (hpads : style.padsOutputs closure = true) :
    (ofCounts style closure 1 0).zip218Count = 1 + defaultPaddingMinimum := by
  obtain ⟨hstyle, hc⟩ := (BundleStyle.padsOutputs_eq_true_iff style closure).mp hpads
  subst hstyle
  rw [ofCounts_spendsAndOutputs (by decide) hc]
  rfl

/-- With the first spend of an empty action bundle, the ZIP 218 number is
`defaultPaddingMinimum`, in every closure state. -/
theorem zip218Count_ofCounts_one_zero_of_action {style : BundleStyle}
    (hstyle : style ≠ .spendsAndOutputs) (closure : Closure) :
    (ofCounts style closure 1 0).zip218Count = defaultPaddingMinimum := by
  rw [ofCounts_action_noOutputs hstyle closure (by decide)]
  rfl

/-- One more spend adds at most `1 + defaultPaddingMinimum` to the ZIP 218 number, in an
empty or a non-empty bundle. For every style, closure state, `s` and `o`, the ZIP 218
number with `s + 1` spends is at most the ZIP 218 number with `s` spends, plus
`1 + defaultPaddingMinimum`. -/
theorem zip218Count_ofCounts_succ_le_padding (style : BundleStyle) (closure : Closure)
    (s o : Nat) :
    (ofCounts style closure (s + 1) o).zip218Count ≤
      (ofCounts style closure s o).zip218Count + (1 + defaultPaddingMinimum) := by
  by_cases hz : s = 0 ∧ o = 0
  · obtain ⟨hs, ho⟩ := hz
    subst hs
    subst ho
    have h := zip218Count_ofCounts_one_zero_le style closure
    rw [ofCounts_empty]
    exact h
  · have h := zip218Count_ofCounts_succ_le style closure (s := s) (o := o) (by omega)
    omega

end BundleLayout
