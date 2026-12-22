import InputSelection.BundleLayout

/-!
# The numbers of one bundle when its counts grow

This module compares the numbers of two layouts of one bundle (`BundleLayout.NumbersLe`). It
holds the theorems that the numbers of a bundle do not fall when its counts grow, and the
change of the numbers of a bundle with one more spend.

## One more spend

One more spend in a non-empty bundle adds at most one logical action. The first spend of
an empty bundle adds at most `defaultPaddingMinimum` logical actions. It adds exactly
`defaultPaddingMinimum` to a bundle whose outputs a builder pads, and to an action bundle
of either style. It adds one logical action to a bundle with separate spends and outputs
in a value pool in the second stage of closure.
-/

namespace InputSelection

namespace BundleLayout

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

end InputSelection
