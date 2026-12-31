import InputSelection.BundleLayout

/-!
# The numbers of one bundle when its counts grow

This module compares the numbers of two layouts of one bundle (`BundleLayout.NumbersLe`). It holds
the theorems that the numbers of a bundle do not fall when its counts grow, that they are at most
those of the form `BundleForm.padded` for the same counts
(`BundleLayout.numbersLe_realOutputsOnly_padded`), and the change of the numbers of a bundle with
one more spend. It defines the logical actions that the first spend adds to a bundle without spends
and real outputs (`BundleLayout.firstSpendActions`).

## One more spend

One more spend in a non-empty bundle adds at most one logical action. It adds exactly one in an
action bundle in which a spend and an output can share an action when the spends equal the actions
with padding, in an action bundle with separate actions when the spends plus the real outputs equal
the actions with padding, and in a bundle with separate spends and outputs when the spends are at
least the outputs with padding. The first spend of an empty bundle adds
`BundleLayout.firstSpendActions` logical actions. For the default padding
this number is at most `defaultPaddingMinimum`.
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

/-- The numbers of two action bundles with the same padding. Let `s ≤ s'`, `o ≤ o'`,
`r ≤ r'`, and `o' ≤ r'`. Then the numbers of `ofActions s' o' (padding.actions r')` are at
least those of `ofActions s o (padding.actions r)`. -/
theorem numbersLe_ofActions_actions (padding : BundlePadding) {s s' o o' r r' : Nat}
    (hs : s ≤ s') (ho : o ≤ o') (hr : r ≤ r') (hor : o' ≤ r') :
    NumbersLe (ofActions s o (padding.actions r)) (ofActions s' o' (padding.actions r')) := by
  have ha := padding.actions_le_actions hr
  have hle := padding.le_actions r
  have hle' := padding.le_actions r'
  constructor <;> simp only [ofActions] <;> omega

/-- The numbers of a bundle do not fall when its counts grow. For a fixed style, form and padding,
if `s ≤ s'` and `o ≤ o'`, then each number that `NumbersLe` compares is at most the same number with
`s'` spends and `o'` real outputs. -/
theorem numbersLe_ofCounts (style : BundleStyle) (form : BundleForm) (padding : BundlePadding)
    {s s' o o' : Nat} (hs : s ≤ s') (ho : o ≤ o') :
    NumbersLe (ofCounts style form padding s o) (ofCounts style form padding s' o') := by
  cases style with
  | spendsAndOutputs =>
    by_cases hz : s = 0 ∧ o = 0
    · obtain ⟨hs0, ho0⟩ := hz
      subst hs0
      subst ho0
      rw [ofCounts_empty (BundleStyle.requiresBundle_spendsAndOutputs padding)]
      exact ⟨Nat.zero_le _, Nat.zero_le _, Nat.zero_le _, Nat.zero_le _, Nat.zero_le _⟩
    · have hne : 0 < s + o := by omega
      have hne' : 0 < s' + o' := by omega
      cases form with
      | realOutputsOnly =>
        rw [ofCounts_spendsAndOutputs_realOutputsOnly, ofCounts_spendsAndOutputs_realOutputsOnly]
        constructor <;> dsimp only <;> omega
      | padded =>
        rw [ofCounts_spendsAndOutputs_padded hne, ofCounts_spendsAndOutputs_padded hne']
        constructor <;> dsimp only <;> omega
  | sharedActions =>
    exact numbersLe_ofActions_actions padding hs ho (by omega) (by omega)
  | separateActions =>
    exact numbersLe_ofActions_actions padding hs ho (by omega) (by omega)

/-- The numbers of a bundle in the form `realOutputsOnly` are at most its numbers in the form
`padded`, for the same style, padding, spends and real outputs. For an action style, the two layouts
are equal. -/
theorem numbersLe_realOutputsOnly_padded (style : BundleStyle) (padding : BundlePadding)
    (s o : Nat) :
    NumbersLe (ofCounts style .realOutputsOnly padding s o)
      (ofCounts style .padded padding s o) := by
  cases style with
  | spendsAndOutputs =>
    by_cases hz : s = 0 ∧ o = 0
    · obtain ⟨rfl, rfl⟩ := hz
      exact NumbersLe.refl _
    · rw [ofCounts_spendsAndOutputs_realOutputsOnly, ofCounts_spendsAndOutputs_padded (by omega)]
      constructor <;> dsimp only <;> omega
  | sharedActions => exact NumbersLe.refl _
  | separateActions => exact NumbersLe.refl _

/-! ### One more spend -/

/-- One more spend in a non-empty bundle adds at most one logical action. For every style, form and
padding, if `0 < s + o`, then the logical actions with `s + 1` spends and `o` real outputs are at
most the logical actions with `s` spends, plus 1. -/
theorem logicalActions_ofCounts_succ_le (style : BundleStyle) (form : BundleForm)
    (padding : BundlePadding) {s o : Nat} (hne : 0 < s + o) :
    (ofCounts style form padding (s + 1) o).logicalActions ≤
      (ofCounts style form padding s o).logicalActions + 1 := by
  have hne' : 0 < s + 1 + o := by omega
  cases style with
  | spendsAndOutputs =>
    cases form with
    | realOutputsOnly =>
      rw [ofCounts_spendsAndOutputs_realOutputsOnly, ofCounts_spendsAndOutputs_realOutputsOnly]
      dsimp only
      omega
    | padded =>
      rw [ofCounts_spendsAndOutputs_padded hne, ofCounts_spendsAndOutputs_padded hne']
      dsimp only
      omega
  | sharedActions =>
    rw [ofCounts_sharedActions _ _ hne, ofCounts_sharedActions _ _ hne']
    simp only [ofActions]
    omega
  | separateActions =>
    rw [ofCounts_separateActions _ _ hne, ofCounts_separateActions _ _ hne']
    simp only [ofActions]
    omega

/-- One more spend in a non-empty bundle adds no logical action or exactly one. For every style,
form and padding, if `0 < s + o`, then the logical actions with `s + 1` spends and `o` real outputs
are the logical actions with `s` spends, or those plus 1. -/
theorem logicalActions_ofCounts_succ_eq_or (style : BundleStyle) (form : BundleForm)
    (padding : BundlePadding) {s o : Nat} (hne : 0 < s + o) :
    (ofCounts style form padding (s + 1) o).logicalActions =
        (ofCounts style form padding s o).logicalActions ∨
      (ofCounts style form padding (s + 1) o).logicalActions =
        (ofCounts style form padding s o).logicalActions + 1 := by
  have hle := (numbersLe_ofCounts style form padding (Nat.le_add_right s 1) (Nat.le_refl o)
    ).logicalActions_le
  have hsucc := logicalActions_ofCounts_succ_le style form padding hne
  omega

/-- One more spend in a non-empty action bundle in which a spend and an output can share an action
adds a logical action exactly when the spends of the bundle equal its actions with padding. With
`s` spends, `o` real outputs and `0 < s + o`, the logical actions with `s + 1` spends are the
logical actions with `s` spends plus 1 exactly when `s` equals the logical actions with `s`
spends. -/
theorem logicalActions_succ_sharedActions_iff (form : BundleForm) (padding : BundlePadding)
    {s o : Nat} (hne : 0 < s + o) :
    (ofCounts .sharedActions form padding (s + 1) o).logicalActions =
        (ofCounts .sharedActions form padding s o).logicalActions + 1 ↔
      s = (ofCounts .sharedActions form padding s o).logicalActions := by
  rw [ofCounts_sharedActions _ _ (by omega), ofCounts_sharedActions _ _ hne]
  simp only [ofActions]
  omega

/-- One more spend in a non-empty action bundle in which a spend and a real output never share an
action adds a logical action exactly when the spends plus the real outputs of the bundle equal its
actions with padding. With `s` spends, `o` real outputs and `0 < s + o`, the logical actions with
`s + 1` spends are the logical actions with `s` spends plus 1 exactly when `s + o` equals the
logical actions with `s` spends. -/
theorem logicalActions_succ_separateActions_iff (form : BundleForm) (padding : BundlePadding)
    {s o : Nat} (hne : 0 < s + o) :
    (ofCounts .separateActions form padding (s + 1) o).logicalActions =
        (ofCounts .separateActions form padding s o).logicalActions + 1 ↔
      s + o = (ofCounts .separateActions form padding s o).logicalActions := by
  rw [ofCounts_separateActions _ _ (by omega), ofCounts_separateActions _ _ hne]
  simp only [ofActions]
  omega

/-- One more spend in a non-empty bundle with separate spends and outputs adds a logical action
exactly when the spends of the bundle are at least its real outputs plus its dummy outputs. With `s`
spends, `o` real outputs and `0 < s + o`, the logical actions with `s + 1` spends are the logical
actions with `s` spends plus 1 exactly when the real outputs plus the dummy outputs of the bundle
with `s` spends are at most `s`. -/
theorem logicalActions_succ_spendsAndOutputs_iff (form : BundleForm) (padding : BundlePadding)
    {s o : Nat} (hne : 0 < s + o) :
    (ofCounts .spendsAndOutputs form padding (s + 1) o).logicalActions =
        (ofCounts .spendsAndOutputs form padding s o).logicalActions + 1 ↔
      (ofCounts .spendsAndOutputs form padding s o).realOutputs +
          (ofCounts .spendsAndOutputs form padding s o).dummyOutputs ≤ s := by
  cases form with
  | realOutputsOnly =>
    rw [ofCounts_spendsAndOutputs_realOutputsOnly, ofCounts_spendsAndOutputs_realOutputsOnly]
    dsimp only
    omega
  | padded =>
    rw [ofCounts_spendsAndOutputs_padded hne, ofCounts_spendsAndOutputs_padded (by omega)]
    dsimp only
    omega

/-- One more spend in a non-empty bundle with separate spends and outputs adds exactly one to the
ZIP 218 number. With `s` spends, `o` real outputs and `0 < s + o`, the ZIP 218 number with `s + 1`
spends is the ZIP 218 number with `s` spends plus 1. -/
theorem zip218Count_succ_spendsAndOutputs (form : BundleForm) (padding : BundlePadding)
    {s o : Nat} (hne : 0 < s + o) :
    (ofCounts .spendsAndOutputs form padding (s + 1) o).zip218Count =
      (ofCounts .spendsAndOutputs form padding s o).zip218Count + 1 := by
  cases form with
  | realOutputsOnly =>
    rw [ofCounts_spendsAndOutputs_realOutputsOnly, ofCounts_spendsAndOutputs_realOutputsOnly]
    dsimp only
    omega
  | padded =>
    rw [ofCounts_spendsAndOutputs_padded hne, ofCounts_spendsAndOutputs_padded (by omega)]
    dsimp only
    omega

/-- One more spend in a non-empty bundle adds at most one to the ZIP 218 number. For every style,
form and padding, if `0 < s + o`, then the ZIP 218 number with `s + 1` spends and `o` real outputs
is at most the ZIP 218 number with `s` spends, plus 1. -/
theorem zip218Count_ofCounts_succ_le (style : BundleStyle) (form : BundleForm)
    (padding : BundlePadding) {s o : Nat} (hne : 0 < s + o) :
    (ofCounts style form padding (s + 1) o).zip218Count ≤
      (ofCounts style form padding s o).zip218Count + 1 := by
  have hne' : 0 < s + 1 + o := by omega
  cases style with
  | spendsAndOutputs =>
    cases form with
    | realOutputsOnly =>
      rw [ofCounts_spendsAndOutputs_realOutputsOnly, ofCounts_spendsAndOutputs_realOutputsOnly]
      dsimp only
      omega
    | padded =>
      rw [ofCounts_spendsAndOutputs_padded hne, ofCounts_spendsAndOutputs_padded hne']
      dsimp only
      omega
  | sharedActions =>
    rw [zip218Count_eq_logicalActions_of_action (by decide),
      zip218Count_eq_logicalActions_of_action (by decide)]
    exact logicalActions_ofCounts_succ_le .sharedActions form padding hne
  | separateActions =>
    rw [zip218Count_eq_logicalActions_of_action (by decide),
      zip218Count_eq_logicalActions_of_action (by decide)]
    exact logicalActions_ofCounts_succ_le .separateActions form padding hne

/-- The first spend of an empty bundle adds at most `defaultPaddingMinimum` logical actions,
when the minimum of the padding of an action bundle is at most `defaultPaddingMinimum`. Let
`padding.minimum ≤ defaultPaddingMinimum` when a builder takes a padding argument for `style`.
Then a bundle with 1 spend and no real output has at most `defaultPaddingMinimum` logical
actions. -/
theorem logicalActions_ofCounts_one_zero_le {style : BundleStyle} {padding : BundlePadding}
    (hmin : style.takesPadding = true → padding.minimum ≤ defaultPaddingMinimum)
    (form : BundleForm) :
    (ofCounts style form padding 1 0).logicalActions ≤ defaultPaddingMinimum := by
  have hd : defaultPaddingMinimum = 2 := rfl
  cases style with
  | spendsAndOutputs =>
    cases form with
    | realOutputsOnly =>
      rw [ofCounts_spendsAndOutputs_realOutputsOnly_noOutputs]
      dsimp only
      omega
    | padded =>
      rw [ofCounts_spendsAndOutputs_padded (by decide)]
      dsimp only
      omega
  | sharedActions =>
    have hm := hmin rfl
    rw [ofCounts_action_noOutputs (by decide) form padding (by decide)]
    simp only [ofActions]
    omega
  | separateActions =>
    have hm := hmin rfl
    rw [ofCounts_action_noOutputs (by decide) form padding (by decide)]
    simp only [ofActions]
    omega

/-- The first spend of an empty bundle whose outputs a builder pads adds exactly
`defaultPaddingMinimum` logical actions. -/
theorem logicalActions_ofCounts_one_zero_of_padsOutputs {style : BundleStyle}
    {form : BundleForm} (hpads : style.padsOutputs form = true) (padding : BundlePadding) :
    (ofCounts style form padding 1 0).logicalActions = defaultPaddingMinimum := by
  obtain ⟨rfl, rfl⟩ := (BundleStyle.padsOutputs_eq_true_iff style form).mp hpads
  rw [ofCounts_spendsAndOutputs_padded (by decide)]
  rfl

/-- An action bundle with one spend and no real output has `max 1 padding.minimum` logical actions,
in both forms. -/
theorem logicalActions_ofCounts_one_zero_of_action {style : BundleStyle}
    (hstyle : style ≠ .spendsAndOutputs) (form : BundleForm) (padding : BundlePadding) :
    (ofCounts style form padding 1 0).logicalActions = max 1 padding.minimum := by
  rw [ofCounts_action_noOutputs hstyle form padding (by decide)]
  rfl

/-- The logical actions that the first spend adds to a bundle without spends and real outputs. The
argument `style` is the style of the bundle, `form` is its form, and `padding` is the padding that
the caller passes for its value pool. The result is the logical actions of the bundle with 1 spend
and no real output, minus the logical actions of the bundle with no spend and no real output. -/
def firstSpendActions (style : BundleStyle) (form : BundleForm) (padding : BundlePadding) :
    Nat :=
  (ofCounts style form padding 1 0).logicalActions -
    (ofCounts style form padding 0 0).logicalActions

/-- The first spend of a bundle without spends and real outputs adds exactly
`firstSpendActions style form padding` logical actions. -/
theorem logicalActions_ofCounts_one_zero_eq (style : BundleStyle) (form : BundleForm)
    (padding : BundlePadding) :
    (ofCounts style form padding 1 0).logicalActions =
      (ofCounts style form padding 0 0).logicalActions +
        firstSpendActions style form padding := by
  have h := (numbersLe_ofCounts style form padding (Nat.zero_le 1) (Nat.le_refl 0))
    |>.logicalActions_le
  unfold firstSpendActions
  omega

/-- One more spend adds at most `max 1 (firstSpendActions style form padding)` logical actions, in
an empty or a non-empty bundle, for every padding. -/
theorem logicalActions_ofCounts_succ_le_firstSpend (style : BundleStyle) (form : BundleForm)
    (padding : BundlePadding) (s o : Nat) :
    (ofCounts style form padding (s + 1) o).logicalActions ≤
      (ofCounts style form padding s o).logicalActions +
        max 1 (firstSpendActions style form padding) := by
  by_cases hz : s = 0 ∧ o = 0
  · obtain ⟨hs, ho⟩ := hz
    subst hs
    subst ho
    have h := logicalActions_ofCounts_one_zero_eq style form padding
    rw [Nat.zero_add]
    omega
  · have h := logicalActions_ofCounts_succ_le style form padding (s := s) (o := o) (by omega)
    omega

/-- One more spend adds at most `defaultPaddingMinimum` logical actions, in an empty or a non-empty
bundle, when the first spend adds at most that many. Let
`firstSpendActions style form padding ≤ defaultPaddingMinimum`. Then, for all `s` and `o`, the
logical actions with `s + 1` spends are at most the logical actions with `s` spends, plus
`defaultPaddingMinimum`. -/
theorem logicalActions_ofCounts_succ_le_padding {style : BundleStyle} {form : BundleForm}
    {padding : BundlePadding}
    (hfirst : firstSpendActions style form padding ≤ defaultPaddingMinimum) (s o : Nat) :
    (ofCounts style form padding (s + 1) o).logicalActions ≤
      (ofCounts style form padding s o).logicalActions + defaultPaddingMinimum := by
  have h := logicalActions_ofCounts_succ_le_firstSpend style form padding s o
  have hd : defaultPaddingMinimum = 2 := rfl
  omega

/-- A non-empty bundle in the form `padded` has at least the larger of 1 and the padding minimum as
its logical actions. For every style and padding, if `0 < s + o`, then the bundle with `s` spends
and `o` real outputs has at least `max 1 (style.paddingMinimum padding)` logical actions. -/
theorem padding_le_logicalActions_ofCounts {s o : Nat}
    (hne : 0 < s + o) (style : BundleStyle) (padding : BundlePadding) :
    max 1 (style.paddingMinimum padding) ≤
      (ofCounts style .padded padding s o).logicalActions := by
  have hd : defaultPaddingMinimum = 2 := rfl
  cases style with
  | spendsAndOutputs =>
    rw [ofCounts_spendsAndOutputs_padded hne, BundleStyle.paddingMinimum_of_not_takesPadding rfl]
    show max 1 defaultPaddingMinimum ≤ max s (max o defaultPaddingMinimum)
    omega
  | sharedActions =>
    rw [ofCounts_sharedActions _ _ hne, BundleStyle.paddingMinimum_of_takesPadding rfl]
    simp only [ofActions]
    omega
  | separateActions =>
    rw [ofCounts_separateActions _ _ hne, BundleStyle.paddingMinimum_of_takesPadding rfl]
    simp only [ofActions]
    omega

/-- The first spend of an empty bundle adds at most `1 + defaultPaddingMinimum` to the
ZIP 218 number, when the minimum of the padding of an action bundle is at most
`1 + defaultPaddingMinimum`. Let `padding.minimum ≤ 1 + defaultPaddingMinimum` when a builder
takes a padding argument for `style`. Then a bundle with 1 spend and no real output has a
ZIP 218 number of at most `1 + defaultPaddingMinimum`. -/
theorem zip218Count_ofCounts_one_zero_le {style : BundleStyle} {padding : BundlePadding}
    (hmin : style.takesPadding = true → padding.minimum ≤ 1 + defaultPaddingMinimum)
    (form : BundleForm) :
    (ofCounts style form padding 1 0).zip218Count ≤ 1 + defaultPaddingMinimum := by
  have hd : defaultPaddingMinimum = 2 := rfl
  cases style with
  | spendsAndOutputs =>
    cases form with
    | realOutputsOnly =>
      rw [ofCounts_spendsAndOutputs_realOutputsOnly_noOutputs]
      dsimp only
      omega
    | padded =>
      rw [ofCounts_spendsAndOutputs_padded (by decide)]
      dsimp only
      omega
  | sharedActions =>
    have hm := hmin rfl
    rw [ofCounts_action_noOutputs (by decide) form padding (by decide)]
    simp only [ofActions]
    omega
  | separateActions =>
    have hm := hmin rfl
    rw [ofCounts_action_noOutputs (by decide) form padding (by decide)]
    simp only [ofActions]
    omega

/-- With the first spend of an empty bundle whose outputs a builder pads, the ZIP 218
number is `1 + defaultPaddingMinimum`: one spend and `defaultPaddingMinimum` dummy
outputs. -/
theorem zip218Count_ofCounts_one_zero_of_padsOutputs {style : BundleStyle}
    {form : BundleForm} (hpads : style.padsOutputs form = true) (padding : BundlePadding) :
    (ofCounts style form padding 1 0).zip218Count = 1 + defaultPaddingMinimum := by
  obtain ⟨rfl, rfl⟩ := (BundleStyle.padsOutputs_eq_true_iff style form).mp hpads
  rw [ofCounts_spendsAndOutputs_padded (by decide)]
  rfl

/-- An action bundle with one spend and no real output has the ZIP 218 number
`max 1 padding.minimum`, in both forms. -/
theorem zip218Count_ofCounts_one_zero_of_action {style : BundleStyle}
    (hstyle : style ≠ .spendsAndOutputs) (form : BundleForm) (padding : BundlePadding) :
    (ofCounts style form padding 1 0).zip218Count = max 1 padding.minimum := by
  rw [ofCounts_action_noOutputs hstyle form padding (by decide)]
  rfl

/-- One more spend adds at most `1 + defaultPaddingMinimum` to the ZIP 218 number, in an empty or a
non-empty bundle, when the first spend adds at most that many logical actions. Let
`firstSpendActions style form padding ≤ 1 + defaultPaddingMinimum`. Then, for all `s` and `o`, the
ZIP 218 number with `s + 1` spends is at most the ZIP 218 number with `s` spends, plus
`1 + defaultPaddingMinimum`. -/
theorem zip218Count_ofCounts_succ_le_padding {style : BundleStyle} {form : BundleForm}
    {padding : BundlePadding}
    (hfirst : firstSpendActions style form padding ≤ 1 + defaultPaddingMinimum) (s o : Nat) :
    (ofCounts style form padding (s + 1) o).zip218Count ≤
      (ofCounts style form padding s o).zip218Count + (1 + defaultPaddingMinimum) := by
  by_cases hz : s = 0 ∧ o = 0
  · obtain ⟨hs, ho⟩ := hz
    subst hs
    subst ho
    by_cases hstyle : style = .spendsAndOutputs
    · subst hstyle
      have h := zip218Count_ofCounts_one_zero_le (style := .spendsAndOutputs) (padding := padding)
        (fun h => absurd h (by decide)) form
      rw [ofCounts_empty (BundleStyle.requiresBundle_spendsAndOutputs padding)]
      exact h
    · have h := logicalActions_ofCounts_one_zero_eq style form padding
      rw [Nat.zero_add, zip218Count_eq_logicalActions_of_action hstyle,
        zip218Count_eq_logicalActions_of_action hstyle]
      omega
  · have h := zip218Count_ofCounts_succ_le style form padding (s := s) (o := o) (by omega)
    omega

end BundleLayout

end InputSelection
