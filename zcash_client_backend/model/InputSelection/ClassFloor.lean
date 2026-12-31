import InputSelection.ModeFee

/-!
# The floor of an input class

This module defines the floor of an input class (`LayoutContext.classFloor`): the floor of the fee
rule for the notes of a value pool, and for a transparent input class the floor of the rule for an
input of the size of that class (`FeeRule.transparentInputFloor`). It holds these theorems:

* under a fixed rule, the floor of every input class is 0 (`LayoutContext.classFloor_fixed`);
* one more input of a transparent input class leaves every shielded bundle unchanged when the forms
  of the bundles stay the same (`LayoutContext.layout_shielded_addOne_transparent`), and adds no
  logical action to the shielded bundles in any case
  (`LayoutContext.logicalActions_layout_addOne_transparent_le`);
* it adds one input of the class to the transparent part
  (`LayoutContext.layout_transparent_addOne`), so the transparent input bytes grow by the size of
  the class (`LayoutContext.layout_totalInputBytes_addOne`);
* with one more input of a transparent input class, the mode fee is at most the mode fee before
  plus the floor of the class, also for the first input of the class
  (`LayoutContext.modeFeeUnder_addOne_transparent_le`);
* with one more input of an input class that is already a source, or of a transparent input class,
  the mode fee is at most the mode fee before plus the floor of the class
  (`LayoutContext.modeFeeUnder_addOne_le_classFloor`);
* for a transparent input class, for some spend counts with an input of the class, the mode fee with
  one more input is the mode fee before plus exactly the floor
  (`LayoutContext.exists_modeFeeUnder_addOne_eq_classFloor`), so no smaller number is such a bound
  for all spend counts (`LayoutContext.classFloor_le_of_forall`).

The spend counts of the witness of the attainment need not be those of a candidate of the search.
-/

namespace InputSelection

namespace LayoutContext

/-! ## One more input of a transparent input class -/

/-- One more input of the transparent input class `t` leaves the shielded bundle of every value pool
unchanged, when the forms of the bundles stay the same. The forms stay the same when `t` is a source
class (`LayoutContext.form_addOne_of_pos`). -/
theorem layout_shielded_addOne_transparent {lctx : LayoutContext} {ctx : RuleContext}
    {counts : SpendCounts} {t : TransparentClass}
    (hform : lctx.form ctx (counts.addOne (.transparent t)) = lctx.form ctx counts)
    (m : ChangeMode) :
    (lctx.layout ctx m (counts.addOne (.transparent t))).shielded =
      (lctx.layout ctx m counts).shielded :=
  funext fun x => layout_addOne_of_ne (InputClass.notes_ne_transparent x t) hform m

/-- One more input of the transparent input class `t` adds no logical action to the shielded
bundles, also when it is the first input of the class. The shielded logical actions can fall when
the input is the first one from outside a value pool, because a builder can then add no dummy output
to the bundle of that value pool. -/
theorem logicalActions_layout_addOne_transparent_le (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) (t : TransparentClass) :
    (lctx.layout ctx m (counts.addOne (.transparent t))).logicalActions ≤
      (lctx.layout ctx m counts).logicalActions :=
  sumPools_le_sumPools fun x =>
    (layout_addOne_numbersLe (InputClass.notes_ne_transparent x t) lctx ctx m counts)
      |>.logicalActions_le

/-- With one more input of the transparent input class `t`, the transparent part of the layout is
the transparent part with one more input of `t` (`TransparentLayout.addOne`). -/
theorem layout_transparent_addOne (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) (t : TransparentClass) :
    (lctx.layout ctx m (counts.addOne (.transparent t))).transparent =
      (lctx.layout ctx m counts).transparent.addOne t := by
  apply TransparentLayout.ext
  · funext u
    rw [layout_transparent_inputs]
    show counts.addOne (.transparent t) (.transparent u) =
      Fun.update (fun w => counts (.transparent w)) t (counts (.transparent t) + 1) u
    by_cases hu : u = t
    · rw [hu, SpendCounts.addOne_self, Fun.update_self]
    · rw [SpendCounts.addOne_of_ne (InputClass.transparent_ne_transparent hu),
        Fun.update_of_ne hu]
  · rfl
  · rfl

/-- With one more input of the transparent input class `t`, the transparent input bytes of the
layout grow by the size of the class: the bytes for `counts.addOne (.transparent t)` are the bytes
for `counts` plus `lctx.classSize t`, in every change mode `m`. -/
theorem layout_totalInputBytes_addOne (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) (t : TransparentClass) :
    (lctx.layout ctx m (counts.addOne (.transparent t))).transparent.totalInputBytes =
      (lctx.layout ctx m counts).transparent.totalInputBytes + lctx.classSize t := by
  rw [layout_transparent_addOne, TransparentLayout.totalInputBytes_addOne,
    layout_transparent_inputSize]

/-! ## The floor of an input class -/

/-- The floor of an input class. The argument `lctx` is the layout context, `rule` is the fee rule,
and `k` is the input class. The result is `rule.floor` for the notes of a value pool, and
`rule.transparentInputFloor t (lctx.classSize t)` for the transparent input class `t`. -/
def classFloor (lctx : LayoutContext) (rule : FeeRule) (k : InputClass) : Nat :=
  match k.transparent? with
  | none => rule.floor
  | some t => rule.transparentInputFloor t (lctx.classSize t)

/-- The floor of the notes of a value pool is the floor of the fee rule: one logical action. -/
theorem classFloor_notes (lctx : LayoutContext) (rule : FeeRule) (x : Pool) :
    lctx.classFloor rule (.notes x) = rule.floor :=
  rfl

/-- The floor of the transparent input class `t` is the floor of the fee rule for an input of the
size `lctx.classSize t`. -/
theorem classFloor_transparent (lctx : LayoutContext) (rule : FeeRule) (t : TransparentClass) :
    lctx.classFloor rule (.transparent t) = rule.transparentInputFloor t (lctx.classSize t) :=
  rfl

/-- Under the fixed rule with the fee `fee`, the floor of every input class `k` is 0. -/
theorem classFloor_fixed (lctx : LayoutContext) (fee : Nat) (k : InputClass) :
    lctx.classFloor (.fixed fee) k = 0 := by
  unfold classFloor
  split <;> rfl

/-- The mode fee with one more input of the transparent input class `t`, from the layout with
`counts`, when the forms of the bundles stay the same. Under the ZIP 317 rule with the marginal fee
`marginalFee`, the grace actions `graceActions` and the rates `rates`, the mode fee for
`counts.addOne (.transparent t)` is
`marginalFee * max graceActions (A + rates.actions (tl.addOne t))`, where `A` is the shielded
logical actions and `tl` the transparent part of the layout with `counts`. -/
theorem modeFeeUnder_addOne_transparent_zip317 {lctx : LayoutContext} {ctx : RuleContext}
    {counts : SpendCounts} {t : TransparentClass}
    (hform : lctx.form ctx (counts.addOne (.transparent t)) = lctx.form ctx counts)
    (marginalFee graceActions : Nat) (rates : TransparentRates) (m : ChangeMode) :
    lctx.modeFeeUnder (.zip317 marginalFee graceActions rates) ctx m
        (counts.addOne (.transparent t)) =
      marginalFee * max graceActions ((lctx.layout ctx m counts).logicalActions +
        rates.actions ((lctx.layout ctx m counts).transparent.addOne t)) := by
  rw [modeFeeUnder_eq]
  unfold TransactionLayout.totalLogicalActions TransactionLayout.logicalActions
  rw [layout_shielded_addOne_transparent hform, layout_transparent_addOne]
  rfl

/-! ## One more input costs at most the floor of its class -/

/-- One more input of a transparent input class costs at most the floor of the class. With one more
input of the transparent input class `t`, the mode fee is at most the mode fee before plus
`lctx.classFloor rule (.transparent t)`, under every fee rule and in every change mode. The bound
holds for every spend counts, also for the first input of the class: the transparent part has no
padding, and the input adds no logical action to the shielded bundles
(`LayoutContext.logicalActions_layout_addOne_transparent_le`). -/
theorem modeFeeUnder_addOne_transparent_le (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) (counts : SpendCounts) (t : TransparentClass) :
    lctx.modeFeeUnder rule ctx m (counts.addOne (.transparent t)) ≤
      lctx.modeFeeUnder rule ctx m counts + lctx.classFloor rule (.transparent t) := by
  cases rule with
  | zip317 marginalFee graceActions rates =>
    have h := rates.actions_addOne_le (lctx.layout ctx m counts).transparent t
    rw [layout_transparent_inputSize lctx ctx m counts t] at h
    have hle := logicalActions_layout_addOne_transparent_le lctx ctx m counts t
    rw [modeFeeUnder_eq, modeFeeUnder_eq, classFloor_transparent]
    unfold TransactionLayout.totalLogicalActions
    rw [layout_transparent_addOne]
    show marginalFee * max graceActions
          ((lctx.layout ctx m (counts.addOne (.transparent t))).logicalActions +
            rates.actions ((lctx.layout ctx m counts).transparent.addOne t)) ≤
        marginalFee * max graceActions ((lctx.layout ctx m counts).logicalActions +
        rates.actions (lctx.layout ctx m counts).transparent) +
      marginalFee * ceilDiv (t.byteWeight rates.legacyByteWeight * lctx.classSize t)
        rates.inputDivisor
    rw [← Nat.mul_add]
    exact Nat.mul_le_mul_left _ (by omega)
  | fixed f => exact Nat.le_add_right f _

/-- One more input costs at most the floor of its class. Let `k` be a transparent input class, or
the notes of a value pool that is already a source (`0 < counts k`). With one more input of `k`,
the mode fee is at most the mode fee before plus `lctx.classFloor rule k`, under every fee rule and
in every change mode. -/
theorem modeFeeUnder_addOne_le_classFloor {counts : SpendCounts} {k : InputClass}
    (hpos : k.pool?.isSome → 0 < counts k) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) :
    lctx.modeFeeUnder rule ctx m (counts.addOne k) ≤
      lctx.modeFeeUnder rule ctx m counts + lctx.classFloor rule k := by
  refine InputClass.of_notes_of_pool?_eq_none
    (P := fun j => (j.pool?.isSome → 0 < counts j) →
      lctx.modeFeeUnder rule ctx m (counts.addOne j) ≤
        lctx.modeFeeUnder rule ctx m counts + lctx.classFloor rule j)
    (fun x hx => ?_) (fun j hj _ => ?_) k hpos
  · rw [classFloor_notes]
    exact modeFeeUnder_addOne_le_of_pos (hx rfl) lctx rule ctx m
  · obtain ⟨t, rfl⟩ := (InputClass.pool?_eq_none_iff j).mp hj
    exact modeFeeUnder_addOne_transparent_le lctx rule ctx m counts t

/-! ## The floor of a transparent input class is attained -/

/-- The floor of a transparent input class is attained. For every fee rule, every change mode and
every transparent input class `t`, some spend counts with a positive spend count of `t` have the
property that the mode fee with one more input of `t` is the mode fee before plus exactly
`lctx.classFloor rule (.transparent t)`. Under the ZIP 317 rule with the rates `rates`, write
`H = rates.inputDivisor` and `a` for the weighted size of an input of `t`. When `0 < H` and `0 < a`,
the spend counts have `j * H` inputs of `t` and no other input, with
`j = ceilDiv O U + graceActions + 1` for the output bytes `O` of the layout and
`U = rates.outputBytesPerAction`: the input actions are then `j * a`, more than the output actions
and the grace actions. Otherwise the floor is 0, and one input of `t` serves. The spend counts are
not those of a candidate of notes. -/
theorem exists_modeFeeUnder_addOne_eq_classFloor (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) (t : TransparentClass) :
    ∃ counts : SpendCounts, 0 < counts (.transparent t) ∧
      lctx.modeFeeUnder rule ctx m (counts.addOne (.transparent t)) =
        lctx.modeFeeUnder rule ctx m counts + lctx.classFloor rule (.transparent t) := by
  cases rule with
  | fixed f =>
    refine ⟨.single (.transparent t) 1, ?_, rfl⟩
    rw [SpendCounts.single_self]
    exact Nat.one_pos
  | zip317 marginalFee graceActions rates =>
    rw [classFloor_transparent]
    by_cases hpos : 0 < rates.inputDivisor ∧
        0 < t.byteWeight rates.legacyByteWeight * lctx.classSize t
    · obtain ⟨hH, ha⟩ := hpos
      let j := ceilDiv ((ctx.payouts.transparentOutputSizes ++ m.transparentOutputSizes).sum)
          rates.outputBytesPerAction +
        graceActions + 1
      let counts : SpendCounts := .single (.transparent t) (j * rates.inputDivisor)
      have hzero : ∀ u, u ≠ t → (lctx.layout ctx m counts).transparent.inputs u = 0 := by
        intro u hu
        rw [layout_transparent_inputs]
        exact SpendCounts.single_of_ne (InputClass.transparent_ne_transparent hu) _
      have hw : (lctx.layout ctx m counts).transparent.weightedInputBytes rates.legacyByteWeight =
          (j * (t.byteWeight rates.legacyByteWeight * lctx.classSize t)) * rates.inputDivisor := by
        rw [TransparentLayout.weightedInputBytes_of_inputs_eq_zero hzero,
          TransparentLayout.inputBytes, layout_transparent_inputs, layout_transparent_inputSize]
        show t.byteWeight rates.legacyByteWeight * (SpendCounts.single (.transparent t)
          (j * rates.inputDivisor) (.transparent t) * lctx.classSize t) = _
        rw [SpendCounts.single_self]
        ac_rfl
      have hj : j ≤ j * (t.byteWeight rates.legacyByteWeight * lctx.classSize t) :=
        Nat.le_mul_of_pos_right j ha
      have hout : ceilDiv (lctx.layout ctx m counts).transparent.outputBytes
          rates.outputBytesPerAction ≤
          j * (t.byteWeight rates.legacyByteWeight * lctx.classSize t) := by
        show ceilDiv (ctx.payouts.transparentOutputSizes ++ m.transparentOutputSizes).sum
          rates.outputBytesPerAction ≤ _
        omega
      obtain ⟨hact, hact'⟩ := TransparentRates.actions_addOne_eq hH hw hout t
      have hsource : 0 < counts (.transparent t) := by
        show 0 < SpendCounts.single (.transparent t) (j * rates.inputDivisor) (.transparent t)
        rw [SpendCounts.single_self]
        exact Nat.mul_pos (Nat.succ_pos _) hH
      refine ⟨counts, hsource, ?_⟩
      · rw [modeFeeUnder_addOne_transparent_zip317 (form_addOne_of_pos hsource lctx ctx),
          modeFeeUnder_eq]
        unfold TransactionLayout.totalLogicalActions
        show marginalFee * max graceActions ((lctx.layout ctx m counts).logicalActions +
            rates.actions ((lctx.layout ctx m counts).transparent.addOne t)) =
          marginalFee * max graceActions ((lctx.layout ctx m counts).logicalActions +
            rates.actions (lctx.layout ctx m counts).transparent) +
          marginalFee * ceilDiv (t.byteWeight rates.legacyByteWeight * lctx.classSize t)
            rates.inputDivisor
        rw [hact', layout_transparent_inputSize, ← Nat.mul_add]
        congr 1
        omega
    · have hfloor : marginalFee * ceilDiv (t.byteWeight rates.legacyByteWeight * lctx.classSize t)
          rates.inputDivisor = 0 := by
        cases Nat.eq_zero_or_pos rates.inputDivisor with
        | inl hH =>
          rw [hH]
          unfold ceilDiv
          rw [Nat.div_zero, Nat.mul_zero]
        | inr hH =>
          have ha : t.byteWeight rates.legacyByteWeight * lctx.classSize t = 0 := by
            apply Decidable.byContradiction
            intro ha
            exact hpos ⟨hH, Nat.pos_of_ne_zero ha⟩
          rw [ha, ceilDiv_zero_left, Nat.mul_zero]
      let counts : SpendCounts := .single (.transparent t) 1
      have hone : 0 < counts (.transparent t) := by
        show 0 < SpendCounts.single (.transparent t) 1 (.transparent t)
        rw [SpendCounts.single_self]
        exact Nat.one_pos
      refine ⟨counts, hone, ?_⟩
      apply Nat.le_antisymm
      · exact modeFeeUnder_addOne_transparent_le lctx _ ctx m counts t
      · rw [show FeeRule.transparentInputFloor (.zip317 marginalFee graceActions rates) t
            (lctx.classSize t) = 0 from hfloor, Nat.add_zero]
        exact modeFeeUnder_le_of_counts_le (SpendCounts.leSameSources_addOne hone) lctx _ ctx m

/-- The floor of a transparent input class is the least bound of the mode fee with one more input of
the class. If, for all spend counts with a positive spend count of the transparent input class `t`,
the mode fee with one more input of `t` is at most the mode fee before plus `b`, then
`lctx.classFloor rule (.transparent t) ≤ b`. -/
theorem classFloor_le_of_forall {lctx : LayoutContext} {rule : FeeRule} {ctx : RuleContext}
    {m : ChangeMode} {t : TransparentClass} {b : Nat}
    (h : ∀ counts : SpendCounts, 0 < counts (.transparent t) →
      lctx.modeFeeUnder rule ctx m (counts.addOne (.transparent t)) ≤
        lctx.modeFeeUnder rule ctx m counts + b) :
    lctx.classFloor rule (.transparent t) ≤ b := by
  obtain ⟨counts, hpos, heq⟩ := exists_modeFeeUnder_addOne_eq_classFloor lctx rule ctx m t
  have hb := h counts hpos
  omega

end LayoutContext

end InputSelection
