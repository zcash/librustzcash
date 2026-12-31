import InputSelection.Layout

/-!
# The numbers of the layout when the counts grow

This module compares the numbers of the layouts of two transactions (`TransactionLayout.NumbersLe`),
for one layout context and one context of the rules.

The numbers of the layout do not fall when the spend counts grow and the source classes stay the
same (`LeSameSources`), in a fixed change mode. They also do not fall when the number of change
outputs grows, for fixed spend counts and a fixed value pool of the change, also from the change
mode without a split (`ChangeMode.withoutSplit`) to the change mode
(`LayoutContext.layout_withoutSplit_numbersLe`). Without a change output, they are at most those of
every other change mode (`LayoutContext.layout_numbersLe_of_not_hasChangeOutput`). The dummy outputs
alone can fall when a real output is added. The transparent input bytes do not depend on the change
mode, and do not fall when the spend counts grow (`LayoutContext.totalInputBytes_layout_le`). -/

namespace InputSelection

namespace LayoutContext

/-! ## The numbers do not fall when the counts grow -/

/-- The numbers of the layout do not fall when the spend counts or the number of change outputs grow
and the source classes stay the same. Let `LeSameSources counts counts'` hold, and let
`a.count ≤ b.count`. Then the numbers of the layout with the change outputs `b` in `y` and the spend
counts `counts'` are at least those with the change outputs `a` in `y` and the spend counts
`counts`, in each value pool. -/
theorem layout_numbersLe {counts counts' : SpendCounts} {a b : ChangeOutputs}
    (hcounts : LeSameSources counts counts') (hab : a.count ≤ b.count) (lctx : LayoutContext)
    (ctx : RuleContext) (y : Pool) :
    TransactionLayout.NumbersLe (lctx.layout ctx (.shielded y a) counts)
      (lctx.layout ctx (.shielded y b) counts') := by
  unfold layout
  rw [form_eq_of_sameSources hcounts.sameSources]
  exact TransactionLayout.numbersLe_ofCounts lctx.style _ lctx.padding
    (fun x => hcounts.le (.notes x))
    (ChangeOutputs.outputCountIn_toShieldedChange_le ctx.payouts hab y)
    (TransparentLayout.numbersLe_of_inputs_le (fun t => hcounts.le (.transparent t)) rfl rfl)

/-- The transparent input bytes do not fall when the spend counts grow, in all change modes. If
`counts k ≤ counts' k` for every input class `k`, then the transparent input bytes of the layout
with `counts` in the change mode `m` are at most those of the layout with `counts'` in the change
mode `m'`. -/
theorem totalInputBytes_layout_le {counts counts' : SpendCounts}
    (hcounts : ∀ k, counts k ≤ counts' k) (lctx : LayoutContext) (ctx : RuleContext)
    (m m' : ChangeMode) :
    (lctx.layout ctx m counts).transparent.totalInputBytes ≤
      (lctx.layout ctx m' counts').transparent.totalInputBytes :=
  TransparentLayout.totalInputBytes_le_of_inputs_le (fun t => hcounts (.transparent t)) rfl

/-- In a fixed change mode, the numbers of the layout do not fall when the spend counts grow and the
source classes stay the same. If `LeSameSources counts counts'` holds, then the numbers of the
layout with `counts'` are at least those with `counts`, in each value pool. -/
theorem layout_numbersLe_of_counts_le {counts counts' : SpendCounts}
    (hcounts : LeSameSources counts counts') (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) :
    TransactionLayout.NumbersLe (lctx.layout ctx m counts) (lctx.layout ctx m counts') := by
  unfold layout
  rw [form_eq_of_sameSources hcounts.sameSources]
  exact TransactionLayout.numbersLe_ofCounts lctx.style _ lctx.padding
    (fun x => hcounts.le (.notes x)) (fun _ => Nat.le_refl _)
    (TransparentLayout.numbersLe_of_inputs_le (fun t => hcounts.le (.transparent t)) rfl rfl)

/-- For fixed spend counts and a fixed value pool of the change, the numbers of the layout
do not fall when the number of change outputs grows. If `a.count ≤ b.count`, then the
numbers of the layout with the change outputs `b` in `y` are at least those with the
change outputs `a` in `y`, in each value pool, for the same spend counts. -/
theorem layout_numbersLe_of_count_le {a b : ChangeOutputs} (hab : a.count ≤ b.count)
    (lctx : LayoutContext) (ctx : RuleContext) (y : Pool) (counts : SpendCounts) :
    TransactionLayout.NumbersLe (lctx.layout ctx (.shielded y a) counts)
      (lctx.layout ctx (.shielded y b) counts) :=
  layout_numbersLe (.refl counts) hab lctx ctx y

/-- For fixed spend counts, the numbers of the layout in the change mode without a split
(`ChangeMode.withoutSplit`) are at most those in the change mode: the numbers of the layout in `m`
are at least those in `m.withoutSplit`, in each value pool. -/
theorem layout_withoutSplit_numbersLe (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) :
    TransactionLayout.NumbersLe (lctx.layout ctx m.withoutSplit counts)
      (lctx.layout ctx m counts) :=
  TransactionLayout.numbersLe_ofCounts lctx.style (lctx.form ctx counts) lctx.padding
    (fun _ => Nat.le_refl _) (m.outputCountIn_withoutSplit_le ctx.payouts)
    (TransparentLayout.numbersLe_of_inputs_le (fun _ => Nat.le_refl _) rfl
      (congrArg (ctx.payouts.transparentOutputSizes ++ ·) m.transparentOutputSizes_withoutSplit))

/-- Without a change output, the numbers of the layout are at most those of the layout in any change
mode `m'`, in each value pool and in the transparent part, for the same spend counts. The change
mode `m` has no change output. -/
theorem layout_numbersLe_of_not_hasChangeOutput {m : ChangeMode} (h : ¬ m.HasChangeOutput)
    (lctx : LayoutContext) (ctx : RuleContext) (m' : ChangeMode) (counts : SpendCounts) :
    TransactionLayout.NumbersLe (lctx.layout ctx m counts) (lctx.layout ctx m' counts) := by
  obtain ⟨successor?, hm⟩ := ChangeMode.exists_eq_of_not_hasChangeOutput h
  subst hm
  refine TransactionLayout.numbersLe_ofCounts lctx.style (lctx.form ctx counts) lctx.padding
    (fun _ => Nat.le_refl _) (fun x => ?_)
    ⟨fun _ => Nat.le_refl _, fun _ => Nat.le_refl _, ?_, ?_⟩
  · rw [Payouts.outputCountIn_eq_add_changeCountIn, Payouts.outputCountIn_eq_add_changeCountIn]
    exact Nat.add_le_add_left (Nat.zero_le _) _
  · unfold TransparentLayout.outputBytes transparentPart
    rw [List.sum_append, List.sum_append]
    exact Nat.add_le_add_left (Nat.zero_le _) _
  · unfold transparentPart
    rw [List.length_append, List.length_append]
    exact Nat.add_le_add_left (Nat.zero_le _) _

end LayoutContext

end InputSelection
