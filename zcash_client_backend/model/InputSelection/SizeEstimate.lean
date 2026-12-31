import InputSelection.LayoutGrowth

/-!
# The size estimate

This module defines the properties of the size estimate (`LayoutContext.EstimateMonotone`,
`LayoutContext.EstimateCoversSpends`, `LayoutContext.ValidEstimate`,
`LayoutContext.EstimateCoversTransparentInputs`). It holds the bound of the estimate by the spends
of a value pool (`LayoutContext.counts_mul_le_sizeEstimate`) and by the inputs of a transparent
input class (`LayoutContext.counts_mul_classSize_le_sizeEstimate`), and the
theorems on the size estimate as the counts grow (`LayoutContext.EstimateMonotone.ofCounts`,
`LayoutContext.sizeEstimate_layout_le`, `LayoutContext.sizeEstimate_layout_le_of_counts_le`,
`LayoutContext.sizeEstimate_layout_le_of_count_le`).

The size estimate is an upper bound in bytes on the serialized size of a transaction. In
the model, the size estimate is a given function of the layout
(`LayoutContext.sizeEstimate`). The theorems of the modules `InputSelection.Limits` and
`InputSelection.Cap` have four properties of that function and of the layout context as
hypotheses, each where it is needed:

* the estimate does not fall when the numbers of a layout grow: for two layouts `L` and
  `L'` with `TransactionLayout.NumbersLe L L'`, the estimate of `L` is at most that of
  `L'` (`LayoutContext.EstimateMonotone`). The dummy outputs alone are not among the
  numbers that `TransactionLayout.NumbersLe` compares;
* the estimate covers the spends: for each value pool, the estimate is at least the spends
  from the value pool times the number of bytes for each spend of that value pool
  (`LayoutContext.EstimateCoversSpends`);
* the number of bytes for each spend of each value pool is positive
  (`LayoutContext.ValidEstimate.spendSize_pos`);
* the estimate covers the transparent inputs: for each transparent input class, the estimate is at
  least the input bytes of the class (`LayoutContext.EstimateCoversTransparentInputs`).

The theorem about the cap (`Limits.counts_le_cap`, module `InputSelection.Cap`) has the second
and the third property as hypotheses. The theorems about a larger vector of spend counts
(`LayoutContext.sizeEstimate_layout_le`, `Limits.not_respects_of_counts_le`) have the
first. The second property alone holds with 0 bytes for each spend, and the cap of every
value pool is then 0. So positivity is a separate property. `LayoutContext.ValidEstimate` holds the
first three properties. The theorem about the cap of a transparent input class
(`Limits.counts_le_transparentCap`) has the fourth property as a hypothesis, and the positive size
of the class in question.
-/

namespace InputSelection

/-! ## Properties of the size estimate -/

namespace LayoutContext

/-- The size estimate of `lctx` does not fall when the numbers of a layout grow. For all layouts
`L` and `L'` with `TransactionLayout.NumbersLe L L'`, the size estimate of `L` is at most the size
estimate of `L'`. `TransactionLayout.NumbersLe` compares, in each bundle, the spends, the real
outputs, the real outputs plus the dummy outputs, the logical actions and the ZIP 218 number, and
also the numbers of the transparent part (`TransparentLayout.NumbersLe`). It does not compare the
dummy outputs alone, which can fall when a real output is added. -/
def EstimateMonotone (lctx : LayoutContext) : Prop :=
  ∀ L L' : TransactionLayout, TransactionLayout.NumbersLe L L' →
    lctx.sizeEstimate L ≤ lctx.sizeEstimate L'

/-- The size estimate does not fall when the counts of a transaction grow. Let the size estimate of
`lctx` satisfy `EstimateMonotone`. For all forms `form` of the bundles, and for all spends and real
outputs with `spends x ≤ spends' x` and `outputs x ≤ outputs' x` in every value pool `x`, the size
estimate of the layout with `spends` and `outputs` is at most the size estimate of the layout with
`spends'` and `outputs'`. Both layouts have the styles and the paddings of `lctx` and the
transparent part `transparent`. -/
theorem EstimateMonotone.ofCounts {lctx : LayoutContext} (hmono : lctx.EstimateMonotone)
    (form : Pool → BundleForm) {spends spends' outputs outputs' : Pool → Nat}
    (hs : ∀ x, spends x ≤ spends' x) (ho : ∀ x, outputs x ≤ outputs' x)
    (transparent : TransparentLayout) :
    lctx.sizeEstimate
        (TransactionLayout.ofCounts lctx.style form lctx.padding spends outputs transparent) ≤
      lctx.sizeEstimate
        (TransactionLayout.ofCounts lctx.style form lctx.padding spends' outputs'
          transparent) :=
  hmono _ _ (TransactionLayout.numbersLe_ofCounts lctx.style form lctx.padding hs ho
    (TransparentLayout.NumbersLe.refl transparent))

/-- The size estimate of `lctx` has at least `lctx.spendSize x` bytes for each spend from the value
pool `x`. For all forms `form` of the bundles, spends `spends`, real outputs `outputs`, transparent
parts `transparent` and value pools `x`, `spends x * lctx.spendSize x` is at most the size estimate
of the layout with `spends`, `outputs` and `transparent`. The layout has the styles and the paddings
of `lctx`. -/
def EstimateCoversSpends (lctx : LayoutContext) : Prop :=
  ∀ (form : Pool → BundleForm) (spends outputs : Pool → Nat) (transparent : TransparentLayout)
    (x : Pool),
    spends x * lctx.spendSize x ≤
      lctx.sizeEstimate
        (TransactionLayout.ofCounts lctx.style form lctx.padding spends outputs transparent)

/-- The properties of the size estimate of `lctx` that the theorems about the limits and the
search have as hypotheses: the estimate does not fall when the numbers of a layout grow
(`EstimateMonotone`), the
estimate has at least `lctx.spendSize x` bytes for each spend from each value pool `x`
(`EstimateCoversSpends`), and each `lctx.spendSize x` is positive. The property for the
transparent inputs (`EstimateCoversTransparentInputs`) is not a field. -/
structure ValidEstimate (lctx : LayoutContext) : Prop where
  /-- The size estimate does not fall when the numbers of a layout grow. -/
  monotone : lctx.EstimateMonotone
  /-- The size estimate has at least `lctx.spendSize x` bytes for each spend from `x`. -/
  coversSpends : lctx.EstimateCoversSpends
  /-- The number of bytes for each spend is positive in each value pool. -/
  spendSize_pos : ∀ x, 0 < lctx.spendSize x

/-- The size estimate of the layout `lctx.layout ctx m counts` is at least
`counts (.notes x) * lctx.spendSize x`, when the estimate has at least `lctx.spendSize x` bytes for
each spend from `x`. -/
theorem counts_mul_le_sizeEstimate {lctx : LayoutContext} (hcover : lctx.EstimateCoversSpends)
    (ctx : RuleContext) (m : ChangeMode) (counts : SpendCounts) (x : Pool) :
    counts (.notes x) * lctx.spendSize x ≤ lctx.sizeEstimate (lctx.layout ctx m counts) :=
  hcover (lctx.form ctx counts) (fun y => counts (.notes y))
    (ctx.payouts.outputCountIn m.destination) (lctx.transparentPart ctx m counts) x

/-- The size estimate of `lctx` has at least the input bytes of each transparent input class. For
all forms `form` of the bundles, spends `spends`, real outputs `outputs`, transparent parts
`transparent` and transparent input classes `t`, `transparent.inputBytes t` is at most the size
estimate of the layout with `spends`, `outputs` and `transparent`. The layout has the styles and the
paddings of `lctx`. -/
def EstimateCoversTransparentInputs (lctx : LayoutContext) : Prop :=
  ∀ (form : Pool → BundleForm) (spends outputs : Pool → Nat) (transparent : TransparentLayout)
    (t : TransparentClass),
    transparent.inputBytes t ≤
      lctx.sizeEstimate
        (TransactionLayout.ofCounts lctx.style form lctx.padding spends outputs transparent)

/-- The size estimate of the layout `lctx.layout ctx m counts` is at least
`counts (.transparent t) * lctx.classSize t`, when the estimate has at least the input bytes of
each transparent input class. -/
theorem counts_mul_classSize_le_sizeEstimate {lctx : LayoutContext}
    (hcover : lctx.EstimateCoversTransparentInputs) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) (t : TransparentClass) :
    counts (.transparent t) * lctx.classSize t ≤ lctx.sizeEstimate (lctx.layout ctx m counts) :=
  hcover (lctx.form ctx counts) (fun y => counts (.notes y))
    (ctx.payouts.outputCountIn m.destination) (lctx.transparentPart ctx m counts) t

/-! ### The size estimate does not fall when the counts grow -/

/-- The size estimate does not fall when the spend counts or the number of change outputs grow and
the source classes stay the same. Let the size estimate satisfy `EstimateMonotone`, let
`LeSameSources counts counts'` hold, and let `a.count ≤ b.count`. Then the size estimate of the
layout with the change outputs `a` in `y` and the spend counts `counts` is at most that with the
change outputs `b` in `y` and the spend counts `counts'`. -/
theorem sizeEstimate_layout_le {lctx : LayoutContext} {counts counts' : SpendCounts}
    {a b : ChangeOutputs} (hmono : lctx.EstimateMonotone)
    (hcounts : LeSameSources counts counts') (hab : a.count ≤ b.count) (ctx : RuleContext)
    (y : Pool) :
    lctx.sizeEstimate (lctx.layout ctx (.shielded y a) counts) ≤
      lctx.sizeEstimate (lctx.layout ctx (.shielded y b) counts') :=
  hmono _ _ (layout_numbersLe hcounts hab lctx ctx y)

/-- In a fixed change mode, the size estimate does not fall when the spend counts grow and the
source classes stay the same. Let the size estimate satisfy `EstimateMonotone`. If
`LeSameSources counts counts'` holds, then the size estimate of the layout with `counts` is at most
that with `counts'`. -/
theorem sizeEstimate_layout_le_of_counts_le {lctx : LayoutContext}
    {counts counts' : SpendCounts} (hmono : lctx.EstimateMonotone)
    (hcounts : LeSameSources counts counts') (ctx : RuleContext) (m : ChangeMode) :
    lctx.sizeEstimate (lctx.layout ctx m counts) ≤
      lctx.sizeEstimate (lctx.layout ctx m counts') :=
  hmono _ _ (layout_numbersLe_of_counts_le hcounts lctx ctx m)

/-- For fixed spend counts and a fixed value pool of the change, the size estimate does not
fall when the number of change outputs grows. Let the size estimate satisfy
`EstimateMonotone`. If `a.count ≤ b.count`, then the size estimate of the layout with the
change outputs `a` in `y` is at most that with the change outputs `b` in `y`, for the same
spend counts. -/
theorem sizeEstimate_layout_le_of_count_le {lctx : LayoutContext} {a b : ChangeOutputs}
    (hmono : lctx.EstimateMonotone) (hab : a.count ≤ b.count) (ctx : RuleContext)
    (y : Pool) (counts : SpendCounts) :
    lctx.sizeEstimate (lctx.layout ctx (.shielded y a) counts) ≤
      lctx.sizeEstimate (lctx.layout ctx (.shielded y b) counts) :=
  sizeEstimate_layout_le hmono (.refl counts) hab ctx y

end LayoutContext

end InputSelection
