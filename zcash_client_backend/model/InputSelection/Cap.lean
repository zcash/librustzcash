import InputSelection.Limits

/-!
# The cap

This module defines the cap of a value pool (`Limits.cap`), from the limit of its bundle
(`Limits.bundleCap`) and from the size bound (`Limits.sizeCap`), and the cap of a transparent input
class (`Limits.transparentCap`), from the byte budget and from the size bound, for the limits of the
module `InputSelection.Limits`.

The cap of a value pool is an upper bound on the spend count of that value pool in every layout
within the limits, for a size estimate that covers the spends (`LayoutContext.EstimateCoversSpends`)
and a positive number of bytes for each spend of the value pool (`Limits.counts_le_cap`). The bound
from the limit of the bundle alone needs neither condition (`Limits.counts_le_bundleCap`). The
wallet passes the cap to its storage as the greatest length of a list of notes. The cap does not
depend on the outputs, on the other bundles, or on the paddings of the layout context
(`Limits.cap_withPadding`). A layout whose spend counts are at most the caps can still break a
limit.

The cap of a transparent input class is an upper bound on the spend count of that class in every
layout within the limits, for a class with a positive size and a size estimate that covers the
transparent inputs (`Limits.counts_le_transparentCap`). It does not depend on the change mode or on
the other inputs.
-/

namespace InputSelection

namespace Limits

/-! ## The cap -/

/-- The cap of a value pool from the limit of its bundle. The argument `limits` is the limits,
`lctx` is the layout context, `closures` is the closure state of each value pool, and `x` is the
value pool. When a builder pads the outputs of the bundle of `x` in every transaction
(`BundleStyle.alwaysPadsOutputs`), the result is `limits.bundleLimit x - defaultPaddingMinimum`,
which is 0 when the limit is less than `defaultPaddingMinimum`. Otherwise the result is
`limits.bundleLimit x`, for one of two reasons. A bundle with separate spends and outputs can then
be without dummy outputs, and its ZIP 218 number is then its spends plus its real outputs. The ZIP
218 number of an action bundle is its number of actions, each action counts once, and a bundle with
`s` spends can have `s` actions. In the first stage of closure, a transaction without an input from
outside `x` can break the limit with fewer spends than the cap. -/
def bundleCap (limits : Limits) (lctx : LayoutContext) (closures : PoolClosures)
    (x : Pool) : Nat :=
  if (lctx.style x).alwaysPadsOutputs (closures x) then
    limits.bundleLimit x - defaultPaddingMinimum
  else
    limits.bundleLimit x

/-- The cap of a value pool from the size bound. The argument `limits` is the limits,
`lctx` is the layout context, and `x` is the value pool. The result is
`limits.sizeBound / lctx.spendSize x`, rounded down. -/
def sizeCap (limits : Limits) (lctx : LayoutContext) (x : Pool) : Nat :=
  limits.sizeBound / lctx.spendSize x

/-- The cap of a value pool. The argument `limits` is the limits, `lctx` is the layout
context, `closures` is the closure state of each value pool, and `x` is the value
pool. The result is the lesser of `limits.bundleCap lctx closures x` and
`limits.sizeCap lctx x`. -/
def cap (limits : Limits) (lctx : LayoutContext) (closures : PoolClosures) (x : Pool) :
    Nat :=
  min (limits.bundleCap lctx closures x) (limits.sizeCap lctx x)

/-- The cap does not depend on the paddings of the layout context. For every padding
`padding` of each value pool, the cap of `x` with the layout context
`{ lctx with padding := padding }` equals the cap of `x` with `lctx`. -/
theorem cap_withPadding (limits : Limits) (lctx : LayoutContext) (padding : Pool → BundlePadding)
    (closures : PoolClosures) (x : Pool) :
    limits.cap { lctx with padding := padding } closures x = limits.cap lctx closures x :=
  rfl

/-- If the bundle of the value pool `x` respects its limit, then the spend count of `x`
is at most `limits.bundleCap lctx ctx.closures x`. -/
theorem counts_le_bundleCap {limits : Limits} {lctx : LayoutContext} {ctx : RuleContext}
    {m : ChangeMode} {counts : SpendCounts} {x : Pool}
    (h : ((lctx.layout ctx m counts).shielded x).zip218Count ≤ limits.bundleLimit x) :
    counts (.notes x) ≤ limits.bundleCap lctx ctx.closures x := by
  rw [LayoutContext.layout_apply] at h
  unfold bundleCap
  by_cases hpads : (lctx.style x).alwaysPadsOutputs (ctx.closures x) = true
  · rw [ite_eq_left hpads]
    have hform : (lctx.style x).padsOutputs (lctx.form ctx counts x) = true :=
      (BundleStyle.alwaysPadsOutputs_eq_true_iff _ _).mp hpads _
    have hle := BundleLayout.spends_le_zip218Count_sub_ofCounts hform (lctx.padding x)
      (counts (.notes x)) (ctx.payouts.outputCountIn m.destination x)
    omega
  · rw [ite_eq_right hpads]
    have hle := BundleLayout.spends_le_zip218Count_ofCounts (lctx.style x) (lctx.form ctx counts x)
      (lctx.padding x) (counts (.notes x)) (ctx.payouts.outputCountIn m.destination x)
    omega

/-- If the size estimate respects the size bound, then the spend count of the value pool
`x` is at most `limits.sizeCap lctx x`. The hypotheses are that the size estimate has at
least `lctx.spendSize x` bytes for each spend from `x`, and that `lctx.spendSize x` is
positive. -/
theorem counts_le_sizeCap {limits : Limits} {lctx : LayoutContext} {ctx : RuleContext}
    {m : ChangeMode} {counts : SpendCounts} {x : Pool} (hcover : lctx.EstimateCoversSpends)
    (hpos : 0 < lctx.spendSize x)
    (h : lctx.sizeEstimate (lctx.layout ctx m counts) ≤ limits.sizeBound) :
    counts (.notes x) ≤ limits.sizeCap lctx x := by
  have hmul := LayoutContext.counts_mul_le_sizeEstimate hcover ctx m counts x
  unfold sizeCap
  rw [Nat.le_div_iff_mul_le hpos]
  omega

/-- The cap bounds the spend count. Let the size estimate have at least
`lctx.spendSize x` bytes for each spend from each value pool `x`, and let
`lctx.spendSize x` be positive. If the layout with the spend counts `counts` is within
the limits, then the spend count of `x` is at most the cap of `x`. -/
theorem counts_le_cap {limits : Limits} {lctx : LayoutContext} {ctx : RuleContext}
    {m : ChangeMode} {counts : SpendCounts} {x : Pool} (hcover : lctx.EstimateCoversSpends)
    (hpos : 0 < lctx.spendSize x) (h : limits.WithinLimits lctx (lctx.layout ctx m counts)) :
    counts (.notes x) ≤ limits.cap lctx ctx.closures x := by
  have hb := counts_le_bundleCap (h (.bundle x))
  have hs := counts_le_sizeCap hcover hpos (h .size)
  unfold cap
  omega

/-- A value pool whose cap is 0 is not a source value pool. Let the size estimate have at
least `lctx.spendSize x` bytes for each spend from each value pool `x`, and let
`lctx.spendSize x` be positive. If the cap of `x` is 0 and the layout with the spend
counts `counts` is within the limits, then `counts (.notes x) = 0`. -/
theorem counts_eq_zero_of_cap_eq_zero {limits : Limits} {lctx : LayoutContext}
    {ctx : RuleContext} {m : ChangeMode} {counts : SpendCounts} {x : Pool}
    (hcover : lctx.EstimateCoversSpends) (hpos : 0 < lctx.spendSize x)
    (hcap : limits.cap lctx ctx.closures x = 0)
    (h : limits.WithinLimits lctx (lctx.layout ctx m counts)) : counts (.notes x) = 0 := by
  have hle := counts_le_cap hcover hpos h
  omega

/-! ## The cap of a transparent input class -/

/-- The cap of a transparent input class. The argument `limits` is the limits, `lctx` is the layout
context, and `t` is the class. The result is the lesser of
`limits.transparentInputBudget / lctx.classSize t` and `limits.sizeBound / lctx.classSize t`, each
rounded down. For a class of the size 0 the result is 0, because a natural number divided by 0 is
0. The theorem that the cap bounds the spend count (`Limits.counts_le_transparentCap`) has a
positive size of the class as a hypothesis. -/
def transparentCap (limits : Limits) (lctx : LayoutContext) (t : TransparentClass) : Nat :=
  min (limits.transparentInputBudget / lctx.classSize t) (limits.sizeBound / lctx.classSize t)

/-- The cap of a transparent input class bounds its spend count. Let the size estimate have at
least the input bytes of each transparent input class, and let the size of the transparent input
class `t` be positive. If the layout with the spend counts `counts` is within the limits, then the
spend count of `t` is at most the cap of `t`. -/
theorem counts_le_transparentCap {limits : Limits} {lctx : LayoutContext} {ctx : RuleContext}
    {m : ChangeMode} {counts : SpendCounts} {t : TransparentClass}
    (hcover : lctx.EstimateCoversTransparentInputs) (hpos : 0 < lctx.classSize t)
    (h : limits.WithinLimits lctx (lctx.layout ctx m counts)) :
    counts (.transparent t) ≤ limits.transparentCap lctx t := by
  have hbudget : (lctx.layout ctx m counts).transparent.totalInputBytes ≤
      limits.transparentInputBudget := h .transparentInputBytes
  have hsize : lctx.sizeEstimate (lctx.layout ctx m counts) ≤ limits.sizeBound := h .size
  have hclass :=
    TransparentLayout.inputBytes_le_totalInputBytes (lctx.layout ctx m counts).transparent t
  have hcov := LayoutContext.counts_mul_classSize_le_sizeEstimate hcover ctx m counts t
  rw [TransparentLayout.inputBytes, LayoutContext.layout_transparent_inputs,
    LayoutContext.layout_transparent_inputSize] at hclass
  have hb : counts (.transparent t) ≤ limits.transparentInputBudget / lctx.classSize t :=
    (Nat.le_div_iff_mul_le hpos).mpr (by omega)
  have hs : counts (.transparent t) ≤ limits.sizeBound / lctx.classSize t :=
    (Nat.le_div_iff_mul_le hpos).mpr (by omega)
  unfold transparentCap
  omega

/-- A transparent input class whose cap is 0 is not a source class. Let the size estimate have at
least the input bytes of each transparent input class, and let the size of the transparent input
class `t` be positive. If the cap of `t` is 0 and the layout with the spend counts `counts` is
within the limits, then `counts (.transparent t) = 0`. -/
theorem counts_eq_zero_of_transparentCap_eq_zero {limits : Limits} {lctx : LayoutContext}
    {ctx : RuleContext} {m : ChangeMode} {counts : SpendCounts} {t : TransparentClass}
    (hcover : lctx.EstimateCoversTransparentInputs) (hpos : 0 < lctx.classSize t)
    (hcap : limits.transparentCap lctx t = 0)
    (h : limits.WithinLimits lctx (lctx.layout ctx m counts)) : counts (.transparent t) = 0 := by
  have hle := counts_le_transparentCap hcover hpos h
  omega

end Limits

end InputSelection
