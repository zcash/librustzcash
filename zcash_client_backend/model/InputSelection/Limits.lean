import InputSelection.Layout

/-!
# The limits, the size estimate and the cap

This module defines the limits that a wallet applies to the layout of a transaction
(`Limits`, `Limit`), the properties of the size estimate (`LayoutContext.ValidEstimate`),
the test of the limits (`Limits.Respects`, `Limits.WithinLimits`), the first limit that a
layout breaks (`Limits.firstBreak?`), and the cap of a value pool (`Limits.cap`).

## The limits

There is a limit on each of three kinds of number. For each value pool, the ZIP 218
number of its bundle is at most a limit of that value pool. The sum of the ZIP 218
numbers is at most the global limit: the global budget of ZIP 218. The size estimate is
at most the size bound. A layout breaks a limit when its number exceeds the limit.

A value of `Limits` holds the effective values of the limits. For each limit, the
effective value is the lesser of the configured value and the value under the consensus
rules at the target height. Where the consensus rules have no such limit at the target
height, the effective value is the configured value. In the model, the effective values
are given; the model contains no computation of that minimum.

The wallet tests the limits in the order of `Limit.order`: the bundle of each value pool in
the pool order, then the sum of the ZIP 218 numbers, then the size bound. The wallet
reports the first limit that the layout breaks (`Limits.firstBreak?`).

## The size estimate

The size estimate is an upper bound in bytes on the serialized size of a transaction. In
the model, the size estimate is a given function of the layout
(`LayoutContext.sizeEstimate`). The theorems of this module have three properties of that
function and of the layout context as hypotheses, each where it is needed:

* the estimate does not fall when the numbers of a layout grow: for two layouts `L` and
  `L'` with `TransactionLayout.NumbersLe L L'`, the estimate of `L` is at most that of
  `L'` (`LayoutContext.EstimateMonotone`). The dummy outputs alone are not among the
  numbers that `TransactionLayout.NumbersLe` compares;
* the estimate covers the spends: for each value pool, the estimate is at least the spends
  from the value pool times the number of bytes for each spend of that value pool
  (`LayoutContext.EstimateCoversSpends`);
* the number of bytes for each spend of each value pool is positive
  (`LayoutContext.ValidEstimate.spendSize_pos`).

The theorem about the cap (`Limits.counts_le_cap`) has the second and the third property
as hypotheses. The theorems about a larger vector of spend counts
(`LayoutContext.sizeEstimate_layout_le`, `Limits.not_respects_of_counts_le`) have the
first. The second property alone holds with 0 bytes for each spend, and the cap of every
value pool is then 0. So positivity is a separate property.

## The cap

The cap of a value pool is an upper bound on the spend count of that value pool in every
layout within the limits (`Limits.counts_le_cap`). The wallet passes the cap to its
storage as the greatest length of a list of notes. The cap does not depend on the outputs,
on the other bundles, or on the paddings of the layout context (`Limits.cap_withPadding`). A
layout whose spend counts are at most the caps can still break a limit.

## The numbers with a limit do not fall when the counts grow

In a fixed change mode, each number with a limit does not fall when a spend count grows.
For fixed spend counts and a fixed value pool of the change, each number with a limit
does not fall when the number of change outputs grows. For the size estimate, both facts
hold under `LayoutContext.EstimateMonotone`. So, in a fixed change mode, if spend counts break a
limit, then all spend counts at least as large in each input class break that limit too. If the
layout in a change mode is within the limits, then the layout in the change mode with one change
output and the same change target is within the limits (`Limits.withinLimits_of_target_eq`).
-/

namespace InputSelection

/-! ## Properties of the size estimate -/

namespace LayoutContext

/-- The size estimate of `lctx` does not fall when the numbers of a layout grow. For all
layouts `L` and `L'` with `TransactionLayout.NumbersLe L L'`, the size estimate of `L` is
at most the size estimate of `L'`. `TransactionLayout.NumbersLe` compares, in each bundle,
the spends, the real outputs, the real outputs plus the dummy outputs, the logical actions
and the ZIP 218 number, and also the logical actions outside the shielded bundles. It
does not compare the dummy outputs alone, which can fall when a real output is added. -/
def EstimateMonotone (lctx : LayoutContext) : Prop :=
  ∀ L L' : TransactionLayout, TransactionLayout.NumbersLe L L' →
    lctx.sizeEstimate L ≤ lctx.sizeEstimate L'

/-- The size estimate does not fall when the counts of a transaction grow. Let the size
estimate of `lctx` satisfy `EstimateMonotone`. For all closure states `closures`, and for
all spends and real outputs with `spends x ≤ spends' x` and `outputs x ≤ outputs' x` in
every value pool `x`, the size estimate of the layout with `spends` and `outputs` is at
most the size estimate of the layout with `spends'` and `outputs'`. Both layouts have the
styles and the paddings of `lctx` and the logical actions `lctx.transparentActions` outside
the shielded bundles. -/
theorem EstimateMonotone.ofCounts {lctx : LayoutContext} (hmono : lctx.EstimateMonotone)
    (closures : PoolClosures) {spends spends' outputs outputs' : Pool → Nat}
    (hs : ∀ x, spends x ≤ spends' x) (ho : ∀ x, outputs x ≤ outputs' x) :
    lctx.sizeEstimate
        (TransactionLayout.ofCounts lctx.style closures lctx.padding spends outputs
          lctx.transparentActions) ≤
      lctx.sizeEstimate
        (TransactionLayout.ofCounts lctx.style closures lctx.padding spends' outputs'
          lctx.transparentActions) :=
  hmono _ _ (TransactionLayout.numbersLe_ofCounts lctx.style closures lctx.padding hs ho
    (Nat.le_refl _))

/-- The size estimate of `lctx` has at least `lctx.spendSize x` bytes for each spend from
the value pool `x`. For all closure states `closures`, spends `spends`, real outputs
`outputs` and value pools `x`, `spends x * lctx.spendSize x` is at most the size estimate
of the layout with `spends` and `outputs`. The layout has the styles and the paddings of `lctx`
and the logical actions `lctx.transparentActions` outside the shielded bundles. -/
def EstimateCoversSpends (lctx : LayoutContext) : Prop :=
  ∀ (closures : PoolClosures) (spends outputs : Pool → Nat) (x : Pool),
    spends x * lctx.spendSize x ≤
      lctx.sizeEstimate
        (TransactionLayout.ofCounts lctx.style closures lctx.padding spends outputs
          lctx.transparentActions)

/-- The properties of the size estimate of `lctx` that the theorems about the limits have
as hypotheses: the estimate does not fall when the numbers of a layout grow
(`EstimateMonotone`), the
estimate has at least `lctx.spendSize x` bytes for each spend from each value pool `x`
(`EstimateCoversSpends`), and each `lctx.spendSize x` is positive. -/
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
  hcover ctx.closures (fun y => counts (.notes y)) (ctx.payouts.outputCountIn m.destination) x

/-! ### The size estimate does not fall when the counts grow -/

/-- The size estimate does not fall when the spend counts or the number of change outputs
grow. Let the size estimate satisfy `EstimateMonotone`, let `counts x ≤ counts' x` for
every input class `x`, and let `a.count ≤ b.count`. Then the size estimate of the layout
with the change outputs `a` in `y` and the spend counts `counts` is at most that with the
change outputs `b` in `y` and the spend counts `counts'`. -/
theorem sizeEstimate_layout_le {lctx : LayoutContext} {counts counts' : SpendCounts}
    {a b : ChangeOutputs} (hmono : lctx.EstimateMonotone)
    (hcounts : ∀ x, counts x ≤ counts' x) (hab : a.count ≤ b.count) (ctx : RuleContext)
    (y : Pool) :
    lctx.sizeEstimate (lctx.layout ctx (.shielded y a) counts) ≤
      lctx.sizeEstimate (lctx.layout ctx (.shielded y b) counts') :=
  hmono _ _ (layout_numbersLe hcounts hab lctx ctx y)

/-- In a fixed change mode, the size estimate does not fall when the spend counts grow. Let
the size estimate satisfy `EstimateMonotone`. If `counts x ≤ counts' x` for every input
class `x`, then the size estimate of the layout with `counts` is at most that with
`counts'`. -/
theorem sizeEstimate_layout_le_of_counts_le {lctx : LayoutContext}
    {counts counts' : SpendCounts} (hmono : lctx.EstimateMonotone)
    (hcounts : ∀ x, counts x ≤ counts' x) (ctx : RuleContext) (m : ChangeMode) :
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
  sizeEstimate_layout_le hmono (fun _ => Nat.le_refl _) hab ctx y

end LayoutContext

/-! ## The limits -/

/-- The limits that a wallet applies to the layout of a transaction. Each value is the
effective value of the limit: the lesser of the configured value and the value under the
consensus rules at the target height, or the configured value where the consensus rules
have no such limit at the target height. The model contains no computation of that
minimum. -/
structure Limits where
  /-- For each value pool, the greatest ZIP 218 number of its bundle. -/
  bundleLimit : Pool → Nat
  /-- The greatest sum of the ZIP 218 numbers of the bundles: the global budget of
  ZIP 218. -/
  globalLimit : Nat
  /-- The greatest size estimate of a transaction, in bytes. -/
  sizeBound : Nat

/-- One of the limits of a value of `Limits`. -/
inductive Limit where
  /-- The limit on the ZIP 218 number of the bundle of the value pool `x`. -/
  | bundle (x : Pool)
  /-- The limit on the sum of the ZIP 218 numbers. -/
  | global
  /-- The bound on the size estimate. -/
  | size
  deriving DecidableEq, Repr

namespace Limit

/-- The limits in the order in which the wallet tests them: the limit on the bundle of each
value pool in the pool order, then the limit on the sum of the ZIP 218 numbers, then the
bound on the size estimate. -/
def order : List Limit :=
  Pool.all.map bundle ++ [global, size]

/-- Every limit occurs in `Limit.order`. -/
theorem mem_order (k : Limit) : k ∈ order := by
  cases k <;> simp [order, Pool.mem_all]

/-- The limit `k'` precedes the limit `k` in the order of the tests. The argument `k'` is
the earlier limit, and `k` is the later limit. The proposition is that `k'` is an element
of `Limit.order` before the first occurrence of `k`. -/
def Precedes (k' k : Limit) : Prop :=
  k' ∈ order.takeWhile (fun x => !decide (x = k))

/-- `Precedes` is decidable. -/
instance (k' k : Limit) : Decidable (Precedes k' k) :=
  inferInstanceAs (Decidable (k' ∈ order.takeWhile (fun x => !decide (x = k))))

end Limit

namespace Limits

/-- A layout respects one limit. The argument `limits` is the limits, `lctx` is the layout
context, `L` is the layout of a transaction, and `k` is the limit. The proposition is:

* for `bundle x`: `(L.shielded x).zip218Count ≤ limits.bundleLimit x`;
* for `global`: `L.zip218Total ≤ limits.globalLimit`;
* for `size`: `lctx.sizeEstimate L ≤ limits.sizeBound`.

The layout breaks the limit `k` when the proposition does not hold. -/
def Respects (limits : Limits) (lctx : LayoutContext) (L : TransactionLayout) :
    Limit → Prop
  | .bundle x => (L.shielded x).zip218Count ≤ limits.bundleLimit x
  | .global => L.zip218Total ≤ limits.globalLimit
  | .size => lctx.sizeEstimate L ≤ limits.sizeBound

/-- `Respects` is decidable. The instance is defined by cases on the limit, so `decide`
can evaluate it. -/
instance instDecidableRespects (limits : Limits) (lctx : LayoutContext)
    (L : TransactionLayout) : (k : Limit) → Decidable (limits.Respects lctx L k)
  | .bundle x =>
    inferInstanceAs (Decidable ((L.shielded x).zip218Count ≤ limits.bundleLimit x))
  | .global => inferInstanceAs (Decidable (L.zip218Total ≤ limits.globalLimit))
  | .size => inferInstanceAs (Decidable (lctx.sizeEstimate L ≤ limits.sizeBound))

/-- A layout within the limits. The argument `limits` is the limits, `lctx` is the layout
context, and `L` is the layout of a transaction. The proposition is that `L` respects every
limit `k`. -/
def WithinLimits (limits : Limits) (lctx : LayoutContext) (L : TransactionLayout) : Prop :=
  ∀ k, limits.Respects lctx L k

/-- `WithinLimits` is decidable. The instance tests the limits of `Limit.order`. -/
instance (limits : Limits) (lctx : LayoutContext) (L : TransactionLayout) :
    Decidable (limits.WithinLimits lctx L) :=
  decidable_of_iff (∀ k ∈ Limit.order, limits.Respects lctx L k)
    ⟨fun h k => h k (Limit.mem_order k), fun h k _ => h k⟩

/-- `WithinLimits limits lctx L` holds exactly when the ZIP 218 number of each bundle is at
most the limit of its value pool, the sum of the ZIP 218 numbers is at most
`limits.globalLimit`, and the size estimate of `L` is at most `limits.sizeBound`. -/
theorem withinLimits_iff (limits : Limits) (lctx : LayoutContext) (L : TransactionLayout) :
    limits.WithinLimits lctx L ↔
      ((∀ x, (L.shielded x).zip218Count ≤ limits.bundleLimit x) ∧
        L.zip218Total ≤ limits.globalLimit ∧ lctx.sizeEstimate L ≤ limits.sizeBound) := by
  constructor
  · intro h
    exact ⟨fun x => h (.bundle x), h .global, h .size⟩
  · intro ⟨hb, hg, hs⟩ k
    cases k with
    | bundle x => exact hb x
    | global => exact hg
    | size => exact hs

/-! ## The first limit that a layout breaks -/

/-- The first limit that a layout breaks, in the order in which the wallet tests the
limits. The argument `limits` is the limits, `lctx` is the layout context, and `L` is the
layout of a transaction. The result is `some k` for the first limit `k` of `Limit.order`
that `L` does not respect, and `none` when `L` respects every limit. -/
def firstBreak? (limits : Limits) (lctx : LayoutContext) (L : TransactionLayout) :
    Option Limit :=
  Limit.order.find? fun k => !decide (limits.Respects lctx L k)

/-- `limits.firstBreak? lctx L` is `none` exactly when `L` is within the limits. -/
theorem firstBreak?_eq_none_iff (limits : Limits) (lctx : LayoutContext)
    (L : TransactionLayout) : limits.firstBreak? lctx L = none ↔ limits.WithinLimits lctx L := by
  unfold firstBreak?
  rw [List.find?_eq_none]
  constructor
  · intro h k
    have hk := h k (Limit.mem_order k)
    simpa using hk
  · intro h k _
    simpa using h k

/-- A limit that `limits.firstBreak? lctx L` returns is a limit that `L` breaks. -/
theorem not_respects_of_firstBreak?_eq_some {limits : Limits} {lctx : LayoutContext}
    {L : TransactionLayout} {k : Limit} (h : limits.firstBreak? lctx L = some k) :
    ¬ limits.Respects lctx L k := by
  have hk := List.find?_some h
  simpa using hk

/-- A layout respects every limit that precedes the first limit that it breaks. If
`limits.firstBreak? lctx L` returns `k`, then `L` respects every limit `k'` that precedes
`k` in `Limit.order`. -/
theorem respects_of_precedes_of_firstBreak?_eq_some {limits : Limits} {lctx : LayoutContext}
    {L : TransactionLayout} {k k' : Limit} (h : limits.firstBreak? lctx L = some k)
    (hk : Limit.Precedes k' k) : limits.Respects lctx L k' := by
  have hfalse := ListFind.eq_false_of_mem_takeWhile h hk
  simpa using hfalse

/-! ## Breaking a limit in a fixed change mode -/

/-- If a layout `L'` respects a limit `k` other than the size bound, then every layout `L`
whose shielded bundles have numbers at most those of `L'` respects `k`. The numbers are
those that `TransactionLayout.ShieldedNumbersLe` compares. -/
theorem respects_of_shieldedNumbersLe_of_ne_size {limits : Limits} {lctx : LayoutContext}
    {L L' : TransactionLayout} {k : Limit} (hk : k ≠ .size)
    (hle : TransactionLayout.ShieldedNumbersLe L L') (h : limits.Respects lctx L' k) :
    limits.Respects lctx L k := by
  cases k with
  | bundle x =>
    have hx := (hle x).zip218Count_le
    simp only [Respects] at h ⊢
    omega
  | global =>
    have ht := TransactionLayout.zip218Total_le_of_shieldedNumbersLe hle
    simp only [Respects] at h ⊢
    omega
  | size => exact absurd rfl hk

/-- If a layout `L'` respects a limit `k` other than the size bound, then every layout `L`
whose numbers are at most those of `L'` respects `k`. The numbers are those that
`TransactionLayout.NumbersLe` compares. -/
theorem respects_of_numbersLe_of_ne_size {limits : Limits} {lctx : LayoutContext}
    {L L' : TransactionLayout} {k : Limit} (hk : k ≠ .size)
    (hle : TransactionLayout.NumbersLe L L') (h : limits.Respects lctx L' k) :
    limits.Respects lctx L k :=
  respects_of_shieldedNumbersLe_of_ne_size hk hle.shieldedNumbersLe h

/-- If a layout `L'` respects a limit `k`, then every layout `L` whose shielded bundles
have numbers at most those of `L'`, and whose size estimate is at most that of `L'`,
respects `k`. The numbers are those that `TransactionLayout.ShieldedNumbersLe`
compares. -/
theorem respects_of_shieldedNumbersLe {limits : Limits} {lctx : LayoutContext}
    {L L' : TransactionLayout} {k : Limit} (hle : TransactionLayout.ShieldedNumbersLe L L')
    (hsize : lctx.sizeEstimate L ≤ lctx.sizeEstimate L') (h : limits.Respects lctx L' k) :
    limits.Respects lctx L k := by
  cases k with
  | size =>
    simp only [Respects] at h ⊢
    omega
  | bundle x => exact respects_of_shieldedNumbersLe_of_ne_size (by simp) hle h
  | global => exact respects_of_shieldedNumbersLe_of_ne_size (by simp) hle h

/-- If a layout `L'` respects a limit `k`, then every layout `L` whose numbers are at most
those of `L'` respects `k`. The numbers are those that `TransactionLayout.NumbersLe`
compares, and the size estimate. -/
theorem respects_of_numbersLe {limits : Limits} {lctx : LayoutContext}
    {L L' : TransactionLayout} {k : Limit} (hle : TransactionLayout.NumbersLe L L')
    (hsize : lctx.sizeEstimate L ≤ lctx.sizeEstimate L') (h : limits.Respects lctx L' k) :
    limits.Respects lctx L k :=
  respects_of_shieldedNumbersLe hle.shieldedNumbersLe hsize h

/-- In a fixed change mode `m`, if the spend counts `counts` break the limit `k`, then all
spend counts `counts'` with `counts x ≤ counts' x` in every input class `x` break `k` too.
The hypothesis is that the size estimate satisfies `EstimateMonotone`. -/
theorem not_respects_of_counts_le {limits : Limits} {lctx : LayoutContext}
    {ctx : RuleContext} {m : ChangeMode} {counts counts' : SpendCounts} {k : Limit}
    (hmono : lctx.EstimateMonotone)
    (hbreak : ¬ limits.Respects lctx (lctx.layout ctx m counts) k)
    (hcounts : ∀ x, counts x ≤ counts' x) :
    ¬ limits.Respects lctx (lctx.layout ctx m counts') k :=
  fun h => hbreak (respects_of_numbersLe
    (LayoutContext.layout_numbersLe_of_counts_le hcounts lctx ctx m)
    (LayoutContext.sizeEstimate_layout_le_of_counts_le hmono hcounts ctx m) h)

/-- For a limit `k` other than the size bound, the statement of `not_respects_of_counts_le`
holds for every size estimate. In a fixed change mode `m`, if the spend counts `counts`
break `k`, then all spend counts `counts'` with `counts x ≤ counts' x` in every input class
`x` break `k` too. -/
theorem not_respects_of_counts_le_of_ne_size {limits : Limits} {lctx : LayoutContext}
    {ctx : RuleContext} {m : ChangeMode} {counts counts' : SpendCounts} {k : Limit}
    (hk : k ≠ .size) (hbreak : ¬ limits.Respects lctx (lctx.layout ctx m counts) k)
    (hcounts : ∀ x, counts x ≤ counts' x) :
    ¬ limits.Respects lctx (lctx.layout ctx m counts') k :=
  fun h => hbreak (respects_of_numbersLe_of_ne_size hk
    (LayoutContext.layout_numbersLe_of_counts_le hcounts lctx ctx m) h)

/-- Let the size estimate satisfy `EstimateMonotone`. In a fixed change mode `m`, if the
layout with the spend counts `counts` is not within the limits, then the layout with all
spend counts `counts'` with `counts x ≤ counts' x` in every input class `x` is not within
the limits. -/
theorem not_withinLimits_of_counts_le {limits : Limits} {lctx : LayoutContext}
    {ctx : RuleContext} {m : ChangeMode} {counts counts' : SpendCounts}
    (hmono : lctx.EstimateMonotone)
    (hbreak : ¬ limits.WithinLimits lctx (lctx.layout ctx m counts))
    (hcounts : ∀ x, counts x ≤ counts' x) :
    ¬ limits.WithinLimits lctx (lctx.layout ctx m counts') :=
  fun h => hbreak fun k => respects_of_numbersLe
    (LayoutContext.layout_numbersLe_of_counts_le hcounts lctx ctx m)
    (LayoutContext.sizeEstimate_layout_le_of_counts_le hmono hcounts ctx m) (h k)

/-- Let the size estimate satisfy `EstimateMonotone`, let `m` have one change output, and let `m'`
have the change target of `m`. If the layout in `m'` with the spend counts `counts` is within the
limits, then the layout in `m` with `counts` is within the limits. -/
theorem withinLimits_of_target_eq {limits : Limits} {lctx : LayoutContext} {ctx : RuleContext}
    {m m' : ChangeMode} {counts : SpendCounts} (hmono : lctx.EstimateMonotone)
    (hone : m.IsOneOutput) (htarget : m'.target = m.target)
    (h : limits.WithinLimits lctx (lctx.layout ctx m' counts)) :
    limits.WithinLimits lctx (lctx.layout ctx m counts) :=
  fun k => respects_of_numbersLe (LayoutContext.layout_numbersLe_of_target_eq hone htarget lctx ctx
    counts) (hmono _ _ (LayoutContext.layout_numbersLe_of_target_eq hone htarget lctx ctx counts))
    (h k)

/-! ## The cap -/

/-- The cap of a value pool from the limit of its bundle. The argument `limits` is the
limits, `lctx` is the layout context, `closures` is the closure state of each value
pool, and `x` is the value pool. When a builder pads the outputs of the bundle of `x`
(`BundleStyle.padsOutputs`), the result is `limits.bundleLimit x - defaultPaddingMinimum`,
which is 0 when the limit is less than `defaultPaddingMinimum`. Otherwise the result is
`limits.bundleLimit x`. -/
def bundleCap (limits : Limits) (lctx : LayoutContext) (closures : PoolClosures)
    (x : Pool) : Nat :=
  if (lctx.style x).padsOutputs (closures x) then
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
  by_cases hpads : (lctx.style x).padsOutputs (ctx.closures x) = true
  · rw [ite_eq_left hpads]
    have hle := BundleLayout.spends_le_zip218Count_sub_ofCounts hpads (lctx.padding x)
      (counts (.notes x)) (ctx.payouts.outputCountIn m.destination x)
    omega
  · rw [ite_eq_right hpads]
    have hle := BundleLayout.spends_le_zip218Count_ofCounts (lctx.style x) (ctx.closures x)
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

end Limits

end InputSelection
