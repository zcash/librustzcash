import InputSelection.LayoutClosure
import InputSelection.SizeEstimate

/-!
# The limits

This module defines the limits that a wallet applies to the layout of a transaction
(`Limits`, `Limit`), the test of the limits (`Limits.Respects`, `Limits.WithinLimits`), and the
first limit that a layout breaks (`Limits.firstBreak?`). The module `InputSelection.SizeEstimate`
holds the properties of the size estimate (`LayoutContext.ValidEstimate`). The module
`InputSelection.Cap` defines the cap of a value pool (`Limits.cap`).

## The limits

There is a limit on each of four kinds of number. For each value pool, the ZIP 218
number of its bundle is at most a limit of that value pool. The sum of the ZIP 218
numbers is at most the global limit: the global budget of ZIP 218. The size estimate is
at most the size bound. The transparent input bytes are at most the byte budget: the sum over the
transparent input classes of the number of inputs times the size of an input of the class, without
a weight (`TransparentLayout.totalInputBytes`). A layout breaks a limit when its number exceeds the
limit. No limit of `Limits` is on the number of transparent inputs. Only a coinbase shielding has a
limit on that number, which is not a limit of `Limits`: the count of the caller
(`PathBound.coinbaseInputs`).

A value of `Limits` holds the effective values of the limits. For each limit other than the byte
budget, the effective value is the lesser of the configured value and the value under the consensus
rules at the target height. Where the consensus rules have no such limit at the target height, the
effective value is the configured value. The effective value of the byte budget is the lesser of the
configured byte budget and the effective size bound; the consensus rules have no byte budget of
their own. In the model, the effective values are given; the model contains no computation of that
minimum.

The wallet tests the limits in the order of `Limit.order`: the bundle of each value pool in
the pool order, then the sum of the ZIP 218 numbers, then the size bound, then the byte budget. The
wallet reports the first limit that the layout breaks (`Limits.firstBreak?`). A layout can break the
size bound and respect the byte budget, break the byte budget and respect the size bound, or break
both; in the last case the size bound comes first.

## The numbers with a limit do not fall when the counts grow

In a fixed change mode, each number with a limit does not fall when a spend count grows and the
source classes stay the same (`LeSameSources`). For fixed spend counts and a fixed value pool of the
change, each number with a limit does not fall when the number of change outputs grows. For the size
estimate, both facts hold under `LayoutContext.EstimateMonotone`. The transparent input bytes do not
depend on the change mode, and do not fall when a spend count grows. So, in a fixed change mode, if
spend counts break a limit, then all spend counts with the same source classes and at least as many
inputs of each class break that limit too. If the layout in a change mode is within the limits, then
the layout in the change mode without a split (`ChangeMode.withoutSplit`) is within the limits
(`Limits.withinLimits_withoutSplit`).

## Spend counts without a transparent input

Spend counts with 0 in every input class without a value pool respect the byte budget
(`Limits.respects_transparentInputBytes_of_notes`), and the byte budget is not the first limit that
their layout breaks (`Limits.firstBreak?_ne_transparentInputBytes_of_notes`).
-/

namespace InputSelection

/-! ## The limits -/

/-- The limits that a wallet applies to the layout of a transaction. Each value is the effective
value of the limit. For each limit other than the byte budget, the effective value is the lesser of
the configured value and the value under the consensus rules at the target height, or the configured
value where the consensus rules have no such limit at the target height. The effective value of the
byte budget is the lesser of the configured byte budget and the effective size bound; the consensus
rules have no byte budget of their own. The model contains no computation of that minimum. The
theorems of the model hold for every value of `Limits`, also one whose byte budget is more than its
size bound. -/
structure Limits where
  /-- For each value pool, the greatest ZIP 218 number of its bundle. -/
  bundleLimit : Pool → Nat
  /-- The greatest sum of the ZIP 218 numbers of the bundles: the global budget of
  ZIP 218. -/
  globalLimit : Nat
  /-- The greatest size estimate of a transaction, in bytes. -/
  sizeBound : Nat
  /-- The byte budget: the greatest transparent input bytes of a transaction. The transparent input
  bytes are the sum over the transparent input classes of the number of inputs times the size of an
  input of the class, without a weight of a fee rule. The effective value of the byte budget is the
  lesser of the configured byte budget and the effective size bound; the consensus rules have no
  byte budget of their own. No limit of `Limits` is on the number of transparent inputs. -/
  transparentInputBudget : Nat

/-- One of the limits of a value of `Limits`. -/
inductive Limit where
  /-- The limit on the ZIP 218 number of the bundle of the value pool `x`. -/
  | bundle (x : Pool)
  /-- The limit on the sum of the ZIP 218 numbers. -/
  | global
  /-- The bound on the size estimate. -/
  | size
  /-- The byte budget of the transparent inputs. -/
  | transparentInputBytes
  deriving DecidableEq, Repr

namespace Limit

/-- The limits in the order in which the wallet tests them: the limit on the bundle of each
value pool in the pool order, then the limit on the sum of the ZIP 218 numbers, then the
bound on the size estimate, then the byte budget of the transparent inputs. -/
def order : List Limit :=
  Pool.all.map bundle ++ [global, size, transparentInputBytes]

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
* for `size`: `lctx.sizeEstimate L ≤ limits.sizeBound`;
* for `transparentInputBytes`: `L.transparent.totalInputBytes ≤ limits.transparentInputBudget`.

The layout breaks the limit `k` when the proposition does not hold. -/
def Respects (limits : Limits) (lctx : LayoutContext) (L : TransactionLayout) :
    Limit → Prop
  | .bundle x => (L.shielded x).zip218Count ≤ limits.bundleLimit x
  | .global => L.zip218Total ≤ limits.globalLimit
  | .size => lctx.sizeEstimate L ≤ limits.sizeBound
  | .transparentInputBytes => L.transparent.totalInputBytes ≤ limits.transparentInputBudget

/-- `Respects` is decidable. The instance is defined by cases on the limit, so `decide`
can evaluate it. -/
instance instDecidableRespects (limits : Limits) (lctx : LayoutContext)
    (L : TransactionLayout) : (k : Limit) → Decidable (limits.Respects lctx L k)
  | .bundle x =>
    inferInstanceAs (Decidable ((L.shielded x).zip218Count ≤ limits.bundleLimit x))
  | .global => inferInstanceAs (Decidable (L.zip218Total ≤ limits.globalLimit))
  | .size => inferInstanceAs (Decidable (lctx.sizeEstimate L ≤ limits.sizeBound))
  | .transparentInputBytes =>
    inferInstanceAs (Decidable (L.transparent.totalInputBytes ≤ limits.transparentInputBudget))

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
`limits.globalLimit`, the size estimate of `L` is at most `limits.sizeBound`, and the transparent
input bytes of `L` are at most `limits.transparentInputBudget`. -/
theorem withinLimits_iff (limits : Limits) (lctx : LayoutContext) (L : TransactionLayout) :
    limits.WithinLimits lctx L ↔
      ((∀ x, (L.shielded x).zip218Count ≤ limits.bundleLimit x) ∧
        L.zip218Total ≤ limits.globalLimit ∧ lctx.sizeEstimate L ≤ limits.sizeBound ∧
        L.transparent.totalInputBytes ≤ limits.transparentInputBudget) := by
  constructor
  · intro h
    exact ⟨fun x => h (.bundle x), h .global, h .size, h .transparentInputBytes⟩
  · intro ⟨hb, hg, hs, ht⟩ k
    cases k with
    | bundle x => exact hb x
    | global => exact hg
    | size => exact hs
    | transparentInputBytes => exact ht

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

/-! ## Spend counts without a transparent input -/

/-- Spend counts without a transparent input respect the byte budget. Let `counts k = 0` for every
input class `k` with `k.pool? = none`. Then the layout with `counts` respects the byte budget, in
every change mode `m`. -/
theorem respects_transparentInputBytes_of_notes {limits : Limits} {counts : SpendCounts}
    (h : ∀ k, k.pool? = none → counts k = 0) (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) : limits.Respects lctx (lctx.layout ctx m counts) .transparentInputBytes := by
  show (lctx.layout ctx m counts).transparent.totalInputBytes ≤ limits.transparentInputBudget
  rw [LayoutContext.layout_totalInputBytes_eq_zero h]
  exact Nat.zero_le _

/-- The byte budget is not the first limit that a layout of spend counts without a transparent input
breaks. Let `counts k = 0` for every input class `k` with `k.pool? = none`. Then
`limits.firstBreak? lctx (lctx.layout ctx m counts)` is not `some .transparentInputBytes`, in every
change mode `m`. -/
theorem firstBreak?_ne_transparentInputBytes_of_notes {limits : Limits} {counts : SpendCounts}
    (h : ∀ k, k.pool? = none → counts k = 0) (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) :
    limits.firstBreak? lctx (lctx.layout ctx m counts) ≠ some .transparentInputBytes :=
  fun hk =>
    not_respects_of_firstBreak?_eq_some hk (respects_transparentInputBytes_of_notes h lctx ctx m)

/-! ## Breaking a limit in a fixed change mode -/

/-- If a layout `L'` respects a limit `k` on a number of the shielded bundles, then every layout
`L` whose shielded bundles have numbers at most those of `L'` respects `k`. A limit on a number of
the shielded bundles is a limit other than the size bound and the byte budget. The numbers are
those that `TransactionLayout.ShieldedNumbersLe` compares. -/
theorem respects_of_shieldedNumbersLe_of_ne_size {limits : Limits} {lctx : LayoutContext}
    {L L' : TransactionLayout} {k : Limit} (hk : k ≠ .size) (hk' : k ≠ .transparentInputBytes)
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
  | transparentInputBytes => exact absurd rfl hk'

/-- If a layout `L'` respects the byte budget, then every layout `L` whose transparent input bytes
are at most those of `L'` respects the byte budget. -/
theorem respects_transparentInputBytes_of_le {limits : Limits} {lctx : LayoutContext}
    {L L' : TransactionLayout}
    (hbytes : L.transparent.totalInputBytes ≤ L'.transparent.totalInputBytes)
    (h : limits.Respects lctx L' .transparentInputBytes) :
    limits.Respects lctx L .transparentInputBytes := by
  simp only [Respects] at h ⊢
  omega

/-- If a layout `L'` respects a limit `k` other than the size bound, then every layout `L`
whose numbers are at most those of `L'` respects `k`. The numbers are those that
`TransactionLayout.NumbersLe` compares. -/
theorem respects_of_numbersLe_of_ne_size {limits : Limits} {lctx : LayoutContext}
    {L L' : TransactionLayout} {k : Limit} (hk : k ≠ .size)
    (hle : TransactionLayout.NumbersLe L L') (h : limits.Respects lctx L' k) :
    limits.Respects lctx L k := by
  cases k with
  | transparentInputBytes =>
    exact respects_transparentInputBytes_of_le
      (TransparentLayout.totalInputBytes_le_of_numbersLe hle.transparent) h
  | bundle _ | global =>
    exact respects_of_shieldedNumbersLe_of_ne_size hk (by simp) hle.shieldedNumbersLe h
  | size => exact absurd rfl hk

/-- If a layout `L'` respects a limit `k`, then every layout `L` whose shielded bundles
have numbers at most those of `L'`, whose size estimate is at most that of `L'`, and whose
transparent input bytes are at most those of `L'`, respects `k`. The numbers are those that
`TransactionLayout.ShieldedNumbersLe` compares. -/
theorem respects_of_shieldedNumbersLe {limits : Limits} {lctx : LayoutContext}
    {L L' : TransactionLayout} {k : Limit} (hle : TransactionLayout.ShieldedNumbersLe L L')
    (hsize : lctx.sizeEstimate L ≤ lctx.sizeEstimate L')
    (hbytes : L.transparent.totalInputBytes ≤ L'.transparent.totalInputBytes)
    (h : limits.Respects lctx L' k) : limits.Respects lctx L k := by
  cases k with
  | size =>
    simp only [Respects] at h ⊢
    omega
  | bundle _ | global => exact respects_of_shieldedNumbersLe_of_ne_size (by simp) (by simp) hle h
  | transparentInputBytes => exact respects_transparentInputBytes_of_le hbytes h

/-- If a layout `L'` respects a limit `k`, then every layout `L` whose numbers are at most
those of `L'` respects `k`. The numbers are those that `TransactionLayout.NumbersLe`
compares, and the size estimate. -/
theorem respects_of_numbersLe {limits : Limits} {lctx : LayoutContext}
    {L L' : TransactionLayout} {k : Limit} (hle : TransactionLayout.NumbersLe L L')
    (hsize : lctx.sizeEstimate L ≤ lctx.sizeEstimate L') (h : limits.Respects lctx L' k) :
    limits.Respects lctx L k :=
  respects_of_shieldedNumbersLe hle.shieldedNumbersLe hsize
    (TransparentLayout.totalInputBytes_le_of_numbersLe hle.transparent) h

/-- In a fixed change mode `m`, if the spend counts `counts` break the limit `k`, then all spend
counts `counts'` with `LeSameSources counts counts'` break `k` too: at least as many inputs, of the
same source classes. The hypothesis is that the size estimate satisfies `EstimateMonotone`. -/
theorem not_respects_of_counts_le {limits : Limits} {lctx : LayoutContext}
    {ctx : RuleContext} {m : ChangeMode} {counts counts' : SpendCounts} {k : Limit}
    (hmono : lctx.EstimateMonotone)
    (hbreak : ¬ limits.Respects lctx (lctx.layout ctx m counts) k)
    (hcounts : LeSameSources counts counts') :
    ¬ limits.Respects lctx (lctx.layout ctx m counts') k :=
  fun h => hbreak (respects_of_numbersLe
    (LayoutContext.layout_numbersLe_of_counts_le hcounts lctx ctx m)
    (LayoutContext.sizeEstimate_layout_le_of_counts_le hmono hcounts ctx m) h)

/-- For a limit `k` other than the size bound, the statement of `not_respects_of_counts_le` holds
for every size estimate. In a fixed change mode `m`, if the spend counts `counts` break `k`, then
all spend counts `counts'` with `LeSameSources counts counts'` break `k` too. -/
theorem not_respects_of_counts_le_of_ne_size {limits : Limits} {lctx : LayoutContext}
    {ctx : RuleContext} {m : ChangeMode} {counts counts' : SpendCounts} {k : Limit}
    (hk : k ≠ .size) (hbreak : ¬ limits.Respects lctx (lctx.layout ctx m counts) k)
    (hcounts : LeSameSources counts counts') :
    ¬ limits.Respects lctx (lctx.layout ctx m counts') k :=
  fun h => hbreak (respects_of_numbersLe_of_ne_size hk
    (LayoutContext.layout_numbersLe_of_counts_le hcounts lctx ctx m) h)

/-- Let the size estimate satisfy `EstimateMonotone`. In a fixed change mode `m`, if the layout with
the spend counts `counts` is not within the limits, then the layout with all spend counts `counts'`
with `LeSameSources counts counts'` is not within the limits. -/
theorem not_withinLimits_of_counts_le {limits : Limits} {lctx : LayoutContext}
    {ctx : RuleContext} {m : ChangeMode} {counts counts' : SpendCounts}
    (hmono : lctx.EstimateMonotone)
    (hbreak : ¬ limits.WithinLimits lctx (lctx.layout ctx m counts))
    (hcounts : LeSameSources counts counts') :
    ¬ limits.WithinLimits lctx (lctx.layout ctx m counts') :=
  fun h => hbreak fun k => respects_of_numbersLe
    (LayoutContext.layout_numbersLe_of_counts_le hcounts lctx ctx m)
    (LayoutContext.sizeEstimate_layout_le_of_counts_le hmono hcounts ctx m) (h k)

/-- Let the size estimate satisfy `EstimateMonotone`. If the layout in `m` with the spend counts
`counts` is within the limits, then the layout in `m.withoutSplit` with `counts` is within the
limits. -/
theorem withinLimits_withoutSplit {limits : Limits} {lctx : LayoutContext} {ctx : RuleContext}
    {m : ChangeMode} {counts : SpendCounts} (hmono : lctx.EstimateMonotone)
    (h : limits.WithinLimits lctx (lctx.layout ctx m counts)) :
    limits.WithinLimits lctx (lctx.layout ctx m.withoutSplit counts) :=
  have hle := LayoutContext.layout_withoutSplit_numbersLe lctx ctx m counts
  fun k => respects_of_numbersLe hle (hmono _ _ hle) (h k)

end Limits

end InputSelection
