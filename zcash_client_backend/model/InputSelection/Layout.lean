import InputSelection.Admissible
import InputSelection.BundleGrowth

/-!
# The layout of the shielded bundles of a transaction

This module defines the layout of a transaction (`TransactionLayout`): the layout of its
shielded bundles, and its logical actions outside the shielded bundles. It defines the
layout context (`LayoutContext`), and the layout of a transaction as a function of the
layout context, the context of the rules, a change mode and spend counts
(`LayoutContext.layout`). The module `InputSelection.LayoutClosure` holds the theorems about
the layout that use the rules and the guarantees of the context.

In the model, the logical actions outside the shielded bundles are one number of the layout context.
They do not depend on the change mode or on the spend counts. The layout context also holds the
padding that the caller passes for the bundle of each value pool (`LayoutContext.padding`). The
layout of the bundle of each value pool depends on that padding when a builder takes a padding
argument for the style of the bundle.

Changing only the spend counts at the transparent input classes leaves the layout unchanged, and
with the layout the mode fee `LayoutContext.modeFeeUnder`. The search builds candidates with the
spend count 0 and the input total 0 at every transparent input class. For a candidate with a
transparent input, a statement about the mode fee holds for the fee function of its context; the
model does not relate that function to the fee of a transaction with transparent inputs.

The layout of a transaction is a function of the change mode and the spend counts, for a
fixed layout context and context of the rules. The numbers of the layout do not fall when
the spend counts grow, in a fixed change mode. They also do not fall when the number of
change outputs grows, for fixed spend counts and a fixed value pool of the change, also from
a change mode with one change output to another change mode with the same change target
(`LayoutContext.layout_numbersLe_of_target_eq`). The dummy outputs alone can fall when a real
output is added.
-/

namespace InputSelection

/-! ## The layout of a transaction -/

/-- The layout of a transaction. The field `shielded` holds the layout of the shielded
bundle of each value pool. The field `transparentActions` holds the logical actions of the
transaction outside its shielded bundles. -/
@[ext]
structure TransactionLayout where
  /-- For each value pool, the layout of its shielded bundle. -/
  shielded : Pool → BundleLayout
  /-- The logical actions of the transaction outside its shielded bundles: the logical
  actions of its transparent part. Under ZIP 317, they are the larger of the input actions
  and the output actions of the transparent part. -/
  transparentActions : Nat

namespace TransactionLayout

/-- Equality of layouts of a transaction is decidable. Two layouts are equal exactly when
they have the same layout of the shielded bundle of each value pool and the same logical
actions outside the shielded bundles. -/
instance : DecidableEq TransactionLayout := fun a b =>
  decidable_of_iff
    ((∀ p, a.shielded p = b.shielded p) ∧ a.transparentActions = b.transparentActions)
    ⟨fun ⟨h, ht⟩ => TransactionLayout.ext (funext h) ht,
      fun h => ⟨fun _ => h ▸ rfl, h ▸ rfl⟩⟩

/-- The layout of a transaction from its counts. The argument `style` is the style of the
bundle of each value pool, `closures` is the closure state of each value pool, `padding` is
the padding that the caller passes for the bundle of each value pool, `spends` is the number of
spends in each value pool, `outputs` is the number of real outputs in each value pool, and
`transparentActions` is the logical actions outside the shielded bundles. For each value pool
`x`, the shielded bundle of the result is
`BundleLayout.ofCounts (style x) (closures x) (padding x) (spends x) (outputs x)`. The logical
actions of the result outside the shielded bundles are `transparentActions`. -/
def ofCounts (style : Pool → BundleStyle) (closures : PoolClosures)
    (padding : Pool → BundlePadding) (spends outputs : Pool → Nat) (transparentActions : Nat) :
    TransactionLayout :=
  { shielded := fun x =>
      BundleLayout.ofCounts (style x) (closures x) (padding x) (spends x) (outputs x)
    transparentActions := transparentActions }

/-- The shielded bundle of the value pool `x` in the layout from counts is
`BundleLayout.ofCounts (style x) (closures x) (padding x) (spends x) (outputs x)`. -/
theorem shielded_ofCounts (style : Pool → BundleStyle) (closures : PoolClosures)
    (padding : Pool → BundlePadding) (spends outputs : Pool → Nat) (transparentActions : Nat)
    (x : Pool) :
    (ofCounts style closures padding spends outputs transparentActions).shielded x =
      BundleLayout.ofCounts (style x) (closures x) (padding x) (spends x) (outputs x) :=
  rfl

/-- The layout of a transaction from its counts has `transparentActions` logical actions
outside the shielded bundles. -/
@[simp]
theorem transparentActions_ofCounts (style : Pool → BundleStyle) (closures : PoolClosures)
    (padding : Pool → BundlePadding) (spends outputs : Pool → Nat) (transparentActions : Nat) :
    (ofCounts style closures padding spends outputs transparentActions).transparentActions =
      transparentActions :=
  rfl

/-- The layout of a transaction from its counts has `spends x` spends in the value pool
`x`. -/
@[simp]
theorem spends_ofCounts (style : Pool → BundleStyle) (closures : PoolClosures)
    (padding : Pool → BundlePadding) (spends outputs : Pool → Nat) (transparentActions : Nat)
    (x : Pool) :
    ((ofCounts style closures padding spends outputs transparentActions).shielded x).spends =
      spends x :=
  BundleLayout.spends_ofCounts _ _ _ _ _

/-- The layout of a transaction from its counts has `outputs x` real outputs in the value
pool `x`. -/
@[simp]
theorem realOutputs_ofCounts (style : Pool → BundleStyle) (closures : PoolClosures)
    (padding : Pool → BundlePadding) (spends outputs : Pool → Nat) (transparentActions : Nat)
    (x : Pool) :
    ((ofCounts style closures padding spends outputs transparentActions).shielded
        x).realOutputs =
      outputs x :=
  BundleLayout.realOutputs_ofCounts _ _ _ _ _

/-- The shielded logical actions of a transaction. The argument `L` is the layout of the
transaction. The result is the sum over the value pools of the logical actions of each
shielded bundle. -/
def logicalActions (L : TransactionLayout) : Nat :=
  sumPools fun x => (L.shielded x).logicalActions

/-- The total logical actions of a transaction: the logical actions of the ZIP 317 fee.
The argument `L` is the layout of the transaction. The result is the shielded logical
actions `L.logicalActions` plus the logical actions outside the shielded bundles
`L.transparentActions`. -/
def totalLogicalActions (L : TransactionLayout) : Nat :=
  L.logicalActions + L.transparentActions

/-- The sum of the ZIP 218 numbers of a transaction. The argument `L` is the layout of the
transaction. The result is the sum over the value pools of the ZIP 218 number of each
shielded bundle. ZIP 218 bounds this sum with its global budget. -/
def zip218Total (L : TransactionLayout) : Nat :=
  sumPools fun x => (L.shielded x).zip218Count

/-- The numbers of the shielded bundles of the layout `L'` are at least those of the
layout `L`: `BundleLayout.NumbersLe (L.shielded x) (L'.shielded x)` holds for every value
pool `x`. The logical actions outside the shielded bundles are not compared. -/
def ShieldedNumbersLe (L L' : TransactionLayout) : Prop :=
  ∀ x, BundleLayout.NumbersLe (L.shielded x) (L'.shielded x)

/-- The numbers of the layout `L'` are at least those of the layout `L`: in each value
pool `x`, `BundleLayout.NumbersLe (L.shielded x) (L'.shielded x)` holds, and the logical
actions outside the shielded bundles of `L` are at most those of `L'`. -/
structure NumbersLe (L L' : TransactionLayout) : Prop where
  /-- In each value pool, the numbers of the bundle of `L'` are at least those of the
  bundle of `L`. -/
  shielded : ∀ x, BundleLayout.NumbersLe (L.shielded x) (L'.shielded x)
  /-- The logical actions outside the shielded bundles of `L` are at most those of
  `L'`. -/
  transparentActions_le : L.transparentActions ≤ L'.transparentActions

/-- Every number of `L` that `NumbersLe` compares is at most itself. -/
theorem NumbersLe.refl (L : TransactionLayout) : NumbersLe L L :=
  ⟨fun x => BundleLayout.NumbersLe.refl (L.shielded x), Nat.le_refl _⟩

/-- `NumbersLe` is transitive: if the numbers of `L'` are at least those of `L`, and the
numbers of `L''` are at least those of `L'`, then the numbers of `L''` are at least those
of `L`. -/
theorem NumbersLe.trans {L L' L'' : TransactionLayout} (h : NumbersLe L L')
    (h' : NumbersLe L' L'') : NumbersLe L L'' :=
  ⟨fun x => (h.shielded x).trans (h'.shielded x),
    Nat.le_trans h.transparentActions_le h'.transparentActions_le⟩

/-- If the numbers of `L'` are at least those of `L`, then the numbers of the shielded
bundles of `L'` are at least those of `L`. -/
theorem NumbersLe.shieldedNumbersLe {L L' : TransactionLayout} (h : NumbersLe L L') :
    ShieldedNumbersLe L L' :=
  h.shielded

/-- If the numbers of the shielded bundles of `L'` are at least those of `L`, then the
shielded logical actions of `L` are at most those of `L'`. -/
theorem logicalActions_le_of_shieldedNumbersLe {L L' : TransactionLayout}
    (h : ShieldedNumbersLe L L') : L.logicalActions ≤ L'.logicalActions :=
  sumPools_le_sumPools fun x => (h x).logicalActions_le

/-- If the numbers of `L'` are at least those of `L`, then the shielded logical actions of
`L` are at most those of `L'`. -/
theorem logicalActions_le {L L' : TransactionLayout} (h : NumbersLe L L') :
    L.logicalActions ≤ L'.logicalActions :=
  logicalActions_le_of_shieldedNumbersLe h.shieldedNumbersLe

/-- If the numbers of `L'` are at least those of `L`, then the total logical actions of
`L` are at most those of `L'`. -/
theorem totalLogicalActions_le {L L' : TransactionLayout} (h : NumbersLe L L') :
    L.totalLogicalActions ≤ L'.totalLogicalActions :=
  Nat.add_le_add (logicalActions_le h) h.transparentActions_le

/-- If the numbers of the shielded bundles of `L'` are at least those of `L`, then the sum
of the ZIP 218 numbers of `L` is at most that of `L'`. -/
theorem zip218Total_le_of_shieldedNumbersLe {L L' : TransactionLayout}
    (h : ShieldedNumbersLe L L') : L.zip218Total ≤ L'.zip218Total :=
  sumPools_le_sumPools fun x => (h x).zip218Count_le

/-- If the numbers of `L'` are at least those of `L`, then the sum of the ZIP 218 numbers
of `L` is at most that of `L'`. -/
theorem zip218Total_le {L L' : TransactionLayout} (h : NumbersLe L L') :
    L.zip218Total ≤ L'.zip218Total :=
  zip218Total_le_of_shieldedNumbersLe h.shieldedNumbersLe

/-- The numbers of a transaction do not fall when its counts grow. For fixed styles, closure
states and paddings, let `spends x ≤ spends' x` and `outputs x ≤ outputs' x` for every value
pool `x`, and let `t ≤ t'`. Then the numbers of the layout with `spends'`, `outputs'` and
`t'` logical actions outside the shielded bundles are at least those of the layout with
`spends`, `outputs` and `t`. -/
theorem numbersLe_ofCounts (style : Pool → BundleStyle) (closures : PoolClosures)
    (padding : Pool → BundlePadding) {spends spends' outputs outputs' : Pool → Nat} {t t' : Nat}
    (hs : ∀ x, spends x ≤ spends' x) (ho : ∀ x, outputs x ≤ outputs' x) (ht : t ≤ t') :
    NumbersLe (ofCounts style closures padding spends outputs t)
      (ofCounts style closures padding spends' outputs' t') :=
  ⟨fun x => BundleLayout.numbersLe_ofCounts (style x) (closures x) (padding x) (hs x) (ho x),
    ht⟩

end TransactionLayout

/-! ## The layout context and the layout function -/

/-- The fixed values that the wallet uses to compute the layout of a transaction and to
estimate its size: the style of the bundle of each value pool, the padding that the caller
passes for the bundle of each value pool, the number of bytes for each spend of each value
pool, the size estimate, and the logical actions of every transaction outside its shielded
bundles. -/
structure LayoutContext where
  /-- For each value pool, the style of its bundle at the target height. -/
  style : Pool → BundleStyle
  /-- For each value pool, the padding that the caller passes for its bundle. A builder uses
  the padding of a value pool only for a bundle of an action style
  (`BundleStyle.takesPadding`). -/
  padding : Pool → BundlePadding
  /-- For each value pool, the number of bytes that the size estimate has for each spend
  from the value pool. -/
  spendSize : Pool → Nat
  /-- The size estimate: for the layout of a transaction, an upper bound in bytes on the
  serialized size of the transaction. -/
  sizeEstimate : TransactionLayout → Nat
  /-- The logical actions of every transaction outside its shielded bundles: the logical
  actions of its transparent part. -/
  transparentActions : Nat

namespace LayoutContext

/-- The layout of a transaction. The argument `lctx` is the layout context, `ctx` is the
context of the rules, `m` is the change mode, and `counts` is the spend counts. For each
value pool `x`, the shielded bundle of the result has the style `lctx.style x`, the
closure state `ctx.closures x`, the padding `lctx.padding x`, `counts (.notes x)` spends, and
`ctx.payouts.outputCountIn m.destination x` real outputs. The real outputs in `x` are the
payments in `x`, and the change outputs of `m` when its change goes to `x`. The logical
actions of the result outside the shielded bundles are `lctx.transparentActions`. -/
def layout (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) : TransactionLayout :=
  TransactionLayout.ofCounts lctx.style ctx.closures lctx.padding (fun x => counts (.notes x))
    (ctx.payouts.outputCountIn m.destination) lctx.transparentActions

/-! ### The layout is a function of the change mode and the spend counts -/

/-- The shielded bundle of the value pool `x` is the layout of one bundle with the style of
`x`, the closure state of `x`, the padding of `x`, the spend count of `x`, and the real outputs
in `x`. -/
theorem layout_apply (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) (x : Pool) :
    (lctx.layout ctx m counts).shielded x =
      BundleLayout.ofCounts (lctx.style x) (ctx.closures x) (lctx.padding x) (counts (.notes x))
        (ctx.payouts.outputCountIn m.destination x) :=
  rfl

/-- The shielded bundle of the value pool `x` has `counts (.notes x)` spends. -/
@[simp]
theorem layout_spends (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) (x : Pool) :
    ((lctx.layout ctx m counts).shielded x).spends = counts (.notes x) :=
  BundleLayout.spends_ofCounts _ _ _ _ _

/-- The layout has the logical actions `lctx.transparentActions` outside the shielded
bundles. -/
@[simp]
theorem layout_transparentActions (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) :
    (lctx.layout ctx m counts).transparentActions = lctx.transparentActions :=
  rfl

/-- A transaction has exactly the change outputs of its change mode. With the change
outputs `outputs` in the value pool `y`, the bundle of the value pool `x` has the payments
in `x` as its real outputs, and also the `outputs.count` change outputs when `y = x`. -/
theorem layout_realOutputs (lctx : LayoutContext) (ctx : RuleContext) (y : Pool)
    (outputs : ChangeOutputs) (counts : SpendCounts) (x : Pool) :
    ((lctx.layout ctx (.shielded y outputs) counts).shielded x).realOutputs =
      ctx.payouts.paymentCount x + if y = x then outputs.count else 0 := by
  rw [layout_apply, BundleLayout.realOutputs_ofCounts, ChangeMode.destination_shielded,
    ChangeOutputs.outputCountIn_toShieldedChange]

/-- The layout depends on the context of the rules only through the closure states and
the number of payments in each value pool. Let `ctx` and `ctx'` have the same closure
states and the same number of payments in each value pool. Then the layouts for `ctx`
and `ctx'` are equal, for every layout context, change mode and spend counts. -/
theorem layout_congr {ctx ctx' : RuleContext} (hclosures : ctx.closures = ctx'.closures)
    (hpay : ∀ x, ctx.payouts.paymentCount x = ctx'.payouts.paymentCount x)
    (lctx : LayoutContext) (m : ChangeMode) (counts : SpendCounts) :
    lctx.layout ctx m counts = lctx.layout ctx' m counts := by
  apply TransactionLayout.ext
  · funext x
    rw [layout_apply, layout_apply, hclosures]
    unfold Payouts.outputCountIn
    rw [hpay x]
  · rfl

/-- The bundle of a value pool is a function of its spends and its real outputs. For the change
modes `m` and `m'` and the spend counts `counts` and `counts'`, let the bundles of `y` in the two
layouts have the same spends and the same real outputs. Then the two bundles of `y` are equal: they
also have the same dummy outputs, logical actions and ZIP 218 number. -/
theorem layout_shielded_eq_of_spends_eq (lctx : LayoutContext) (ctx : RuleContext)
    {m m' : ChangeMode} {counts counts' : SpendCounts} {y : Pool}
    (hspends : ((lctx.layout ctx m' counts').shielded y).spends =
      ((lctx.layout ctx m counts).shielded y).spends)
    (houtputs : ((lctx.layout ctx m' counts').shielded y).realOutputs =
      ((lctx.layout ctx m counts).shielded y).realOutputs) :
    (lctx.layout ctx m' counts').shielded y = (lctx.layout ctx m counts).shielded y := by
  rw [layout_spends, layout_spends] at hspends
  rw [layout_apply, layout_apply, BundleLayout.realOutputs_ofCounts,
    BundleLayout.realOutputs_ofCounts] at houtputs
  rw [layout_apply, layout_apply, hspends, houtputs]

/-- The real outputs of a bundle and the change outputs in its value pool. For the change modes
`m` and `m'` and the spend counts `counts` and `counts'`, the bundles of `y` in the two layouts have
the same real outputs exactly when `m` and `m'` have the same number of change outputs in `y`
(`changeCountIn`). -/
theorem realOutputs_eq_iff_changeCountIn_eq (lctx : LayoutContext) (ctx : RuleContext)
    (m m' : ChangeMode) (counts counts' : SpendCounts) (y : Pool) :
    ((lctx.layout ctx m' counts').shielded y).realOutputs =
        ((lctx.layout ctx m counts).shielded y).realOutputs ↔
      changeCountIn m'.destination y = changeCountIn m.destination y := by
  rw [layout_apply, layout_apply, BundleLayout.realOutputs_ofCounts,
    BundleLayout.realOutputs_ofCounts, Payouts.outputCountIn_eq_add_changeCountIn,
    Payouts.outputCountIn_eq_add_changeCountIn]
  exact Nat.add_left_cancel_iff

/-! ### The numbers do not fall when the counts grow -/

/-- The numbers of the layout do not fall when the spend counts or the number of change
outputs grow. Let `counts k ≤ counts' k` for every input class `k`, and let
`a.count ≤ b.count`. Then the numbers of the layout with the change outputs `b` in `y` and
the spend counts `counts'` are at least those with the change outputs `a` in `y` and the
spend counts `counts`, in each value pool. -/
theorem layout_numbersLe {counts counts' : SpendCounts} {a b : ChangeOutputs}
    (hcounts : ∀ k, counts k ≤ counts' k) (hab : a.count ≤ b.count) (lctx : LayoutContext)
    (ctx : RuleContext) (y : Pool) :
    TransactionLayout.NumbersLe (lctx.layout ctx (.shielded y a) counts)
      (lctx.layout ctx (.shielded y b) counts') :=
  TransactionLayout.numbersLe_ofCounts lctx.style ctx.closures lctx.padding
    (fun x => hcounts (.notes x))
    (ChangeOutputs.outputCountIn_toShieldedChange_le ctx.payouts hab y) (Nat.le_refl _)

/-- In a fixed change mode, the numbers of the layout do not fall when the spend counts
grow. If `counts k ≤ counts' k` for every input class `k`, then the numbers of the layout
with `counts'` are at least those with `counts`, in each value pool. -/
theorem layout_numbersLe_of_counts_le {counts counts' : SpendCounts}
    (hcounts : ∀ k, counts k ≤ counts' k) (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) :
    TransactionLayout.NumbersLe (lctx.layout ctx m counts) (lctx.layout ctx m counts') := by
  cases m with
  | shielded y outputs => exact layout_numbersLe hcounts (Nat.le_refl _) lctx ctx y

/-- For fixed spend counts and a fixed value pool of the change, the numbers of the layout
do not fall when the number of change outputs grows. If `a.count ≤ b.count`, then the
numbers of the layout with the change outputs `b` in `y` are at least those with the
change outputs `a` in `y`, in each value pool, for the same spend counts. -/
theorem layout_numbersLe_of_count_le {a b : ChangeOutputs} (hab : a.count ≤ b.count)
    (lctx : LayoutContext) (ctx : RuleContext) (y : Pool) (counts : SpendCounts) :
    TransactionLayout.NumbersLe (lctx.layout ctx (.shielded y a) counts)
      (lctx.layout ctx (.shielded y b) counts) :=
  layout_numbersLe (fun _ => Nat.le_refl _) hab lctx ctx y

/-- For fixed spend counts, the numbers of the layout with one change output are at most those
with another change mode with the same change target. Let `m` have one change output, and let `m'`
have the change target of `m`. Then the numbers of the layout in `m'` are at least those in `m`, in
each value pool. -/
theorem layout_numbersLe_of_target_eq {m m' : ChangeMode} (hone : m.IsOneOutput)
    (htarget : m'.target = m.target) (lctx : LayoutContext) (ctx : RuleContext)
    (counts : SpendCounts) :
    TransactionLayout.NumbersLe (lctx.layout ctx m counts) (lctx.layout ctx m' counts) := by
  cases m with
  | shielded x outputs =>
    cases m' with
    | shielded y outputs' =>
      have hxy : y = x := ChangeTarget.shielded.inj htarget
      have ho : outputs = .one := hone
      rw [hxy, ho]
      apply layout_numbersLe_of_count_le _ lctx ctx x counts
      rw [ChangeOutputs.count_one]
      exact ChangeOutputs.count_pos outputs'

end LayoutContext

end InputSelection
