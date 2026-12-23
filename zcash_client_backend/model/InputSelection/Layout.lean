import InputSelection.Admissible
import InputSelection.BundleGrowth

/-!
# The layout of the shielded bundles of a transaction

This module defines the layout of a transaction (`TransactionLayout`): the layout of its
shielded bundles, and its logical actions outside the shielded bundles. It defines the
layout context (`LayoutContext`), and the layout of a transaction as a function of the
layout context, the context of the rules, a change mode and spend counts
(`LayoutContext.layout`). It also holds the theorems about the layout that use the rules
and the guarantees of the context.

In the model, the logical actions outside the shielded bundles are one number of the
layout context. They do not depend on the change mode or on the spend counts. The layout
context also holds the padding that the caller passes for the bundle of each value pool
(`LayoutContext.padding`). The layout of the bundle of each value pool depends on that padding
when a builder takes a padding argument for the style of the bundle.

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

/-! ### Payments in a bundle with separate actions -/

/-- No value pool whose bundle has separate actions holds a payment. The argument `lctx` is
the layout context, and `ctx` is the context of the rules. The proposition is that, for
every value pool `x` with `lctx.style x = .separateActions`,
`ctx.payouts.paymentCount x = 0`. When cross-address transfers are disabled, the builder
of `orchard` refuses every plain output, also an output to the address of a spent note.
The builder adds a change output through a separate path. So a bundle with separate
actions holds no payment output. The wallet sends a payment to a receiver of such a value
pool to another value pool. -/
def NoPaymentInSeparateActions (lctx : LayoutContext) (ctx : RuleContext) : Prop :=
  ∀ x, lctx.style x = .separateActions → ctx.payouts.paymentCount x = 0

/-- `NoPaymentInSeparateActions` is decidable. -/
instance (lctx : LayoutContext) (ctx : RuleContext) :
    Decidable (lctx.NoPaymentInSeparateActions ctx) :=
  inferInstanceAs
    (Decidable (∀ x, lctx.style x = .separateActions → ctx.payouts.paymentCount x = 0))

/-- Every real output of a bundle with separate actions is a change output. Let no value
pool whose bundle has separate actions hold a payment, and let the bundle of the value pool
`x` have separate actions. With the change outputs `outputs` in the value pool `y`, the
bundle of `x` has `outputs.count` real outputs when `y = x`, and none otherwise. -/
theorem layout_realOutputs_of_noPaymentInSeparateActions {lctx : LayoutContext}
    {ctx : RuleContext} {x : Pool} (hpay : lctx.NoPaymentInSeparateActions ctx)
    (hx : lctx.style x = .separateActions) (y : Pool) (outputs : ChangeOutputs)
    (counts : SpendCounts) :
    ((lctx.layout ctx (.shielded y outputs) counts).shielded x).realOutputs =
      if y = x then outputs.count else 0 := by
  rw [layout_realOutputs, hpay x hx, Nat.zero_add]

/-! ### Value pools in the second stage of closure and not active -/

/-- A bundle with its outputs disabled has no real output. Let rule V2 hold for the
candidate `c` in the change mode `m`. If the outputs of the bundle of the value pool `x`
are disabled (`outputsEnabled (ctx.closures x) = false`), then the bundle of `x` has no
real output. -/
theorem layout_realOutputs_of_outputsDisabled {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} {x : Pool} (hv2 : ctx.RuleV2Holds c m)
    (hx : outputsEnabled (ctx.closures x) = false) (lctx : LayoutContext) :
    ((lctx.layout ctx m c.counts).shielded x).realOutputs = 0 := by
  have hsecond := (outputsEnabled_eq_false_iff (ctx.closures x)).mp hx
  have hv : RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination
      (ctx.surplus c m) x := hv2 x
  obtain ⟨hq, hne⟩ := (ruleV2At_secondStage_iff hsecond).mp hv
  rw [layout_apply, BundleLayout.realOutputs_ofCounts]
  exact (ctx.payouts.outputCountIn_eq_zero_iff m.destination x).mpr ⟨hq, hne⟩

/-- A transaction has no real output in a value pool in the second stage of closure. Let
the context `ctx` satisfy its guarantees, and let rule V3 hold for the candidate `c` in the
change mode `m`. If the value pool `x` is in the second stage of closure, then the bundle
of `x` has no real output. -/
theorem layout_realOutputs_secondStage {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    {x : Pool} (hguar : ctx.Guarantees) (hv3 : RuleV3 ctx c m)
    (hx : ctx.closures x = .secondStage) (lctx : LayoutContext) :
    ((lctx.layout ctx m c.counts).shielded x).realOutputs = 0 := by
  obtain ⟨hq, hne⟩ := ruleV3_secondStage hguar.noSecondStagePayment
    hguar.receiveChangeUsable hguar.listedCanReceiveChange hv3 x hx
  rw [layout_apply, BundleLayout.realOutputs_ofCounts]
  exact (ctx.payouts.outputCountIn_eq_zero_iff m.destination x).mpr ⟨hq, hne⟩

/-- The bundle with separate spends and outputs of a value pool in the second stage of
closure. Let the context `ctx` satisfy its guarantees, and let rule V3 hold for the
candidate `c` in the change mode `m`. If the value pool `x` is in the second stage of
closure and its bundle has the style `spendsAndOutputs`, then the bundle has `c.counts (.notes x)`
spends, no output at all, `c.counts (.notes x)` logical actions, and the ZIP 218 number
`c.counts (.notes x)`. -/
theorem layout_secondStage_spendsAndOutputs {lctx : LayoutContext} {ctx : RuleContext}
    {c : Candidate} {m : ChangeMode} {x : Pool} (hguar : ctx.Guarantees)
    (hv3 : RuleV3 ctx c m) (hx : ctx.closures x = .secondStage)
    (hstyle : lctx.style x = .spendsAndOutputs) :
    (lctx.layout ctx m c.counts).shielded x =
      { spends := c.counts (.notes x), realOutputs := 0, dummyOutputs := 0,
        logicalActions := c.counts (.notes x), zip218Count := c.counts (.notes x) } := by
  have ho := layout_realOutputs_secondStage hguar hv3 hx lctx
  rw [layout_apply, BundleLayout.realOutputs_ofCounts] at ho
  rw [layout_apply, hstyle, hx, ho,
    BundleLayout.ofCounts_spendsAndOutputs_secondStage_noOutputs]

/-- The action bundle of a value pool in the second stage of closure keeps the minimum of its
padding. Let the context `ctx` satisfy its guarantees, and let rule V3 hold for the
candidate `c` in the change mode `m`. If the value pool `x` is in the second stage of
closure, its bundle has an action style, and `0 < c.counts (.notes x)`, then the bundle has no real
output and `max (c.counts (.notes x)) (lctx.padding x).minimum` actions. -/
theorem layout_secondStage_action {lctx : LayoutContext} {ctx : RuleContext}
    {c : Candidate} {m : ChangeMode} {x : Pool} (hguar : ctx.Guarantees)
    (hv3 : RuleV3 ctx c m) (hx : ctx.closures x = .secondStage)
    (hstyle : lctx.style x ≠ .spendsAndOutputs) (hpos : 0 < c.counts (.notes x)) :
    (lctx.layout ctx m c.counts).shielded x =
      BundleLayout.ofActions (c.counts (.notes x)) 0
          (max (c.counts (.notes x)) (lctx.padding x).minimum) := by
  have ho := layout_realOutputs_secondStage hguar hv3 hx lctx
  rw [layout_apply, BundleLayout.realOutputs_ofCounts] at ho
  rw [layout_apply, ho, BundleLayout.ofCounts_action_noOutputs hstyle _ _ hpos]

/-- The bundle of a value pool that is not usable is empty when the padding of the value pool does
not require the bundle. Let the context `ctx` satisfy its guarantees, let every source value pool of
the candidate `c` be usable, and let rule V3 hold for `c` in the change mode `m`. Let the padding of
the bundle of the value pool `x` not require the bundle (`BundleStyle.requiresBundle`). If `x` is
not usable, then the layout of its bundle is `BundleLayout.empty`. -/
theorem layout_notUsable {ctx : RuleContext} {c : Candidate} {m : ChangeMode} {x : Pool}
    {lctx : LayoutContext} (hguar : ctx.Guarantees) (husable : ctx.SourcesUsable c)
    (hv3 : RuleV3 ctx c m) (hx : ctx.usable x = false)
    (hreq : (lctx.style x).requiresBundle (lctx.padding x) = false) :
    (lctx.layout ctx m c.counts).shielded x = BundleLayout.empty := by
  obtain ⟨hs, hq, hne⟩ := ruleV3_notUsable hguar.paymentsUsable hguar.receiveChangeUsable
    hguar.listedCanReceiveChange husable hv3 x hx
  have ho : ctx.payouts.outputCountIn m.destination x = 0 :=
    (ctx.payouts.outputCountIn_eq_zero_iff m.destination x).mpr ⟨hq, hne⟩
  rw [layout_apply, hs, ho, BundleLayout.ofCounts_empty hreq]

/-- The bundle of a value pool that is not active is empty when the padding of the value pool does
not require the bundle. Let the context `ctx` satisfy its guarantees, let every source value pool of
the candidate `c` be usable, and let rule V3 hold for `c` in the change mode `m`. Let the padding of
the bundle of the value pool `x` not require the bundle (`BundleStyle.requiresBundle`). If `x` is
not active, then the layout of its bundle is `BundleLayout.empty`. -/
theorem layout_notActive {ctx : RuleContext} {c : Candidate} {m : ChangeMode} {x : Pool}
    {lctx : LayoutContext} (hguar : ctx.Guarantees) (husable : ctx.SourcesUsable c)
    (hv3 : RuleV3 ctx c m) (hx : ctx.closures x = .notActive)
    (hreq : (lctx.style x).requiresBundle (lctx.padding x) = false) :
    (lctx.layout ctx m c.counts).shielded x = BundleLayout.empty :=
  layout_notUsable hguar husable hv3
    (Bool.eq_false_iff.mpr fun hu => hguar.usableActive x hu hx) hreq

end LayoutContext

end InputSelection
