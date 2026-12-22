import InputSelection.Admissible
import InputSelection.BundleLayout

/-!
# The layout of the shielded bundles of a transaction

This module defines the layout of the shielded bundles of a transaction
(`TransactionLayout`), the layout context (`LayoutContext`), and the layout of a
transaction as a function of the layout context, the context of the rules, a change mode
and spend counts (`LayoutContext.layout`). It also holds the theorems about the layout
that use the rules and the guarantees of the context.

The layout of a transaction is a function of the change mode and the spend counts, for a
fixed layout context and context of the rules. The numbers of the layout do not fall when
the spend counts grow, in a fixed change mode. They also do not fall when the number of
change outputs grows, for fixed spend counts and a fixed value pool of the change. The
dummy outputs alone can fall when a real output is added.
-/

namespace InputSelection

/-! ## The layout of a transaction -/

/-- The layout of a transaction. The field `shielded` holds the layout of the shielded
bundle of each value pool. -/
@[ext]
structure TransactionLayout where
  /-- For each value pool, the layout of its shielded bundle. -/
  shielded : Pool → BundleLayout

namespace TransactionLayout

/-- Equality of layouts of a transaction is decidable. Two layouts are equal exactly when
they have the same layout of the shielded bundle of each value pool. -/
instance : DecidableEq TransactionLayout := fun a b =>
  decidable_of_iff (∀ p, a.shielded p = b.shielded p)
    ⟨fun h => TransactionLayout.ext (funext h), fun h _ => h ▸ rfl⟩

/-- The layout of a transaction from its counts. The argument `style` is the style of the
bundle of each value pool, `closures` is the closure state of each value pool, `spends` is
the number of spends in each value pool, and `outputs` is the number of real outputs in
each value pool. For each value pool `x`, the shielded bundle of the
result is `BundleLayout.ofCounts (style x) (closures x) (spends x) (outputs x)`. -/
def ofCounts (style : Pool → BundleStyle) (closures : PoolClosures)
    (spends outputs : Pool → Nat) : TransactionLayout :=
  { shielded := fun x => BundleLayout.ofCounts (style x) (closures x) (spends x) (outputs x) }

/-- The shielded bundle of the value pool `x` in the layout from counts is
`BundleLayout.ofCounts (style x) (closures x) (spends x) (outputs x)`. -/
theorem shielded_ofCounts (style : Pool → BundleStyle) (closures : PoolClosures)
    (spends outputs : Pool → Nat) (x : Pool) :
    (ofCounts style closures spends outputs).shielded x =
      BundleLayout.ofCounts (style x) (closures x) (spends x) (outputs x) :=
  rfl

/-- The layout of a transaction from its counts has `spends x` spends in the value pool
`x`. -/
@[simp]
theorem spends_ofCounts (style : Pool → BundleStyle) (closures : PoolClosures)
    (spends outputs : Pool → Nat) (x : Pool) :
    ((ofCounts style closures spends outputs).shielded x).spends = spends x :=
  BundleLayout.spends_ofCounts _ _ _ _

/-- The layout of a transaction from its counts has `outputs x` real outputs in the value
pool `x`. -/
@[simp]
theorem realOutputs_ofCounts (style : Pool → BundleStyle) (closures : PoolClosures)
    (spends outputs : Pool → Nat) (x : Pool) :
    ((ofCounts style closures spends outputs).shielded x).realOutputs = outputs x :=
  BundleLayout.realOutputs_ofCounts _ _ _ _

/-- The shielded logical actions of a transaction. The argument `L` is the layout of the
transaction. The result is the sum over the value pools of the logical actions of each
shielded bundle. -/
def logicalActions (L : TransactionLayout) : Nat :=
  sumPools fun x => (L.shielded x).logicalActions

/-- The sum of the ZIP 218 numbers of a transaction. The argument `L` is the layout of the
transaction. The result is the sum over the value pools of the ZIP 218 number of each
shielded bundle. ZIP 218 bounds this sum with its global budget. -/
def zip218Total (L : TransactionLayout) : Nat :=
  sumPools fun x => (L.shielded x).zip218Count

/-- The numbers of the layout `L'` are at least those of the layout `L` in each value pool:
`BundleLayout.NumbersLe (L.shielded x) (L'.shielded x)` holds for every value pool `x`. -/
def NumbersLe (L L' : TransactionLayout) : Prop :=
  ∀ x, BundleLayout.NumbersLe (L.shielded x) (L'.shielded x)

/-- Every number of `L` that `NumbersLe` compares is at most itself. -/
theorem NumbersLe.refl (L : TransactionLayout) : NumbersLe L L :=
  fun x => BundleLayout.NumbersLe.refl (L.shielded x)

/-- `NumbersLe` is transitive: if the numbers of `L'` are at least those of `L`, and the
numbers of `L''` are at least those of `L'`, then the numbers of `L''` are at least those
of `L`. -/
theorem NumbersLe.trans {L L' L'' : TransactionLayout} (h : NumbersLe L L')
    (h' : NumbersLe L' L'') : NumbersLe L L'' :=
  fun x => (h x).trans (h' x)

/-- If the numbers of `L'` are at least those of `L` in each value pool, then the shielded
logical actions of `L` are at most those of `L'`. -/
theorem logicalActions_le {L L' : TransactionLayout} (h : NumbersLe L L') :
    L.logicalActions ≤ L'.logicalActions :=
  sumPools_le_sumPools fun x => (h x).logicalActions_le

/-- If the numbers of `L'` are at least those of `L` in each value pool, then the sum of
the ZIP 218 numbers of `L` is at most that of `L'`. -/
theorem zip218Total_le {L L' : TransactionLayout} (h : NumbersLe L L') :
    L.zip218Total ≤ L'.zip218Total :=
  sumPools_le_sumPools fun x => (h x).zip218Count_le

/-- The numbers of a transaction do not fall when its counts grow. For fixed styles and
closure states, if `spends x ≤ spends' x` and `outputs x ≤ outputs' x` for every value pool
`x`, then the numbers of the layout with `spends'` and `outputs'` are at least those of the
layout with `spends` and `outputs` in each value pool. -/
theorem numbersLe_ofCounts (style : Pool → BundleStyle) (closures : PoolClosures)
    {spends spends' outputs outputs' : Pool → Nat} (hs : ∀ x, spends x ≤ spends' x)
    (ho : ∀ x, outputs x ≤ outputs' x) :
    NumbersLe (ofCounts style closures spends outputs)
      (ofCounts style closures spends' outputs') :=
  fun x => BundleLayout.numbersLe_ofCounts (style x) (closures x) (hs x) (ho x)

end TransactionLayout

/-! ## The layout context and the layout function -/

/-- The fixed values that the wallet uses to compute the layout of a transaction and to
estimate its size. -/
structure LayoutContext where
  /-- For each value pool, the style of its bundle at the target height. -/
  style : Pool → BundleStyle
  /-- For each value pool, the number of bytes that the size estimate has for each spend
  from the value pool. -/
  spendSize : Pool → Nat
  /-- The size estimate: for the layout of a transaction, an upper bound in bytes on the
  serialized size of the transaction. -/
  sizeEstimate : TransactionLayout → Nat

namespace LayoutContext

/-- The layout of a transaction. The argument `lctx` is the layout context, `ctx` is the
context of the rules, `m` is the change mode, and `counts` is the spend counts. For each
value pool `x`, the shielded bundle of the result has the style `lctx.style x`, the
closure state `ctx.closures x`, `counts x` spends, and
`ctx.payouts.outputCountIn m.destination x` real outputs. The real outputs in `x` are the
payments in `x`, and the change outputs of `m` when its change goes to `x`. -/
def layout (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) : TransactionLayout :=
  TransactionLayout.ofCounts lctx.style ctx.closures counts
    (ctx.payouts.outputCountIn m.destination)

/-! ### The layout is a function of the change mode and the spend counts -/

/-- The shielded bundle of the value pool `x` is the layout of one bundle with the style of
`x`, the closure state of `x`, the spend count of `x`, and the real outputs in `x`. -/
theorem layout_apply (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) (x : Pool) :
    (lctx.layout ctx m counts).shielded x =
      BundleLayout.ofCounts (lctx.style x) (ctx.closures x) (counts x)
        (ctx.payouts.outputCountIn m.destination x) :=
  rfl

/-- The shielded bundle of the value pool `x` has `counts x` spends. -/
@[simp]
theorem layout_spends (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) (x : Pool) :
    ((lctx.layout ctx m counts).shielded x).spends = counts x :=
  BundleLayout.spends_ofCounts _ _ _ _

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
  ext1
  funext x
  rw [layout_apply, layout_apply, hclosures]
  unfold Payouts.outputCountIn
  rw [hpay x]

/-! ### The numbers do not fall when the counts grow -/

/-- The numbers of the layout do not fall when the spend counts or the number of change
outputs grow. Let `counts x ≤ counts' x` for every value pool `x`, and let
`a.count ≤ b.count`. Then the numbers of the layout with the change outputs `b` in `y` and
the spend counts `counts'` are at least those with the change outputs `a` in `y` and the
spend counts `counts`, in each value pool. -/
theorem layout_numbersLe {counts counts' : SpendCounts} {a b : ChangeOutputs}
    (hcounts : ∀ x, counts x ≤ counts' x) (hab : a.count ≤ b.count) (lctx : LayoutContext)
    (ctx : RuleContext) (y : Pool) :
    TransactionLayout.NumbersLe (lctx.layout ctx (.shielded y a) counts)
      (lctx.layout ctx (.shielded y b) counts') :=
  TransactionLayout.numbersLe_ofCounts lctx.style ctx.closures hcounts
    (ChangeOutputs.outputCountIn_toShieldedChange_le ctx.payouts hab y)

/-- In a fixed change mode, the numbers of the layout do not fall when the spend counts
grow. If `counts x ≤ counts' x` for every value pool `x`, then the numbers of the layout
with `counts'` are at least those with `counts`, in each value pool. -/
theorem layout_numbersLe_of_counts_le {counts counts' : SpendCounts}
    (hcounts : ∀ x, counts x ≤ counts' x) (lctx : LayoutContext) (ctx : RuleContext)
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

/-! ### One more spend in one value pool -/

/-- One more spend in the value pool `x` leaves the shielded bundle of every other value
pool `y` unchanged. -/
theorem layout_addOne_of_ne {x y : Pool} (hy : y ≠ x) (lctx : LayoutContext)
    (ctx : RuleContext) (m : ChangeMode) (counts : SpendCounts) :
    (lctx.layout ctx m (counts.addOne x)).shielded y = (lctx.layout ctx m counts).shielded y := by
  rw [layout_apply, layout_apply, SpendCounts.addOne_of_ne hy]

/-- With one more spend in the value pool `x`, the shielded bundle of `x` is the bundle
with `counts x + 1` spends. -/
theorem layout_addOne_self (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) (x : Pool) :
    (lctx.layout ctx m (counts.addOne x)).shielded x =
      BundleLayout.ofCounts (lctx.style x) (ctx.closures x) (counts x + 1)
        (ctx.payouts.outputCountIn m.destination x) := by
  rw [layout_apply, SpendCounts.addOne_self]

/-- With one more spend in the value pool `x`, the shielded logical actions of the
transaction change by the change of the logical actions of the bundle of `x`. Let `L` be
the layout with `counts` and `L'` the layout with `counts.addOne x`. Then
`L'.logicalActions + (L.shielded x).logicalActions` equals
`L.logicalActions + (L'.shielded x).logicalActions`. -/
theorem logicalActions_layout_addOne (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) (x : Pool) :
    (lctx.layout ctx m (counts.addOne x)).logicalActions +
        ((lctx.layout ctx m counts).shielded x).logicalActions =
      (lctx.layout ctx m counts).logicalActions +
        ((lctx.layout ctx m (counts.addOne x)).shielded x).logicalActions := by
  unfold TransactionLayout.logicalActions
  rw [sumPools_eq_add_sumExcept _ x, sumPools_eq_add_sumExcept _ x,
    sumExcept_congr (fun y hy => congrArg BundleLayout.logicalActions
      (layout_addOne_of_ne hy lctx ctx m counts))]
  omega

/-- With one more spend in the value pool `x`, the sum of the ZIP 218 numbers of the
transaction changes by the change of the ZIP 218 number of the bundle of `x`. Let `L` be
the layout with `counts` and `L'` the layout with `counts.addOne x`. Then
`L'.zip218Total + (L.shielded x).zip218Count` equals
`L.zip218Total + (L'.shielded x).zip218Count`. -/
theorem zip218Total_layout_addOne (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) (x : Pool) :
    (lctx.layout ctx m (counts.addOne x)).zip218Total +
        ((lctx.layout ctx m counts).shielded x).zip218Count =
      (lctx.layout ctx m counts).zip218Total +
        ((lctx.layout ctx m (counts.addOne x)).shielded x).zip218Count := by
  unfold TransactionLayout.zip218Total
  rw [sumPools_eq_add_sumExcept _ x, sumPools_eq_add_sumExcept _ x,
    sumExcept_congr (fun y hy => congrArg BundleLayout.zip218Count
      (layout_addOne_of_ne hy lctx ctx m counts))]
  omega

/-- One more spend in the value pool `x`, whose bundle is not empty, adds at most one
shielded logical action to the transaction. The bundle of `x` is not empty when
`0 < counts x + ctx.payouts.outputCountIn m.destination x`. -/
theorem logicalActions_layout_addOne_le {ctx : RuleContext} {m : ChangeMode}
    {counts : SpendCounts} {x : Pool}
    (hne : 0 < counts x + ctx.payouts.outputCountIn m.destination x) (lctx : LayoutContext) :
    (lctx.layout ctx m (counts.addOne x)).logicalActions ≤
      (lctx.layout ctx m counts).logicalActions + 1 := by
  have heq := logicalActions_layout_addOne lctx ctx m counts x
  have hbundle := BundleLayout.logicalActions_ofCounts_succ_le (lctx.style x)
    (ctx.closures x) hne
  rw [← layout_apply, ← layout_addOne_self] at hbundle
  omega

/-- One more spend in a source value pool `x` adds at most one shielded logical action to
the transaction. A source value pool has `0 < counts x`. -/
theorem logicalActions_layout_addOne_le_of_pos {counts : SpendCounts} {x : Pool}
    (hpos : 0 < counts x) (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode) :
    (lctx.layout ctx m (counts.addOne x)).logicalActions ≤
      (lctx.layout ctx m counts).logicalActions + 1 :=
  logicalActions_layout_addOne_le (by omega) lctx

/-- One more spend in the value pool `x` adds at most `defaultPaddingMinimum` shielded
logical actions to the transaction, whether the bundle of `x` is empty or not. -/
theorem logicalActions_layout_addOne_le_padding (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) (x : Pool) :
    (lctx.layout ctx m (counts.addOne x)).logicalActions ≤
      (lctx.layout ctx m counts).logicalActions + defaultPaddingMinimum := by
  have heq := logicalActions_layout_addOne lctx ctx m counts x
  have hbundle := BundleLayout.logicalActions_ofCounts_succ_le_padding (lctx.style x)
    (ctx.closures x) (counts x) (ctx.payouts.outputCountIn m.destination x)
  rw [← layout_apply, ← layout_addOne_self] at hbundle
  omega

/-- One more spend in the value pool `x`, whose bundle is not empty, adds at most one to
the sum of the ZIP 218 numbers of the transaction. The bundle of `x` is not empty when
`0 < counts x + ctx.payouts.outputCountIn m.destination x`. -/
theorem zip218Total_layout_addOne_le {ctx : RuleContext} {m : ChangeMode}
    {counts : SpendCounts} {x : Pool}
    (hne : 0 < counts x + ctx.payouts.outputCountIn m.destination x) (lctx : LayoutContext) :
    (lctx.layout ctx m (counts.addOne x)).zip218Total ≤
      (lctx.layout ctx m counts).zip218Total + 1 := by
  have heq := zip218Total_layout_addOne lctx ctx m counts x
  have hbundle := BundleLayout.zip218Count_ofCounts_succ_le (lctx.style x)
    (ctx.closures x) hne
  rw [← layout_apply, ← layout_addOne_self] at hbundle
  omega

/-- One more spend in a source value pool `x` adds at most one to the sum of the ZIP 218
numbers of the transaction. A source value pool has `0 < counts x`. -/
theorem zip218Total_layout_addOne_le_of_pos {counts : SpendCounts} {x : Pool}
    (hpos : 0 < counts x) (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode) :
    (lctx.layout ctx m (counts.addOne x)).zip218Total ≤
      (lctx.layout ctx m counts).zip218Total + 1 :=
  zip218Total_layout_addOne_le (by omega) lctx

/-- One more spend in the value pool `x` adds at most `1 + defaultPaddingMinimum` to the
sum of the ZIP 218 numbers of the transaction, whether the bundle of `x` is empty or
not. -/
theorem zip218Total_layout_addOne_le_padding (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) (x : Pool) :
    (lctx.layout ctx m (counts.addOne x)).zip218Total ≤
      (lctx.layout ctx m counts).zip218Total + (1 + defaultPaddingMinimum) := by
  have heq := zip218Total_layout_addOne lctx ctx m counts x
  have hbundle := BundleLayout.zip218Count_ofCounts_succ_le_padding (lctx.style x)
    (ctx.closures x) (counts x) (ctx.payouts.outputCountIn m.destination x)
  rw [← layout_apply, ← layout_addOne_self] at hbundle
  omega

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
closure and its bundle has the style `spendsAndOutputs`, then the bundle has `c.counts x`
spends, no output at all, `c.counts x` logical actions, and the ZIP 218 number
`c.counts x`. -/
theorem layout_secondStage_spendsAndOutputs {lctx : LayoutContext} {ctx : RuleContext}
    {c : Candidate} {m : ChangeMode} {x : Pool} (hguar : ctx.Guarantees)
    (hv3 : RuleV3 ctx c m) (hx : ctx.closures x = .secondStage)
    (hstyle : lctx.style x = .spendsAndOutputs) :
    (lctx.layout ctx m c.counts).shielded x =
      { spends := c.counts x, realOutputs := 0, dummyOutputs := 0,
        logicalActions := c.counts x, zip218Count := c.counts x } := by
  have ho := layout_realOutputs_secondStage hguar hv3 hx lctx
  rw [layout_apply, BundleLayout.realOutputs_ofCounts] at ho
  rw [layout_apply, hstyle, hx, ho,
    BundleLayout.ofCounts_spendsAndOutputs_secondStage_noOutputs]

/-- The action bundle of a value pool in the second stage of closure keeps its minimum of
actions. Let the context `ctx` satisfy its guarantees, and let rule V3 hold for the
candidate `c` in the change mode `m`. If the value pool `x` is in the second stage of
closure, its bundle has an action style, and `0 < c.counts x`, then the bundle has no real
output and `max (c.counts x) defaultPaddingMinimum` actions. -/
theorem layout_secondStage_action {lctx : LayoutContext} {ctx : RuleContext}
    {c : Candidate} {m : ChangeMode} {x : Pool} (hguar : ctx.Guarantees)
    (hv3 : RuleV3 ctx c m) (hx : ctx.closures x = .secondStage)
    (hstyle : lctx.style x ≠ .spendsAndOutputs) (hpos : 0 < c.counts x) :
    (lctx.layout ctx m c.counts).shielded x =
      BundleLayout.ofActions (c.counts x) 0 (max (c.counts x) defaultPaddingMinimum) := by
  have ho := layout_realOutputs_secondStage hguar hv3 hx lctx
  rw [layout_apply, BundleLayout.realOutputs_ofCounts] at ho
  rw [layout_apply, ho, BundleLayout.ofCounts_action_noOutputs hstyle _ hpos]

/-- The bundle of a value pool that is not active is empty. Let the context `ctx` satisfy
its guarantees, let every source value pool of the candidate `c` be usable, and let rule
V3 hold for `c` in the change mode `m`. If the value pool `x` is not active, then the
layout of its bundle is `BundleLayout.empty`. -/
theorem layout_notActive {ctx : RuleContext} {c : Candidate} {m : ChangeMode} {x : Pool}
    (hguar : ctx.Guarantees) (husable : ctx.SourcesUsable c) (hv3 : RuleV3 ctx c m)
    (hx : ctx.closures x = .notActive) (lctx : LayoutContext) :
    (lctx.layout ctx m c.counts).shielded x = BundleLayout.empty := by
  obtain ⟨hs, hq, hne⟩ := ruleV3_notActive hguar.usableActive hguar.paymentsUsable
    hguar.receiveChangeUsable hguar.listedCanReceiveChange husable hv3 x hx
  have ho : ctx.payouts.outputCountIn m.destination x = 0 :=
    (ctx.payouts.outputCountIn_eq_zero_iff m.destination x).mpr ⟨hq, hne⟩
  rw [layout_apply, hs, ho, BundleLayout.ofCounts_empty]

end LayoutContext

end InputSelection
