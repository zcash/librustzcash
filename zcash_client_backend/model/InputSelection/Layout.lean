import InputSelection.Admissible
import InputSelection.BundleGrowth
import InputSelection.FeeRule

/-!
# The layout of a transaction

This module defines the layout of a transaction (`TransactionLayout`): the layout of its shielded
bundles, and its transparent part. It defines the layout context (`LayoutContext`), and the layout
of a transaction as a function of the layout context, the context of the rules, a change mode and
spend counts (`LayoutContext.layout`). The module `InputSelection.LayoutClosure` holds the theorems
about the layout that use the rules and the guarantees of the context.

The transparent part of the layout holds the number of inputs of each transparent input class, read
from the spend counts, the serialized size of one input of each class, from the layout context
(`LayoutContext.classSize`), and the sizes of the transparent outputs: those of the payouts, and
those of the change mode (`LayoutContext.transparentPart`). The layout context also holds the
padding that the caller passes for the bundle of each value pool (`LayoutContext.padding`). The
layout of the bundle of each value pool depends on that padding when a builder takes a padding
argument for the style of the bundle.

The layout holds the number of inputs of each transparent input class. Under a ZIP 317 rule, the
wallet computes the mode fee `LayoutContext.modeFeeUnder` from the layout, these numbers included;
under the fixed rule, the mode fee is one constant. In its search, the wallet builds candidates of
notes and of the outputs of a set of transparent outputs. For a request without a transparent source
class, the spend count and the input total are 0 at every transparent input class.

The layout of a transaction is a function of the change mode and the spend counts, for a fixed
layout context and context of the rules. The numbers of the layout do not fall when the spend counts
grow and the source classes stay the same (`LeSameSources`), in a fixed change mode. They also do
not fall when the number of change outputs grows, for fixed spend counts and a fixed value pool of
the change, also from the change mode without a split (`ChangeMode.withoutSplit`) to the change mode
(`LayoutContext.layout_withoutSplit_numbersLe`). Without a change output, they are at most those of
every other change mode (`LayoutContext.layout_numbersLe_of_not_hasChangeOutput`). The dummy outputs
alone can fall when a real output is added. The transparent input bytes do not depend on the change
mode, and do not fall when the spend counts grow (`LayoutContext.totalInputBytes_layout_le`). Spend
counts without a transparent input have no transparent input bytes
(`LayoutContext.layout_totalInputBytes_eq_zero`). -/

namespace InputSelection

/-! ## The layout of a transaction -/

/-- The layout of a transaction. The field `shielded` holds the layout of the shielded
bundle of each value pool. The field `transparent` holds the transparent part: the number of
inputs of each transparent input class, the size of one input of each class, and the sizes of the
transparent outputs. -/
@[ext]
structure TransactionLayout where
  /-- For each value pool, the layout of its shielded bundle. -/
  shielded : Pool → BundleLayout
  /-- The transparent part of the transaction. -/
  transparent : TransparentLayout

namespace TransactionLayout

/-- Equality of layouts of a transaction is decidable. Two layouts are equal exactly when
they have the same layout of the shielded bundle of each value pool and the same transparent
part. -/
instance : DecidableEq TransactionLayout := fun a b =>
  decidable_of_iff
    ((∀ p, a.shielded p = b.shielded p) ∧ a.transparent = b.transparent)
    ⟨fun ⟨h, ht⟩ => TransactionLayout.ext (funext h) ht,
      fun h => ⟨fun _ => h ▸ rfl, h ▸ rfl⟩⟩

/-- The layout of a transaction from its counts. The argument `style` is the style of the
bundle of each value pool, `closures` is the closure state of each value pool, `padding` is
the padding that the caller passes for the bundle of each value pool, `spends` is the number of
spends in each value pool, `outputs` is the number of real outputs in each value pool, and
`transparent` is the transparent part. For each value pool `x`, the shielded bundle of the result
is `BundleLayout.ofCounts (style x) (closures x) (padding x) (spends x) (outputs x)`. The
transparent part of the result is `transparent`. -/
def ofCounts (style : Pool → BundleStyle) (closures : PoolClosures)
    (padding : Pool → BundlePadding) (spends outputs : Pool → Nat)
    (transparent : TransparentLayout) : TransactionLayout :=
  { shielded := fun x =>
      BundleLayout.ofCounts (style x) (closures x) (padding x) (spends x) (outputs x)
    transparent := transparent }

/-- The shielded bundle of the value pool `x` in the layout from counts is
`BundleLayout.ofCounts (style x) (closures x) (padding x) (spends x) (outputs x)`. -/
theorem shielded_ofCounts (style : Pool → BundleStyle) (closures : PoolClosures)
    (padding : Pool → BundlePadding) (spends outputs : Pool → Nat)
    (transparent : TransparentLayout) (x : Pool) :
    (ofCounts style closures padding spends outputs transparent).shielded x =
      BundleLayout.ofCounts (style x) (closures x) (padding x) (spends x) (outputs x) :=
  rfl

/-- The layout of a transaction from its counts has `spends x` spends in the value pool
`x`. -/
@[simp]
theorem spends_ofCounts (style : Pool → BundleStyle) (closures : PoolClosures)
    (padding : Pool → BundlePadding) (spends outputs : Pool → Nat)
    (transparent : TransparentLayout) (x : Pool) :
    ((ofCounts style closures padding spends outputs transparent).shielded x).spends =
      spends x :=
  BundleLayout.spends_ofCounts _ _ _ _ _

/-- The layout of a transaction from its counts has `outputs x` real outputs in the value
pool `x`. -/
@[simp]
theorem realOutputs_ofCounts (style : Pool → BundleStyle) (closures : PoolClosures)
    (padding : Pool → BundlePadding) (spends outputs : Pool → Nat)
    (transparent : TransparentLayout) (x : Pool) :
    ((ofCounts style closures padding spends outputs transparent).shielded
        x).realOutputs =
      outputs x :=
  BundleLayout.realOutputs_ofCounts _ _ _ _ _

/-- The shielded logical actions of a transaction. The argument `L` is the layout of the
transaction. The result is the sum over the value pools of the logical actions of each
shielded bundle. -/
def logicalActions (L : TransactionLayout) : Nat :=
  sumPools fun x => (L.shielded x).logicalActions

/-- The total logical actions of a transaction under a fee rule: the logical actions of the fee.
The argument `L` is the layout of the transaction, and `rule` is the fee rule. The result is the
shielded logical actions `L.logicalActions` plus the logical actions of the transparent part
`rule.transparentActions L.transparent`. -/
def totalLogicalActions (L : TransactionLayout) (rule : FeeRule) : Nat :=
  L.logicalActions + rule.transparentActions L.transparent

/-- The sum of the ZIP 218 numbers of a transaction. The argument `L` is the layout of the
transaction. The result is the sum over the value pools of the ZIP 218 number of each
shielded bundle. ZIP 218 bounds this sum with its global budget. -/
def zip218Total (L : TransactionLayout) : Nat :=
  sumPools fun x => (L.shielded x).zip218Count

/-- The numbers of the shielded bundles of the layout `L'` are at least those of the
layout `L`: `BundleLayout.NumbersLe (L.shielded x) (L'.shielded x)` holds for every value
pool `x`. The transparent parts are not compared. -/
def ShieldedNumbersLe (L L' : TransactionLayout) : Prop :=
  ∀ x, BundleLayout.NumbersLe (L.shielded x) (L'.shielded x)

/-- The numbers of the layout `L'` are at least those of the layout `L`: in each value
pool `x`, `BundleLayout.NumbersLe (L.shielded x) (L'.shielded x)` holds, and
`TransparentLayout.NumbersLe L.transparent L'.transparent` holds. -/
structure NumbersLe (L L' : TransactionLayout) : Prop where
  /-- In each value pool, the numbers of the bundle of `L'` are at least those of the
  bundle of `L`. -/
  shielded : ∀ x, BundleLayout.NumbersLe (L.shielded x) (L'.shielded x)
  /-- The numbers of the transparent part of `L'` are at least those of `L`. -/
  transparent : L.transparent.NumbersLe L'.transparent

/-- Every number of `L` that `NumbersLe` compares is at most itself. -/
theorem NumbersLe.refl (L : TransactionLayout) : NumbersLe L L :=
  ⟨fun x => BundleLayout.NumbersLe.refl (L.shielded x), TransparentLayout.NumbersLe.refl _⟩

/-- `NumbersLe` is transitive: if the numbers of `L'` are at least those of `L`, and the
numbers of `L''` are at least those of `L'`, then the numbers of `L''` are at least those
of `L`. -/
theorem NumbersLe.trans {L L' L'' : TransactionLayout} (h : NumbersLe L L')
    (h' : NumbersLe L' L'') : NumbersLe L L'' :=
  ⟨fun x => (h.shielded x).trans (h'.shielded x),
    h.transparent.trans h'.transparent⟩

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
`L` are at most those of `L'`, under every fee rule. -/
theorem totalLogicalActions_le {L L' : TransactionLayout} (h : NumbersLe L L') (rule : FeeRule) :
    L.totalLogicalActions rule ≤ L'.totalLogicalActions rule :=
  Nat.add_le_add (logicalActions_le h) (rule.transparentActions_le_of_numbersLe h.transparent)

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
pool `x`, and let `TransparentLayout.NumbersLe t t'` hold. Then the numbers of the layout with
`spends'`, `outputs'` and the transparent part `t'` are at least those of the layout with
`spends`, `outputs` and `t`. -/
theorem numbersLe_ofCounts (style : Pool → BundleStyle) (closures : PoolClosures)
    (padding : Pool → BundlePadding) {spends spends' outputs outputs' : Pool → Nat}
    {t t' : TransparentLayout} (hs : ∀ x, spends x ≤ spends' x) (ho : ∀ x, outputs x ≤ outputs' x)
    (ht : t.NumbersLe t') :
    NumbersLe (ofCounts style closures padding spends outputs t)
      (ofCounts style closures padding spends' outputs' t') :=
  ⟨fun x => BundleLayout.numbersLe_ofCounts (style x) (closures x) (padding x) (hs x) (ho x),
    ht⟩

end TransactionLayout

/-! ## The layout context and the layout function -/

/-- The fixed values that the wallet uses to compute the layout of a transaction and to
estimate its size: the style of the bundle of each value pool, the padding that the caller
passes for the bundle of each value pool, the number of bytes for each spend of each value
pool, the size estimate, and the serialized size of a transparent input of each kind and size
slot. -/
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
  /-- For each kind of transparent output and each size slot, the serialized size in bytes of one
  input of that kind and size slot, at the transaction version of the search: the size that the
  wallet passes to the fee rule. The size does not depend on the coinbase status. -/
  inputSize : TransparentKind → SizeSlot → Nat

namespace LayoutContext

/-- The serialized size of one input of a transparent input class. The argument `lctx` is the
layout context, and `t` is the class. The result is `lctx.inputSize t.kind t.slot`: the size of the
kind and the size slot of `t`, the same for both coinbase statuses. -/
def classSize (lctx : LayoutContext) (t : TransparentClass) : Nat :=
  lctx.inputSize t.kind t.slot

/-- The transparent part of the layout of a transaction. The argument `lctx` is the layout context,
`ctx` is the context of the rules, `m` is the change mode, and `counts` is the spend counts. The
result has `counts (.transparent t)` inputs in each transparent input class `t`, the input sizes
`lctx.classSize`, and the sizes of the transparent outputs of the payouts
(`ctx.payouts.transparentOutputSizes`) followed by those of the change mode
(`m.transparentOutputSizes`). -/
def transparentPart (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) : TransparentLayout :=
  { inputs := fun t => counts (.transparent t)
    inputSize := lctx.classSize
    outputSizes := ctx.payouts.transparentOutputSizes ++ m.transparentOutputSizes }

/-- The layout of a transaction. The argument `lctx` is the layout context, `ctx` is the context of
the rules, `m` is the change mode, and `counts` is the spend counts. For each value pool `x`, the
shielded bundle of the result has the style `lctx.style x`, the closure state `ctx.closures x`, the
padding `lctx.padding x`, `counts (.notes x)` spends, and
`ctx.payouts.outputCountIn m.destination x` real outputs. The real outputs in `x` are the payments
in `x`, and the change outputs of `m` when its change goes to `x`. The transparent part of the
result is `lctx.transparentPart ctx m counts`: the inputs of each transparent input class from
`counts`, their sizes from `lctx`, and the transparent outputs of the payouts and of `m`. -/
def layout (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) : TransactionLayout :=
  TransactionLayout.ofCounts lctx.style ctx.closures lctx.padding (fun x => counts (.notes x))
    (ctx.payouts.outputCountIn m.destination) (lctx.transparentPart ctx m counts)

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

/-- The transparent part of the layout is `lctx.transparentPart ctx m counts`. -/
theorem layout_transparent (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) :
    (lctx.layout ctx m counts).transparent = lctx.transparentPart ctx m counts :=
  rfl

/-- The layout holds the spend count of each transparent input class: the transparent part of the
layout has `counts (.transparent t)` inputs in the transparent input class `t`. -/
theorem layout_transparent_inputs (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) (t : TransparentClass) :
    (lctx.layout ctx m counts).transparent.inputs t = counts (.transparent t) :=
  rfl

/-- The transparent part of the layout has the size `lctx.classSize t` for one input of the
transparent input class `t`. -/
theorem layout_transparent_inputSize (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) (t : TransparentClass) :
    (lctx.layout ctx m counts).transparent.inputSize t = lctx.classSize t :=
  rfl

/-- The transparent part of the layout has the transparent outputs of the payouts, followed by those
of the change mode: `ctx.payouts.transparentOutputSizes ++ m.transparentOutputSizes`. -/
theorem layout_transparent_outputSizes (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) :
    (lctx.layout ctx m counts).transparent.outputSizes =
      ctx.payouts.transparentOutputSizes ++ m.transparentOutputSizes :=
  rfl

/-- The transparent part of the layout depends on the spend counts only through the input classes
without a value pool, and on the change mode only through its transparent outputs. Let
`counts' k = counts k` for every input class `k` with `k.pool? = none`, and let `m` and `m'` have
the same sizes of transparent change outputs. Then the layouts with `counts` in the change mode `m`
and with `counts'` in the change mode `m'` have the same transparent part. -/
theorem layout_transparent_eq {counts counts' : SpendCounts}
    (h : ∀ k, k.pool? = none → counts' k = counts k) {m m' : ChangeMode}
    (hout : m'.transparentOutputSizes = m.transparentOutputSizes) (lctx : LayoutContext)
    (ctx : RuleContext) :
    (lctx.layout ctx m' counts').transparent = (lctx.layout ctx m counts).transparent := by
  rw [layout_transparent, layout_transparent]
  unfold transparentPart
  rw [hout]
  congr 1
  funext t
  exact h (.transparent t) rfl

/-- Spend counts without a transparent input have no transparent input bytes. Let `counts k = 0`
for every input class `k` with `k.pool? = none`. Then the transparent part of the layout with
`counts` has the input bytes 0, in every change mode `m`. -/
theorem layout_totalInputBytes_eq_zero {counts : SpendCounts}
    (h : ∀ k, k.pool? = none → counts k = 0) (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) : (lctx.layout ctx m counts).transparent.totalInputBytes = 0 :=
  TransparentLayout.totalInputBytes_eq_zero fun t => h (.transparent t) rfl

/-- A transaction has exactly the change outputs of its change mode. With the change
outputs `outputs` in the value pool `y`, the bundle of the value pool `x` has the payments
in `x` as its real outputs, and also the `outputs.count` change outputs when `y = x`. -/
theorem layout_realOutputs (lctx : LayoutContext) (ctx : RuleContext) (y : Pool)
    (outputs : ChangeOutputs) (counts : SpendCounts) (x : Pool) :
    ((lctx.layout ctx (.shielded y outputs) counts).shielded x).realOutputs =
      ctx.payouts.paymentCount x + if y = x then outputs.count else 0 := by
  rw [layout_apply, BundleLayout.realOutputs_ofCounts, ChangeMode.destination_shielded,
    ChangeOutputs.outputCountIn_toShieldedChange]

/-- The layout depends on the context of the rules only through the closure states, the
number of payments in each value pool and the sizes of the transparent outputs. Let `ctx` and
`ctx'` have the same closure states, the same number of payments in each value pool and the same
sizes of the transparent outputs. Then the layouts for `ctx` and `ctx'` are equal, for every
layout context, change mode and spend counts. -/
theorem layout_congr {ctx ctx' : RuleContext} (hclosures : ctx.closures = ctx'.closures)
    (hpay : ∀ x, ctx.payouts.paymentCount x = ctx'.payouts.paymentCount x)
    (hout : ctx.payouts.transparentOutputSizes = ctx'.payouts.transparentOutputSizes)
    (lctx : LayoutContext) (m : ChangeMode) (counts : SpendCounts) :
    lctx.layout ctx m counts = lctx.layout ctx' m counts := by
  apply TransactionLayout.ext
  · funext x
    rw [layout_apply, layout_apply, hclosures]
    unfold Payouts.outputCountIn
    rw [hpay x]
  · rw [layout_transparent, layout_transparent]
    unfold transparentPart
    rw [hout]

/-- The bundle of a value pool is a function of its spends and its real outputs. For the change
modes `m` and `m'` and the spend counts `counts` and `counts'`, let the bundles of `y` in the two
layouts have the same spends and the same real outputs, and let the two spend counts have the same
source classes. Then the two bundles of `y` are equal: they also have the same dummy outputs,
logical actions and ZIP 218 number. -/
theorem layout_shielded_eq_of_spends_eq (lctx : LayoutContext) (ctx : RuleContext)
    {m m' : ChangeMode} {counts counts' : SpendCounts} {y : Pool}
    (_hsources : SameSources counts counts')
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

/-- The numbers of the layout do not fall when the spend counts or the number of change outputs grow
and the source classes stay the same. Let `LeSameSources counts counts'` hold, and let
`a.count ≤ b.count`. Then the numbers of the layout with the change outputs `b` in `y` and the spend
counts `counts'` are at least those with the change outputs `a` in `y` and the spend counts
`counts`, in each value pool. -/
theorem layout_numbersLe {counts counts' : SpendCounts} {a b : ChangeOutputs}
    (hcounts : LeSameSources counts counts') (hab : a.count ≤ b.count) (lctx : LayoutContext)
    (ctx : RuleContext) (y : Pool) :
    TransactionLayout.NumbersLe (lctx.layout ctx (.shielded y a) counts)
      (lctx.layout ctx (.shielded y b) counts') :=
  TransactionLayout.numbersLe_ofCounts lctx.style ctx.closures lctx.padding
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
    TransactionLayout.NumbersLe (lctx.layout ctx m counts) (lctx.layout ctx m counts') :=
  TransactionLayout.numbersLe_ofCounts lctx.style ctx.closures lctx.padding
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
  TransactionLayout.numbersLe_ofCounts lctx.style ctx.closures lctx.padding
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
  refine TransactionLayout.numbersLe_ofCounts lctx.style ctx.closures lctx.padding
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
