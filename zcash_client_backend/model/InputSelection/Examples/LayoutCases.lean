import InputSelection.Limits
import InputSelection.Examples.AdmissibleCases

/-!
# Examples for the layout, the limits and the cap

The styles of the bundles from NU5 until NU6.3 and from NU6.3, the layout of bundles of
each style, the layout of a transaction that crosses value pools, layouts that break one
limit each, the caps with the default limits, and a partial size estimate after the
formula of the wallet with its two properties. The root module `InputSelection` and the model
modules import no example module. `lake build` checks every example module.
-/

namespace InputSelection.Examples.LayoutCases

open InputSelection
open InputSelection.Examples.ClosureStates (fromNU5UntilNU6_3 fromNU6_3)
open InputSelection.Examples.RuleV2Cases (saplingSecondStage)
open InputSelection.Examples.AdmissibleCases
  (allPools ironwoodOne orchardOne saplingOne rejectSettings)

/-! ## Bundle styles -/

/-- The styles of the bundles from NU5 until NU6.3: Sapling has separate spends and
outputs, and Orchard and Ironwood have shared actions. Ironwood is not active in this
range of heights. -/
def stylesUntilNU6_3 : Pool → BundleStyle
  | .sapling => .spendsAndOutputs
  | .orchard => .sharedActions
  | .ironwood => .sharedActions

/-- The styles of the bundles from NU6.3: Sapling has separate spends and outputs, Orchard
has separate actions, and Ironwood has shared actions. -/
def stylesFromNU6_3 : Pool → BundleStyle
  | .sapling => .spendsAndOutputs
  | .orchard => .separateActions
  | .ironwood => .sharedActions

/-! ## The layout of one bundle -/

/-- The five numbers of a bundle layout `b`, in the order of the fields of `BundleLayout`:
spends, real outputs, dummy outputs, logical actions, and the ZIP 218 number. -/
def numbers (b : BundleLayout) : List Nat :=
  [b.spends, b.realOutputs, b.dummyOutputs, b.logicalActions, b.zip218Count]

/-- The pairs of a number of spends and a number of real outputs in the examples of the
layout of one bundle. -/
def countPairs : List (Nat × Nat) :=
  [(0, 0), (1, 0), (0, 1), (1, 1), (3, 1), (1, 3)]

/-- The numbers of the layout of a bundle with the style `style` in an open value pool,
for each pair of `countPairs`. -/
def numbersOfStyle (style : BundleStyle) : List (List Nat) :=
  countPairs.map fun (s, o) => numbers (BundleLayout.ofCounts style .notClosed s o)

/-- A bundle with separate spends and outputs, in an open value pool. The builder pads the
outputs to 2, so the ZIP 218 number is `s + max o 2`. -/
example :
    numbersOfStyle .spendsAndOutputs =
      [[0, 0, 0, 0, 0], [1, 0, 2, 2, 3], [0, 1, 1, 2, 2], [1, 1, 1, 2, 3], [3, 1, 1, 3, 5],
        [1, 3, 0, 3, 4]] := by
  decide

/-- An action bundle with shared actions: `max (max s o) 2` actions. -/
example :
    numbersOfStyle .sharedActions =
      [[0, 0, 0, 0, 0], [1, 0, 2, 2, 2], [0, 1, 1, 2, 2], [1, 1, 1, 2, 2], [3, 1, 2, 3, 3],
        [1, 3, 0, 3, 3]] := by
  decide

/-- An action bundle with separate actions: `max (s + o) 2` actions. -/
example :
    numbersOfStyle .separateActions =
      [[0, 0, 0, 0, 0], [1, 0, 2, 2, 2], [0, 1, 1, 2, 2], [1, 1, 1, 2, 2], [3, 1, 3, 4, 4],
        [1, 3, 1, 4, 4]] := by
  decide

/-- A bundle with separate spends and outputs, in a value pool in the second stage of
closure, with spends only: the bundle has no output, and the logical actions and the
ZIP 218 number equal the spends. -/
example :
    numbers (BundleLayout.ofCounts .spendsAndOutputs .secondStage 1 0) = [1, 0, 0, 1, 1] ∧
      numbers (BundleLayout.ofCounts .spendsAndOutputs .secondStage 3 0) =
        [3, 0, 0, 3, 3] := by
  decide

/-- An action bundle in a value pool in the second stage of closure with one spend keeps
its minimum of two actions, with two dummy outputs. -/
example :
    numbers (BundleLayout.ofCounts .sharedActions .secondStage 1 0) = [1, 0, 2, 2, 2] ∧
      numbers (BundleLayout.ofCounts .separateActions .secondStage 1 0) =
        [1, 0, 2, 2, 2] := by
  decide

/-- The dummy outputs alone can fall when a real output is added. With shared actions and
no spend, one real output comes with one dummy output, and two real outputs come with
none. -/
example :
    (BundleLayout.ofCounts .sharedActions .notClosed 0 1).dummyOutputs = 1 ∧
      (BundleLayout.ofCounts .sharedActions .notClosed 0 2).dummyOutputs = 0 := by
  decide

/-- The ZIP 218 number depends on the style, not only on the spends, the real outputs and
the dummy outputs. With one spend, one real output and one dummy output, the ZIP 218 number
is 3 with separate spends and outputs, and 2 with shared actions. The logical actions are 2
in both styles: the three counts fix the logical actions
(`BundleLayout.logicalActions_ofCounts`). -/
example :
    numbers (BundleLayout.ofCounts .spendsAndOutputs .notClosed 1 1) = [1, 1, 1, 2, 3] ∧
      numbers (BundleLayout.ofCounts .sharedActions .notClosed 1 1) = [1, 1, 1, 2, 2] := by
  decide

/-! ## One more spend -/

/-- The first spend of an empty bundle adds 2 logical actions in each style in an open
value pool: the logical actions go from 0 to 2. One more spend in the non-empty bundle adds
at most 1. -/
example :
    [BundleStyle.spendsAndOutputs, .sharedActions, .separateActions].map
        (fun style => [(BundleLayout.ofCounts style .notClosed 0 0).logicalActions,
          (BundleLayout.ofCounts style .notClosed 1 0).logicalActions,
          (BundleLayout.ofCounts style .notClosed 2 0).logicalActions,
          (BundleLayout.ofCounts style .notClosed 3 0).logicalActions]) =
      [[0, 2, 2, 3], [0, 2, 2, 3], [0, 2, 2, 3]] := by
  decide

/-- The first spend of an empty bundle with separate spends and outputs in a value pool in
the second stage of closure adds 1 logical action and 1 to the ZIP 218 number. -/
example :
    (BundleLayout.ofCounts .spendsAndOutputs .secondStage 1 0).logicalActions = 1 ∧
      (BundleLayout.ofCounts .spendsAndOutputs .secondStage 1 0).zip218Count = 1 := by
  decide

/-! ## A partial size estimate after the formula of the wallet -/

/-- The bytes of a bundle with separate spends and outputs for its spends, after the
formula of the wallet. The argument `b` is the layout of the bundle. The result is 0 for a
bundle with no spend, no real output and no dummy output, and `(b.spends + 2) * 384`
otherwise. The formula has two more spends than the bundle. -/
def spendBytes (b : BundleLayout) : Nat :=
  if b.spends = 0 ∧ b.realOutputs = 0 ∧ b.dummyOutputs = 0 then 0
  else (b.spends + 2) * 384

/-- The actions of an action bundle after the formula of the wallet. The argument `b` is
the layout of the bundle. The result is 0 for a bundle with no spend, no real output and
no dummy output, and `max (b.spends + b.realOutputs + 2) (b.realOutputs + b.dummyOutputs)`
otherwise. -/
def estimatedActions (b : BundleLayout) : Nat :=
  if b.spends = 0 ∧ b.realOutputs = 0 ∧ b.dummyOutputs = 0 then 0
  else max (b.spends + b.realOutputs + 2) (b.realOutputs + b.dummyOutputs)

/-- A partial size estimate of the shielded bundles of a transaction, after the formula of
the wallet. The argument `L` is the layout of the transaction. The result is
`spendBytes (L.shielded .sapling)`, plus 3,156 bytes for each action of
`estimatedActions (L.shielded .orchard)` and of `estimatedActions (L.shielded .ironwood)`.
The estimate holds only the spend term of the Sapling bundle and the action term of each
action bundle. It omits the header of the transaction, the overhead of each bundle, the
Sapling outputs, the fixed part of each proof of an action bundle, the transparent part,
and the framing of version 7. Its totals are less than the size estimate of the wallet,
and are not that estimate. -/
def partialEstimate (L : TransactionLayout) : Nat :=
  spendBytes (L.shielded .sapling) + estimatedActions (L.shielded .orchard) * 3_156 +
    estimatedActions (L.shielded .ironwood) * 3_156

/-- The number of bytes for each spend in `partialEstimate`, at transaction versions 5 and
6: 384 for Sapling, and 3,156 for Orchard and for Ironwood. -/
def walletSpendSize : Pool → Nat
  | .sapling => 384
  | .orchard => 3_156
  | .ironwood => 3_156

/-- The layout context with the styles `style`, the bytes for each spend
`walletSpendSize`, and the partial estimate `partialEstimate`. -/
def partialContext (style : Pool → BundleStyle) : LayoutContext :=
  { style := style, spendSize := walletSpendSize, sizeEstimate := partialEstimate }

/-- If the numbers of `b'` are at least those of `b`, then `spendBytes b ≤ spendBytes b'`. -/
theorem spendBytes_le {b b' : BundleLayout} (h : BundleLayout.NumbersLe b b') :
    spendBytes b ≤ spendBytes b' := by
  have hs := h.spends_le
  have hr := h.realOutputs_le
  have ho := h.outputs_le
  unfold spendBytes
  split <;> split <;> omega

/-- If the numbers of `b'` are at least those of `b`, then
`estimatedActions b ≤ estimatedActions b'`. -/
theorem estimatedActions_le {b b' : BundleLayout} (h : BundleLayout.NumbersLe b b') :
    estimatedActions b ≤ estimatedActions b' := by
  have hs := h.spends_le
  have hr := h.realOutputs_le
  have ho := h.outputs_le
  unfold estimatedActions
  split <;> split <;> omega

/-- `spendBytes b` is at least 384 bytes for each spend of `b`. -/
theorem spends_mul_le_spendBytes (b : BundleLayout) : b.spends * 384 ≤ spendBytes b := by
  unfold spendBytes
  split <;> omega

/-- `estimatedActions b` is at least the spends of `b`. -/
theorem spends_le_estimatedActions (b : BundleLayout) : b.spends ≤ estimatedActions b := by
  unfold estimatedActions
  split <;> omega

/-- The partial estimate `partialEstimate` has the properties of
`LayoutContext.ValidEstimate` for all styles `style`. -/
theorem partialContext_validEstimate (style : Pool → BundleStyle) :
    (partialContext style).ValidEstimate where
  monotone := by
    intro closures spends spends' outputs outputs' hs ho
    change partialEstimate (TransactionLayout.ofCounts style closures spends outputs) ≤
      partialEstimate (TransactionLayout.ofCounts style closures spends' outputs')
    have h := TransactionLayout.numbersLe_ofCounts style closures hs ho
    have hsap := spendBytes_le (h .sapling)
    have horc := estimatedActions_le (h .orchard)
    have hiro := estimatedActions_le (h .ironwood)
    unfold partialEstimate
    omega
  coversSpends := by
    intro closures spends outputs x
    change spends x * walletSpendSize x ≤
      partialEstimate (TransactionLayout.ofCounts style closures spends outputs)
    unfold partialEstimate
    cases x
    · have hsap := spends_mul_le_spendBytes
        ((TransactionLayout.ofCounts style closures spends outputs).shielded .sapling)
      rw [TransactionLayout.spends_ofCounts] at hsap
      rw [show walletSpendSize .sapling = 384 from rfl]
      omega
    · have horc := spends_le_estimatedActions
        ((TransactionLayout.ofCounts style closures spends outputs).shielded .orchard)
      rw [TransactionLayout.spends_ofCounts] at horc
      rw [show walletSpendSize .orchard = 3_156 from rfl]
      omega
    · have hiro := spends_le_estimatedActions
        ((TransactionLayout.ofCounts style closures spends outputs).shielded .ironwood)
      rw [TransactionLayout.spends_ofCounts] at hiro
      rw [show walletSpendSize .ironwood = 3_156 from rfl]
      omega
  spendSize_pos := by
    intro x
    cases x <;> exact Nat.zero_lt_succ _

/-! ## A context of the rules from NU6.3 -/

/-- A context of the rules with the closure states from NU6.3 and the payouts `po`. Every
value pool is usable, the account can receive change in every value pool, the mode fee is
10,000, and the change strategy lists one change output in Ironwood. -/
def nu6_3Context (po : Payouts) : RuleContext :=
  { closures := fromNU6_3
    payouts := po
    settings := rejectSettings
    usable := allPools
    canReceiveChange := allPools
    modeFee := fun _ _ => 10_000
    changeModes := fun _ => [ironwoodOne] }

/-- Payouts: one payment of 40,000 in Ironwood. -/
def ironwoodPayment : Payouts :=
  { payments := fun
      | .ironwood => [40_000]
      | _ => []
    outsideValuePools := 0 }

/-- Payouts: one payment of 40,000 in Sapling. -/
def saplingPayment : Payouts :=
  { payments := fun
      | .sapling => [40_000]
      | _ => []
    outsideValuePools := 0 }

/-- The spend counts `s` in Sapling, `o` in Orchard and `i` in Ironwood. -/
def countsOf (s o i : Nat) : SpendCounts
  | .sapling => s
  | .orchard => o
  | .ironwood => i

/-- The layout context from NU6.3: the styles `stylesFromNU6_3` and the partial estimate
`partialEstimate`. -/
def nu6_3Layout : LayoutContext := partialContext stylesFromNU6_3

/-- The default limits: the constants of `zcash_protocol::zip218` and a size bound of
320,000 bytes, the relay bound `MaxTransactionSize::ZIP_273_DEFAULT`. The bundle limit is
300 for Sapling and 330 for Orchard and for Ironwood, and the global limit is 330. -/
def defaultLimits : Limits :=
  { bundleLimit := fun
      | .sapling => 300
      | .orchard => 330
      | .ironwood => 330
    globalLimit := 330
    sizeBound := 320_000 }

/-! ## A transaction that crosses value pools -/

/-- A transaction that spends 2 notes from Sapling and 3 notes from Orchard, pays 40,000
in Ironwood, and has one change output in Orchard. The Sapling bundle has 2 dummy outputs.
The Orchard bundle has separate actions: 3 spends and 1 change output in 4 actions. The
Ironwood bundle has 2 actions for its one payment. The shielded logical actions are 8,
and the sum of the ZIP 218 numbers is 10. -/
example :
    let L := nu6_3Layout.layout (nu6_3Context ironwoodPayment) orchardOne (countsOf 2 3 0)
    numbers (L.shielded .sapling) = [2, 0, 2, 2, 4] ∧
      numbers (L.shielded .orchard) = [3, 1, 3, 4, 4] ∧
      numbers (L.shielded .ironwood) = [0, 1, 1, 2, 2] ∧ L.logicalActions = 8 ∧
      L.zip218Total = 10 := by
  decide

/-- The same transaction is within the default limits, and `firstBreak?` returns `none`.
Its partial estimate is 29,940 bytes. -/
example :
    let L := nu6_3Layout.layout (nu6_3Context ironwoodPayment) orchardOne (countsOf 2 3 0)
    nu6_3Layout.sizeEstimate L = 29_940 ∧ defaultLimits.WithinLimits nu6_3Layout L ∧
      defaultLimits.firstBreak? nu6_3Layout L = none := by
  decide

/-- One more Sapling spend in a transaction with no Sapling spend and no Sapling output adds
2 shielded logical actions: the Sapling bundle goes from empty to 2 logical actions. -/
example :
    let ctx := nu6_3Context ironwoodPayment
    (nu6_3Layout.layout ctx ironwoodOne (countsOf 0 0 0)).logicalActions = 2 ∧
      (nu6_3Layout.layout ctx ironwoodOne ((countsOf 0 0 0).addOne .sapling)).logicalActions =
        4 := by
  decide

/-! ## Payments in a bundle with separate actions -/

/-- Payouts: one payment of 1 in Orchard. -/
def orchardPayment : Payouts :=
  { payments := fun
      | .orchard => [1]
      | _ => []
    outsideValuePools := 0 }

/-- With the styles from NU6.3, a payment in Ironwood is in a bundle with shared actions,
and a payment in Orchard is in a bundle with separate actions, which a builder refuses. -/
example :
    nu6_3Layout.NoPaymentInSeparateActions (nu6_3Context ironwoodPayment) ∧
      ¬ nu6_3Layout.NoPaymentInSeparateActions (nu6_3Context orchardPayment) := by
  decide

/-- The outputs of a bundle are disabled only in the second stage of closure. -/
example :
    outputsEnabled .notClosed = true ∧ outputsEnabled .firstStage = true ∧
      outputsEnabled .secondStage = false ∧ outputsEnabled .notActive = true := by
  decide

/-! ## Layouts that break one limit -/

/-- The limits that the layout `L` respects under the limits `limits`, in the order of
`Limit.order`: the bundle limit of Sapling, of Orchard and of Ironwood, the global limit,
and the size bound. Each element is `true` when the layout respects the limit. -/
def respected (limits : Limits) (L : TransactionLayout) : List Bool :=
  Limit.order.map fun k => decide (limits.Respects nu6_3Layout L k)

/-- 299 Sapling spends with one change output in Ironwood break only the bundle limit of
Sapling: the ZIP 218 number of the Sapling bundle is 301. -/
example :
    let L := nu6_3Layout.layout (nu6_3Context ironwoodPayment) ironwoodOne
      (countsOf 299 0 0)
    (L.shielded .sapling).zip218Count = 301 ∧
      respected defaultLimits L = [false, true, true, true, true] := by
  decide

/-- The default limits with a bundle limit of 10 for Orchard and for Ironwood. -/
def smallActionLimits : Limits :=
  { defaultLimits with bundleLimit := fun
      | .sapling => 300
      | _ => 10 }

/-- With a bundle limit of 10 for Orchard and for Ironwood, 11 Orchard spends break only
the bundle limit of Orchard, and 11 Ironwood spends break only the bundle limit of
Ironwood. -/
example :
    let ctx := nu6_3Context ironwoodPayment
    respected smallActionLimits (nu6_3Layout.layout ctx ironwoodOne (countsOf 0 11 0)) =
        [true, false, true, true, true] ∧
      respected smallActionLimits (nu6_3Layout.layout ctx ironwoodOne (countsOf 0 0 11)) =
        [true, true, false, true, true] := by
  decide

/-- 298 Sapling spends and 31 Ironwood spends break only the global limit: the ZIP 218
numbers are 300 and 31, and their sum is 331. -/
example :
    let L := nu6_3Layout.layout (nu6_3Context ironwoodPayment) ironwoodOne
      (countsOf 298 0 31)
    L.zip218Total = 331 ∧ respected defaultLimits L = [true, true, true, false, true] := by
  decide

/-- For the layout with 298 Sapling spends and 31 Ironwood spends, the first limit that
the layout breaks is the global limit. The layout respects the bundle limit of Orchard,
which precedes the global limit (`Limits.respects_of_precedes_of_firstBreak?_eq_some`). -/
example :
    let L := nu6_3Layout.layout (nu6_3Context ironwoodPayment) ironwoodOne
      (countsOf 298 0 31)
    defaultLimits.firstBreak? nu6_3Layout L = some .global ∧
      Limit.Precedes (.bundle .orchard) .global ∧ ¬ Limit.Precedes .size .global := by
  decide

/-- The bundle of Orchard respects its limit, by the first limit that the layout breaks. -/
example :
    defaultLimits.Respects nu6_3Layout
      (nu6_3Layout.layout (nu6_3Context ironwoodPayment) ironwoodOne (countsOf 298 0 31))
      (.bundle .orchard) :=
  Limits.respects_of_precedes_of_firstBreak?_eq_some (k := .global) (by decide) (by decide)

/-- 100 Ironwood spends break only the size bound of the partial estimate: the partial
estimate has 104 actions, which is 328,224 bytes. The cap of Ironwood is 101, so a spend
count below the cap can still break a limit. -/
example :
    let L := nu6_3Layout.layout (nu6_3Context ironwoodPayment) ironwoodOne
      (countsOf 0 0 100)
    nu6_3Layout.sizeEstimate L = 328_224 ∧
      respected defaultLimits L = [true, true, true, true, false] := by
  decide

/-- 299 Sapling spends and 331 Orchard spends break the bundle limits of Sapling and of
Orchard, the global limit and the size bound. The first limit that the layout breaks, in
the order of `Limit.order`, is the bundle limit of Sapling. -/
example :
    let L := nu6_3Layout.layout (nu6_3Context ironwoodPayment) ironwoodOne
      (countsOf 299 331 0)
    respected defaultLimits L = [false, false, true, false, false] ∧
      defaultLimits.firstBreak? nu6_3Layout L = some (.bundle .sapling) := by
  decide

/-- A split into two change outputs breaks the Sapling limit, and one change output does
not. With one payment in Sapling and 298 Sapling spends, and with one change output in
Sapling, the ZIP 218 number is 300; with two, it is 301. -/
example :
    let twoOutputs : ChangeMode :=
      .shielded .sapling
        (.split { leastValues := [5_000, 5_000], two_le_length := by decide
                  largestFirst := by decide })
    let ctx := nu6_3Context saplingPayment
    ((nu6_3Layout.layout ctx saplingOne (countsOf 298 0 0)).shielded .sapling).zip218Count =
        300 ∧
      ((nu6_3Layout.layout ctx twoOutputs (countsOf 298 0 0)).shielded .sapling).zip218Count =
        301 ∧
      defaultLimits.WithinLimits nu6_3Layout
        (nu6_3Layout.layout ctx saplingOne (countsOf 298 0 0)) ∧
      ¬ defaultLimits.WithinLimits nu6_3Layout
        (nu6_3Layout.layout ctx twoOutputs (countsOf 298 0 0)) := by
  decide

/-- Without a payment in Sapling, the ZIP 218 number is the same with one and with two
change outputs in Sapling, because the builder pads the outputs to two. -/
example :
    let twoOutputs : ChangeMode :=
      .shielded .sapling
        (.split { leastValues := [5_000, 5_000], two_le_length := by decide
                  largestFirst := by decide })
    let ctx := nu6_3Context ironwoodPayment
    ((nu6_3Layout.layout ctx saplingOne (countsOf 298 0 0)).shielded .sapling).zip218Count =
        300 ∧
      ((nu6_3Layout.layout ctx twoOutputs (countsOf 298 0 0)).shielded .sapling).zip218Count =
        300 := by
  decide

/-! ## The caps -/

/-- With the default limits and the closure states from NU6.3, the cap of Sapling is 298,
from its bundle limit, and the caps of Orchard and Ironwood are 101, from the size
bound. -/
example :
    defaultLimits.cap nu6_3Layout fromNU6_3 .sapling = 298 ∧
      defaultLimits.sizeCap nu6_3Layout .sapling = 833 ∧
      defaultLimits.cap nu6_3Layout fromNU6_3 .orchard = 101 ∧
      defaultLimits.cap nu6_3Layout fromNU6_3 .ironwood = 101 := by
  decide

/-- With Sapling in the second stage of closure, the builder does not pad the Sapling
outputs, and the cap of Sapling is 300. -/
example : defaultLimits.cap nu6_3Layout saplingSecondStage .sapling = 300 := by
  decide

/-- With a size bound of 2,000,000 bytes, the cap from the size bound is 633 for Orchard
and for Ironwood, and their caps are 330. -/
example :
    let limits : Limits := { defaultLimits with sizeBound := 2_000_000 }
    limits.sizeCap nu6_3Layout .orchard = 633 ∧
      limits.cap nu6_3Layout fromNU6_3 .orchard = 330 ∧
      limits.cap nu6_3Layout fromNU6_3 .ironwood = 330 := by
  decide

/-- With 386 bytes for each Sapling spend and 3,158 bytes for each action, the sizes at
transaction version 7, the cap from the size bound is 829 for Sapling and 101 for Orchard
and for Ironwood. Only the divisor of `Limits.sizeCap` changes: the partial estimate of this
module keeps the sizes of versions 5 and 6. -/
example :
    let lctx : LayoutContext :=
      { nu6_3Layout with spendSize := fun
          | .sapling => 386
          | _ => 3_158 }
    defaultLimits.sizeCap lctx .sapling = 829 ∧ defaultLimits.sizeCap lctx .orchard = 101 := by
  decide

/-- With a Sapling limit of 1, less than the padding minimum, the cap of Sapling is 0. One
Sapling spend then breaks the limit, with the ZIP 218 number 3. -/
example :
    let limits : Limits :=
      { defaultLimits with bundleLimit := fun
          | .sapling => 1
          | _ => 330 }
    limits.cap nu6_3Layout fromNU6_3 .sapling = 0 ∧
      ¬ limits.WithinLimits nu6_3Layout
        (nu6_3Layout.layout (nu6_3Context ironwoodPayment) ironwoodOne
          (countsOf 1 0 0)) := by
  decide

/-! ## The styles and closure states before NU6.3 -/

/-- Payouts with no payment. -/
def noPayment : Payouts :=
  { payments := fun _ => []
    outsideValuePools := 0 }

/-- A context of the rules with the closure states from NU5 until NU6.3 and no payment.
Sapling and Orchard are usable, and the account can receive change in them. Ironwood is
not active and not usable. The mode fee is 10,000, and the change strategy lists one
change output in Orchard. -/
def untilNU6_3Context : RuleContext :=
  { closures := fromNU5UntilNU6_3
    payouts := noPayment
    settings := rejectSettings
    usable := fun p => decide (p ≠ .ironwood)
    canReceiveChange := fun p => decide (p ≠ .ironwood)
    modeFee := fun _ _ => 10_000
    changeModes := fun _ => [orchardOne] }

/-- A candidate with 3 notes in Orchard, worth 90,000 in all. -/
def orchardCandidate : Candidate :=
  { counts := countsOf 0 3 0
    totals := countsOf 0 90_000 0 }

/-- From NU5 until NU6.3, an Orchard bundle with 3 spends and 1 change output has shared
actions: 3 actions, not 4 as from NU6.3. -/
example :
    numbers (((partialContext stylesUntilNU6_3).layout untilNU6_3Context orchardOne
        (countsOf 0 3 0)).shielded .orchard) = [3, 1, 2, 3, 3] ∧
      numbers ((nu6_3Layout.layout untilNU6_3Context orchardOne
        (countsOf 0 3 0)).shielded .orchard) = [3, 1, 3, 4, 4] := by
  decide

/-- From NU5 until NU6.3, Ironwood is not active, and its bundle is empty by
`LayoutContext.layout_notActive`. The context satisfies its guarantees, the source value
pools of the candidate are usable, and rule V3 holds. -/
example :
    ((partialContext stylesUntilNU6_3).layout untilNU6_3Context orchardOne
        orchardCandidate.counts).shielded .ironwood = BundleLayout.empty :=
  LayoutContext.layout_notActive (by decide) (by decide) (by decide) rfl _

end InputSelection.Examples.LayoutCases
