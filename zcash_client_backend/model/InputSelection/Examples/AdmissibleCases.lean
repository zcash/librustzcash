import InputSelection.Admissible
import InputSelection.Examples.ClosureStates
import InputSelection.Examples.RuleV2Cases

/-!
# Examples for rules V3 and V0, admissible and sufficient candidates

Candidates on both sides of rules V3, V0, V2 and V1 in contexts with the closure states
from NU8. With the closure states from NU8, only Ironwood is open. The change strategy of
the context `nu8Context` lists change in Ironwood. In one context, the account can receive
change only in Orchard, which is in the first stage of closure. Two examples show that the
equivalence of `ruleV2_iff_forms_of_ruleV3` fails without its hypotheses about
the candidate. Six contexts each break one of the facts of `RuleContext.Guarantees`.

The conclusions of `admissible_outputCountIn_eq_zero` and
`admissible_counts_eq_zero_of_notActive` follow from rule V2 alone. The conclusion of
`admissible_changePool` follows from three premises: rule V3, rule V2 and the fact
`ListedFirstStageSource`. An admissible candidate satisfies rules V3 and V2. So,
of the six contexts, only the context without `ListedFirstStageSource` has an admissible
candidate for which a conclusion of these three theorems fails. For each of the other
five contexts, the examples show a candidate for which the equivalence of
`ruleV2_iff_forms_of_ruleV3` fails.

In every context, the mode fee is 10,000 for every change mode and all spend counts. The
root module `InputSelection` and the model modules import no example module. `lake build`
checks every example module.
-/

namespace InputSelection.Examples.AdmissibleCases

open InputSelection
open InputSelection.Examples.ClosureStates (fromNU5UntilNU6_3 fromNU8)
open InputSelection.Examples.RuleV2Cases (saplingSecondStage zeroPaymentInSapling)

/-! ## Values used by several examples -/

/-- The set of all value pools. -/
def allPools : PoolSet := fun _ => true

/-- The set whose only value pool is `x`. -/
def onlyPool (x : Pool) : PoolSet := fun p => decide (p = x)

/-- One change output in Ironwood. -/
def ironwoodOne : ChangeMode := .shielded .ironwood .one

/-- One change output in Orchard. -/
def orchardOne : ChangeMode := .shielded .orchard .one

/-- One change output in Sapling. -/
def saplingOne : ChangeMode := .shielded .sapling .one

/-- Two change outputs in Ironwood, with the least values 5,000 and 5,000. -/
def ironwoodSplit : ChangeMode :=
  .shielded .ironwood
    (.split { leastValues := [5_000, 5_000], two_le_length := by decide
              largestFirst := by decide })

/-- Payouts: one payment of 40,000 in Ironwood, and nothing outside the value pools. -/
def ironwoodPayment : Payouts :=
  { payments := fun
      | .ironwood => [40_000]
      | _ => []
    outsideValuePools := 0 }

/-- Payouts: one payment of 40,000 in Sapling, and nothing outside the value pools. -/
def saplingPayment : Payouts :=
  { payments := fun
      | .sapling => [40_000]
      | _ => []
    outsideValuePools := 0 }

/-- The settings of rule V1 with the dust action `reject`, the policy dust threshold
5,000, the cap `maxSurplusToFee` 100,000 and the division in equal parts. -/
def rejectSettings : ChangeSettings :=
  { dustPolicy := { action := .reject, dustThreshold := 5_000 }
    maxSurplusToFee := 100_000
    splitDivision := .equalParts }

/-- A candidate with one note worth `v` in the value pool `x`. -/
def oneNote (x : Pool) (v : Nat) : Candidate :=
  { counts := fun p => if p = x then 1 else 0
    totals := fun p => if p = x then v else 0 }

/-- A candidate with one note worth `v` in the value pool `x` and one note worth `w` in
the value pool `y`. The value pools `x` and `y` are different in every use. -/
def twoNotes (x : Pool) (v : Nat) (y : Pool) (w : Nat) : Candidate :=
  { counts := fun p => if p = x ∨ p = y then 1 else 0
    totals := fun p => if p = x then v else if p = y then w else 0 }

/-- Rule V1 at the surplus, for the candidate `c` in the change mode `m` under the context
`ctx`. -/
abbrev RuleV1AtSurplus (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Prop :=
  m.RuleV1Admits ctx.settings.dustPolicy (ctx.surplus c m)

/-- The forms of rule V2 for the candidate `c` in the change mode `m` under the context
`ctx`: the right side of the equivalence of `ruleV2_iff_forms_of_ruleV3`. -/
abbrev FormsHold (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Prop :=
  RuleV2Forms ctx.closures c.totals ctx.payouts m.destination (ctx.modeFee m c.counts)

/-- The six facts of `RuleContext.Guarantees` for the context `ctx`, in this order:
`UsableActive`, `PaymentsUsable`, `NoSecondStagePayment`, `ReceiveChangeUsable`,
`ListedCanReceiveChange`, `ListedFirstStageSource`. Each element is `true` when the fact
holds. -/
def guaranteeFacts (ctx : RuleContext) : List Bool :=
  [decide ctx.UsableActive, decide ctx.PaymentsUsable, decide ctx.NoSecondStagePayment,
    decide ctx.ReceiveChangeUsable, decide ctx.ListedCanReceiveChange,
    decide ctx.ListedFirstStageSource]

/-! ## A context with the closure states from NU8 -/

/-- The closure states from NU8, one payment of 40,000 in Ironwood, the settings
`rejectSettings`, every value pool usable, the account able to receive change in every
value pool, the mode fee 10,000, and a change strategy that lists one change output in
Ironwood for every set of source value pools. -/
def nu8Context : RuleContext :=
  { closures := fromNU8
    payouts := ironwoodPayment
    settings := rejectSettings
    usable := allPools
    canReceiveChange := allPools
    modeFee := fun _ _ => 10_000
    changeModes := fun _ => [ironwoodOne] }

/-- `nu8Context.Guarantees` holds. -/
example : nu8Context.Guarantees := by decide

/-- A note of 60,000 in Ironwood: the surplus is 10,000, and the candidate is sufficient
in one change output in Ironwood. -/
example :
    nu8Context.surplus (oneNote .ironwood 60_000) ironwoodOne = 10_000 ∧
      Sufficient nu8Context (oneNote .ironwood 60_000) ironwoodOne := by
  decide

/-- Rule V3 alone fails. A note of 60,000 in Orchard, with one change output in Orchard:
rules V0, V2 and V1 hold, but the change strategy lists no change mode with its change in
Orchard. -/
example :
    ¬ RuleV3 nu8Context (oneNote .orchard 60_000) orchardOne ∧
      RuleV0 nu8Context (oneNote .orchard 60_000) orchardOne ∧
      nu8Context.RuleV2Holds (oneNote .orchard 60_000) orchardOne ∧
      RuleV1AtSurplus nu8Context (oneNote .orchard 60_000) orchardOne ∧
      ¬ Admissible nu8Context (oneNote .orchard 60_000) orchardOne := by
  decide

/-- Rule V0 alone fails. A note of 45,000 in Ironwood is worth less than the payment of
40,000 plus the mode fee 10,000. The surplus is 0 as a natural number, and rules V3, V2
and V1 hold for it. -/
example :
    RuleV3 nu8Context (oneNote .ironwood 45_000) ironwoodOne ∧
      ¬ RuleV0 nu8Context (oneNote .ironwood 45_000) ironwoodOne ∧
      nu8Context.surplus (oneNote .ironwood 45_000) ironwoodOne = 0 ∧
      nu8Context.RuleV2Holds (oneNote .ironwood 45_000) ironwoodOne ∧
      RuleV1AtSurplus nu8Context (oneNote .ironwood 45_000) ironwoodOne ∧
      ¬ Admissible nu8Context (oneNote .ironwood 45_000) ironwoodOne := by
  decide

/-- Rule V1 alone fails. With a note of 52,000 in Ironwood, the surplus is 2,000, which
is positive and less than the policy dust threshold 5,000 under `reject`. -/
example :
    RuleV3 nu8Context (oneNote .ironwood 52_000) ironwoodOne ∧
      RuleV0 nu8Context (oneNote .ironwood 52_000) ironwoodOne ∧
      nu8Context.surplus (oneNote .ironwood 52_000) ironwoodOne = 2_000 ∧
      nu8Context.RuleV2Holds (oneNote .ironwood 52_000) ironwoodOne ∧
      ¬ RuleV1AtSurplus nu8Context (oneNote .ironwood 52_000) ironwoodOne ∧
      ¬ Admissible nu8Context (oneNote .ironwood 52_000) ironwoodOne := by
  decide

/-- The same candidate is admissible when the dust action is `allowDustChange` and
nothing else changes, by `admissible_withDustAction_allowDustChange`. -/
example :
    Admissible (nu8Context.withDustAction .allowDustChange) (oneNote .ironwood 52_000)
      ironwoodOne :=
  admissible_withDustAction_allowDustChange (by decide) (by decide) (by decide) (by decide)

/-- Two rules fail. A note of 45,000 in Orchard, with one change output in Orchard: rules
V3 and V0 fail. The wallet applies rule V3 first, so the wallet reports the failure of
rule V3. The candidate is not admissible in either order. -/
example :
    ¬ RuleV3 nu8Context (oneNote .orchard 45_000) orchardOne ∧
      ¬ RuleV0 nu8Context (oneNote .orchard 45_000) orchardOne := by
  decide

/-! ## Rule V2 alone fails -/

/-- Payouts: one payment of 20,000 in Sapling and one payment of 40,000 in Ironwood. -/
def saplingAndIronwoodPayments : Payouts :=
  { payments := fun
      | .sapling => [20_000]
      | .ironwood => [40_000]
      | _ => []
    outsideValuePools := 0 }

/-- The context `nu8Context` with the payouts `saplingAndIronwoodPayments`. -/
def nu8SaplingPaymentContext : RuleContext :=
  { nu8Context with payouts := saplingAndIronwoodPayments }

/-- `nu8SaplingPaymentContext.Guarantees` holds. -/
example : nu8SaplingPaymentContext.Guarantees := by decide

/-- Rule V2 alone fails. A note of 20,000 in Sapling and a note of 60,000 in Ironwood give
the surplus 10,000. Sapling is in the first stage of closure, and the payment of 20,000
in Sapling is not less than the input total 20,000 of Sapling. -/
example :
    let c := twoNotes .sapling 20_000 .ironwood 60_000
    RuleV3 nu8SaplingPaymentContext c ironwoodOne ∧
      RuleV0 nu8SaplingPaymentContext c ironwoodOne ∧
      nu8SaplingPaymentContext.surplus c ironwoodOne = 10_000 ∧
      ¬ nu8SaplingPaymentContext.RuleV2Holds c ironwoodOne ∧
      RuleV1AtSurplus nu8SaplingPaymentContext c ironwoodOne ∧
      ¬ Admissible nu8SaplingPaymentContext c ironwoodOne := by
  decide

/-! ## The surplus 0 with one change output -/

/-- With a note of 50,000 in Ironwood, the surplus is 0. Rules V3, V0 and V2 hold. The
candidate is admissible under all three dust actions. The candidate is sufficient under
`allowDustChange` and under `addDustToFee`, and is not sufficient under `reject` with the
positive policy dust threshold 5,000. -/
example :
    let c := oneNote .ironwood 50_000
    nu8Context.surplus c ironwoodOne = 0 ∧
      Admissible nu8Context c ironwoodOne ∧
      Admissible (nu8Context.withDustAction .allowDustChange) c ironwoodOne ∧
      Admissible (nu8Context.withDustAction .addDustToFee) c ironwoodOne ∧
      ¬ Sufficient nu8Context c ironwoodOne ∧
      Sufficient (nu8Context.withDustAction .allowDustChange) c ironwoodOne ∧
      Sufficient (nu8Context.withDustAction .addDustToFee) c ironwoodOne := by
  decide

/-! ## Rule V3 depends on the change target alone -/

/-- Rule V3 depends on the change target alone. The change strategy of `nu8Context` lists
one change output in Ironwood, and does not list two change outputs in Ironwood. Two
change outputs in Ironwood have the change target of a listed change mode, so rule V3
holds for them. With a note of 70,000 in Ironwood, the surplus is 20,000, which is at
least the sum 10,000 of the least values, and the candidate is admissible in the
split. -/
example :
    let c := oneNote .ironwood 70_000
    ironwoodSplit ∉ nu8Context.changeModes c.sources ∧
      RuleV3 nu8Context c ironwoodSplit ∧
      Admissible nu8Context c ironwoodSplit := by
  decide

/-! ## Results of rule V1 for admissible candidates -/

/-- Under `addDustToFee`, with a note of 52,000 in Ironwood, the surplus is 2,000. The
candidate is admissible. The wallet adds the surplus to the fee: the change output is
worth 0, and the transaction pays 12,000. -/
example :
    let ctx := nu8Context.withDustAction .addDustToFee
    let c := oneNote .ironwood 52_000
    Admissible ctx c ironwoodOne ∧
      ironwoodOne.applyRuleV1 ctx.settings (ctx.modeFee ironwoodOne c.counts)
          (ctx.surplus c ironwoodOne) =
        some { changeValues := [0], feePaid := 12_000 } := by
  decide

/-- The same candidate. Rule V1 returns a result, by `admissible_applyRuleV1_isSome`. -/
example :
    (ironwoodOne.applyRuleV1 (nu8Context.withDustAction .addDustToFee).settings 10_000
      ((nu8Context.withDustAction .addDustToFee).surplus (oneNote .ironwood 52_000)
        ironwoodOne)).isSome :=
  admissible_applyRuleV1_isSome (by decide)

/-- The context `nu8Context` with a change strategy that lists two change outputs in
Ironwood, with the least values 5,000 and 5,000, before one change output in Ironwood. -/
def splitContext : RuleContext :=
  { nu8Context with changeModes := fun _ => [ironwoodSplit, ironwoodOne] }

/-- `splitContext.Guarantees` holds. -/
example : splitContext.Guarantees := by decide

/-- A split. With a note of 70,000 in Ironwood, the surplus is 20,000. The candidate is
sufficient in two change outputs in Ironwood. Under the division in equal parts, each
change output is worth 10,000, and the transaction pays 10,000. -/
example :
    let c := oneNote .ironwood 70_000
    Sufficient splitContext c ironwoodSplit ∧
      ironwoodSplit.applyRuleV1 splitContext.settings
          (splitContext.modeFee ironwoodSplit c.counts) (splitContext.surplus c ironwoodSplit) =
        some { changeValues := [10_000, 10_000], feePaid := 10_000 } := by
  decide

/-- The same candidate is sufficient in the split, by `sufficient_iff_admissible_split`
from its admissibility. -/
example : Sufficient splitContext (oneNote .ironwood 70_000) ironwoodSplit :=
  (sufficient_iff_admissible_split _ _ _ _).mpr (by decide)

/-- Rule V1 alone fails for a split. With a note of 55,000 in Ironwood, the surplus is
5,000, which is less than the sum 10,000 of the least values. -/
example :
    let c := oneNote .ironwood 55_000
    RuleV3 splitContext c ironwoodSplit ∧
      sumPools c.totals ≤ MAX_MONEY ∧
      RuleV0 splitContext c ironwoodSplit ∧
      splitContext.RuleV2Holds c ironwoodSplit ∧
      ¬ RuleV1AtSurplus splitContext c ironwoodSplit ∧
      ¬ Admissible splitContext c ironwoodSplit := by
  decide

/-! ## The range of the sum of the input totals -/

/-- The four rules hold, and the candidate is not admissible, because the sum of its input
totals exceeds `MAX_MONEY`. The candidate holds a note worth `MAX_MONEY` in Sapling and a
note worth `MAX_MONEY` in Ironwood. Each input total is at most `MAX_MONEY`. The surplus
exceeds `MAX_MONEY`. -/
example :
    let c := twoNotes .sapling MAX_MONEY .ironwood MAX_MONEY
    RuleV3 nu8Context c ironwoodOne ∧
      MAX_MONEY < sumPools c.totals ∧
      RuleV0 nu8Context c ironwoodOne ∧
      nu8Context.RuleV2Holds c ironwoodOne ∧
      RuleV1AtSurplus nu8Context c ironwoodOne ∧
      MAX_MONEY < nu8Context.surplus c ironwoodOne ∧
      ¬ Admissible nu8Context c ironwoodOne := by
  decide

/-! ## Change only in a value pool in the first stage of closure -/

/-- The context `nu8Context`, with the account able to receive change only in Orchard,
and a change strategy that lists one change output in Orchard when Orchard is a source
value pool, and no change mode otherwise. -/
def orchardChangeContext : RuleContext :=
  { nu8Context with
    canReceiveChange := onlyPool .orchard
    changeModes := fun sources => if sources .orchard then [orchardOne] else [] }

/-- `orchardChangeContext.Guarantees` holds. -/
example : orchardChangeContext.Guarantees := by decide

/-- A note of 60,000 in Ironwood alone: the change strategy lists no change mode, so rule
V3 fails for one change output in Ironwood and for one change output in Orchard. -/
example :
    orchardChangeContext.changeModes (oneNote .ironwood 60_000).sources = [] ∧
      ¬ RuleV3 orchardChangeContext (oneNote .ironwood 60_000) ironwoodOne ∧
      ¬ RuleV3 orchardChangeContext (oneNote .ironwood 60_000) orchardOne := by
  decide

/-- Form 3 holds. With a note of 50,000 in Orchard and a note of 5,000 in Ironwood, the
surplus is 5,000. The input total 5,000 of Ironwood is less than the value 50,000 that leaves
the transaction apart from the payments in Orchard. The candidate is sufficient. -/
example :
    let c := twoNotes .orchard 50_000 .ironwood 5_000
    orchardChangeContext.surplus c orchardOne = 5_000 ∧
      FormsHold orchardChangeContext c orchardOne ∧
      Sufficient orchardChangeContext c orchardOne := by
  decide

/-- Form 3 fails. With a note of 50,000 in Orchard and a note of 60,000 in Ironwood, the
surplus is 60,000. Rules V3 and V0 hold. The input total 60,000 of Ironwood is not less
than 50,000, so the forms do not hold, and rule V2 fails. -/
example :
    let c := twoNotes .orchard 50_000 .ironwood 60_000
    RuleV3 orchardChangeContext c orchardOne ∧
      RuleV0 orchardChangeContext c orchardOne ∧
      ¬ FormsHold orchardChangeContext c orchardOne ∧
      ¬ orchardChangeContext.RuleV2Holds c orchardOne := by
  decide

/-- The same candidate. The failure of rule V2 follows by `ruleV2_iff_forms_of_ruleV3` from
the failure of form 3. -/
example :
    ¬ Admissible orchardChangeContext (twoNotes .orchard 50_000 .ironwood 60_000)
      orchardOne := by
  intro h
  have hforms :=
    (ruleV2_iff_forms_of_ruleV3 (by decide) (by decide) (by decide) h.v3 h.v0).mp
      h.v2 .orchard rfl
  obtain ⟨_, hchange⟩ := hforms
  exact absurd (hchange rfl) (by decide)

/-! ## The hypotheses about the candidate in `ruleV2_iff_forms_of_ruleV3` -/

/-- Without the agreement of the spend counts and the input totals, the equivalence of
`ruleV2_iff_forms_of_ruleV3` fails. The candidate holds a note of the value 0 in Orchard
and a note of 50,000 in Ironwood, so Orchard is a source value pool with the input total
0. The surplus is 0. The change output in Orchard is worth 0, so rule V2 holds. The input
total 50,000 of Ironwood is not less than 50,000, so the forms do not hold. -/
example :
    let c : Candidate :=
      { counts := fun
          | .sapling => 0
          | _ => 1
        totals := fun
          | .ironwood => 50_000
          | _ => 0 }
    orchardChangeContext.Guarantees ∧ ¬ c.CountsAgree ∧
      orchardChangeContext.SourcesUsable c ∧
      RuleV3 orchardChangeContext c orchardOne ∧ RuleV0 orchardChangeContext c orchardOne ∧
      orchardChangeContext.RuleV2Holds c orchardOne ∧
      ¬ FormsHold orchardChangeContext c orchardOne := by
  decide

/-- The context with the closure states from NU5 until NU6.3, in which Ironwood is not
active and not usable. One payment of 40,000 in Sapling. The account can receive change
only in Sapling, and the change strategy lists one change output in Sapling. -/
def nu5Context : RuleContext :=
  { closures := fromNU5UntilNU6_3
    payouts := saplingPayment
    settings := rejectSettings
    usable := fun p => decide (p ≠ .ironwood)
    canReceiveChange := onlyPool .sapling
    modeFee := fun _ _ => 10_000
    changeModes := fun _ => [saplingOne] }

/-- Without usable source value pools, the equivalence of `ruleV2_iff_forms_of_ruleV3`
fails. With a note of 50,000 in Ironwood, which is not usable, the surplus is 0. No
value pool is in the first stage of closure, so the forms hold. Rule V2 fails, because Ironwood
is not active. -/
example :
    let c := oneNote .ironwood 50_000
    nu5Context.Guarantees ∧ c.CountsAgree ∧ ¬ nu5Context.SourcesUsable c ∧
      RuleV3 nu5Context c saplingOne ∧ RuleV0 nu5Context c saplingOne ∧
      FormsHold nu5Context c saplingOne ∧
      ¬ nu5Context.RuleV2Holds c saplingOne := by
  decide

/-! ## Contexts that break one guarantee each -/

/-- A context that breaks `UsableActive`: the closure states from NU5 until NU6.3, in
which Ironwood is not active, with every value pool usable. One payment of 40,000 in
Sapling. The account can receive change only in Sapling, and the change strategy lists
one change output in Sapling. -/
def brokenUsableActive : RuleContext :=
  { closures := fromNU5UntilNU6_3
    payouts := saplingPayment
    settings := rejectSettings
    usable := allPools
    canReceiveChange := onlyPool .sapling
    modeFee := fun _ _ => 10_000
    changeModes := fun _ => [saplingOne] }

/-- `brokenUsableActive` breaks `UsableActive` alone. A note of 50,000 in Ironwood is a
usable source. Rules V3 and V0 hold, and the forms hold, because no value pool is in the
first stage of closure. Rule V2 fails, because Ironwood is not active. -/
example :
    let c := oneNote .ironwood 50_000
    guaranteeFacts brokenUsableActive = [false, true, true, true, true, true] ∧
      c.CountsAgree ∧ brokenUsableActive.SourcesUsable c ∧
      RuleV3 brokenUsableActive c saplingOne ∧ RuleV0 brokenUsableActive c saplingOne ∧
      FormsHold brokenUsableActive c saplingOne ∧
      ¬ brokenUsableActive.RuleV2Holds c saplingOne := by
  decide

/-- A context that breaks `PaymentsUsable`: the closure states from NU5 until NU6.3, one
payment of 40,000 in Ironwood, which is not active and not usable. Sapling and Orchard
are usable. The account can receive change only in Sapling, and the change strategy lists
one change output in Sapling. -/
def brokenPaymentsUsable : RuleContext :=
  { closures := fromNU5UntilNU6_3
    payouts := ironwoodPayment
    settings := rejectSettings
    usable := fun p => decide (p ≠ .ironwood)
    canReceiveChange := onlyPool .sapling
    modeFee := fun _ _ => 10_000
    changeModes := fun _ => [saplingOne] }

/-- `brokenPaymentsUsable` breaks `PaymentsUsable` alone. With a note of 50,000 in
Sapling, the surplus is 0. Rules V3 and V0 hold, and the forms hold. Rule V2 fails, because
the payment is in Ironwood, which is not active. -/
example :
    let c := oneNote .sapling 50_000
    guaranteeFacts brokenPaymentsUsable = [true, false, true, true, true, true] ∧
      c.CountsAgree ∧ brokenPaymentsUsable.SourcesUsable c ∧
      RuleV3 brokenPaymentsUsable c saplingOne ∧ RuleV0 brokenPaymentsUsable c saplingOne ∧
      FormsHold brokenPaymentsUsable c saplingOne ∧
      ¬ brokenPaymentsUsable.RuleV2Holds c saplingOne := by
  decide

/-- A context that breaks `NoSecondStagePayment`: Sapling in the second stage of closure,
Orchard in the first stage of closure, Ironwood open, a payment of the value zero in
Sapling and a payment of 40,000 in Ironwood. Every value pool is usable. The account can
receive change only in Ironwood, and the change strategy lists one change output in
Ironwood. -/
def brokenNoSecondStagePayment : RuleContext :=
  { closures := saplingSecondStage
    payouts := zeroPaymentInSapling
    settings := rejectSettings
    usable := allPools
    canReceiveChange := onlyPool .ironwood
    modeFee := fun _ _ => 10_000
    changeModes := fun _ => [ironwoodOne] }

/-- `brokenNoSecondStagePayment` breaks `NoSecondStagePayment` alone. With a note of
50,000 in Ironwood, the surplus is 0. Rules V3 and V0 hold, and the forms hold. Rule V2 fails,
because of the payment of the value zero in Sapling. -/
example :
    let c := oneNote .ironwood 50_000
    guaranteeFacts brokenNoSecondStagePayment = [true, true, false, true, true, true] ∧
      c.CountsAgree ∧ brokenNoSecondStagePayment.SourcesUsable c ∧
      RuleV3 brokenNoSecondStagePayment c ironwoodOne ∧
      RuleV0 brokenNoSecondStagePayment c ironwoodOne ∧
      FormsHold brokenNoSecondStagePayment c ironwoodOne ∧
      ¬ brokenNoSecondStagePayment.RuleV2Holds c ironwoodOne := by
  decide

/-- A context that breaks `ReceiveChangeUsable`: Sapling in the second stage of closure,
Orchard in the first stage of closure, Ironwood open, one payment of 40,000 in Ironwood.
Every value pool is usable. The account can receive change in every value pool, also in
Sapling. The change strategy lists one change output in Sapling. -/
def brokenReceiveChangeUsable : RuleContext :=
  { closures := saplingSecondStage
    payouts := ironwoodPayment
    settings := rejectSettings
    usable := allPools
    canReceiveChange := allPools
    modeFee := fun _ _ => 10_000
    changeModes := fun _ => [saplingOne] }

/-- `brokenReceiveChangeUsable` breaks `ReceiveChangeUsable` alone. With a note of 50,000
in Ironwood, the surplus is 0. Rules V3 and V0 hold, and the forms hold. Rule V2 fails,
because the change output is in Sapling. -/
example :
    let c := oneNote .ironwood 50_000
    guaranteeFacts brokenReceiveChangeUsable = [true, true, true, false, true, true] ∧
      c.CountsAgree ∧ brokenReceiveChangeUsable.SourcesUsable c ∧
      RuleV3 brokenReceiveChangeUsable c saplingOne ∧
      RuleV0 brokenReceiveChangeUsable c saplingOne ∧
      FormsHold brokenReceiveChangeUsable c saplingOne ∧
      ¬ brokenReceiveChangeUsable.RuleV2Holds c saplingOne := by
  decide

/-- A context that breaks `ListedCanReceiveChange`: the context `brokenReceiveChangeUsable`
with the account able to receive change only in Ironwood. The change strategy still lists
one change output in Sapling. -/
def brokenListedCanReceiveChange : RuleContext :=
  { brokenReceiveChangeUsable with canReceiveChange := onlyPool .ironwood }

/-- `brokenListedCanReceiveChange` breaks `ListedCanReceiveChange` alone. With a note of
50,000 in Ironwood, the surplus is 0. Rules V3 and V0 hold, and the forms hold. Rule V2 fails,
because the change output is in Sapling. -/
example :
    let c := oneNote .ironwood 50_000
    guaranteeFacts brokenListedCanReceiveChange = [true, true, true, true, false, true] ∧
      c.CountsAgree ∧ brokenListedCanReceiveChange.SourcesUsable c ∧
      RuleV3 brokenListedCanReceiveChange c saplingOne ∧
      RuleV0 brokenListedCanReceiveChange c saplingOne ∧
      FormsHold brokenListedCanReceiveChange c saplingOne ∧
      ¬ brokenListedCanReceiveChange.RuleV2Holds c saplingOne := by
  decide

/-- A context that breaks `ListedFirstStageSource`: the context `nu8Context` with a change
strategy that lists one change output in Orchard for every set of source value pools.
Orchard is in the first stage of closure. -/
def brokenListedFirstStageSource : RuleContext :=
  { nu8Context with changeModes := fun _ => [orchardOne] }

/-- `brokenListedFirstStageSource` breaks `ListedFirstStageSource` alone. With a note of
50,000 in Ironwood, the surplus is 0. The candidate is admissible with its change in
Orchard: the change output is worth 0, so the rule of the first stage of closure holds
for Orchard. The conclusion of `admissible_changePool` fails: Orchard is in the first
stage of closure and is not a source value pool. The equivalence of
`ruleV2_iff_forms_of_ruleV3` also fails: rule V2 holds, and the inequality of forms 2 and
3 does not hold for Orchard. -/
example :
    let c := oneNote .ironwood 50_000
    guaranteeFacts brokenListedFirstStageSource = [true, true, true, true, true, false] ∧
      c.CountsAgree ∧ brokenListedFirstStageSource.SourcesUsable c ∧
      Admissible brokenListedFirstStageSource c orchardOne ∧
      changePool orchardOne.destination = some .orchard ∧
      ¬ (brokenListedFirstStageSource.closures .orchard = .notClosed ∨
        (brokenListedFirstStageSource.closures .orchard = .firstStage ∧
          0 < c.counts .orchard)) ∧
      ¬ FormsHold brokenListedFirstStageSource c orchardOne := by
  decide

end InputSelection.Examples.AdmissibleCases
