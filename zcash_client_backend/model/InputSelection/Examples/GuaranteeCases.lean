import InputSelection.Admissible
import InputSelection.Examples.Fixtures
import InputSelection.Examples.PoolSetFixtures

/-!
# Examples for contexts that break one guarantee

Six contexts each break one of the facts of `RuleContext.Guarantees`.

The conclusions of `admissible_outputCountIn_eq_zero` and `admissible_counts_eq_zero_of_notActive`
follow from rule V2 alone. The conclusion of `admissible_changePool` follows from three premises:
rule V3, rule V2 and the fact `ListedFirstStageOnlySource`. An admissible candidate satisfies rules
V3 and V2. So, of the six contexts, only the context without `ListedFirstStageOnlySource` has an
admissible candidate for which a conclusion of these three theorems fails. For each of the other
five contexts, the examples show a candidate for which the equivalence of
`ruleV2_iff_forms_of_ruleV3` fails.

Two more contexts break `NoClosedPoolPayment` with a payment in the first stage of closure, one with
a payment of the value zero and one with a payment of a positive value. In every context, the mode
fee is 10,000 for every change mode and all spend counts.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.GuaranteeCases

open InputSelection
open InputSelection.Examples.PoolSetFixtures (notIronwood)
open InputSelection.Examples.Fixtures
  (fromNU5UntilNU6_3 fromNU8 saplingSecondStage zeroPaymentInSapling ironwoodPayment rejectSettings
    noPayouts allPools onlyPool ironwoodOne orchardOne saplingOne oneNote nu8Context saplingPayment
    FormsHold)

/-- The six facts of `RuleContext.Guarantees` for the context `ctx`, in this order: `UsableActive`,
`PaymentsUsable`, `NoClosedPoolPayment`, `ReceiveChangeUsable`, `ListedCanReceiveChange`,
`ListedFirstStageOnlySource`. Each element is `true` when the fact holds. -/
def guaranteeFacts (ctx : RuleContext) : List Bool :=
  [decide ctx.UsableActive, decide ctx.PaymentsUsable, decide ctx.NoClosedPoolPayment,
    decide ctx.ReceiveChangeUsable, decide ctx.ListedCanReceiveChange,
    decide ctx.ListedFirstStageOnlySource]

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
    usable := notIronwood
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

/-- A context that breaks `NoClosedPoolPayment`: Sapling in the second stage of closure,
Orchard in the first stage of closure, Ironwood open, a payment of the value zero in
Sapling and a payment of 40,000 in Ironwood. Every value pool is usable. The account can
receive change only in Ironwood, and the change strategy lists one change output in
Ironwood. -/
def brokenNoClosedPoolPayment : RuleContext :=
  { closures := saplingSecondStage
    payouts := zeroPaymentInSapling
    settings := rejectSettings
    usable := allPools
    canReceiveChange := onlyPool .ironwood
    modeFee := fun _ _ => 10_000
    changeModes := fun _ => [ironwoodOne] }

/-- `brokenNoClosedPoolPayment` breaks `NoClosedPoolPayment` alone. With a note of
50,000 in Ironwood, the surplus is 0. Rules V3 and V0 hold, and the forms hold. Rule V2 fails,
because of the payment of the value zero in Sapling. -/
example :
    let c := oneNote .ironwood 50_000
    guaranteeFacts brokenNoClosedPoolPayment = [true, true, false, true, true, true] ∧
      c.CountsAgree ∧ brokenNoClosedPoolPayment.SourcesUsable c ∧
      RuleV3 brokenNoClosedPoolPayment c ironwoodOne ∧
      RuleV0 brokenNoClosedPoolPayment c ironwoodOne ∧
      FormsHold brokenNoClosedPoolPayment c ironwoodOne ∧
      ¬ brokenNoClosedPoolPayment.RuleV2Holds c ironwoodOne := by
  decide

/-- The context `brokenNoClosedPoolPayment` with the closure states from NU8: Sapling and Orchard in
the first stage of closure, and Ironwood open. The payment of the value zero is in Sapling. -/
def brokenZeroFirstStagePayment : RuleContext :=
  { brokenNoClosedPoolPayment with closures := fromNU8 }

/-- `brokenZeroFirstStagePayment` breaks `NoClosedPoolPayment` alone. A note of 50,000 in Sapling is
admissible with one change output in Ironwood, which is worth 0. The request has a change memo. The
rule of the first stage of closure holds for Sapling, because the payment there is worth 0 and the
candidate has no input from outside Sapling. `NoClosedPoolPayment` is stricter than that rule. A
note of 50,000 in Ironwood is an input from outside Sapling, and is not admissible. -/
example :
    let ctx := brokenZeroFirstStagePayment.withMemo true
    guaranteeFacts ctx = [true, true, false, true, true, true] ∧
      Admissible ctx (oneNote .sapling 50_000) ironwoodOne ∧
      ¬ Admissible ctx (oneNote .ironwood 50_000) ironwoodOne := by
  decide

/-- The context `brokenZeroFirstStagePayment` with one payment of 40,000 in Sapling and no other
payment. -/
def brokenFirstStagePayment : RuleContext :=
  { brokenZeroFirstStagePayment with payouts := saplingPayment }

/-- `brokenFirstStagePayment` breaks `NoClosedPoolPayment` alone. With a note of 50,000 in Ironwood,
the surplus is 0. Rules V3 and V0 hold, and the change goes to Ironwood, not to Sapling. Rule V2
fails at Sapling: the note of Ironwood is an input from outside Sapling, and the payment of 40,000
in Sapling is worth more than the input total 0 there. -/
example :
    let c := oneNote .ironwood 50_000
    guaranteeFacts brokenFirstStagePayment = [true, true, false, true, true, true] ∧
      RuleV3 brokenFirstStagePayment c ironwoodOne ∧ RuleV0 brokenFirstStagePayment c ironwoodOne ∧
      changePool ironwoodOne.destination ≠ some .sapling ∧
      ¬ RuleV2At brokenFirstStagePayment.closures c.counts c.totals brokenFirstStagePayment.payouts
        ironwoodOne.destination (brokenFirstStagePayment.surplus c ironwoodOne) .sapling := by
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

/-- A context that breaks `ListedFirstStageOnlySource`: the context `nu8Context` with no payouts,
the mode fee 0, and a change strategy that lists one change output in Orchard for every source
summary. Orchard is in the first stage of closure. -/
def brokenListedFirstStageOnlySource : RuleContext :=
  { nu8Context with
    payouts := noPayouts
    modeFee := fun _ _ => 0
    changeModes := fun _ => [orchardOne] }

/-- The candidate without an input. -/
def noInputs : Candidate := { counts := fun _ => 0, totals := fun _ => 0 }

/-- `brokenListedFirstStageOnlySource` breaks `ListedFirstStageOnlySource` alone. The candidate
without an input has the surplus 0. The request has a change memo. The candidate is admissible with
its change in Orchard: the change output is worth 0, and the candidate has no input from outside
Orchard, so the rule of the first stage of closure holds for Orchard. The conclusion of
`admissible_changePool` fails: Orchard is in the first stage of closure and is not a source value
pool. The equivalence of `ruleV2_iff_forms_of_ruleV3` also fails: rule V2 holds, and the condition
of form 2 does not hold for Orchard, because no value leaves the transaction. With a note of 50,000
in Ironwood, rule V2 fails for the change in Orchard. -/
example :
    let ctx := brokenListedFirstStageOnlySource.withMemo true
    guaranteeFacts ctx = [true, true, true, true, true, false] ∧
      noInputs.CountsAgree ∧ ctx.SourcesUsable noInputs ∧
      Admissible ctx noInputs orchardOne ∧
      changePool orchardOne.destination = some .orchard ∧
      ¬ (ctx.closures .orchard = .notClosed ∨
        (ctx.closures .orchard = .firstStage ∧
          0 < noInputs.counts (.notes .orchard))) ∧
      ¬ FormsHold ctx noInputs orchardOne ∧
      ¬ ctx.RuleV2Holds (oneNote .ironwood 50_000) orchardOne := by
  decide

end InputSelection.Examples.GuaranteeCases
