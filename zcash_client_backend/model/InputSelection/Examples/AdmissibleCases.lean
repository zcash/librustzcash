import InputSelection.Admissible
import InputSelection.Examples.Fixtures
import InputSelection.Examples.PoolSetFixtures

/-!
# Examples for rules V3 and V0, admissible and sufficient candidates

Candidates on both sides of rules V3, V0, V2 and V1 in contexts with the closure states from NU8.
With the closure states from NU8, only Ironwood is open. The change strategy of the context
`nu8Context` lists change in Ironwood. In two contexts, the account can receive change only in
Orchard, which is in the first stage of closure: `orchardChangeContext` has the guarantees, and
`orchardSourceContext`, which lists change in Orchard also beside another source class, does not
have them. Two examples show that the equivalence of `ruleV2_iff_forms_of_ruleV3` fails without its
hypotheses about the candidate. In every context, the mode fee is 10,000 for every change mode and
all spend counts.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.AdmissibleCases

open InputSelection
open InputSelection.Examples.PoolSetFixtures (notIronwood)
open InputSelection.Examples.Fixtures
  (fromNU5UntilNU6_3 rejectSettings onlyPool ironwoodOne orchardOne saplingOne ironwoodSplit oneNote
    twoNotes nu8Context nu8MemoContext orchardChangeContext countsOf saplingPayment
    FormsHold)

/-! ## A context with the closure states from NU8 -/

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
      nu8Context.RuleV1Holds (oneNote .orchard 60_000) orchardOne ∧
      ¬ Admissible nu8Context (oneNote .orchard 60_000) orchardOne := by
  decide

/-- Rule V0 alone fails. A note of 45,000 in Ironwood is worth less than the payment of 40,000 plus
the mode fee 10,000. The surplus is 0 as a natural number. The request has a change memo, and rules
V3, V2 and V1 hold for the candidate. -/
example :
    RuleV3 nu8MemoContext (oneNote .ironwood 45_000) ironwoodOne ∧
      ¬ RuleV0 nu8MemoContext (oneNote .ironwood 45_000) ironwoodOne ∧
      nu8MemoContext.surplus (oneNote .ironwood 45_000) ironwoodOne = 0 ∧
      nu8MemoContext.RuleV2Holds (oneNote .ironwood 45_000) ironwoodOne ∧
      nu8MemoContext.RuleV1Holds (oneNote .ironwood 45_000) ironwoodOne ∧
      ¬ Admissible nu8MemoContext (oneNote .ironwood 45_000) ironwoodOne := by
  decide

/-- Rule V1 alone fails. With a note of 52,000 in Ironwood, the surplus is 2,000, which
is positive and less than the policy dust threshold 5,000 under `reject`. -/
example :
    RuleV3 nu8Context (oneNote .ironwood 52_000) ironwoodOne ∧
      RuleV0 nu8Context (oneNote .ironwood 52_000) ironwoodOne ∧
      nu8Context.surplus (oneNote .ironwood 52_000) ironwoodOne = 2_000 ∧
      nu8Context.RuleV2Holds (oneNote .ironwood 52_000) ironwoodOne ∧
      ¬ nu8Context.RuleV1Holds (oneNote .ironwood 52_000) ironwoodOne ∧
      ¬ Admissible nu8Context (oneNote .ironwood 52_000) ironwoodOne := by
  decide

/-- The same candidate is admissible when the dust action is `allowDustChange` and
nothing else changes, by `admissible_withDustAction_allowDustChange`: its surplus 2,000 is positive.
-/
example :
    Admissible (nu8Context.withDustAction .allowDustChange) (oneNote .ironwood 52_000)
      ironwoodOne :=
  admissible_withDustAction_allowDustChange (by decide) (by decide) (by decide) (by decide)
    (by decide)

/-- Two rules fail. A note of 45,000 in Orchard, with one change output in Orchard: rules
V3 and V0 fail. The wallet applies rule V3 first, so the wallet reports the failure of
rule V3. The candidate is not admissible in either order. -/
example :
    ¬ RuleV3 nu8Context (oneNote .orchard 45_000) orchardOne ∧
      ¬ RuleV0 nu8Context (oneNote .orchard 45_000) orchardOne := by
  decide

/-! ## Rule V2 alone fails -/

/-- The context `orchardChangeContext` with one change output in Orchard listed for every source
summary with the source value pool Orchard, also beside another source class. Orchard is in the
first stage of closure, so this context breaks the guarantee
`RuleContext.ListedFirstStageOnlySource`. The examples use it for candidates with change in Orchard
and an input from outside Orchard, for which rule V2 fails. -/
def orchardSourceContext : RuleContext :=
  { orchardChangeContext with
    changeModes := fun src => if src.pools .orchard then [orchardOne] else [] }

/-- Rule V2 alone fails. In `orchardSourceContext`, the change goes to Orchard, which is in the
first stage of closure. With a note of 20,000 in Orchard and a note of 50,000 in Ironwood, the
surplus is 20,000. The note of Ironwood is an input from outside Orchard. -/
example :
    let c := twoNotes .orchard 20_000 .ironwood 50_000
    RuleV3 orchardSourceContext c orchardOne ∧
      RuleV0 orchardSourceContext c orchardOne ∧
      orchardSourceContext.surplus c orchardOne = 20_000 ∧
      ¬ orchardSourceContext.RuleV2Holds c orchardOne ∧
      orchardSourceContext.RuleV1Holds c orchardOne ∧
      ¬ Admissible orchardSourceContext c orchardOne := by
  decide

/-! ## The surplus 0 with one change output -/

/-- With a note of 50,000 in Ironwood, the surplus is 0. The request has no change memo. Rules V3,
V0 and V2 hold, and rule V1 fails under each dust action. With a note of 50,001, the surplus is 1,
and the candidate is admissible and sufficient under `allowDustChange`. -/
example :
    let c := oneNote .ironwood 50_000
    (RuleV3 nu8Context c ironwoodOne ∧ RuleV0 nu8Context c ironwoodOne ∧
        nu8Context.RuleV2Holds c ironwoodOne) ∧
      (∀ action ∈ [DustAction.reject, .allowDustChange, .addDustToFee],
        ¬ (nu8Context.withDustAction action).RuleV1Holds c ironwoodOne) ∧
      Sufficient (nu8Context.withDustAction .allowDustChange) (oneNote .ironwood 50_001)
        ironwoodOne := by
  decide

/-- Without a change memo, every candidate that is admissible with one change output in Ironwood is
sufficient, under every dust action, by `sufficient_of_admissible_one_of_not_hasMemo`. -/
example (action : DustAction) (c : Candidate)
    (h : Admissible (nu8Context.withDustAction action) c ironwoodOne) :
    Sufficient (nu8Context.withDustAction action) c ironwoodOne :=
  sufficient_of_admissible_one_of_not_hasMemo rfl h

/-- With a note of 50,000 in Ironwood, the surplus is 0. Rules V3, V0 and V2 hold. The request has a
change memo, and the candidate is admissible under all three dust actions. The candidate is
sufficient under `allowDustChange` and under `addDustToFee`, and is not sufficient under `reject`
with the positive policy dust threshold 5,000. -/
example :
    let c := oneNote .ironwood 50_000
    nu8MemoContext.surplus c ironwoodOne = 0 ∧
      Admissible nu8MemoContext c ironwoodOne ∧
      Admissible (nu8MemoContext.withDustAction .allowDustChange) c ironwoodOne ∧
      Admissible (nu8MemoContext.withDustAction .addDustToFee) c ironwoodOne ∧
      ¬ Sufficient nu8MemoContext c ironwoodOne ∧
      Sufficient (nu8MemoContext.withDustAction .allowDustChange) c ironwoodOne ∧
      Sufficient (nu8MemoContext.withDustAction .addDustToFee) c ironwoodOne := by
  decide

/-! ## Rule V3 for a split -/

/-- Rule V3 for a split. The change strategy of `nu8Context` lists one change output in Ironwood,
and does not list two change outputs in Ironwood. Without its split, that change mode is one change
output in Ironwood, which the change strategy lists. So rule V3 holds for the split. With a note of
70,000 in Ironwood, the surplus is 20,000, which is at least the sum 10,000 of the least values, and
the candidate is admissible in the split. -/
example :
    let c := oneNote .ironwood 70_000
    ironwoodSplit ∉ nu8Context.changeModes c.sourceSummary ∧
      RuleV3 nu8Context c ironwoodSplit ∧
      Admissible nu8Context c ironwoodSplit := by
  decide

/-- Rule V3 for a list without a split, by `ruleV3_iff_exists_withoutSplit_eq`: `nu8Context` lists
no split for a note in Ironwood, so rule V3 holds for a change mode exactly when some listed change
mode is the same without a split. -/
example (m : ChangeMode) :
    RuleV3 nu8Context (oneNote .ironwood 70_000) m ↔
      ∃ m' ∈ nu8Context.changeModes (oneNote .ironwood 70_000).sourceSummary,
        m'.withoutSplit = m.withoutSplit :=
  ruleV3_iff_exists_withoutSplit_eq (by decide) m

/-! ## Results of rule V1 for admissible candidates -/

/-- Under `addDustToFee`, with a change memo and a note of 52,000 in Ironwood, the surplus is 2,000.
The candidate is admissible. The wallet adds the surplus to the fee: the change output is worth 0,
and the transaction pays 12,000. -/
example :
    let ctx := nu8MemoContext.withDustAction .addDustToFee
    let c := oneNote .ironwood 52_000
    Admissible ctx c ironwoodOne ∧
      ctx.ruleV1Result? c ironwoodOne =
        some { changeValues := [0], feePaid := 12_000 } := by
  decide

/-- The same candidate. Rule V1 returns a result, by `admissible_ruleV1Result?_isSome`. -/
example :
    ((nu8MemoContext.withDustAction .addDustToFee).ruleV1Result? (oneNote .ironwood 52_000)
      ironwoodOne).isSome :=
  admissible_ruleV1Result?_isSome (by decide)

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
      splitContext.ruleV1Result? c ironwoodSplit =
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
      sumClasses c.totals ≤ MAX_MONEY ∧
      RuleV0 splitContext c ironwoodSplit ∧
      splitContext.RuleV2Holds c ironwoodSplit ∧
      ¬ splitContext.RuleV1Holds c ironwoodSplit ∧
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
      MAX_MONEY < sumClasses c.totals ∧
      RuleV0 nu8Context c ironwoodOne ∧
      nu8Context.RuleV2Holds c ironwoodOne ∧
      nu8Context.RuleV1Holds c ironwoodOne ∧
      MAX_MONEY < nu8Context.surplus c ironwoodOne ∧
      ¬ Admissible nu8Context c ironwoodOne := by
  decide

/-! ## Change only in a value pool in the first stage of closure -/

/-- `orchardChangeContext.Guarantees` holds. `orchardSourceContext.Guarantees` does not hold: this
context lists change in Orchard, in the first stage of closure, beside another source class. -/
example : orchardChangeContext.Guarantees ∧ ¬ orchardSourceContext.Guarantees := by decide

/-- A note of 50,000 in Orchard beside a note of 5,000 in Ironwood: the change strategy of
`orchardChangeContext` lists no change mode, because the notes of Orchard are not the only source
class. So rule V3 fails for one change output in Orchard. With the note in Orchard alone, rule V3
holds. -/
example :
    orchardChangeContext.changeModes (twoNotes .orchard 50_000 .ironwood 5_000).sourceSummary =
        [] ∧
      ¬ RuleV3 orchardChangeContext (twoNotes .orchard 50_000 .ironwood 5_000) orchardOne ∧
      RuleV3 orchardChangeContext (oneNote .orchard 60_000) orchardOne := by
  decide

/-- A note of 60,000 in Ironwood alone: the change strategy lists no change mode, so rule
V3 fails for one change output in Ironwood and for one change output in Orchard. -/
example :
    orchardChangeContext.changeModes (oneNote .ironwood 60_000).sourceSummary = [] ∧
      ¬ RuleV3 orchardChangeContext (oneNote .ironwood 60_000) ironwoodOne ∧
      ¬ RuleV3 orchardChangeContext (oneNote .ironwood 60_000) orchardOne := by
  decide

/-- An input from outside Orchard in `orchardSourceContext`. With a note of 50,000 in Orchard and a
note of 5,000 in Ironwood, the surplus is 5,000, and with one of 60,000 in Ironwood, it is 60,000.
Rules V3 and V0 hold for both candidates. The change goes to Orchard, and the note of Ironwood is an
input from outside Orchard. So the condition of form 2 does not hold, and rule V2 fails, for both
values of that note. -/
example :
    ∀ value ∈ [5_000, 60_000],
      let c := twoNotes .orchard 50_000 .ironwood value
      orchardSourceContext.surplus c orchardOne = value ∧
        RuleV3 orchardSourceContext c orchardOne ∧
        RuleV0 orchardSourceContext c orchardOne ∧
        ¬ FormsHold orchardSourceContext c orchardOne ∧
        ¬ orchardSourceContext.RuleV2Holds c orchardOne := by
  decide

/-- The failure of rule V2 for such a candidate, for every value of the two notes, by
`not_ruleV2At_of_outputCountIn_pos`: the change output is in Orchard, and the note of Ironwood is an
input from outside Orchard. -/
example (v w : Nat) :
    ¬ Admissible orchardSourceContext (twoNotes .orchard v .ironwood w) orchardOne := fun h =>
  not_ruleV2At_of_outputCountIn_pos (x := .orchard) rfl (by decide)
    (show 0 < sumClassesExcept (twoNotes .orchard 0 .ironwood 0).counts _ by decide) _ _
    (h.v2 .orchard)

/-! ## The hypotheses about the candidate in `ruleV2_iff_forms_of_ruleV3` -/

/-- Without the agreement of the spend counts and the input totals, the equivalence of
`ruleV2_iff_forms_of_ruleV3` fails. The candidate has one spend in Orchard and no other spend, with
the input total 30,000 in Orchard and 50,000 in Ironwood. The notes of Orchard are its only source
class, so rule V3 holds for one change output in Orchard. The surplus is 30,000. The candidate has
no input from outside Orchard, and the payment of 40,000 plus the mode fee 10,000 leave the
transaction, so the forms hold. The change output of 30,000 is not worth less than the input total
of Orchard, so rule V2 does not hold. -/
example :
    let c : Candidate :=
      { counts := countsOf 0 1 0
        totals := InputClass.ofPools (fun
          | .orchard => 30_000
          | .ironwood => 50_000
          | _ => 0) 0 }
    orchardChangeContext.Guarantees ∧ ¬ c.CountsAgree ∧
      orchardChangeContext.SourcesUsable c ∧
      RuleV3 orchardChangeContext c orchardOne ∧ RuleV0 orchardChangeContext c orchardOne ∧
      ¬ orchardChangeContext.RuleV2Holds c orchardOne ∧
      FormsHold orchardChangeContext c orchardOne := by
  decide

/-- The context with the closure states from NU5 until NU6.3, in which Ironwood is not
active and not usable. One payment of 40,000 in Sapling. The account can receive change
only in Sapling, and the change strategy lists one change output in Sapling. -/
def nu5Context : RuleContext :=
  { closures := fromNU5UntilNU6_3
    payouts := saplingPayment
    settings := rejectSettings
    usable := notIronwood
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

end InputSelection.Examples.AdmissibleCases
