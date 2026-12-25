import InputSelection.Examples.ExactPaymentFixtures
import InputSelection.Examples.NoChangeFixtures
import InputSelection.Examples.RequestFixtures
import InputSelection.Examples.SweepFixtures

/-!
# Examples for the change output of an outcome of a sweep

The wallet keeps an outcome of a sweep only when its change mode has a change output. The requests
of this module have no change memo, and the lists of their change modes are those of a change
strategy (`SearchContext.withStrategy`): a change mode without a change output, and then one
shielded change output in Ironwood. The managed value pool of every sweep plan is Ironwood.

The examples are:

* two notes that raise the mode fee without a change output by their value, under each dust action;
* two notes after which the transaction pays their value and a part of the surplus of the unswept
  proposal as mode fee, under `addDustToFee`;
* a note with which the transaction has a change output, where the unswept proposal has none;
* the theorem that a proposal of a sweep with further notes has a change output, instantiated.

In the first two, every condition other than the change output holds, and the proposal is the
unswept proposal.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.SweepChangeCases

open InputSelection
open InputSelection.Examples.Fixtures
  (zat note notesOf payIronwood ironwoodOne rejectSettings)
open InputSelection.Examples.RequestFixtures (oneIronwood)
open InputSelection.Examples.SweepFixtures (sweepSearch noSplits onePlan planOf)
open InputSelection.Examples.NoChangeFixtures (noChangeThenIronwood)
open InputSelection.Examples.FreeOutputFixtures (toShielded)
open InputSelection.Examples.ExactPaymentFixtures (listedPayments paid)

/-- The mode fee of the change mode `m` for the candidate `c`, in the fixed context `sc` and the
attempt in Ironwood. -/
def modeFeeOf (sc : SearchContext) (m : ChangeMode) (c : Candidate) : Nat :=
  sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext payIronwood) m c.counts

/-- A sweep plan for Ironwood with at most 3 logical actions and one list of two notes of 500. -/
def twoFiveHundreds : SweepPlan :=
  { pool := .ironwood, maxActions := 3, lists := [[note 500 1, note 500 2]] }

/-- Two notes that raise the mode fee by their value. The request is that of `listedPayments`, two
Ironwood payments of 10,000. The note of 22,000 pays them and the mode fee 2,000 exactly, so the
unswept proposal has no change output. With the two notes of 500, the Ironwood bundle has three
spends and three logical actions: the mode fee is 3,000 with and without a change output, and the
inputs of 23,000 pay exactly again. The choice returns the change mode without a change output. The
bundle is within the 3 logical actions of the plan. The transaction pays its mode fee, and the fee
rises by 1,000, the value of the two notes. Every other condition holds, and the outcome has no
change output, so the wallet does not keep it. With the first note alone, the choice returns no
change output or no change mode. The proposal is the unswept proposal, under every dust action. -/
example (action : DustAction) :
    let sc := listedPayments action
    let unswept := Candidate.ofNotes (notesOf [] [] [note 22_000 0])
    let swept := Candidate.ofNotes (notesOf [] [] [note 22_000 0, note 500 1, note 500 2])
    let b : TransactionBalance := { changeValues := [], feePaid := zat 3_000 }
    sc.chooseChangeMode payIronwood swept [noChangeThenIronwood, ironwoodOne] =
        .passes noChangeThenIronwood b ∧
      twoFiveHundreds.LayoutHolds
        (sc.layout.layout (sc.attemptContext payIronwood) noChangeThenIronwood unswept.counts)
        (sc.layout.layout (sc.attemptContext payIronwood) noChangeThenIronwood swept.counts) ∧
      modeFeeOf sc noChangeThenIronwood unswept = 2_000 ∧
      modeFeeOf sc noChangeThenIronwood swept = 3_000 ∧
      b.ExcessAtMost (modeFeeOf sc noChangeThenIronwood swept)
        { changeValues := [], feePaid := zat 2_000 }
        (modeFeeOf sc noChangeThenIronwood unswept) ∧
      b.PaysAtMost (2_000 + 1_000) ∧
      sc.proposeRequest (oneIronwood 22_000) noSplits (some twoFiveHundreds) =
        paid 22_000 noChangeThenIronwood [] (zat 2_000) := by
  cases action <;> decide

/-- The fixed context `sweepSearch` with the dust action `addDustToFee` and the change modes of the
change strategy `toShielded`. The request pays 40,000 in Ironwood and has no change memo, and the
policy dust threshold is 5,000. The mode fee is the same with and without a change output. -/
def dustToFeeSearch : SearchContext :=
  { sweepSearch with
    settings := { rejectSettings with
      dustPolicy := { action := .addDustToFee, dustThreshold := 5_000 } } }.withStrategy toShielded

/-- Two notes and a lower amount above the mode fee. The mode fee is 2,000 with the note of 42,800,
and the unswept proposal pays the surplus 800 as fee, 2,800 in all, with no change output. With the
two notes of 200, the mode fee is 3,000 and the surplus 200, and the transaction would pay 3,200: at
most 800 above its mode fee, and 400 more than the unswept proposal, the value of the two notes.
The layout is within the 4 logical actions of the plan. Every other condition holds, and the outcome
has no change output, so the wallet does not keep it. The outcome with the first note alone has no
change output either. The proposal is the unswept proposal. -/
example :
    let unswept := Candidate.ofNotes (notesOf [] [] [note 42_800 0])
    let swept := Candidate.ofNotes (notesOf [] [] [note 42_800 0, note 200 1, note 200 2])
    let plan := planOf [[note 200 1, note 200 2]]
    let b : TransactionBalance := { changeValues := [], feePaid := zat 3_200 }
    dustToFeeSearch.chooseChangeMode payIronwood swept [noChangeThenIronwood, ironwoodOne] =
        .passes noChangeThenIronwood b ∧
      plan.LayoutHolds
        (dustToFeeSearch.layout.layout (dustToFeeSearch.attemptContext payIronwood)
          noChangeThenIronwood unswept.counts)
        (dustToFeeSearch.layout.layout (dustToFeeSearch.attemptContext payIronwood)
          noChangeThenIronwood swept.counts) ∧
      modeFeeOf dustToFeeSearch noChangeThenIronwood unswept = 2_000 ∧
      modeFeeOf dustToFeeSearch noChangeThenIronwood swept = 3_000 ∧
      b.ExcessAtMost (modeFeeOf dustToFeeSearch noChangeThenIronwood swept)
        { changeValues := [], feePaid := zat 2_800 }
        (modeFeeOf dustToFeeSearch noChangeThenIronwood unswept) ∧
      b.PaysAtMost (2_800 + 400) ∧
      dustToFeeSearch.proposeRequest (oneIronwood 42_800) noSplits (some plan) =
        paid 42_800 noChangeThenIronwood [] (zat 2_800) := by
  decide

/-- A change output that the unswept proposal does not have. The request is that of the first
example. With a note of 2,500, the mode fee is 3,000 with a change output, and that change output
holds 1,500, at least the policy dust threshold 1,000. The outcome has the change output in
Ironwood, the managed value pool. The fee rises by 1,000, less than the value of the note. The
wallet keeps the note, under every dust action. -/
example (action : DustAction) :
    (listedPayments action).proposeRequest (oneIronwood 22_000) noSplits
        (some (onePlan 2_500)) =
      .ok (.result
        { attempt := payIronwood, notes := notesOf [] [] [note 22_000 0, note 2_500 1]
          changeMode := ironwoodOne
          balance := { changeValues := [zat 1_500], feePaid := zat 3_000 } }) := by
  cases action <;> decide

/-- A proposal of a sweep with further notes has a change output, by
`SearchContext.sweep_hasChangeOutput`, for every dust action and every sweep plan. -/
example (action : DustAction) {notes : Pool → List Note} {mu : ChangeMode}
    {bu : TransactionBalance} {plan : SweepPlan}
    (hne : ((listedPayments action).sweep noSplits payIronwood notes mu bu
      plan).notes plan.pool ≠ notes plan.pool) :
    ((listedPayments action).sweep noSplits payIronwood notes mu bu
      plan).changeMode.HasChangeOutput :=
  SearchContext.sweep_hasChangeOutput hne

end InputSelection.Examples.SweepChangeCases
