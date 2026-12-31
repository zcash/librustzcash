import InputSelection.CoveringCount
import InputSelection.Examples.ExactPaymentFixtures
import InputSelection.Examples.NoChangeFixtures
import InputSelection.Examples.RequestFixtures

/-!
# Examples of the least covering count

These statements hold for every request of this module. The request has no change memo, and spends
from two value pools. No single value pool pays it, so the wallet spends from both, and the Sapling
note is the earlier note of each family. The lists of change modes are those of a change strategy: a
change mode without a change output, and then one change output in Ironwood when the account can
receive it. The attempt with both value pools has two families, and the wallet takes the family by
age first. The older notes of the last value pool are also the more valuable ones, so the two
families have the same members.

The requests differ in the payment and in the last value pool. The requests of `successorPayment`
have a transparent payment, one Sapling note and Orchard notes (`orchardLists`). Every other request
has payments in Ironwood, one Sapling note and two Ironwood notes (`twoPoolLists`).

The examples are:

* under `addDustToFee`, a member that covers and pays its surplus as fee, where the member that is
  sufficient with a change output has one more note, for two requests (`largerPayments`,
  `listedPayments`);
* an exact payment, for an account that can receive change, for one that can receive none, and with
  a policy dust threshold above `MAX_MONEY` (`outOfRangePayment`);
* a member that covers and that the wallet refuses, after which the search goes on;
* a member whose inputs pay exactly for the change output of the successor, which the wallet
  evaluates when it is the all-notes candidate, and not beside a further note (`successorPayment`);
* a payment from a Sapling note and two Orchard notes with change in Ironwood, for the same fixed
  context;
* the least covering count of a family (`SearchContext.IsLeastCoveringCount`), and the theorems
  about it, instantiated.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.CoveringCountCases

open InputSelection
open InputSelection.Examples.Fixtures (zat note notesOf noteCountsOf unlockedLists ironwoodOne)
open InputSelection.Examples.RequestFixtures (generalSaplingIronwood)
open InputSelection.Examples.SweepFixtures (noSplits)
open InputSelection.Examples.NoChangeFixtures (noChangeThenIronwood noChangeLast)
open InputSelection.Examples.OutputPaymentFixtures
  (withoutShieldedReceiver withoutReceivers transparentPayoutOf)
open InputSelection.Examples.FreeOutputFixtures (toShielded)
open InputSelection.Examples.ExactPaymentFixtures (fixedFeePayment listedPayments)

/-- One unlocked Sapling note of `s`, and two unlocked Ironwood notes of `first` and `second`, in
this order in both lists of Ironwood. The value `first` is that of the older note, and is at least
`second`. -/
def twoPoolLists (s first second : Nat) : SearchLists :=
  unlockedLists (notesOf [note s 0] [] [note first 0, note second 1])
    (notesOf [note s 0] [] [note first 0, note second 1])

/-- The outcome with a result that spends one Sapling note of `s` and the Ironwood notes `notes`,
for the attempt in Sapling and Ironwood. The argument `m` is the change mode, `change` is the values
of the change outputs, and `fee` is the fee that the transaction pays. -/
def spent (s : Nat) (notes : List Note) (m : ChangeMode) (change : List Zatoshis) (fee : Zatoshis) :
    Except RequestError RequestOutcome :=
  .ok (.result
    { attempt := generalSaplingIronwood
      notes := notesOf [note s 0] [] notes
      changeMode := m
      balance := { changeValues := change, feePaid := fee } })

/-- The results of the searches for the least counts of the family by age with one Sapling note, in
the attempt in Sapling and Ironwood: one result for each searched change mode, in order. -/
def leastCounts (sc : SearchContext) (lists : SearchLists) :
    Except SearchError (List (Option Nat)) :=
  sc.familyLeastCounts lists generalSaplingIronwood (noteCountsOf 1 0 0) .ironwood .byAge

/-! ## A surplus that the transaction pays as fee -/

/-- The fixed context `listedPayments action` with two Ironwood payments of 20,000 and the policy
dust threshold 500. -/
def largerPayments (action : DustAction) : SearchContext :=
  { listedPayments action with
    payouts :=
      { (listedPayments action).payouts with
        payments := fun
          | .ironwood => [20_000, 20_000]
          | _ => [] }
    settings :=
      { (listedPayments action).settings with
        dustPolicy := { action := action, dustThreshold := 500 } } }

/-- A surplus paid as fee. The notes are 20,000 in Sapling, and 23,300 and 10,000 in Ironwood. With
one Ironwood note, the mode fee is 3,000 without a change output and 4,000 with one. The inputs of
43,300 cover the payments of 40,000 and the mode fee without a change output, and the surplus is
300. The least covering count is 1. The least sufficient count with a change output is 2. The wallet
     evaluates the member with one Ironwood note first. Under `addDustToFee` it admits the surplus,
     and the transaction pays 3,300, with no change output. Under `reject` and `allowDustChange`, it
     refuses that member in both change modes. The result then has both Ironwood notes, and 9,300 of
     change. -/
example :
    let lists := twoPoolLists 20_000 23_300 10_000
    let pay := fun action => (largerPayments action).proposeRequest lists noSplits none
    let withChange :=
      spent 20_000 [note 23_300 0, note 10_000 1] ironwoodOne [zat 9_300] (zat 4_000)
    leastCounts (largerPayments .addDustToFee) lists = .ok [some 1, some 2] ∧
      pay .addDustToFee = spent 20_000 [note 23_300 0] noChangeThenIronwood [] (zat 3_300) ∧
      pay .reject = withChange ∧ pay .allowDustChange = withChange := by
  decide

/-- A fixed Sapling contribution of 10,000 with Ironwood notes of 13,500 and 1,500, for two payments
of 10,000 and the policy dust threshold 1,000. The least covering count is 1, with the surplus 500.
The least sufficient count with a change output is 2: all three notes would leave 1,000 of change
after the mode fee 4,000. Under `addDustToFee`, the wallet evaluates the member with the count 1
first. The transaction spends 23,500, pays 3,500 as fee, and has no change output. -/
example :
    let sc := listedPayments .addDustToFee
    let lists := twoPoolLists 10_000 13_500 1_500
    leastCounts sc lists = .ok [some 1, some 2] ∧
      sc.proposeRequest lists noSplits none =
        spent 10_000 [note 13_500 0] noChangeThenIronwood [] (zat 3_500) := by
  decide

/-! ## An exact payment -/

/-- An exact payment of 20,000 with the fixed fee 1,000 and the policy dust threshold 1,000. The
Sapling note of 10,000 and the Ironwood note of 11,000 pay exactly. With the Ironwood note of 500
too, the change would be worth 500, below the policy dust threshold. The least covering count is 1,
and the wallet spends the first two notes, under every dust action. Under `reject`, no member is
sufficient with a change output. -/
example (action : DustAction) :
    let lists := twoPoolLists 10_000 11_000 500
    leastCounts ((fixedFeePayment .reject).withStrategy toShielded) lists = .ok [some 1, none] ∧
      ((fixedFeePayment action).withStrategy toShielded).proposeRequest lists noSplits none =
        spent 10_000 [note 11_000 0] noChangeThenIronwood [] (zat 1_000) := by
  cases action <;> decide

/-- The same notes for an account that can receive no change. The change strategy lists a change
mode without a change output alone. The wallet still searches for the least covering count, and the
wallet spends the first two notes, under every dust action. -/
example (action : DustAction) :
    let sc := (withoutShieldedReceiver (fixedFeePayment action)).withStrategy withoutReceivers
    let lists := twoPoolLists 10_000 11_000 500
    sc.searchedModes generalSaplingIronwood = [noChangeLast] ∧
      leastCounts sc lists = .ok [some 1] ∧
      sc.proposeRequest lists noSplits none =
        spent 10_000 [note 11_000 0] noChangeLast [] (zat 1_000) := by
  cases action <;> decide

/-- The fixed context `fixedFeePayment .reject` with the policy dust threshold `MAX_MONEY + 1` and
the change modes of the change strategy `toShielded`. -/
def outOfRangePayment : SearchContext :=
  { fixedFeePayment .reject with
    settings :=
      { (fixedFeePayment .reject).settings with
        dustPolicy := { action := .reject, dustThreshold := MAX_MONEY + 1 } } }.withStrategy
    toShielded

/-- The same notes with a shielded change threshold that is not an amount. The wallet makes no
binary search for the change mode with a change output. It still makes the one for the change mode
without a change output, and finds the exact payment. -/
example :
    let lists := twoPoolLists 10_000 11_000 500
    ironwoodOne.changeThreshold? outOfRangePayment.settings = none ∧
      outOfRangePayment.searchedModes generalSaplingIronwood = [noChangeThenIronwood] ∧
      outOfRangePayment.proposeRequest lists noSplits none =
        spent 10_000 [note 11_000 0] noChangeThenIronwood [] (zat 1_000) := by
  decide

/-! ## A member that covers and is refused -/

/-- The search goes on after a member that covers. The payment is 20,000, with the fixed fee 1,000
and the policy dust threshold 1,000 under `reject`. With the Sapling note of 10,000 and the Ironwood
note of 11,500, the surplus is 500. The member covers, and the wallet refuses it in both change
modes: without a change output rule V1 fails, and with one the change would be dust. The wallet then
evaluates the member with the least sufficient count 2, whose change output is worth 2,500. -/
example :
    let sc := (fixedFeePayment .reject).withStrategy toShielded
    let lists := twoPoolLists 10_000 11_500 2_000
    leastCounts sc lists = .ok [some 1, some 2] ∧
      sc.candidateOutcome generalSaplingIronwood (notesOf [note 10_000 0] [] [note 11_500 0]) =
        .noChangeMode ∧
      sc.proposeRequest lists noSplits none =
        spent 10_000 [note 11_500 0, note 2_000 1] ironwoodOne [zat 2_500] (zat 1_000) := by
  decide

/-! ## A member that pays exactly for the change output of the successor -/

/-- The fixed context `listedPayments .reject` with a transparent payment of 40,000 in place of the
payments in Ironwood. The marginal fee is 1,000, the policy dust threshold is 1,000, and the cap
`maxSurplusToFee` is 20,000. The change strategy lists a change mode without a change output, and
then its successor, one change output in Ironwood. -/
def successorPayment : SearchContext :=
  { listedPayments .reject with payouts := transparentPayoutOf 40_000 }

/-- The attempt of the kind `general` in Sapling and Orchard with the unlocked lock class alone. -/
def generalSaplingOrchard : Attempt :=
  { generalSaplingIronwood with sources := PoolSet.ofBools true true false }

/-- One unlocked Sapling note of 10,000, and the unlocked Orchard notes `notes`, in this order in
the list by age and in the list by value. -/
def orchardLists (notes : List Note) : SearchLists :=
  unlockedLists (notesOf [note 10_000 0] notes []) (notesOf [note 10_000 0] notes [])

/-- A member that the wallet does not evaluate, although it would pass. The Orchard notes are
34,300, 1,700 and 1,050, in this order by age and by value. No single value pool pays the payment
and the fee, so no earlier attempt has a result, and the wallet comes to the attempt in Sapling and
Orchard. With one or two Orchard notes, the mode fee is 4,000 without a change output and 6,000 with
one in Ironwood. With three, it is 5,000 and 7,000.

* With one Orchard note, the inputs of 44,300 cover, and the surplus 300 is refused.
* With two, the inputs of 46,000 pay exactly for the change output of the successor, which would
  hold 0. The wallet would admit the candidate without a change output, with the fee 6,000.
* With three, the inputs of 47,050 leave 50 for the change output, below the policy dust threshold.

The least covering count is 1, and no member is sufficient with a change output. The wallet makes no
search for a member whose inputs pay exactly for the change output of the successor. It evaluates
such a member only when a search returns its count, or as the all-notes candidate. So it evaluates
the members with one and with three Orchard notes alone, and the report is "change would be dust"
with 50. -/
example :
    let lists := orchardLists [note 34_300 0, note 1_700 1, note 1_050 2]
    successorPayment.familyLeastCounts lists generalSaplingOrchard (noteCountsOf 1 0 0) .orchard
        .byAge = .ok [some 1, none] ∧
      (successorPayment.severalSourceCandidates lists generalSaplingOrchard .orchard).map
        (fun notes => (notes .orchard).length) = [1, 1, 3] ∧
      successorPayment.candidateOutcome generalSaplingOrchard
          (notesOf [note 10_000 0] [note 34_300 0, note 1_700 1] []) =
        .passes noChangeThenIronwood { changeValues := [], feePaid := zat 6_000 } ∧
      successorPayment.proposeRequest lists noSplits none =
        .ok (.failure (some (.changeWouldBeDust (zat 50) (some (zat 1_000))))) := by
  decide

/-- The same request without the Orchard note of 1,050. The member with both Orchard notes is the
all-notes candidate, and the payment succeeds with the fee 6,000 and no change output. -/
example :
    successorPayment.proposeRequest (orchardLists [note 34_300 0, note 1_700 1]) noSplits none =
      .ok (.result
        { attempt := generalSaplingOrchard
          notes := notesOf [note 10_000 0] [note 34_300 0, note 1_700 1] []
          changeMode := noChangeThenIronwood
          balance := { changeValues := [], feePaid := zat 6_000 } }) := by
  decide

/-- A payment from two value pools with change in a third. The notes are 10,000 in Sapling, and
35,300, 1,700 and 1,050 in Orchard. Sapling and Orchard are in the first stage of closure. With the
Sapling note of 10,000 and the first two Orchard notes, the inputs are 47,000. The Sapling bundle
has one spend and no output, the Orchard bundle has two actions, the Ironwood bundle of the change
has two, and the transparent payment is one logical action. The transaction has 6 logical actions,
with the mode fee 6,000. The change is 1,000, at least the policy dust threshold. The least
sufficient count of the family is 2, and the wallet does not spend the Orchard note of 1,050. -/
example :
    let lists := orchardLists [note 35_300 0, note 1_700 1, note 1_050 2]
    successorPayment.familyLeastCounts lists generalSaplingOrchard (noteCountsOf 1 0 0) .orchard
        .byAge = .ok [some 1, some 2] ∧
      successorPayment.proposeRequest lists noSplits none =
        .ok (.result
          { attempt := generalSaplingOrchard
            notes := notesOf [note 10_000 0] [note 35_300 0, note 1_700 1] []
            changeMode := ironwoodOne
            balance := { changeValues := [zat 1_000], feePaid := zat 6_000 } }) := by
  decide

/-! ## The theorems about the least covering count -/

/-- The least covering count 2. The notes are 10,000 in Sapling, and 6,000 and 5,000 in Ironwood,
for the payment of 20,000 with the fee 1,000. One Ironwood note is not enough, and both pay exactly.
-/
example :
    ((fixedFeePayment .reject).withStrategy toShielded).IsLeastCoveringCount
      (twoPoolLists 10_000 6_000 5_000) generalSaplingIronwood (noteCountsOf 1 0 0) .ironwood .byAge
      noChangeThenIronwood 2 where
  one_le := by decide
  le_length := by decide
  covers := by decide
  not_covers := fun k hk hkc => by
    obtain rfl : k = 1 := by omega
    decide

/-- The surplus 0 of a member that does not cover. With Ironwood notes of 6,000 and 1,000, the
inputs of 17,000 are too low for the payment and the fee. The surplus is a natural number, and it is
0. So the hypothesis of `SearchContext.isLeastCoveringCount_of_surplus_eq_zero` that the member
covers is necessary. -/
example :
    let sc := (fixedFeePayment .reject).withStrategy toShielded
    let c := sc.memberCandidate (twoPoolLists 10_000 6_000 1_000) generalSaplingIronwood
      (noteCountsOf 1 0 0) .ironwood .byAge 2
    (sc.attemptContext generalSaplingIronwood).surplus c noChangeThenIronwood = 0 ∧
      ¬ RuleV0 (sc.attemptContext generalSaplingIronwood) c noChangeThenIronwood := by
  decide

/-- The member of an exact payment is the result of the search within its family, by
`SearchContext.isLeastCoveringCount_of_surplus_eq_zero` and
`SearchContext.familySearch_of_isLeastCoveringCount`, for every dust action. The lists agree with a
view and pass the test of the range, and the attempt is that in Sapling and Ironwood. The searches
for the least counts end without an error. The member with the count `c` is admissible without a
change output, with the surplus 0, and passes the limit test. So the wallet spends no further
note. -/
example (action : DustAction) {lists : SearchLists} {v : WalletView} {n : NoteCounts}
    {o : FamilyOrder} {results : List (Option Nat)} {c : Nat} :
    let sc := listedPayments action
    let a := generalSaplingIronwood
    let member := sc.memberCandidate lists a n .ironwood o c
    lists.AgreesWith v sc.params → sc.passesRange lists = true → a ∈ sc.attempts lists →
      sc.familyLeastCounts lists a n .ironwood o = .ok results → 1 ≤ c →
      c ≤ (lists.familyList sc.params a.locks .ironwood o).length →
      Admissible (sc.attemptContext a) member noChangeThenIronwood →
      (sc.attemptContext a).surplus member noChangeThenIronwood = 0 →
      sc.PassesLimitTest a member noChangeThenIronwood →
      ∃ b, (sc.familySearch lists a n .ironwood o .empty).outcome =
        .result (lists.memberNotes sc.params a.sources a.locks n .ironwood o c)
          noChangeThenIronwood b := by
  intro sc a member hagree hpass ha h hc hhi hadm hzero hlim
  exact SearchContext.familySearch_of_isLeastCoveringCount hagree hpass ha rfl id
    (rest := [ironwoodOne]) (by cases action <;> decide) h
    (SearchContext.isLeastCoveringCount_of_surplus_eq_zero hagree ha rfl hc hhi hadm.v0 hzero)
    hadm hlim .empty

end InputSelection.Examples.CoveringCountCases
