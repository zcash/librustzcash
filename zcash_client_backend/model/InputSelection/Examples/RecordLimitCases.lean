import InputSelection.RecordFacts
import InputSelection.Examples.ExactPaymentFixtures
import InputSelection.Examples.NoChangeFixtures
import InputSelection.Examples.RequestFixtures

/-!
# Examples of a surplus and of a change output that breaks a limit

The wallet does not admit a surplus without a change output, and a change mode after it in the list
can break a limit for the same candidate. The evaluation of that candidate then gives no record of
the surplus. The wallet makes the all-notes calls only when it keeps no record of either kind: the
report can be about the record of another candidate, or about the record of a change output. The
dust action is `reject`, and any dust action in the example of the error of the fee rule.

The examples are:

* one payment with a limit that the change output breaks, with inputs that pay for the change output
  and with inputs that do not, each without a change memo and with one; and the same payment within
  the limits, which has the record;
* a record of an earlier candidate, before a later candidate whose change output breaks a limit;
* two change modes after the one without a change output: one breaks a limit, and the other fails by
  its value, also with a record of the other one;
* an all-notes call that ends the reporting with the error of the fee rule;
* the theorem about the change modes after that of a record, for one request.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.RecordLimitCases

open InputSelection
open InputSelection.Examples.Fixtures
  (zat note notesOf unlockedLists saplingOne ironwoodOne)
open InputSelection.Examples.RequestFixtures (oneIronwood generalIronwood)
open InputSelection.Examples.SweepFixtures (noSplits)
open InputSelection.Examples.TransparentFixtures (p2pkhMode)
open InputSelection.Examples.NoChangeFixtures
  (noChangeSearchWith noChangeThenIronwood saplingLimitOne recordsOf)
open InputSelection.Examples.OutputPaymentFixtures (transparentPayoutOf)
open InputSelection.Examples.FreeOutputFixtures (gracePayment toShielded)
open InputSelection.Examples.ExactPaymentFixtures (twoPayments listedPayments)

/-! ## One payment and one limit -/

/-- The fixed context `twoPayments .reject` with a limit of two Ironwood actions, with a change memo
when `hasMemo` is `true`, and with the change modes of the change strategy `toShielded`. The two
payments are 10,000 each. With one Ironwood note, the Ironwood bundle has two actions without a
change output, with the mode fee 2,000, and three with one, with the mode fee 3,000. So the change
output breaks the limit. -/
def limitedPayments (hasMemo : Bool) : SearchContext :=
  let sc := (twoPayments .reject).withMemo hasMemo
  { sc with
    limits := { sc.limits with
      bundleLimit := fun
        | .ironwood => 2
        | x => sc.limits.bundleLimit x } }.withStrategy toShielded

/-- The request with a limit that the change output breaks, without a change memo. The search keeps
no record. The note of 22,500 leaves the surplus 500 without a change output, and is short by 500 of
the mode fee with one. No all-notes call covers the payouts and breaks a limit, and the reason is
"the surplus has no destination" with the surplus 500 of the all-notes call without a change output.
The value is `true`: the list has a change output, which breaks the limit here. The note of 23,500
pays for the change output, which breaks the limit, and the reason is "limit exceeded". -/
example :
    recordsOf (limitedPayments false) (oneIronwood 22_500) = .ok (true, none, none) ∧
      (limitedPayments false).proposeRequest (oneIronwood 22_500) noSplits none =
        .ok (.failure (some (.surplusHasNoDestination (zat 500) true))) ∧
      recordsOf (limitedPayments false) (oneIronwood 23_500) = .ok (true, none, none) ∧
      (limitedPayments false).proposeRequest (oneIronwood 23_500) noSplits none =
        .ok (.failure (some (.limitExceeded (.bundle .ironwood)))) := by
  decide

/-- The same requests with a change memo. The transaction needs the change output. The note of
22,500 is short of the mode fee with it, and the reason is "insufficient funds" with the required
amount 23,000. The note of 23,500 pays for the change output, and the reason is "limit exceeded". -/
example :
    (limitedPayments true).proposeRequest (oneIronwood 22_500) noSplits none =
        .ok (.failure (some (.insufficientFunds (zat 22_500) (some (zat 23_000))))) ∧
      (limitedPayments true).proposeRequest (oneIronwood 23_500) noSplits none =
        .ok (.failure (some (.limitExceeded (.bundle .ironwood)))) := by
  decide

/-- The same payments with the note of 22,500 and the default limits. The change output is within
the limits, and the inputs do not pay for it. The search has the record of the surplus 500, and the
report is the same as with the limit of two Ironwood actions, for which the search has no record.
The value in the report is `true`: the list has Ironwood change. -/
example :
    recordsOf (listedPayments .reject) (oneIronwood 22_500) = .ok (true, none, some (zat 500)) ∧
      (listedPayments .reject).proposeRequest (oneIronwood 22_500) noSplits none =
        .ok (.failure (some (.surplusHasNoDestination (zat 500) true))) := by
  decide

/-! ## The record of an earlier candidate -/

/-- The fixed context of a transparent payment of 40,000 from notes under `reject`, with the ZIP 317
rule with the marginal fee 1,000 and 2 grace actions, the limit `globalLimit` on the sum of the ZIP
218 numbers, and the change modes of the change strategy `toShielded`. The change output adds an
Ironwood bundle with two actions. -/
def severalNotes (globalLimit : Nat) : SearchContext :=
  let sc := (gracePayment (transparentPayoutOf 40_000) [] 2).withDustAction .reject
  { sc with limits := { sc.limits with globalLimit := globalLimit } }.withStrategy toShielded

/-- Five unlocked Orchard notes: one of 43,500, and four of 1,490, in the order of their positions.
The older note is also the most valuable one, so both lists have this order. -/
def fiveOrchardNotes : List Note :=
  [note 43_500 0, note 1_490 1, note 1_490 2, note 1_490 3, note 1_490 4]

/-- The note lists with the notes `fiveOrchardNotes`. -/
def fiveOrchardLists : SearchLists :=
  unlockedLists (notesOf [] fiveOrchardNotes []) (notesOf [] fiveOrchardNotes [])

/-- The record of the first candidate comes before a limit. The note of 43,500 leaves the surplus
500 without a change output. The change output is within the limit of 4 for it, and the inputs do
not pay for it, so the wallet keeps the record. All five notes pay for the change output. The
transaction then has 5 Orchard and 2 Ironwood actions, and these 7 shielded actions break the limit.
The report is about the record: the surplus 500 has no destination, for a list with Ironwood change
(`true`). With a limit of 7, the five notes pay, with change of 1,460. The fee of 8,000 is for 8
logical actions: the 7 shielded ones and one for the transparent payment. -/
example :
    recordsOf (severalNotes 4) fiveOrchardLists = .ok (true, none, some (zat 500)) ∧
      (severalNotes 4).proposeRequest fiveOrchardLists noSplits none =
        .ok (.failure (some (.surplusHasNoDestination (zat 500) true))) ∧
      (severalNotes 7).proposeRequest fiveOrchardLists noSplits none =
        .ok (.result
          { attempt := { generalIronwood with sources := .single .orchard }
            notes := notesOf [] fiveOrchardNotes []
            changeMode := ironwoodOne
            balance := { changeValues := [zat 1_460], feePaid := zat 8_000 } }) := by
  decide

/-! ## Two later change modes -/

/-- The fixed context `noChangeSearchWith` under `reject` with the policy dust threshold 1,000, with
a change mode without a change output, change in Sapling and one P2PKH change output, and with a
limit of one Sapling action. The two transparent payments are 25,000 each. The mode fee is 4,000
without a change output and 5,000 with the P2PKH change output. The list is for a test of the
general functions: a change strategy of the wallet lists no shielded change mode together with a
transparent one. -/
def twoLaterModes : SearchContext :=
  { noChangeSearchWith [.noChangeOutput (some (.shielded .sapling)), saplingOne, p2pkhMode] .reject
      1_000 with
    limits := saplingLimitOne }

/-- One of two later change modes breaks a limit, so the wallet keeps no record of the surplus. The
note of 54,100 leaves the surplus 100. Change in Sapling breaks the limit, and the inputs do not pay
for the P2PKH change output. The reason is "the surplus has no destination", from the all-notes
call, for a list with a change output (`true`). With the note of 55,500, the P2PKH change output
would hold 500, below the policy dust threshold. The wallet keeps the record of that change mode,
and the reason is "change would be dust". The proof is `decide +kernel`, because plain `decide`
reaches the maximum recursion depth. -/
example :
    recordsOf twoLaterModes (oneIronwood 54_100) = .ok (true, none, none) ∧
      twoLaterModes.proposeRequest (oneIronwood 54_100) noSplits none =
        .ok (.failure (some (.surplusHasNoDestination (zat 100) true))) ∧
      recordsOf twoLaterModes (oneIronwood 55_500) = .ok (true, some (zat 500), none) ∧
      twoLaterModes.proposeRequest (oneIronwood 55_500) noSplits none =
        .ok (.failure (some (.changeWouldBeDust (zat 500) (some (zat 1_000))))) := by
  decide +kernel

/-! ## An all-notes call that ends the reporting -/

/-- The fixed context `noChangeSearchWith` with a change mode without a change output and change in
Sapling, a limit of one Sapling action, and the marginal fee 450,000,000,000,000. The mode fee is
1,800,000,000,000,000 without a change output, and exceeds `MAX_MONEY` with change in Sapling. No
standard fee rule has a marginal fee of this size. -/
def unavailableChangeFee (action : DustAction) : SearchContext :=
  { noChangeSearchWith [.noChangeOutput (some (.shielded .sapling)), saplingOne] action 1_000 with
    feeRule := .standard 450_000_000_000_000 .standardFromNU8
    limits := saplingLimitOne }

/-- The error of the fee rule in place of a reason. The note leaves the surplus 100, which the
wallet does not admit under any dust action, because the auxiliary fee is not available. Change in
Sapling breaks the limit, so the search makes no call for it and has neither a result nor a record.
The all-notes call for change in Sapling has no limit test, and ends the reporting with the error of
the fee rule. -/
example (action : DustAction) :
    recordsOf (unavailableChangeFee action) (oneIronwood 1_800_000_000_050_100) =
        .ok (true, none, none) ∧
      (unavailableChangeFee action).proposeRequest (oneIronwood 1_800_000_000_050_100) noSplits
        none = .ok (.error .feeUnavailable) := by
  cases action <;> decide

/-! ## The change modes after that of a record -/

/-- `SearchContext.record_laterModes_of_runRequest` for the request `listedPayments .reject`. The
example assumes that the request has the guarantees, that the lists agree with a view, and that the
search has no result, no record of a change mode with a change output, and the record `rec`. It also
assumes that the change strategy lists, for the attempt of `rec`, the change mode without a change
output and then one Ironwood change output, and that `rec` is about the first of them. Then the
candidate of `rec` is within the limits with the Ironwood change output, and rule V0 or rule V2
fails there. -/
example (hg : (listedPayments .reject).Guarantees) {lists : SearchLists} {v : WalletView}
    (hagree : lists.AgreesWith v (listedPayments .reject).params) {run : SearchRun}
    (hrun : (listedPayments .reject).runRequest lists = .ok run) (hno : run.outcome = .noResult)
    (hnone : run.records.withChange = none) {rec : AttemptRecord}
    (hrec : run.records.withoutChange = some rec)
    (hlist : (listedPayments .reject).listedModes rec.attempt.kind rec.attempt.sourceSummary =
      [noChangeThenIronwood, ironwoodOne]) (hmode : rec.record.changeMode = noChangeThenIronwood) :
    (listedPayments .reject).PassesLimitTest rec.attempt rec.record.candidate ironwoodOne ∧
      (¬ RuleV0 ((listedPayments .reject).attemptContext rec.attempt) rec.record.candidate
          ironwoodOne ∨
        ¬ ((listedPayments .reject).attemptContext rec.attempt).RuleV2Holds rec.record.candidate
          ironwoodOne) := by
  obtain ⟨hlim, _, hrule⟩ :=
    SearchContext.record_laterModes_of_runRequest hg hagree hrun hno hnone hrec ironwoodOne
      (by rw [hlist, hmode]; decide)
  exact ⟨hlim, hrule trivial⟩

end InputSelection.Examples.RecordLimitCases
