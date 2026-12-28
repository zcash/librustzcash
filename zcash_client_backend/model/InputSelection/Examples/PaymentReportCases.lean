import InputSelection.Examples.ExactPaymentFixtures
import InputSelection.Examples.NoChangeFixtures
import InputSelection.Examples.RequestFixtures

/-!
# Examples of the reports and of the free inputs of payments from notes

The requests of this module are two payments of 10,000 in Ironwood from Ironwood notes
(`listedPayments`), with the change modes of a change strategy (`SearchContext.withStrategy`) and
without a change memo. With one or two Ironwood notes, the mode fee is 2,000 without a change output
and 3,000 with one. The policy dust threshold is 1,000. So one note is too low below 22,000. From
22,000 on it pays the mode fee without a change output, from 23,000 on the mode fee with one, and
from 24,000 on the change output is worth at least the policy dust threshold.

The examples are:

* the outcome at each edge of these ranges for one note, under each dust action;
* two candidates with the same spend counts, of which the one with less value is admissible in a
  listed change mode and the one with more value in none;
* a dust note, which is no free input of a payment without a change output, and is a free input of a
  payment with a change output.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.PaymentReportCases

open InputSelection
open InputSelection.Examples.Fixtures (zat note notesOf unlockedLists payIronwood ironwoodOne)
open InputSelection.Examples.RequestFixtures (oneIronwood)
open InputSelection.Examples.SweepFixtures (noSplits)
open InputSelection.Examples.NoChangeFixtures (noChangeThenIronwood)
open InputSelection.Examples.ExactPaymentFixtures (listedPayments paid)

/-- The value of the function for the proposal of the request with one Ironwood note of `value`,
without lists with splits and without a sweep. -/
def payWith (action : DustAction) (value : Nat) : Except RequestError RequestOutcome :=
  (listedPayments action).proposeRequest (oneIronwood value) noSplits none

/-! ## The outcome at each edge -/

/-- The edges that are the same under every dust action. The note of 21,999 is too low by 1 for the
mode fee without a change output, and the reason is "insufficient funds" with the required amount
22,000. The note of 22,000 pays exactly without a change output. The note of 23,000 pays 3,000, the
mode fee with a change output, and the transaction has no change output. With the note of 24,000 the
change output is worth 1,000. -/
example (action : DustAction) :
    payWith action 21_999 =
        .ok (.failure (some (.insufficientFunds (zat 21_999) (some (zat 22_000))))) ∧
      payWith action 22_000 = paid 22_000 noChangeThenIronwood [] (zat 2_000) ∧
      payWith action 23_000 = paid 23_000 noChangeThenIronwood [] (zat 3_000) ∧
      payWith action 24_000 = paid 24_000 ironwoodOne [zat 1_000] (zat 3_000) := by
  cases action <;> decide

/-- The other edges under `reject`. With 22,001 and with 22,999, the inputs do not cover the mode
fee with a change output, and the surplus without one, 1 and 999, has no destination. The value in
the report is `true`: the list has a change output. With 23,001 and with 23,999, the change would be
dust: 1 and 999. -/
example :
    payWith .reject 22_001 = .ok (.failure (some (.surplusHasNoDestination (zat 1) true))) ∧
      payWith .reject 22_999 = .ok (.failure (some (.surplusHasNoDestination (zat 999) true))) ∧
      payWith .reject 23_001 =
        .ok (.failure (some (.changeWouldBeDust (zat 1) (some (zat 1_000))))) ∧
      payWith .reject 23_999 =
        .ok (.failure (some (.changeWouldBeDust (zat 999) (some (zat 1_000))))) := by
  decide

/-- The other edges under `allowDustChange`. With 22,001 and with 22,999, the outcome is that under
`reject`. With 23,001 and with 23,999, the change output is worth 1 and 999. -/
example :
    payWith .allowDustChange 22_001 =
        .ok (.failure (some (.surplusHasNoDestination (zat 1) true))) ∧
      payWith .allowDustChange 22_999 =
        .ok (.failure (some (.surplusHasNoDestination (zat 999) true))) ∧
      payWith .allowDustChange 23_001 = paid 23_001 ironwoodOne [zat 1] (zat 3_000) ∧
      payWith .allowDustChange 23_999 = paid 23_999 ironwoodOne [zat 999] (zat 3_000) := by
  decide

/-- The other edges under `addDustToFee`. The transaction has no change output, and pays the mode
fee 2,000 and the whole surplus. -/
example :
    payWith .addDustToFee 22_001 = paid 22_001 noChangeThenIronwood [] (zat 2_001) ∧
      payWith .addDustToFee 22_999 = paid 22_999 noChangeThenIronwood [] (zat 2_999) ∧
      payWith .addDustToFee 23_001 = paid 23_001 noChangeThenIronwood [] (zat 3_001) ∧
      payWith .addDustToFee 23_999 = paid 23_999 noChangeThenIronwood [] (zat 3_999) := by
  decide

/-! ## A candidate with more value -/

/-- An admissible candidate, and a candidate with the same spend counts and more value that is not
admissible, under `reject`. The note of 22,000 is admissible without a change output. It is not
sufficient, because that change mode has no change threshold. The note of 23,999 is admissible in
neither listed change mode. -/
example :
    let ctx := (listedPayments .reject).attemptContext payIronwood
    let c := Candidate.ofNotes (notesOf [] [] [note 22_000 0])
    let c' := Candidate.ofNotes (notesOf [] [] [note 23_999 0])
    c.counts = c'.counts ∧
      Admissible ctx c noChangeThenIronwood ∧ ¬ Sufficient ctx c noChangeThenIronwood ∧
      ¬ Admissible ctx c' noChangeThenIronwood ∧ ¬ Admissible ctx c' ironwoodOne := by
  decide

/-! ## Free inputs -/

/-- The note lists with one unlocked Ironwood note of `value` and one unlocked Ironwood dust note of
500. -/
def withDustNote (value : Nat) : SearchLists :=
  unlockedLists (notesOf [] [] [note value 0]) (notesOf [] [] [note value 0, note 500 1])

/-- No free input of an exact payment. With the note of 22,000, the unswept proposal has no change
output. The wallet does not add the dust note of 500, under every dust action. -/
example (action : DustAction) :
    (listedPayments action).dustIn (withDustNote 22_000) payIronwood .ironwood = [note 500 1] ∧
      (listedPayments action).proposeRequest (withDustNote 22_000) noSplits none =
        paid 22_000 noChangeThenIronwood [] (zat 2_000) := by
  cases action <;> decide

/-- No free input of a payment that pays its surplus as fee. With the note of 22,500 under
`addDustToFee`, the transaction pays 2,500, and the wallet does not add the dust note. -/
example :
    (listedPayments .addDustToFee).proposeRequest (withDustNote 22_500) noSplits none =
      paid 22_500 noChangeThenIronwood [] (zat 2_500) := by
  decide

/-- A free input of a payment with a change output. With the note of 24,000, the change output is
worth 1,000. The dust note leaves the mode fee at 3,000, the wallet adds it, and the change output
is worth 1,500, under every dust action. -/
example (action : DustAction) :
    (listedPayments action).proposeRequest (withDustNote 24_000) noSplits none =
      .ok (.result
        { attempt := payIronwood, notes := notesOf [] [] [note 24_000 0, note 500 1]
          changeMode := ironwoodOne
          balance := { changeValues := [zat 1_500], feePaid := zat 3_000 } }) := by
  cases action <;> decide

end InputSelection.Examples.PaymentReportCases
