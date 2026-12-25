import InputSelection.Examples.ExactPaymentFixtures
import InputSelection.Examples.NoChangeFixtures

/-!
# Examples of the step of a binary search

The step of a binary search (`Candidate.searchStep`) for a candidate of one Ironwood note and the
two payments of `listedPayments` under `reject`. The mode fee is 2,000 without a change output and
3,000 with one, and the policy dust threshold is 1,000. The two change modes are one without a
change output and its successor, one change output in Ironwood. The change strategy lists both.

The examples are:

* the step for both change modes: inputs that are too low, inputs that pay exactly, a surplus that
  rule V1 refuses without a change output, and inputs that are sufficient with a change output;
* a fee rule whose mode fee is not an amount;
* the theorems about the step for each kind of change mode, instantiated.

The wallet makes no binary search in an attempt with one source value pool, so the examples show the
value of one step, and not a run of a search. The root module `InputSelection` and the model modules
import no example module. `lake build` checks every example module.
-/

namespace InputSelection.Examples.SearchStepCases

open InputSelection
open InputSelection.Examples.Fixtures (note notesOf payIronwood ironwoodOne)
open InputSelection.Examples.NoChangeFixtures (noChangeThenIronwood)
open InputSelection.Examples.ExactPaymentFixtures (listedPayments)

/-- The candidate of one Ironwood note of `value`. -/
def oneNote (value : Nat) : Candidate := Candidate.ofNotes (notesOf [] [] [note value 0])

/-- The step for the candidate `oneNote value` in the change mode `m`, in the fixed context `sc`. -/
def stepOf (sc : SearchContext) (value : Nat) (m : ChangeMode) : Except SearchError Bool :=
  (oneNote value).searchStep sc.layout sc.feeRule (sc.attemptContext payIronwood) m

/-- The step for both change modes under `reject`. The note of 21,999 does not cover the payments
and the mode fee without a change output. The note of 22,000 does, and pays exactly. The note of
22,500 does too, and rule V1 refuses its surplus of 500 without a change output: the call of the
balance function returns a failed test, the probe is `false`, and the step returns `.ok true`. With
a change output, the note of 23,999 leaves 999, below the change threshold 1,000, and the note of
24,000 is sufficient. -/
example :
    let sc := listedPayments .reject
    stepOf sc 21_999 noChangeThenIronwood = .ok false ∧
      stepOf sc 22_000 noChangeThenIronwood = .ok true ∧
      stepOf sc 22_500 noChangeThenIronwood = .ok true ∧
      (oneNote 22_500).probe sc.layout sc.feeRule (sc.attemptContext payIronwood)
        noChangeThenIronwood = false ∧
      stepOf sc 23_999 ironwoodOne = .ok false ∧
      stepOf sc 24_000 ironwoodOne = .ok true := by
  decide

/-- The fixed context `listedPayments .reject` with the ZIP 317 rule with the marginal fee
`MAX_MONEY` and 2 grace actions. The mode fee of a transaction with two logical actions exceeds
`MAX_MONEY`. -/
def unavailableFee : SearchContext :=
  { listedPayments .reject with
    feeRule := .zip317 MAX_MONEY 2 .standardFromNU8 }

/-- An error of the fee rule. The step returns the error for both change modes. -/
example :
    stepOf unavailableFee 22_000 noChangeThenIronwood = .error .feeUnavailable ∧
      stepOf unavailableFee 22_000 ironwoodOne = .error .feeUnavailable := by
  decide

/-- The step for each kind of change mode, for every candidate `c`. For one change output, the step
returns `.ok true` exactly when `c` is sufficient, by `Candidate.searchStep_eq_ok_true_iff`. For the
change mode without a change output, it returns `.ok true` exactly when rule V0 holds, by
`Candidate.okTrue_searchStep_iff_ruleV0`, when the input totals of `c` sum to at most
`MAX_MONEY`. -/
example (action : DustAction) (c : Candidate) (hsum : sumClasses c.totals ≤ MAX_MONEY) :
    let sc := listedPayments action
    let ctx := sc.attemptContext payIronwood
    (c.searchStep sc.layout sc.feeRule ctx ironwoodOne = .ok true ↔
        Sufficient ctx c ironwoodOne) ∧
      (LeastCount.okTrue (c.searchStep sc.layout sc.feeRule ctx noChangeThenIronwood) = true ↔
        RuleV0 ctx c noChangeThenIronwood) :=
  ⟨Candidate.searchStep_eq_ok_true_iff ((listedPayments action).ruleContext_hasModeFee _) c trivial,
    Candidate.okTrue_searchStep_iff_ruleV0 ((listedPayments action).ruleContext_hasModeFee _) hsum
      id⟩

end InputSelection.Examples.SearchStepCases
