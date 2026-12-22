import InputSelection.EvaluationTheorems
import InputSelection.ListLeastCountErr
import InputSelection.Examples.Fixtures

/-!
# Examples for the evaluation of a candidate and for the search with errors

A fixed context with the closure states from NU6.3, one payment of 40,000 in Ironwood, the settings
`rejectSettings` (the dust action `reject` and the policy dust threshold 5,000), and a change
strategy that lists one change output in Sapling and then one change output in Ironwood for every
attempt (`evalSearch`). Under the standard ZIP 317 rule with the marginal fee 5,000, a candidate
with one Ironwood note has the mode fee 20,000 with the change in Sapling, and 10,000 with the
change in Ironwood.

The evaluations of the module: the first listed change mode passes; the first fails the limit test
and the second passes; the first fails the balance test with a value that is too low and the second
passes; the first passes with a candidate that is admissible and not sufficient in it, and the step
of a binary search for it returns `.ok false`; no change mode passes, with a record; a record is
set and a later change mode passes; a record that the evaluation is given is kept. Under a ZIP 317
rule with the marginal fee `MAX_MONEY / 3`, the fee of the change in Sapling is unavailable. For one
candidate and that change mode, which is not within the limits, the evaluation makes no call of the
balance function, and a step, which has no limit test, returns the error. An evaluation ends with
that error when the change mode is within the limits and comes first, and has no error when the
change in Ironwood comes first. The fixed context of these examples does not have the guarantees
`SearchContext.Guarantees`: its change strategy lists the change in Sapling also for the attempt in
the value pool of the payments, Ironwood. No example of the module needs the guarantees.

The generic search with errors on small ranges: no error, an error at the first step, an error at a
step that the search reaches, and an error at a count that the search never evaluates. The least
count by value of a family from written-out note lists, with errors, equal to the one without.

The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module.
-/

namespace InputSelection.Examples.EvaluationCases

open InputSelection
open InputSelection.LeastCount (leastErr probesErr least probes okTrue)
open InputSelection.Examples.Fixtures
  (fromNU6_3 ironwoodPayment rejectSettings allPools nu8Layout defaultLimits saplingOne
    ironwoodOne orchardOne ironwoodCandidate ironwoodCounts note zat)

/-! ## A fixed context and an attempt -/

/-- The fixed context with the closure states from NU6.3, one payment of 40,000 in Ironwood, the
settings `rejectSettings`, every value pool usable and permitted, the account able to receive change
in every value pool, the policy `preferUnlocked`, the layout context `nu8Layout`, the standard
ZIP 317 rule with the marginal fee 5,000, the default limits, and a change strategy that lists one
change output in Sapling and then one change output in Ironwood for every attempt. -/
def evalSearch : SearchContext :=
  { closures := fromNU6_3
    payouts := ironwoodPayment
    settings := rejectSettings
    usable := allPools
    canReceiveChange := allPools
    permitted := allPools
    policy := .preferUnlocked
    layout := nu8Layout
    feeRule := .standard 5_000
    limits := defaultLimits
    changeModes := fun _ _ => [saplingOne, ironwoodOne] }

/-- The attempt of the kind `general` with the only source value pool Ironwood and the unlocked
lock class alone. -/
def ironwoodAttempt : Attempt :=
  { sources := PoolSet.single .ironwood
    locks := { preferred := .unlocked, both := false }
    kind := .general }

/-- The fixed context `evalSearch` does not have the guarantees. Every payment is in Ironwood, the
account can receive change in Ironwood, and the change strategy lists the change in Sapling for the
attempt in Ironwood, so `SearchContext.Guarantees.paymentPoolChange` fails. -/
example : ¬ evalSearch.Guarantees := fun hg =>
  absurd (hg.paymentPoolChange .ironwood (by decide) rfl saplingOne (by decide)) (by decide)

/-- The default limits with the limit 1 on the Sapling bundle. A Sapling bundle with one change
output has the ZIP 218 number 2, so the change in Sapling breaks this limit. -/
def saplingLimitOne : Limits :=
  { defaultLimits with
    bundleLimit := fun
      | .sapling => 1
      | x => defaultLimits.bundleLimit x }

/-- The mode fees of a candidate with one Ironwood note: 20,000 with the change in Sapling, and
10,000 with the change in Ironwood. -/
example :
    nu8Layout.modeFeeUnder (.standard 5_000) (evalSearch.attemptContext ironwoodAttempt)
        saplingOne (ironwoodCounts 1) = 20_000 ∧
      nu8Layout.modeFeeUnder (.standard 5_000) (evalSearch.attemptContext ironwoodAttempt)
        ironwoodOne (ironwoodCounts 1) = 10_000 := by
  decide

/-! ## Evaluations -/

/-- The first listed change mode passes. One Ironwood note of 100,000 passes with the change in
Sapling: the fee is 20,000 and the change is 40,000. The wallet calls the balance function for
that change mode alone. -/
example :
    (evalSearch.evaluate ironwoodAttempt (ironwoodCandidate 1 100_000) none).outcome =
        .passes saplingOne { changeValues := [zat 40_000], feePaid := zat 20_000 } ∧
      evalSearch.calls ironwoodAttempt (ironwoodCandidate 1 100_000) = [saplingOne] := by
  decide

/-- The first change mode fails the limit test, and the second passes. Under `saplingLimitOne`,
the change in Sapling breaks the limit on the Sapling bundle, and the wallet makes no call for it.
The change in Ironwood passes with the fee 10,000 and the change 50,000. -/
example :
    ({ evalSearch with limits := saplingLimitOne }.evaluate ironwoodAttempt
        (ironwoodCandidate 1 100_000) none).outcome =
        .passes ironwoodOne { changeValues := [zat 50_000], feePaid := zat 10_000 } ∧
      { evalSearch with limits := saplingLimitOne }.calls ironwoodAttempt
        (ironwoodCandidate 1 100_000) = [ironwoodOne] := by
  decide

/-- The first change mode fails the balance test with a value that is too low, and the second
passes. One Ironwood note of 55,000 is less than 60,000, the payment plus the fee with the change in
Sapling. With the change in Ironwood, the surplus is 5,000, the policy dust threshold. -/
example :
    evalSearch.balanceCall ironwoodAttempt (ironwoodCandidate 1 55_000) saplingOne =
        .fails (.valueTooLow (some (zat 60_000))) ∧
      (evalSearch.evaluate ironwoodAttempt (ironwoodCandidate 1 55_000) none).outcome =
        .passes ironwoodOne { changeValues := [zat 5_000], feePaid := zat 10_000 } ∧
      evalSearch.calls ironwoodAttempt (ironwoodCandidate 1 55_000) = [saplingOne, ironwoodOne] ∧
      ((evalSearch.evaluate ironwoodAttempt (ironwoodCandidate 1 55_000) none).record.map
        DustRecord.changeMode) = none := by
  decide

/-- The first change mode that passes, with a candidate that is admissible and not sufficient in
it. One Ironwood note of 60,000 pays the payment and the fee 20,000 of the change in Sapling
exactly: rule V1 admits the surplus 0 with one change output of the value 0. The candidate is not
sufficient in that change mode, and is sufficient with the change in Ironwood, with the surplus
10,000. The evaluation passes with the change in Sapling, and the step of a binary search for the
change in Sapling returns `.ok false`. -/
example :
    (evalSearch.evaluate ironwoodAttempt (ironwoodCandidate 1 60_000) none).outcome =
        .passes saplingOne { changeValues := [zat 0], feePaid := zat 20_000 } ∧
      ¬ Sufficient (evalSearch.attemptContext ironwoodAttempt) (ironwoodCandidate 1 60_000)
        saplingOne ∧
      Sufficient (evalSearch.attemptContext ironwoodAttempt) (ironwoodCandidate 1 60_000)
        ironwoodOne ∧
      (ironwoodCandidate 1 60_000).searchStep evalSearch.layout evalSearch.feeRule
        (evalSearch.attemptContext ironwoodAttempt) saplingOne = .ok false := by
  decide

/-- No change mode passes, with a record. One Ironwood note of 51,000 is too little for the change
in Sapling. With the change in Ironwood, the surplus 1,000 is below the policy dust threshold. The
record holds the change in Ironwood and the surplus 1,000. -/
example :
    (evalSearch.evaluate ironwoodAttempt (ironwoodCandidate 1 51_000) none).outcome =
        .noChangeMode ∧
      ((evalSearch.evaluate ironwoodAttempt (ironwoodCandidate 1 51_000) none).record.map
        fun d => (d.changeMode, d.surplus)) = some (ironwoodOne, zat 1_000) := by
  decide

/-- A record is set, and a later change mode passes. One Ironwood note of 62,000 has the surplus
2,000 with the change in Sapling, below the policy dust threshold, and the surplus 12,000 with the
change in Ironwood. The evaluation passes with the change in Ironwood, and the record holds the
change in Sapling and the surplus 2,000. -/
example :
    (evalSearch.evaluate ironwoodAttempt (ironwoodCandidate 1 62_000) none).outcome =
        .passes ironwoodOne { changeValues := [zat 12_000], feePaid := zat 10_000 } ∧
      ((evalSearch.evaluate ironwoodAttempt (ironwoodCandidate 1 62_000) none).record.map
        fun d => (d.changeMode, d.surplus)) = some (saplingOne, zat 2_000) := by
  decide

/-- A record that the evaluation is given is kept. With a record of the change in Orchard and the
surplus 7, the evaluation of one Ironwood note of 51,000 returns that record. -/
example :
    ((evalSearch.evaluate ironwoodAttempt (ironwoodCandidate 1 51_000)
        (some { candidate := ironwoodCandidate 1 7, changeMode := orchardOne,
                surplus := zat 7 })).record.map fun d => (d.changeMode, d.surplus)) =
      some (orchardOne, zat 7) := by
  decide

/-! ## An unavailable fee -/

/-- A ZIP 317 rule with the marginal fee `MAX_MONEY / 3`, which is 700,000,000,000,000, and 2 grace
actions. -/
def thirdRule : FeeRule := .zip317 (MAX_MONEY / 3) 2

/-- The fixed context `evalSearch` with the fee rule `thirdRule`. Like `evalSearch`, it does not
have the guarantees `SearchContext.Guarantees`. -/
def thirdSearch : SearchContext := { evalSearch with feeRule := thirdRule }

/-- The value of one Ironwood note that pays the payment of 40,000, the fee 1,400,000,000,000,000
of the change in Ironwood under `thirdRule`, and the change 10,000. -/
def thirdValue : Nat := 1_400_000_000_050_000

/-- Under `thirdRule`, a candidate with one Ironwood note has the mode fee 2,800,000,000,000,000
with the change in Sapling, more than `MAX_MONEY`, and 1,400,000,000,000,000 with the change in
Ironwood. -/
example :
    nu8Layout.modeFeeUnder thirdRule (thirdSearch.attemptContext ironwoodAttempt) saplingOne
        (ironwoodCounts 1) = 2_800_000_000_000_000 ∧
      MAX_MONEY < 2_800_000_000_000_000 ∧
      nu8Layout.modeFeeUnder thirdRule (thirdSearch.attemptContext ironwoodAttempt) ironwoodOne
        (ironwoodCounts 1) = 1_400_000_000_000_000 := by
  decide

/-- A change mode that fails the limit test does not end the evaluation with an error. Under
`thirdRule` and `saplingLimitOne`, the change in Sapling breaks the limit on the Sapling bundle, and
its fee is unavailable. The wallet makes no call for it in the evaluation, and the change in
Ironwood passes with the change 10,000. For the same candidate and the change in Sapling, a step
calls the balance function without a limit test, and returns the error of an unavailable fee. The
example compares one evaluation with one step. It is not a run of a search: the attempt has one
source value pool, and the wallet makes no binary search for such an attempt. -/
example :
    ({ thirdSearch with limits := saplingLimitOne }.evaluate ironwoodAttempt
        (ironwoodCandidate 1 thirdValue) none).outcome =
        .passes ironwoodOne
          { changeValues := [zat 10_000], feePaid := zat 1_400_000_000_000_000 } ∧
      { thirdSearch with limits := saplingLimitOne }.calls ironwoodAttempt
        (ironwoodCandidate 1 thirdValue) = [ironwoodOne] ∧
      (ironwoodCandidate 1 thirdValue).searchStep nu8Layout thirdRule
        (thirdSearch.attemptContext ironwoodAttempt) saplingOne = .error .feeUnavailable := by
  decide

/-- An evaluation that ends with an error. Under `thirdRule` and the default limits, the change in
Sapling passes the limit test, and the call for it ends the search with the error of an unavailable
fee. The wallet makes no call for the change in Ironwood, in which the candidate passes. -/
example :
    (thirdSearch.evaluate ironwoodAttempt (ironwoodCandidate 1 thirdValue) none).outcome =
        .error .feeUnavailable ∧
      thirdSearch.calls ironwoodAttempt (ironwoodCandidate 1 thirdValue) = [saplingOne] ∧
      thirdSearch.balanceCall ironwoodAttempt (ironwoodCandidate 1 thirdValue) ironwoodOne =
        .ok { changeValues := [zat 10_000], feePaid := zat 1_400_000_000_000_000 } := by
  decide

/-- The fixed context `thirdSearch` with the change in Ironwood listed before the change in
Sapling. -/
def thirdIronwoodFirst : SearchContext :=
  { thirdSearch with changeModes := fun _ _ => [ironwoodOne, saplingOne] }

/-- An evaluation without an error, although a listed change mode within the limits has an
unavailable fee. Under `thirdIronwoodFirst` and the default limits, the change in Ironwood passes
first, and the wallet makes no call for the change in Sapling. The change in Sapling passes the
limit test and its mode fee exceeds `MAX_MONEY`, so the hypothesis of
`SearchContext.evaluate_ne_error_of_le` fails. The checked mode fee is present for every change mode
of the calls, the hypothesis of `SearchContext.evaluate_ne_error_of_calls`. -/
example :
    (thirdIronwoodFirst.evaluate ironwoodAttempt (ironwoodCandidate 1 thirdValue) none).outcome =
        .passes ironwoodOne
          { changeValues := [zat 10_000], feePaid := zat 1_400_000_000_000_000 } ∧
      thirdIronwoodFirst.calls ironwoodAttempt (ironwoodCandidate 1 thirdValue) = [ironwoodOne] ∧
      thirdIronwoodFirst.PassesLimitTest ironwoodAttempt (ironwoodCandidate 1 thirdValue)
        saplingOne ∧
      MAX_MONEY < nu8Layout.modeFeeUnder thirdRule
        (thirdIronwoodFirst.attemptContext ironwoodAttempt) saplingOne (ironwoodCounts 1) ∧
      (∀ m ∈ thirdIronwoodFirst.calls ironwoodAttempt (ironwoodCandidate 1 thirdValue),
        (nu8Layout.modeFeeUnder? thirdRule (thirdIronwoodFirst.attemptContext ironwoodAttempt) m
          (ironwoodCounts 1)).isSome) := by
  decide

/-! ## The generic search with errors -/

/-- The step `t ≤ k`, without an error. -/
def stepFrom (t : Nat) : Nat → Except Nat Bool := fun k => .ok (decide (t ≤ k))

/-- The step `5 ≤ k`, with the error `k` at the count `e`. -/
def stepWithError (e : Nat) : Nat → Except Nat Bool :=
  fun k => if k = e then .error k else .ok (decide (5 ≤ k))

/-- No error. On the range `1 … 8`, the search for `5 ≤ k` evaluates the step at 5, 3 and 4, the
counts of `LeastCount.probes`, and returns `.ok (some 5)`. -/
example :
    probes (fun k => okTrue (stepFrom 5 k)) 1 8 = [5, 3, 4] ∧
      probesErr (stepFrom 5) 1 8 = [5, 3, 4] ∧
      leastErr (stepFrom 5) 1 8 = .ok (some 5) ∧
      least (fun k => okTrue (stepFrom 5 k)) 1 8 = some 5 := by
  decide

/-- An error at the first step. The step returns an error at 5, the first count that the search
evaluates. The search returns that error, and evaluates the step at no other count. -/
example : leastErr (stepWithError 5) 1 8 = .error 5 ∧ probesErr (stepWithError 5) 1 8 = [5] := by
  decide

/-- An error at a step that the search reaches. The step returns an error at 4, the third count
that the search evaluates. -/
example :
    leastErr (stepWithError 4) 1 8 = .error 4 ∧ probesErr (stepWithError 4) 1 8 = [5, 3, 4] := by
  decide

/-- An error at a count that the search never evaluates. The step returns an error at 7, and the
search returns `.ok (some 5)`. -/
example :
    leastErr (stepWithError 7) 1 8 = .ok (some 5) ∧
      probesErr (stepWithError 7) 1 8 = [5, 3, 4] := by
  decide

/-! ## The least count of a family from the note lists, with errors -/

/-- A note list with the notes `notes` and an empty remainder. -/
def listWith (notes : List Note) : NoteList :=
  { notes := notes, remainder := { count := 0, totalValue := some (zat 0) } }

/-- Note lists with three unlocked Ironwood notes, worth 20,000 at the position 0, 30,000 at the
position 1 and 10,000 at the position 2, and no other note. The most-valuable list holds them most
valuable first, and the oldest-first list by position. -/
def threeIronwood : SearchLists :=
  { oldestFirst := fun
      | .ironwood, .unlocked => listWith [note 20_000 0, note 30_000 1, note 10_000 2]
      | _, _ => listWith []
    mostValuable := fun
      | .ironwood, .unlocked => listWith [note 30_000 1, note 20_000 0, note 10_000 2]
      | _, _ => listWith [] }

/-- The least count by value with errors equals the least count by value without errors. For the
change in Ironwood, the members with one and two notes have the surpluses 0 and below the policy
dust threshold, and the member with the three notes has the surplus 5,000 for the fee 15,000. Both
searches return 3, and no step returns an error. -/
example :
    threeIronwood.valueLeastCountErr evalSearch.params ironwoodAttempt.sources
        ironwoodAttempt.locks (ironwoodCounts 0) .ironwood evalSearch.layout evalSearch.feeRule
        (evalSearch.attemptContext ironwoodAttempt) ironwoodOne = .ok (some 3) ∧
      threeIronwood.valueLeastCount evalSearch.params ironwoodAttempt.sources
        ironwoodAttempt.locks (ironwoodCounts 0) .ironwood evalSearch.layout evalSearch.feeRule
        (evalSearch.attemptContext ironwoodAttempt) ironwoodOne = some 3 := by
  decide

end InputSelection.Examples.EvaluationCases
