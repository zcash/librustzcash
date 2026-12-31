import InputSelection.OneSourceComplete
import InputSelection.ChangeStrategy
import InputSelection.Examples.Fixtures
import InputSelection.Examples.OneSourceFixtures

/-!
# Examples for the search within an attempt with one source value pool

The examples use a fixed context with the closure states from NU6.3, one payment of 40,000 in
Ironwood, the dust action `reject` with the policy dust threshold 5,000, and the standard ZIP 317
rule with the marginal fee 5,000 (`oneSearch` of the module `OneSourceFixtures`). Its change
strategy lists one change output in Ironwood for the attempt in the value pool of the payments, and
one change output in Sapling and then one in Ironwood for every other attempt. The fixed context has
the guarantees. With `k` Ironwood notes and the change in Ironwood, the mode fee is 10,000 for
`k ≤ 2` and `5,000 * k` above. With the change in Sapling, it is 20,000 for `k ≤ 2`. The two
attempts have the only source value pool Ironwood and the unlocked lock class alone. One has the
kind `paymentPool` (`paymentIronwood`), and the other has the kind `general` (`ironwoodAttempt`).
The note lists are written out (`ironwoodLists`): unlocked Ironwood notes, the oldest-first list by
position, and the most-valuable list by value.

The searches of the module:

* the first candidate by age passes;
* no candidate by age passes and a candidate by value does, under a limit of 3 on the sum of the
  ZIP 218 numbers, with both bounds at 4, below the cap;
* `accumulate` against `preferFewest` on the same notes: the result under `accumulate` has an exact
  total, and is admissible and not sufficient; no candidate by value has an exact total;
* a search with no result and a record, in which the two sequences hold the same notes, and the
  wallet evaluates them twice;
* a search that ends with an error of the fee rule at a candidate by age, and has a result under
  `preferFewest`;
* the bound with the cap binding;
* the qualification of the all-notes candidate, under a limit on the sum of the ZIP 218 numbers
  below the cap;
* an attempt of the kind `paymentPool` and one of the kind `general` with the same source value pool
  and different results; the second passes first in a change mode in which its candidate is not
  sufficient;
* an exact total that is not the first notes of either order, which the wallet does not find;
* the fewest notes under `preferFewest`, which are not the fewest among admissible candidates;
* a second evaluation of the same candidate, which changes nothing.

Lean checks every search of the module by `decide` on the written-out lists.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.OneSourceCases

open InputSelection
open InputSelection.Examples.Fixtures
  (saplingOne ironwoodOne note zat evalSearch ironwoodAttempt listWith)
open InputSelection.Examples.OneSourceFixtures
  (oneSearch oneMemoSearch paymentIronwood ironwoodLists ironwoodOnly recordOf ironwoodNotes
    globalThree globalTwo capTwo)

/-! ## The first candidate by age passes -/

/-- Two Ironwood notes, worth 100,000 at the position 0 and 20,000 at the position 1. -/
def oldBig : SearchLists :=
  ironwoodLists [note 100_000 0, note 20_000 1] [note 100_000 0, note 20_000 1]

/-- The first candidate by age passes: the note of 100,000 alone, with the fee 10,000 and the
change 50,000. -/
example :
    (oneSearch.oneSourceSearch oldBig paymentIronwood .ironwood .empty).outcome =
      .result (ironwoodOnly [note 100_000 0]) ironwoodOne
        { changeValues := [zat 50_000], feePaid := zat 10_000 } := by
  decide

/-! ## No candidate by age passes, and a candidate by value does -/

/-- Five Ironwood notes: three of 6,000 at the positions 0 to 2, one of 60,000 at the position 3,
and one of 7,000 at the position 4. -/
def youngBig : SearchLists :=
  ironwoodLists [note 6_000 0, note 6_000 1, note 6_000 2, note 60_000 3, note 7_000 4]
    [note 60_000 3, note 7_000 4, note 6_000 0, note 6_000 1, note 6_000 2]

/-- Under `globalThree`, 4 Ironwood spends break the limit on the sum, and 3 do not. Both bounds are
4, below the length 5 of the note lists of the attempt and below the cap 101. The candidates by age
with 1 to 3 notes are worth too little, and the candidate by age with 4 notes breaks the limits. The
first candidate by value passes: the note of 60,000, with the change 10,000. -/
example :
    { oneSearch with limits := globalThree }.BreaksAll paymentIronwood .ironwood 4 ∧
      ¬ { oneSearch with limits := globalThree }.BreaksAll paymentIronwood .ironwood 3 ∧
      { oneSearch with limits := globalThree }.ageBound youngBig paymentIronwood .ironwood = 4 ∧
      { oneSearch with limits := globalThree }.valueBound youngBig paymentIronwood .ironwood = 4 ∧
      oneSearch.cap .ironwood = 101 ∧
      ({ oneSearch with limits := globalThree }.oneSourceSearch youngBig paymentIronwood .ironwood
        .empty).outcome =
        .result (ironwoodOnly [note 60_000 3]) ironwoodOne
          { changeValues := [zat 10_000], feePaid := zat 10_000 } := by
  decide

/-! ## `accumulate` against `preferFewest`: an exact total -/

/-- Three Ironwood notes: 30,000 at the position 0, 20,000 at the position 1 and 45,000 at the
position 2. -/
def exactPair : SearchLists :=
  ironwoodLists [note 30_000 0, note 20_000 1, note 45_000 2]
    [note 45_000 2, note 30_000 0, note 20_000 1]

/-- Under `accumulate`, the second candidate by age passes with an exact total: 50,000 pays the
payment and the fee 10,000, and the change output, which carries the change memo, is worth 0. Under
`preferFewest`, the wallet takes the second candidate by value, with the change 25,000. -/
example :
    (oneMemoSearch.oneSourceSearch exactPair paymentIronwood .ironwood .empty).outcome =
        .result (ironwoodOnly [note 30_000 0, note 20_000 1]) ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_000 } ∧
      ({ oneMemoSearch with noteSelection := .preferFewest }.oneSourceSearch exactPair
        paymentIronwood .ironwood .empty).outcome =
        .result (ironwoodOnly [note 45_000 2, note 30_000 0]) ironwoodOne
          { changeValues := [zat 25_000], feePaid := zat 10_000 } := by
  decide

/-- The result under `accumulate` is admissible and not sufficient in its change mode: with a change
memo, rule V1 admits the surplus 0, which is below the change threshold 5,000. No candidate of the
sequence by value has the surplus 0. -/
example :
    Admissible (oneMemoSearch.attemptContext paymentIronwood)
        (Candidate.ofNotes (Note.prefixIn [note 30_000 0, note 20_000 1] .ironwood 2)) ironwoodOne ∧
      ¬ Sufficient (oneMemoSearch.attemptContext paymentIronwood)
        (Candidate.ofNotes (Note.prefixIn [note 30_000 0, note 20_000 1] .ironwood 2)) ironwoodOne ∧
      ∀ notes ∈ oneMemoSearch.valueSequence exactPair paymentIronwood .ironwood,
        (oneMemoSearch.attemptContext paymentIronwood).surplus? (Candidate.ofNotes notes)
          ironwoodOne ≠ some 0 := by
  decide

/-! ## The fewest notes among admissible candidates -/

/-- Two Ironwood notes: 50,000 at the position 0 and 51,000 at the position 1. -/
def fewestPair : SearchLists :=
  ironwoodLists [note 50_000 0, note 51_000 1] [note 51_000 1, note 50_000 0]

/-- Under `preferFewest`, the search does not take the fewest notes among the admissible candidates.
The note of 50,000 alone has an exact total and is admissible with a change memo, and the search
under `accumulate` takes it. Under `preferFewest`, the note of 51,000 alone has the surplus 1,000,
below the policy dust threshold, and the search takes both notes. -/
example :
    (oneMemoSearch.oneSourceSearch fewestPair paymentIronwood .ironwood .empty).outcome =
        .result (ironwoodOnly [note 50_000 0]) ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_000 } ∧
      ({ oneMemoSearch with noteSelection := .preferFewest }.oneSourceSearch fewestPair
        paymentIronwood .ironwood .empty).outcome =
        .result (ironwoodOnly [note 51_000 1, note 50_000 0]) ironwoodOne
          { changeValues := [zat 51_000], feePaid := zat 10_000 } ∧
      Admissible (oneMemoSearch.attemptContext paymentIronwood)
        (Candidate.ofNotes (ironwoodOnly [note 50_000 0])) ironwoodOne := by
  decide

/-! ## No result, a record, and a candidate in both sequences -/

/-- Two Ironwood notes of 26,000, at the positions 0 and 1. Storage lists notes of one
lock class of equal value by position, so both lists are in the same order. -/
def twoEqual : SearchLists :=
  ironwoodLists [note 26_000 0, note 26_000 1] [note 26_000 0, note 26_000 1]

/-- No result, with a record. One note is worth too little. Both notes have the surplus 2,000, below
the policy dust threshold, and the record holds the change in Ironwood and the surplus 2,000. The
two sequences hold the same candidates, and the wallet evaluates each of them twice. Both bounds are
2, the number of eligible notes, so the wallet evaluates the all-notes candidate. -/
example :
    (oneSearch.oneSourceSearch twoEqual paymentIronwood .ironwood .empty).outcome = .noResult ∧
      recordOf (oneSearch.oneSourceSearch twoEqual paymentIronwood .ironwood .empty) =
        some (ironwoodOne, zat 2_000) ∧
      ironwoodNotes (oneSearch.oneSourceCandidates twoEqual paymentIronwood .ironwood) =
        [[note 26_000 0], [note 26_000 0, note 26_000 1], [note 26_000 0],
          [note 26_000 0, note 26_000 1]] ∧
      ironwoodNotes (oneSearch.runEvaluated paymentIronwood
        (oneSearch.oneSourceCandidates twoEqual paymentIronwood .ironwood)) =
        ironwoodNotes (oneSearch.oneSourceCandidates twoEqual paymentIronwood .ironwood) ∧
      oneSearch.ageBound twoEqual paymentIronwood .ironwood = 2 ∧
      oneSearch.valueBound twoEqual paymentIronwood .ironwood = 2 := by
  decide

/-- The record holds the candidate with both notes, from the sequence by age. -/
example :
    ((oneSearch.oneSourceSearch twoEqual paymentIronwood .ironwood
        .empty).records.withChange.map fun d =>
      (d.candidate.counts (.notes .ironwood), d.candidate.totals (.notes
          .ironwood))) = some (2, 52_000) := by
  decide

/-- A second evaluation of the same candidate changes nothing: the evaluation of the candidate with
both notes, with the records that its first evaluation returns, has the value of the first. -/
example :
    oneSearch.evaluate paymentIronwood
        (Candidate.ofNotes (ironwoodOnly [note 26_000 0, note 26_000 1]))
        (oneSearch.evaluate paymentIronwood
          (Candidate.ofNotes (ironwoodOnly [note 26_000 0, note 26_000 1])) .empty).records =
      oneSearch.evaluate paymentIronwood
        (Candidate.ofNotes (ironwoodOnly [note 26_000 0, note 26_000 1])) .empty :=
  SearchContext.evaluate_evaluate_records ..

/-- The wallet can leave out the second occurrence of the same notes. The run over the first three
candidates of the list, without the second candidate with both notes, has the outcome and the
record of the run over the whole list. -/
example :
    (oneSearch.runCandidates paymentIronwood
        ((oneSearch.oneSourceCandidates twoEqual paymentIronwood .ironwood).take 3)
        .empty).outcome =
      (oneSearch.oneSourceSearch twoEqual paymentIronwood .ironwood .empty).outcome ∧
    recordOf (oneSearch.runCandidates paymentIronwood
        ((oneSearch.oneSourceCandidates twoEqual paymentIronwood .ironwood).take 3) .empty) =
      recordOf (oneSearch.oneSourceSearch twoEqual paymentIronwood .ironwood .empty) := by
  decide

/-! ## An error of the fee rule at a candidate that the result does not need -/

/-- A ZIP 317 rule with the marginal fee `MAX_MONEY / 4 + 1`, which is 525,000,000,000,001, and 2
grace actions. The floor is the marginal fee. With one Ironwood spend, the mode fee is
1,050,000,000,000,002 with the change in Ironwood, and 2,100,000,000,000,004 with the change in
Sapling, which exceeds `MAX_MONEY`. -/
def quarterRule : FeeRule := .zip317 (MAX_MONEY / 4 + 1) 2 .standardFromNU8

/-- The change modes of `quarterSearch`. For the attempt in the value pool of the payments, the
change strategy lists one change output in each value pool of `ChangeStrategy.sourcePools`: the only
source value pool of the attempt. For every other attempt, it lists one change output in Ironwood
and then one in Sapling. -/
def quarterModes : AttemptKind → SourceSummary → List ChangeMode
  | .paymentPool, src =>
    (ChangeStrategy.sourcePools evalSearch.closures evalSearch.canReceiveChange src).map fun y =>
      .shielded y .one
  | .general, _ => [ironwoodOne, saplingOne]

/-- The fixed context `evalSearch` with the fee rule `quarterRule` and the change modes
`quarterModes`. -/
def quarterSearch : SearchContext :=
  { evalSearch with
    feeRule := quarterRule
    listedModes := quarterModes }

/-- The fixed context `quarterSearch` has the guarantees, by `decide`. -/
theorem quarterSearch_guarantees : quarterSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The value of an Ironwood note that pays the payment, the fee of the change in Ironwood under
`quarterRule`, and the change 10,000. -/
def quarterValue : Nat := 2 * (MAX_MONEY / 4 + 1) + 50_000

/-- Two Ironwood notes: one worth `MAX_MONEY / 4 + 2` at the position 0, just above the floor, and
one worth `quarterValue` at the position 1. Together they are worth at most `MAX_MONEY`. -/
def quarterNotes : SearchLists :=
  ironwoodLists [note (MAX_MONEY / 4 + 2) 0, note quarterValue 1]
    [note quarterValue 1, note (MAX_MONEY / 4 + 2) 0]

/-- One run within the attempt of the kind `general` in Ironwood ends with an error at the first
candidate by age. Its note is worth too little for the change in Ironwood. The change in Sapling is
within the limits, and the call for it ends the run with the error of an unavailable fee. Under
`preferFewest`, the first candidate by value passes with the change in Ironwood. That candidate is
sufficient and within the limits with the change in Ironwood, and the eligible notes are worth at
most `MAX_MONEY` in all. The example is one run within one attempt. The attempt of the kind
`paymentPool` lists only the change in Ironwood, and has a result with both notes on the same
notes. -/
example :
    MAX_MONEY / 4 + 2 + quarterValue ≤ MAX_MONEY ∧
      (quarterSearch.oneSourceSearch quarterNotes ironwoodAttempt .ironwood .empty).outcome =
        .error .feeUnavailable ∧
      ({ quarterSearch with noteSelection := .preferFewest }.oneSourceSearch quarterNotes
        ironwoodAttempt .ironwood .empty).outcome =
        .result (ironwoodOnly [note quarterValue 1]) ironwoodOne
          { changeValues := [zat 10_000], feePaid := zat 1_050_000_000_000_002 } ∧
      Sufficient (quarterSearch.attemptContext ironwoodAttempt)
        (Candidate.ofNotes (Note.prefixIn [note quarterValue 1] .ironwood 1)) ironwoodOne ∧
      quarterSearch.PassesLimitTest ironwoodAttempt
        (Candidate.ofNotes (Note.prefixIn [note quarterValue 1] .ironwood 1)) ironwoodOne ∧
      (quarterSearch.oneSourceSearch quarterNotes paymentIronwood .ironwood .empty).outcome =
        .result (ironwoodOnly [note (MAX_MONEY / 4 + 2) 0, note quarterValue 1]) ironwoodOne
          { changeValues := [zat 525_000_000_010_002], feePaid := zat 1_050_000_000_000_002 } := by
  decide

/-! ## The bound with the cap binding -/

/-- The note lists of three Ironwood notes, worth 10,000 at the position 0, 30,000 at the position
1 and 45,000 at the position 2, under the cap 2. Each list holds its first two notes, and its
remainder holds the third: the note of 45,000 for the oldest-first list, and the note of 10,000 for
the most-valuable list. -/
def capped : SearchLists :=
  { oldestFirst := fun
      | .ironwood, ⟨.unlocked, _⟩ =>
        { notes := [note 10_000 0, note 30_000 1]
          remainder := { count := 1, totalValue := some (zat 45_000) } }
      | _, _ => listWith []
    mostValuable := fun
      | .ironwood, ⟨.unlocked, _⟩ =>
        { notes := [note 45_000 2, note 30_000 1]
          remainder := { count := 1, totalValue := some (zat 10_000) } }
      | _, _ => listWith [] }

/-- Under `capTwo`, the cap of Ironwood is 2, and two Ironwood spends are within the limits. Both
bounds are the cap. The list has four candidates, and the second candidate by value passes. -/
example :
    { oneSearch with limits := capTwo }.cap .ironwood = 2 ∧
      { oneSearch with limits := capTwo }.ageBound capped paymentIronwood .ironwood = 2 ∧
      { oneSearch with limits := capTwo }.valueBound capped paymentIronwood .ironwood = 2 ∧
      ({ oneSearch with limits := capTwo }.oneSourceCandidates capped paymentIronwood
        .ironwood).length = 4 ∧
      ({ oneSearch with limits := capTwo }.oneSourceSearch capped paymentIronwood .ironwood
        .empty).outcome =
        .result (ironwoodOnly [note 45_000 2, note 30_000 1]) ironwoodOne
          { changeValues := [zat 25_000], feePaid := zat 10_000 } := by
  decide

/-! ## The all-notes candidate below a limit on the sum -/

/-- Five Ironwood notes: three of 12,000 at the positions 0 to 2, one of 30,000 at the position 3,
and one of 7,000 at the position 4. -/
def fiveNotes : SearchLists :=
  ironwoodLists [note 12_000 0, note 12_000 1, note 12_000 2, note 30_000 3, note 7_000 4]
    [note 30_000 3, note 12_000 0, note 12_000 1, note 12_000 2, note 7_000 4]

/-- The sequence ends before the all-notes candidate. The attempt has 5 eligible notes, fewer than
the cap 101, and the limit 3 on the sum ends both sequences at 4 notes. The search has no result,
and no candidate of the list holds all 5 notes. The all-notes candidate is worth 73,000, enough for
the fee 25,000, and it breaks the limit too. -/
example :
    ({ oneSearch with limits := globalThree }.oneSourceSearch fiveNotes paymentIronwood .ironwood
      .empty).outcome = .noResult ∧
      { oneSearch with limits := globalThree }.valueBound fiveNotes paymentIronwood .ironwood = 4 ∧
      (∀ notes ∈ { oneSearch with limits := globalThree }.oneSourceCandidates fiveNotes
          paymentIronwood .ironwood, (notes .ironwood).length < 5) ∧
      { oneSearch with limits := globalThree }.BreaksAll paymentIronwood .ironwood 5 := by
  decide

/-! ## Two kinds of attempt with the same source value pool -/

/-- Three Ironwood notes: two of 30,000 at the positions 0 and 1, and one of 45,000 at the
position 2. -/
def kindNotes : SearchLists :=
  ironwoodLists [note 30_000 0, note 30_000 1, note 45_000 2]
    [note 45_000 2, note 30_000 0, note 30_000 1]

/-- The attempt of the kind `paymentPool` passes with the second candidate by age and the change in
Ironwood: the change is 10,000. The attempt of the kind `general` passes with the same candidate and
the change in Sapling, the first listed change mode: the fee is 20,000, and the change output is
worth 0 and carries the change memo. The candidate is admissible and not sufficient with the change
in Sapling, and sufficient with the change in Ironwood. -/
example :
    (oneMemoSearch.oneSourceSearch kindNotes paymentIronwood .ironwood .empty).outcome =
        .result (ironwoodOnly [note 30_000 0, note 30_000 1]) ironwoodOne
          { changeValues := [zat 10_000], feePaid := zat 10_000 } ∧
      (oneMemoSearch.oneSourceSearch kindNotes ironwoodAttempt .ironwood .empty).outcome =
        .result (ironwoodOnly [note 30_000 0, note 30_000 1]) saplingOne
          { changeValues := [zat 0], feePaid := zat 20_000 } ∧
      ¬ Sufficient (oneMemoSearch.attemptContext ironwoodAttempt)
        (Candidate.ofNotes (Note.prefixIn [note 30_000 0, note 30_000 1] .ironwood 2)) saplingOne ∧
      Sufficient (oneMemoSearch.attemptContext ironwoodAttempt)
        (Candidate.ofNotes (Note.prefixIn [note 30_000 0, note 30_000 1] .ironwood 2))
        ironwoodOne := by
  decide

/-! ## An exact total that is not the first notes of either order -/

/-- Four Ironwood notes: 7,000 at the position 0, 28,000 at the position 1, 26,000 at the position 2
and 24,000 at the position 3. -/
def hiddenPair : SearchLists :=
  ironwoodLists [note 7_000 0, note 28_000 1, note 26_000 2, note 24_000 3]
    [note 28_000 1, note 26_000 2, note 24_000 3, note 7_000 0]

/-- Under `globalTwo`, 3 Ironwood spends break the limit on the sum. The search has no result under
both note selections, and its record holds the surplus 4,000 of the two most valuable notes. The two
notes worth 26,000 and 24,000 have an exact total, within the limits and admissible with a change
memo: they are neither the first two notes by age nor the first two by value, and the wallet does
not generate their candidate. -/
example :
    ({ oneMemoSearch with limits := globalTwo }.oneSourceSearch hiddenPair paymentIronwood .ironwood
      .empty).outcome = .noResult ∧
      ({ oneMemoSearch with limits := globalTwo, noteSelection := .preferFewest
        }.oneSourceSearch hiddenPair paymentIronwood .ironwood .empty).outcome = .noResult ∧
      recordOf ({ oneMemoSearch with limits := globalTwo }.oneSourceSearch hiddenPair
        paymentIronwood .ironwood .empty) = some (ironwoodOne, zat 4_000) ∧
      { oneMemoSearch with limits := globalTwo }.PassesLimitTest paymentIronwood
        (Candidate.ofNotes (Note.prefixIn [note 26_000 2, note 24_000 3] .ironwood 2)) ironwoodOne ∧
      Admissible ({ oneMemoSearch with limits := globalTwo }.attemptContext paymentIronwood)
        (Candidate.ofNotes (Note.prefixIn [note 26_000 2, note 24_000 3] .ironwood 2))
        ironwoodOne ∧
      [note 26_000 2, note 24_000 3] ∉ ironwoodNotes
        ({ oneMemoSearch with limits := globalTwo }.oneSourceCandidates hiddenPair paymentIronwood
          .ironwood) := by
  decide

end InputSelection.Examples.OneSourceCases
