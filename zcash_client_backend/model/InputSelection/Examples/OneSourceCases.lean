import InputSelection.OneSourceComplete
import InputSelection.Examples.Fixtures

/-!
# Examples for the search within an attempt with one source value pool

The examples use a fixed context with the closure states from NU6.3, one payment of 40,000 in
Ironwood, the dust action `reject` with the policy dust threshold 5,000, and the standard ZIP 317
rule with the marginal fee 5,000 (`oneSearch`). Its change strategy lists one change output in
Ironwood for the attempt in the value pool of the payments, and one change output in Sapling and
then one in Ironwood for every other attempt. The fixed context has the guarantees. With `k`
Ironwood notes and the change in Ironwood, the mode fee is 10,000 for `k ≤ 2` and `5,000 * k`
above. With the change in Sapling, it is 20,000 for `k ≤ 2`. The two attempts have the only source
value pool Ironwood and the unlocked lock class alone. One has the kind `paymentPool`
(`paymentIronwood`), and the other has the kind `general` (`ironwoodAttempt`). The note lists are
written out (`ironwoodLists`): unlocked Ironwood notes, the oldest-first list by position, and the
most-valuable list by value.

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
* a second evaluation of the same candidate, which changes nothing;
* lower-bound modes for an attempt;
* a size estimate that falls when a spend is added, under which the sequence ends before a
  sufficient candidate within the limits;
* an empty selection that is sufficient and within the limits, while the search has no result.

Lean checks every search of the module by `decide` on the written-out lists. The root module
`InputSelection` and the model modules import no example module. `lake build` checks every example
module.
-/

namespace InputSelection.Examples.OneSourceCases

open InputSelection
open InputSelection.SearchContext (lowerBoundModeFor_of_mem_of_single)
open InputSelection.Examples.Fixtures
  (defaultLimits saplingOne ironwoodOne orchardOne note zat evalSearch ironwoodAttempt listWith
    nu8Layout partialEstimate partialContext_validEstimate stylesFromNU6_3 ironwoodPayment
    rejectSettings)

/-! ## The fixed context, the attempts and the note lists -/

/-- The change modes of `oneSearch`. For the attempt in the value pool of the payments, the change
strategy lists one change output in Ironwood. For every other attempt, it lists one change output in
Sapling and then one in Ironwood. -/
def oneModes : AttemptKind → PoolSet → List ChangeMode
  | .paymentPool, _ => [ironwoodOne]
  | .general, _ => [saplingOne, ironwoodOne]

/-- The fixed context `evalSearch` with the change modes `oneModes`. -/
def oneSearch : SearchContext := { evalSearch with changeModes := oneModes }

/-- The fixed context `oneSearch` has the guarantees, by `decide`. -/
theorem oneSearch_guarantees : oneSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The attempt of the kind `paymentPool` with the only source value pool Ironwood and the unlocked
lock class alone. -/
def paymentIronwood : Attempt := { ironwoodAttempt with kind := .paymentPool }

/-- Note lists with unlocked Ironwood notes and no other note. The argument `byAge` is the
oldest-first list of Ironwood and the unlocked lock class, and `byValue` is its most-valuable
list. -/
def ironwoodLists (byAge byValue : List Note) : SearchLists :=
  { oldestFirst := fun
      | .ironwood, ⟨.unlocked, _⟩ => listWith byAge
      | _, _ => listWith []
    mostValuable := fun
      | .ironwood, ⟨.unlocked, _⟩ => listWith byValue
      | _, _ => listWith [] }

/-- The notes `l` in Ironwood and no note in any other value pool. The argument `l` is the list of
notes. -/
def ironwoodOnly (l : List Note) : Pool → List Note := Pool.update (fun _ => []) .ironwood l

/-- The record after a search as values that `decide` compares. The argument `r` is the value of
the search. The result holds the change mode and the surplus of the record, if any. -/
def recordOf (r : AttemptRun) : Option (ChangeMode × Zatoshis) :=
  r.record.map fun d => (d.changeMode, d.surplus)

/-- The notes in Ironwood of each candidate of a list. The argument `l` is the list. -/
def ironwoodNotes (l : List (Pool → List Note)) : List (List Note) :=
  l.map fun notes => notes .ironwood

/-- The limits `defaultLimits` with the limit 3 on the sum of the ZIP 218 numbers. -/
def globalThree : Limits := { defaultLimits with globalLimit := 3 }

/-- The limits `defaultLimits` with the limit 2 on the sum of the ZIP 218 numbers. -/
def globalTwo : Limits := { defaultLimits with globalLimit := 2 }

/-- The limits `defaultLimits` with the limit 2 on the Ironwood bundle. The cap of Ironwood is
then 2. -/
def capTwo : Limits :=
  { defaultLimits with
    bundleLimit := fun
      | .ironwood => 2
      | y => defaultLimits.bundleLimit y }

/-! ## The first candidate by age passes -/

/-- Two Ironwood notes, worth 100,000 at the position 0 and 20,000 at the position 1. -/
def oldBig : SearchLists :=
  ironwoodLists [note 100_000 0, note 20_000 1] [note 100_000 0, note 20_000 1]

/-- The first candidate by age passes: the note of 100,000 alone, with the fee 10,000 and the
change 50,000. -/
example :
    (oneSearch.oneSourceSearch oldBig paymentIronwood .ironwood none).outcome =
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
        none).outcome =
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
payment and the fee 10,000, and the change is 0. Under `preferFewest`, the wallet takes the second
candidate by value, with the change 25,000. -/
example :
    (oneSearch.oneSourceSearch exactPair paymentIronwood .ironwood none).outcome =
        .result (ironwoodOnly [note 30_000 0, note 20_000 1]) ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_000 } ∧
      ({ oneSearch with noteSelection := .preferFewest }.oneSourceSearch exactPair
        paymentIronwood .ironwood none).outcome =
        .result (ironwoodOnly [note 45_000 2, note 30_000 0]) ironwoodOne
          { changeValues := [zat 25_000], feePaid := zat 10_000 } := by
  decide

/-- The result under `accumulate` is admissible and not sufficient in its change mode: rule V1
admits the surplus 0, which is below the change threshold 5,000. No candidate of the sequence by
value has the surplus 0. -/
example :
    Admissible (oneSearch.attemptContext paymentIronwood)
        (Candidate.ofNotes (Note.prefixIn [note 30_000 0, note 20_000 1] .ironwood 2)) ironwoodOne ∧
      ¬ Sufficient (oneSearch.attemptContext paymentIronwood)
        (Candidate.ofNotes (Note.prefixIn [note 30_000 0, note 20_000 1] .ironwood 2)) ironwoodOne ∧
      ∀ notes ∈ oneSearch.valueSequence exactPair paymentIronwood .ironwood,
        (oneSearch.attemptContext paymentIronwood).surplus? (Candidate.ofNotes notes) ironwoodOne ≠
          some 0 := by
  decide

/-! ## The fewest notes among admissible candidates -/

/-- Two Ironwood notes: 50,000 at the position 0 and 51,000 at the position 1. -/
def fewestPair : SearchLists :=
  ironwoodLists [note 50_000 0, note 51_000 1] [note 51_000 1, note 50_000 0]

/-- Under `preferFewest`, the search does not take the fewest notes among the admissible
candidates. The note of 50,000 alone has an exact total and is admissible, and the search under
`accumulate` takes it. Under `preferFewest`, the note of 51,000 alone has the surplus 1,000, below
the policy dust threshold, and the search takes both notes. -/
example :
    (oneSearch.oneSourceSearch fewestPair paymentIronwood .ironwood none).outcome =
        .result (ironwoodOnly [note 50_000 0]) ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_000 } ∧
      ({ oneSearch with noteSelection := .preferFewest }.oneSourceSearch fewestPair paymentIronwood
        .ironwood none).outcome =
        .result (ironwoodOnly [note 51_000 1, note 50_000 0]) ironwoodOne
          { changeValues := [zat 51_000], feePaid := zat 10_000 } ∧
      Admissible (oneSearch.attemptContext paymentIronwood)
        (Candidate.ofNotes (ironwoodOnly [note 50_000 0])) ironwoodOne := by
  decide

/-! ## No result, a record, and a candidate in both sequences -/

/-- Two Ironwood notes of 26,000, at the positions 0 and 1. Storage lists notes of equal value by
position, so both lists are in the same order. -/
def twoEqual : SearchLists :=
  ironwoodLists [note 26_000 0, note 26_000 1] [note 26_000 0, note 26_000 1]

/-- No result, with a record. One note is worth too little. Both notes have the surplus 2,000, below
the policy dust threshold, and the record holds the change in Ironwood and the surplus 2,000. The
two sequences hold the same candidates, and the wallet evaluates each of them twice. Both bounds are
2, the number of eligible notes, so the wallet evaluates the all-notes candidate. -/
example :
    (oneSearch.oneSourceSearch twoEqual paymentIronwood .ironwood none).outcome = .noResult ∧
      recordOf (oneSearch.oneSourceSearch twoEqual paymentIronwood .ironwood none) =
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
    ((oneSearch.oneSourceSearch twoEqual paymentIronwood .ironwood none).record.map fun d =>
      (d.candidate.counts (.notes .ironwood), d.candidate.totals (.notes
          .ironwood))) = some (2, 52_000) := by
  decide

/-- A second evaluation of the same candidate changes nothing: the evaluation of the candidate with
both notes, with the record that its first evaluation returns, has the value of the first. -/
example :
    oneSearch.evaluate paymentIronwood
        (Candidate.ofNotes (ironwoodOnly [note 26_000 0, note 26_000 1]))
        (oneSearch.evaluate paymentIronwood
          (Candidate.ofNotes (ironwoodOnly [note 26_000 0, note 26_000 1])) none).record =
      oneSearch.evaluate paymentIronwood
        (Candidate.ofNotes (ironwoodOnly [note 26_000 0, note 26_000 1])) none :=
  SearchContext.evaluate_evaluate_record ..

/-- The wallet can leave out the second occurrence of the same notes. The run over the first three
candidates of the list, without the second candidate with both notes, has the outcome and the
record of the run over the whole list. -/
example :
    (oneSearch.runCandidates paymentIronwood
        ((oneSearch.oneSourceCandidates twoEqual paymentIronwood .ironwood).take 3) none).outcome =
      (oneSearch.oneSourceSearch twoEqual paymentIronwood .ironwood none).outcome ∧
    recordOf (oneSearch.runCandidates paymentIronwood
        ((oneSearch.oneSourceCandidates twoEqual paymentIronwood .ironwood).take 3) none) =
      recordOf (oneSearch.oneSourceSearch twoEqual paymentIronwood .ironwood none) := by
  decide

/-! ## An error of the fee rule at a candidate that the result does not need -/

/-- A ZIP 317 rule with the marginal fee `MAX_MONEY / 4 + 1`, which is 525,000,000,000,001, and 2
grace actions. The floor is the marginal fee. With one Ironwood spend, the mode fee is
1,050,000,000,000,002 with the change in Ironwood, and 2,100,000,000,000,004 with the change in
Sapling, which exceeds `MAX_MONEY`. -/
def quarterRule : FeeRule := .zip317 (MAX_MONEY / 4 + 1) 2

/-- The change modes of `quarterSearch`. For the attempt in the value pool of the payments, the
change strategy lists one change output in its only source value pool. For every other attempt, it
lists one change output in Ironwood and then one in Sapling. -/
def quarterModes : AttemptKind → PoolSet → List ChangeMode
  | .paymentPool, U => U.members.map fun y => .shielded y .one
  | .general, _ => [ironwoodOne, saplingOne]

/-- The fixed context `evalSearch` with the fee rule `quarterRule` and the change modes
`quarterModes`. -/
def quarterSearch : SearchContext :=
  { evalSearch with
    feeRule := quarterRule
    changeModes := quarterModes }

/-- The fixed context `quarterSearch` has the guarantees, by `decide`. -/
theorem quarterSearch_guarantees : quarterSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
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
      (quarterSearch.oneSourceSearch quarterNotes ironwoodAttempt .ironwood none).outcome =
        .error .feeUnavailable ∧
      ({ quarterSearch with noteSelection := .preferFewest }.oneSourceSearch quarterNotes
        ironwoodAttempt .ironwood none).outcome =
        .result (ironwoodOnly [note quarterValue 1]) ironwoodOne
          { changeValues := [zat 10_000], feePaid := zat 1_050_000_000_000_002 } ∧
      Sufficient (quarterSearch.attemptContext ironwoodAttempt)
        (Candidate.ofNotes (Note.prefixIn [note quarterValue 1] .ironwood 1)) ironwoodOne ∧
      quarterSearch.PassesLimitTest ironwoodAttempt
        (Candidate.ofNotes (Note.prefixIn [note quarterValue 1] .ironwood 1)) ironwoodOne ∧
      (quarterSearch.oneSourceSearch quarterNotes paymentIronwood .ironwood none).outcome =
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
        none).outcome =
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
      none).outcome = .noResult ∧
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
Ironwood: the change is 10,000. The attempt of the kind `general` passes with the same candidate
and the change in Sapling, the first listed change mode: the fee is 20,000 and the change is 0. The
candidate is admissible and not sufficient with the change in Sapling, and sufficient with the
change in Ironwood. -/
example :
    (oneSearch.oneSourceSearch kindNotes paymentIronwood .ironwood none).outcome =
        .result (ironwoodOnly [note 30_000 0, note 30_000 1]) ironwoodOne
          { changeValues := [zat 10_000], feePaid := zat 10_000 } ∧
      (oneSearch.oneSourceSearch kindNotes ironwoodAttempt .ironwood none).outcome =
        .result (ironwoodOnly [note 30_000 0, note 30_000 1]) saplingOne
          { changeValues := [zat 0], feePaid := zat 20_000 } ∧
      ¬ Sufficient (oneSearch.attemptContext ironwoodAttempt)
        (Candidate.ofNotes (Note.prefixIn [note 30_000 0, note 30_000 1] .ironwood 2)) saplingOne ∧
      Sufficient (oneSearch.attemptContext ironwoodAttempt)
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
notes worth 26,000 and 24,000 have an exact total, within the limits and admissible: they are
neither the first two notes by age nor the first two by value, and the wallet does not generate
their candidate. -/
example :
    ({ oneSearch with limits := globalTwo }.oneSourceSearch hiddenPair paymentIronwood .ironwood
      none).outcome = .noResult ∧
      ({ oneSearch with limits := globalTwo, noteSelection := .preferFewest
        }.oneSourceSearch hiddenPair paymentIronwood .ironwood none).outcome = .noResult ∧
      recordOf ({ oneSearch with limits := globalTwo }.oneSourceSearch hiddenPair paymentIronwood
        .ironwood none) = some (ironwoodOne, zat 4_000) ∧
      { oneSearch with limits := globalTwo }.PassesLimitTest paymentIronwood
        (Candidate.ofNotes (Note.prefixIn [note 26_000 2, note 24_000 3] .ironwood 2)) ironwoodOne ∧
      Admissible ({ oneSearch with limits := globalTwo }.attemptContext paymentIronwood)
        (Candidate.ofNotes (Note.prefixIn [note 26_000 2, note 24_000 3] .ironwood 2))
        ironwoodOne ∧
      [note 26_000 2, note 24_000 3] ∉ ironwoodNotes
        ({ oneSearch with limits := globalTwo }.oneSourceCandidates hiddenPair paymentIronwood
          .ironwood) := by
  decide

/-! ## Lower-bound modes for an attempt -/

/-- Under the closure states from NU6.3, Orchard is in the first stage of closure. For the attempt
with the only source value pool Ironwood, the change in Ironwood and the change in Sapling are
lower-bound modes, and the change in Orchard is not. For an attempt with the source value pools
Orchard and Ironwood, the change in Orchard is not a lower-bound mode either. -/
example :
    oneSearch.LowerBoundModeFor ironwoodAttempt ironwoodOne ∧
      oneSearch.LowerBoundModeFor ironwoodAttempt saplingOne ∧
      ¬ oneSearch.LowerBoundModeFor ironwoodAttempt orchardOne ∧
      ¬ oneSearch.LowerBoundModeFor
        { ironwoodAttempt with sources := PoolSet.ofBools false true true } orchardOne ∧
      oneSearch.LowerBoundModeFor
        { ironwoodAttempt with sources := PoolSet.ofBools false true true } ironwoodOne := by
  decide

/-- Under the guarantees, every change mode that the change strategy lists for an attempt with one
source value pool is a lower-bound mode for it. -/
example : oneSearch.LowerBoundModeFor ironwoodAttempt saplingOne :=
  lowerBoundModeFor_of_mem_of_single oneSearch_guarantees rfl (by decide)

/-! ## A size estimate that falls when a spend is added -/

/-- A size estimate that falls when a spend is added. The argument `L` is the layout. The result is
`partialEstimate L`, plus 1,000,000 bytes when the Ironwood bundle has exactly 2 spends. -/
def bumpyEstimate (L : TransactionLayout) : Nat :=
  partialEstimate L + (if (L.shielded .ironwood).spends = 2 then 1_000_000 else 0)

/-- The layout context `nu8Layout` with the size estimate `bumpyEstimate`. -/
def bumpyLayout : LayoutContext := { nu8Layout with sizeEstimate := bumpyEstimate }

/-- The estimate `bumpyEstimate` has at least the bytes of each spend of `partialEstimate`, so it
satisfies `LayoutContext.EstimateCoversSpends`. -/
theorem bumpyLayout_coversSpends : bumpyLayout.EstimateCoversSpends :=
  fun closures spends outputs x =>
    Nat.le_trans
      ((partialContext_validEstimate stylesFromNU6_3).coversSpends closures spends outputs x)
      (Nat.le_add_right _ _)

/-- Three Ironwood notes of 20,000, at the positions 0 to 2. -/
def threeNotes : List Note := [note 20_000 0, note 20_000 1, note 20_000 2]

/-- The note lists of `threeNotes`, in the same order in both lists. -/
def threeSmall : SearchLists := ironwoodLists threeNotes threeNotes

/-- The stop at the bound needs a size estimate that does not fall as the numbers of a layout grow.
Under `bumpyLayout`, the estimate with 3 Ironwood spends is less than with 2, so the estimate does
not satisfy `LayoutContext.EstimateMonotone`. Two spends break the size bound, so both bounds are 2.
The search has no result. The candidate of the three notes is sufficient and within the limits with
the change in Ironwood: 60,000 pays the payment, the fee 15,000 and the change 5,000. -/
example :
    { oneSearch with layout := bumpyLayout }.valueBound threeSmall paymentIronwood .ironwood = 2 ∧
      ({ oneSearch with layout := bumpyLayout }.oneSourceSearch threeSmall paymentIronwood .ironwood
        none).outcome = .noResult ∧
      Sufficient ({ oneSearch with layout := bumpyLayout }.attemptContext paymentIronwood)
        (Candidate.ofNotes (Note.prefixIn threeNotes .ironwood 3)) ironwoodOne ∧
      { oneSearch with layout := bumpyLayout }.PassesLimitTest paymentIronwood
        (Candidate.ofNotes (Note.prefixIn threeNotes .ironwood 3)) ironwoodOne ∧
      bumpyLayout.sizeEstimate (bumpyLayout.layout (oneSearch.attemptContext paymentIronwood)
          ironwoodOne (InputClass.ofPools (Pool.update (fun _ => 0) .ironwood 3) 0)) <
        bumpyLayout.sizeEstimate (bumpyLayout.layout (oneSearch.attemptContext paymentIronwood)
          ironwoodOne (InputClass.ofPools (Pool.update (fun _ => 0) .ironwood 2) 0)) := by
  decide

/-! ## An empty selection -/

/-- The fixed context `oneSearch` with no payout, the dust action `allowDustChange`, the fixed fee
0, the limits `globalTwo`, and a change strategy that lists one change output in Sapling for every
attempt. -/
def emptySearch : SearchContext :=
  { oneSearch with
    payouts := { ironwoodPayment with payments := fun _ => [] }
    settings :=
      { rejectSettings with dustPolicy := { action := .allowDustChange, dustThreshold := 5_000 } }
    feeRule := .fixed 0
    limits := globalTwo
    changeModes := fun _ _ => [saplingOne] }

/-- Completeness needs a note in the source value pool. Under `emptySearch`, the candidate without a
note is sufficient and within the limits with the change in Sapling: its surplus is 0, the change
threshold. One Ironwood spend with the change in Sapling breaks the limit 2 on the sum of the
ZIP 218 numbers, and the search within the attempt in Ironwood has no result. -/
example :
    (emptySearch.oneSourceSearch (ironwoodLists [note 10_000 0] [note 10_000 0])
      ironwoodAttempt .ironwood none).outcome = .noResult ∧
      Sufficient (emptySearch.attemptContext ironwoodAttempt) (Candidate.ofNotes fun _ => [])
        saplingOne ∧
      emptySearch.PassesLimitTest ironwoodAttempt (Candidate.ofNotes fun _ => []) saplingOne := by
  decide

end InputSelection.Examples.OneSourceCases
