import InputSelection.SeveralSourceComplete
import InputSelection.Examples.Fixtures

/-!
# Examples for the search within an attempt with several source value pools

The examples use written-out note lists with unlocked notes alone (`unlockedLists`): the
oldest-first list and the most-valuable list of each value pool. The fixed contexts are:

* `transparentSearch`: the closure states from NU6.3, one transparent payment of 50,000 with one
  logical action outside the shielded bundles, the dust action `allowDustChange`, the fixed fee
  10,000, a limit of 6 on the sum of the ZIP 218 numbers, and one change output in Ironwood for
  every attempt;
* `twoModeSearch`: the closure states from NU5 until NU6.3, two Sapling payments of 25,000, the dust
  action `allowDustChange`, the standard ZIP 317 rule with the marginal fee 5,000, change in the
  value pool of the payments for the attempt in that value pool, and for every other attempt a list
  of change modes that each example sets;
* `halfSearch`: the context of `twoModeSearch` with a ZIP 317 rule with the marginal fee
  450,000,000,000,000 and 2 grace actions, a limit of 3 on the Sapling bundle, and change in Orchard
  and then change in Sapling for every attempt other than the attempt in the value pool of the
  payments; it has the guarantees;
* `nonLowerBoundSearch`: the closure states from NU6.3, one transparent payment of 100,000, the
  fixed fee 10,000, and change in Orchard alone, which is in the first stage of closure.

The examples of the module:

* a smaller earlier count has a result when a greater one has none;
* two listed change modes with different least counts, in both orders of the strategy;
* a choice that the wallet leaves out, and a size estimate that falls when a spend is added, under
  which the test that leaves out a choice loses a candidate within the limits;
* a family by age whose least count breaks a limit while the family by value has a result;
* `accumulate` against `preferFewest`;
* the all-notes candidate as the result after no member passes, with an exact total;
* an attempt with three source value pools and two earlier counts;
* an error of the fee rule in a search for a least count, which ends the search before the wallet
  evaluates a member that would pass;
* a change mode that is not a lower-bound mode, with a sufficient selection within the limits and no
  result;
* the search within any attempt, for one and for two source value pools.

Lean checks every search of the module by `decide` on the written-out lists. The root module
`InputSelection` and the model modules import no example module. `lake build` checks every example
module.
-/

namespace InputSelection.Examples.SeveralSourceCases

open InputSelection
open InputSelection.Examples.Fixtures
  (fromNU5UntilNU6_3 fromNU6_3 rejectSettings allPools onlyPool ironwoodOne orchardOne saplingOne
    nu8Layout partialContext partialEstimate stylesUntilNU6_3 defaultLimits zat note listWith
    countsOf ironwoodAttempt)

/-! ## Note lists, attempts and fixed contexts -/

/-- Note lists with unlocked notes alone. The argument `byAge` holds the oldest-first list of each
value pool for the unlocked lock class, and `byValue` holds its most-valuable list. Every list of
the admitted-locked lock class is empty. -/
def unlockedLists (byAge byValue : Pool → List Note) : SearchLists :=
  { oldestFirst := fun y c => match c with
      | .unlocked => listWith (byAge y)
      | .admittedLocked => listWith []
    mostValuable := fun y c => match c with
      | .unlocked => listWith (byValue y)
      | .admittedLocked => listWith [] }

/-- The notes `s` in Sapling, `o` in Orchard and `i` in Ironwood. -/
def notesOf (s o i : List Note) : Pool → List Note
  | .sapling => s
  | .orchard => o
  | .ironwood => i

/-- The number of notes in Sapling, in Orchard and in Ironwood. The argument `notes` holds the notes
of a candidate in each value pool. -/
def noteCounts (notes : Pool → List Note) : Nat × Nat × Nat :=
  ((notes .sapling).length, (notes .orchard).length, (notes .ironwood).length)

/-- The attempt of the kind `general` with the source value pools Sapling and Ironwood and the
unlocked lock class alone. -/
def saplingIronwood : Attempt :=
  { sources := PoolSet.ofBools true false true
    locks := { preferred := .unlocked, both := false }
    kind := .general }

/-- The attempt of the kind `general` with the source value pools Sapling and Orchard and the
unlocked lock class alone. -/
def saplingOrchard : Attempt :=
  { saplingIronwood with sources := PoolSet.ofBools true true false }

/-- The attempt of the kind `general` with all three source value pools and the unlocked lock class
alone. -/
def threePools : Attempt :=
  { saplingIronwood with sources := allPools }

/-- The fixed context with the closure states from NU6.3, one transparent payment of 50,000, the
dust action `allowDustChange` with the policy dust threshold 5,000, every value pool usable and
permitted, the account able to receive change in every value pool, the policy `preferUnlocked`, the
note selection `accumulate`, the layout context `nu8Layout` with one logical action outside the
shielded bundles for the transparent payment, the fixed fee 10,000, the default limits with the
limit 6 on the sum of the ZIP 218 numbers, and one change output in Ironwood for every attempt. -/
def transparentSearch : SearchContext :=
  { closures := fromNU6_3
    payouts := { payments := fun _ => [], transparentPayments := [50_000],
                 ephemeralOutput := none, zip233Amount := 0 }
    settings := { rejectSettings with
      dustPolicy := { action := .allowDustChange, dustThreshold := 5_000 } }
    usable := allPools
    canReceiveChange := allPools
    permitted := allPools
    policy := .preferUnlocked
    noteSelection := .accumulate
    layout := { nu8Layout with transparentActions := 1 }
    feeRule := .fixed 10_000
    limits := { defaultLimits with globalLimit := 6 }
    changeModes := fun _ _ => [ironwoodOne] }

/-! ## A smaller earlier count has a result when a greater one has none -/

/-- Two Sapling notes of 6,000 and three Ironwood notes of 20,000, in the same order in both
lists. -/
def smallerLists : SearchLists :=
  unlockedLists
    (notesOf [note 6_000 0, note 6_000 1] [] [note 20_000 0, note 20_000 1, note 20_000 2])
    (notesOf [note 6_000 0, note 6_000 1] [] [note 20_000 0, note 20_000 1, note 20_000 2])

/-- The choices of earlier counts are 2 and then 1 Sapling notes, and the wallet leaves out neither:
both Sapling notes with one Ironwood note give the sum 6. With both Sapling notes, the least count
of each family is 3 Ironwood notes, and the sum 7 breaks the limit. With one Sapling note, the
member of the family by age with 3 Ironwood notes passes: 66,000 pays the payment, the fee 10,000
and the change 6,000. The candidates of the search are those of both families of both choices and
the all-notes candidate; the wallet evaluates the first three. -/
example :
    transparentSearch.earlierChoices smallerLists saplingIronwood =
        [countsOf 2 0 0, countsOf 1 0 0] ∧
      transparentSearch.keptChoices smallerLists saplingIronwood .ironwood =
        [countsOf 2 0 0, countsOf 1 0 0] ∧
      (transparentSearch.severalSourceCandidates smallerLists saplingIronwood .ironwood).map
          noteCounts = [(2, 0, 3), (2, 0, 3), (1, 0, 3), (1, 0, 3), (2, 0, 3)] ∧
      (transparentSearch.runEvaluated saplingIronwood
          (transparentSearch.severalSourceCandidates smallerLists saplingIronwood
            .ironwood)).map noteCounts = [(2, 0, 3), (2, 0, 3), (1, 0, 3)] ∧
      ¬ transparentSearch.PassesLimitTest saplingIronwood (Candidate.ofNotes
        (notesOf [note 6_000 0, note 6_000 1] [] [note 20_000 0, note 20_000 1, note 20_000 2]))
        ironwoodOne ∧
      (transparentSearch.severalSourceSearch smallerLists saplingIronwood .ironwood none).outcome =
        .result (notesOf [note 6_000 0] [] [note 20_000 0, note 20_000 1, note 20_000 2])
          ironwoodOne { changeValues := [zat 6_000], feePaid := zat 10_000 } := by
  decide

/-! ## A choice that the wallet leaves out -/

/-- Under the limit 5 on the sum, both Sapling notes with one Ironwood note give the sum 6, so the
wallet leaves out the choice of 2 Sapling notes. It keeps the choice of 1 Sapling note, whose member
with 3 Ironwood notes breaks the limit. The all-notes candidate breaks it too, and the search has no
result. -/
example :
    { transparentSearch with limits := { defaultLimits with globalLimit := 5 } }.ChoiceLeftOut
        saplingIronwood (countsOf 2 0 0) .ironwood ∧
      { transparentSearch with limits := { defaultLimits with globalLimit := 5 } }.keptChoices
        smallerLists saplingIronwood .ironwood = [countsOf 1 0 0] ∧
      ({ transparentSearch with limits := { defaultLimits with globalLimit := 5 }
        }.severalSourceSearch smallerLists saplingIronwood .ironwood none).outcome = .noResult := by
  decide

/-- A size estimate that falls when a spend is added. The argument `L` is the layout. The result is
`partialEstimate L`, plus 1,000,000 bytes when the Ironwood bundle has exactly 1 spend. -/
def oneSpendBumpEstimate (L : TransactionLayout) : Nat :=
  partialEstimate L + (if (L.shielded .ironwood).spends = 1 then 1_000_000 else 0)

/-- The fixed context `transparentSearch` with the size estimate `oneSpendBumpEstimate` and the
default limits. -/
def bumpSearch : SearchContext :=
  { transparentSearch with
    layout := { transparentSearch.layout with sizeEstimate := oneSpendBumpEstimate }
    limits := defaultLimits }

/-- The test that leaves out a choice needs a size estimate that does not fall as the numbers of a
layout grow. Under `bumpSearch`, one Sapling note with one Ironwood note breaks the size bound, so
the wallet leaves out the choice of 1 Sapling note. One Sapling note with two Ironwood notes is
within the limits, and its estimate is less. -/
example :
    bumpSearch.ChoiceLeftOut saplingIronwood (countsOf 1 0 0) .ironwood ∧
      bumpSearch.limits.WithinLimits bumpSearch.layout (bumpSearch.layout.layout
        (bumpSearch.attemptContext saplingIronwood) ironwoodOne (countsOf 1 0 2)) ∧
      bumpSearch.layout.sizeEstimate (bumpSearch.layout.layout
          (bumpSearch.attemptContext saplingIronwood) ironwoodOne (countsOf 1 0 2)) <
        bumpSearch.layout.sizeEstimate (bumpSearch.layout.layout
          (bumpSearch.attemptContext saplingIronwood) ironwoodOne (countsOf 1 0 1)) := by
  decide

/-! ## Two listed change modes with different least counts -/

/-- The fixed context with the closure states from NU5 until NU6.3, two Sapling payments of 25,000,
the dust action `allowDustChange` with the policy dust threshold 5,000, Sapling and Orchard usable,
the account able to receive change in Sapling and Orchard, every value pool permitted, the policy
`preferUnlocked`, the note selection `accumulate`, the styles of the bundles from NU5 until NU6.3
with the partial size estimate, the standard ZIP 317 rule with the marginal fee 5,000, the default
limits, and change modes for each kind of attempt. For the attempt in the value pool of the
payments, the change strategy lists one change output in each source value pool in which the account
can receive change. For every other attempt, it lists the change modes `modes`. -/
def twoModeSearch (modes : List ChangeMode) : SearchContext :=
  { closures := fromNU5UntilNU6_3
    payouts := { payments := fun | .sapling => [25_000, 25_000] | _ => []
                 transparentPayments := [], ephemeralOutput := none, zip233Amount := 0 }
    settings := { rejectSettings with
      dustPolicy := { action := .allowDustChange, dustThreshold := 5_000 } }
    usable := PoolSet.ofBools true true false
    canReceiveChange := PoolSet.ofBools true true false
    permitted := allPools
    policy := .preferUnlocked
    noteSelection := .accumulate
    layout := partialContext stylesUntilNU6_3
    feeRule := .standard 5_000
    limits := defaultLimits
    changeModes := fun
      | .paymentPool, U =>
        (U.members.filter (PoolSet.ofBools true true false)).map fun y => .shielded y .one
      | .general, _ => modes }

/-- The fixed context `twoModeSearch` has the guarantees in both orders of the change in Sapling and
the change in Orchard, by `decide`. -/
example : (twoModeSearch [saplingOne, orchardOne]).Guarantees ∧
    (twoModeSearch [orchardOne, saplingOne]).Guarantees :=
  ⟨{ rules := fun k => by cases k <;> decide
     oneOutput := fun k => by cases k <;> decide
     paymentPoolChange := by decide
     paymentPoolFallback := by decide },
   { rules := fun k => by cases k <;> decide
     oneOutput := fun k => by cases k <;> decide
     paymentPoolChange := by decide
     paymentPoolFallback := by decide }⟩

/-- One Sapling note of 20,000, an Orchard note of 52,000 and a younger Orchard note of 10,000. -/
def twoModeLists : SearchLists :=
  unlockedLists (notesOf [note 20_000 0] [note 52_000 0, note 10_000 1] [])
    (notesOf [note 20_000 0] [note 52_000 0, note 10_000 1] [])

/-- With one Sapling note, the mode fee is 20,000 with change in Orchard and 25,000 with change in
Sapling. When the strategy lists change in Sapling first, the least counts of the family by age
are 2 for change in Sapling and 1 for change in Orchard, and the wallet evaluates the member with
one Orchard note first. In both orders of the strategy, that member passes with change in Orchard:
72,000 pays the payments, the fee 20,000 and the change 2,000. The attempt is an attempt of the list
for these note lists. -/
example :
    saplingOrchard ∈ (twoModeSearch [saplingOne, orchardOne]).attempts twoModeLists ∧
      (twoModeSearch [saplingOne, orchardOne]).layout.modeFeeUnder (twoModeSearch []).feeRule
        ((twoModeSearch [saplingOne, orchardOne]).attemptContext saplingOrchard) orchardOne
        (countsOf 1 1 0) = 20_000 ∧
      (twoModeSearch [saplingOne, orchardOne]).layout.modeFeeUnder (twoModeSearch []).feeRule
        ((twoModeSearch [saplingOne, orchardOne]).attemptContext saplingOrchard) saplingOne
        (countsOf 1 1 0) = 25_000 ∧
      (twoModeSearch [saplingOne, orchardOne]).familyLeastCounts twoModeLists saplingOrchard
        (countsOf 1 0 0) .orchard .byAge = .ok [some 2, some 1] ∧
      ((twoModeSearch [saplingOne, orchardOne]).familyCandidates twoModeLists saplingOrchard
        (countsOf 1 0 0) .orchard .byAge [some 2, some 1]).map noteCounts =
        [(1, 1, 0), (1, 2, 0)] ∧
      ((twoModeSearch [saplingOne, orchardOne]).severalSourceSearch twoModeLists saplingOrchard
        .orchard none).outcome =
        .result (notesOf [note 20_000 0] [note 52_000 0] []) orchardOne
          { changeValues := [zat 2_000], feePaid := zat 20_000 } ∧
      ((twoModeSearch [orchardOne, saplingOne]).severalSourceSearch twoModeLists saplingOrchard
        .orchard none).outcome =
        .result (notesOf [note 20_000 0] [note 52_000 0] []) orchardOne
          { changeValues := [zat 2_000], feePaid := zat 20_000 } := by
  decide

/-! ## A family by age whose least count breaks a limit -/

/-- One Sapling note of 6,000; three old Ironwood notes of 7,000 and a young Ironwood note of
60,000. -/
def youngBigLists : SearchLists :=
  unlockedLists
    (notesOf [note 6_000 0] [] [note 7_000 0, note 7_000 1, note 7_000 2, note 60_000 3])
    (notesOf [note 6_000 0] [] [note 60_000 3, note 7_000 0, note 7_000 1, note 7_000 2])

/-- The least count of the family by age is 4 Ironwood notes, and the sum 7 breaks the limit 6. The
member of the family by value with the note of 60,000 alone passes, with the change 6,000. -/
example :
    (transparentSearch.severalSourceCandidates youngBigLists saplingIronwood .ironwood).map
        noteCounts = [(1, 0, 4), (1, 0, 1), (1, 0, 4)] ∧
      (transparentSearch.severalSourceSearch youngBigLists saplingIronwood .ironwood
        none).outcome =
        .result (notesOf [note 6_000 0] [] [note 60_000 3]) ironwoodOne
          { changeValues := [zat 6_000], feePaid := zat 10_000 } := by
  decide

/-! ## `accumulate` against `preferFewest` -/

/-- Under the default limits, the member of the family by age with 4 Ironwood notes passes under
`accumulate`, with the change 27,000. Under `preferFewest`, the wallet takes the family by value
alone, and the member with the note of 60,000 passes. -/
example :
    ({ transparentSearch with limits := defaultLimits }.severalSourceSearch youngBigLists
        saplingIronwood .ironwood none).outcome =
        .result
          (notesOf [note 6_000 0] [] [note 7_000 0, note 7_000 1, note 7_000 2, note 60_000 3])
          ironwoodOne { changeValues := [zat 27_000], feePaid := zat 10_000 } ∧
      ({ transparentSearch with limits := defaultLimits, noteSelection := .preferFewest
        }.severalSourceSearch youngBigLists saplingIronwood .ironwood none).outcome =
        .result (notesOf [note 6_000 0] [] [note 60_000 3]) ironwoodOne
          { changeValues := [zat 6_000], feePaid := zat 10_000 } := by
  decide

/-! ## The all-notes candidate after no member passes -/

/-- One Sapling note of 20,000 and two Ironwood notes of 20,000. -/
def exactLists : SearchLists :=
  unlockedLists (notesOf [note 20_000 0] [] [note 20_000 0, note 20_000 1])
    (notesOf [note 20_000 0] [] [note 20_000 0, note 20_000 1])

/-- Under the dust action `reject`, the change threshold is the policy dust threshold 5,000. No
member is sufficient: all notes are worth 60,000, which pays the payment and the fee with the
surplus 0. So no search for a least count returns a count, and the only candidate of the search is
the all-notes candidate. Its exact total is admissible, and it passes with the change 0. -/
example :
    { transparentSearch with settings := rejectSettings, limits := defaultLimits }.familyLeastCounts
        exactLists saplingIronwood (countsOf 1 0 0) .ironwood .byValue = .ok [none] ∧
      ({ transparentSearch with settings := rejectSettings, limits := defaultLimits
        }.severalSourceCandidates exactLists saplingIronwood .ironwood).map noteCounts =
        [(1, 0, 2)] ∧
      ({ transparentSearch with settings := rejectSettings, limits := defaultLimits
        }.severalSourceSearch exactLists saplingIronwood .ironwood none).outcome =
        .result (notesOf [note 20_000 0] [] [note 20_000 0, note 20_000 1]) ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_000 } := by
  decide

/-! ## Three source value pools and two earlier counts -/

/-- Two Sapling notes of 6,000, two Orchard notes of 6,000 and three Ironwood notes of 20,000. -/
def threeLists : SearchLists :=
  unlockedLists
    (notesOf [note 6_000 0, note 6_000 1] [note 6_000 0, note 6_000 1]
      [note 20_000 0, note 20_000 1, note 20_000 2])
    (notesOf [note 6_000 0, note 6_000 1] [note 6_000 0, note 6_000 1]
      [note 20_000 0, note 20_000 1, note 20_000 2])

/-- The fixed context `transparentSearch` with every value pool open, one transparent payment of
60,000, and the limit 8 on the sum of the ZIP 218 numbers. -/
def threeSearch : SearchContext :=
  { transparentSearch with
    closures := fun _ => .notClosed
    payouts := { payments := fun _ => [], transparentPayments := [60_000],
                 ephemeralOutput := none, zip233Amount := 0 }
    limits := { defaultLimits with globalLimit := 8 } }

/-- The choices of earlier counts go through the Sapling counts downward, and for each through the
Orchard counts downward. Every choice needs 3 Ironwood notes. With 2 Sapling notes, each member
breaks the limit on the sum. With 1 Sapling note and 2 Orchard notes, the member passes: 78,000 pays
the payment, the fee 10,000 and the change 8,000. -/
example :
    threeSearch.earlierChoices threeLists threePools =
        [countsOf 2 2 0, countsOf 2 1 0, countsOf 1 2 0, countsOf 1 1 0] ∧
      (threeSearch.runEvaluated threePools
          (threeSearch.severalSourceCandidates threeLists threePools .ironwood)).map noteCounts =
        [(2, 2, 3), (2, 2, 3), (2, 1, 3), (2, 1, 3), (1, 2, 3)] ∧
      (threeSearch.severalSourceSearch threeLists threePools .ironwood none).outcome =
        .result (notesOf [note 6_000 0] [note 6_000 0, note 6_000 1]
            [note 20_000 0, note 20_000 1, note 20_000 2]) ironwoodOne
          { changeValues := [zat 8_000], feePaid := zat 10_000 } := by
  decide

/-! ## An error of the fee rule in a search for a least count -/

/-- The fixed context `twoModeSearch` with change in Orchard and then change in Sapling for every
attempt other than the attempt in the value pool of the payments, a ZIP 317 rule with the marginal
fee 450,000,000,000,000 and 2 grace actions, and the limit 3 on the Sapling bundle. The cap of
Sapling is then 1. -/
def halfSearch : SearchContext :=
  { twoModeSearch [orchardOne, saplingOne] with
    feeRule := .zip317 450_000_000_000_000 2
    limits := { defaultLimits with
      bundleLimit := fun
        | .sapling => 3
        | y => defaultLimits.bundleLimit y } }

/-- The fixed context `halfSearch` has the guarantees, by `decide`. -/
theorem halfSearch_guarantees : halfSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One Sapling note and one Orchard note of 950,000,000,000,000 each. -/
def bigLists : SearchLists :=
  unlockedLists (notesOf [note 950_000_000_000_000 0] [note 950_000_000_000_000 0] [])
    (notesOf [note 950_000_000_000_000 0] [note 950_000_000_000_000 0] [])

/-- The notes of the member with one Sapling note and one Orchard note. -/
def bigMember : Pool → List Note :=
  notesOf [note 950_000_000_000_000 0] [note 950_000_000_000_000 0] []

/-- For the choice of one Sapling note, change in Orchard is within the limits with the fee
1,800,000,000,000,000, and its search for the least count returns 1. Change in Sapling breaks the
limit on the Sapling bundle, and its fee 2,250,000,000,000,000 exceeds `MAX_MONEY`. The step of the
binary search has no limit test, and returns the error of the fee rule. So the searches for the
least counts of the family by age end with that error, the search within the attempt ends with it,
and the wallet evaluates no candidate. The evaluation of the member alone passes with change in
Orchard. The attempt is an attempt of the list for these note lists. -/
example :
    saplingOrchard ∈ halfSearch.attempts bigLists ∧
      halfSearch.keptChoices bigLists saplingOrchard .orchard = [countsOf 1 0 0] ∧
      halfSearch.PassesLimitTest saplingOrchard (Candidate.ofNotes bigMember) orchardOne ∧
      halfSearch.layout.modeFeeUnder halfSearch.feeRule (halfSearch.attemptContext saplingOrchard)
        orchardOne (countsOf 1 1 0) = 1_800_000_000_000_000 ∧
      ¬ halfSearch.PassesLimitTest saplingOrchard (Candidate.ofNotes bigMember) saplingOne ∧
      halfSearch.layout.modeFeeUnder halfSearch.feeRule (halfSearch.attemptContext saplingOrchard)
        saplingOne (countsOf 1 1 0) = 2_250_000_000_000_000 ∧
      MAX_MONEY < 2_250_000_000_000_000 ∧
      (Candidate.ofNotes bigMember).searchStep halfSearch.layout halfSearch.feeRule
        (halfSearch.attemptContext saplingOrchard) saplingOne = .error .feeUnavailable ∧
      bigLists.familyLeastCountErr halfSearch.params saplingOrchard.sources saplingOrchard.locks
        (countsOf 1 0 0) .orchard .byAge halfSearch.layout halfSearch.feeRule
        (halfSearch.attemptContext saplingOrchard) orchardOne = .ok (some 1) ∧
      halfSearch.familyLeastCounts bigLists saplingOrchard (countsOf 1 0 0) .orchard .byAge =
        .error .feeUnavailable ∧
      halfSearch.severalSourceCandidates bigLists saplingOrchard .orchard = [] ∧
      (halfSearch.severalSourceSearch bigLists saplingOrchard .orchard none).outcome =
        .error .feeUnavailable ∧
      (halfSearch.evaluate saplingOrchard (Candidate.ofNotes bigMember) none).outcome =
        .passes orchardOne
          { changeValues := [zat 99_999_999_950_000], feePaid := zat 1_800_000_000_000_000 } := by
  decide

/-- The search keeps every record that it is given: it ends with the error of the fee rule and the
record `record`. -/
example (record : Option DustRecord) :
    halfSearch.severalSourceSearch bigLists saplingOrchard .orchard record =
      AttemptRun.ofError .feeUnavailable record := by
  have hcand : halfSearch.severalSourceCandidates bigLists saplingOrchard .orchard = [] := by
    decide
  have herr : AttemptStep.firstError? (halfSearch.severalSourceSteps bigLists saplingOrchard
      .orchard) = some .feeUnavailable := by
    decide
  rw [SearchContext.severalSourceSearch_eq, hcand, herr]
  rfl

/-! ## A change mode that is not a lower-bound mode -/

/-- The fixed context `transparentSearch` with one transparent payment of 100,000, the account able
to receive change in Orchard alone, the default limits, and a change strategy that lists one change
output in Orchard when Orchard is a source value pool, and no change mode otherwise. Under the
closure states from NU6.3, Orchard is in the first stage of closure. -/
def nonLowerBoundSearch : SearchContext :=
  { transparentSearch with
    payouts := { payments := fun _ => [], transparentPayments := [100_000],
                 ephemeralOutput := none, zip233Amount := 0 }
    canReceiveChange := onlyPool .orchard
    limits := defaultLimits
    changeModes := fun _ U => if U .orchard then [orchardOne] else [] }

/-- The fixed context `nonLowerBoundSearch` has the guarantees, by `decide`. -/
theorem nonLowerBoundSearch_guarantees : nonLowerBoundSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- Two Sapling notes of 100,000 and one Orchard note of 30,000. -/
def nonLowerBoundLists : SearchLists :=
  unlockedLists (notesOf [note 100_000 0, note 100_000 1] [note 30_000 0] [])
    (notesOf [note 100_000 0, note 100_000 1] [note 30_000 0] [])

/-- Completeness needs a lower-bound mode. Change in Orchard is listed and has one change output,
and it is not a lower-bound mode for the attempt in Sapling and Orchard. One Sapling note with the
Orchard note is sufficient and within the limits with change in Orchard: the change 20,000 is less
than the 30,000 that the transaction spends from Orchard. The wallet runs no search for a least
count, and the all-notes candidate fails rule V2: its change 120,000 exceeds 30,000. The search has
no result. -/
example :
    orchardOne ∈ nonLowerBoundSearch.changeModes saplingOrchard.kind saplingOrchard.sources ∧
      orchardOne.IsOneOutput ∧
      ¬ nonLowerBoundSearch.LowerBoundModeFor saplingOrchard orchardOne ∧
      nonLowerBoundSearch.lowerBoundModes saplingOrchard = [] ∧
      Sufficient (nonLowerBoundSearch.attemptContext saplingOrchard)
        (Candidate.ofNotes (notesOf [note 100_000 0] [note 30_000 0] [])) orchardOne ∧
      nonLowerBoundSearch.PassesLimitTest saplingOrchard
        (Candidate.ofNotes (notesOf [note 100_000 0] [note 30_000 0] [])) orchardOne ∧
      (nonLowerBoundSearch.severalSourceCandidates nonLowerBoundLists saplingOrchard
        .orchard).map noteCounts = [(2, 1, 0)] ∧
      (nonLowerBoundSearch.severalSourceSearch nonLowerBoundLists saplingOrchard .orchard
        none).outcome = .noResult := by
  decide

/-! ## The search within any attempt -/

/-- For the attempt with the only source value pool Ironwood, the search within the attempt is the
search within an attempt with one source value pool. For the attempt in Sapling and Ironwood, it is
the search within an attempt with several source value pools and the last value pool Ironwood. -/
example :
    (transparentSearch.attemptSearch smallerLists ironwoodAttempt none).outcome =
        (transparentSearch.oneSourceSearch smallerLists ironwoodAttempt .ironwood none).outcome ∧
      (transparentSearch.attemptSearch smallerLists ironwoodAttempt none).outcome =
        .result (notesOf [] [] [note 20_000 0, note 20_000 1, note 20_000 2]) ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_000 } ∧
      (transparentSearch.attemptSearch smallerLists saplingIronwood none).outcome =
        (transparentSearch.severalSourceSearch smallerLists saplingIronwood .ironwood
          none).outcome ∧
      saplingIronwood.lastPool? = some .ironwood ∧ saplingIronwood.earlierPools = [.sapling] := by
  decide

end InputSelection.Examples.SeveralSourceCases
