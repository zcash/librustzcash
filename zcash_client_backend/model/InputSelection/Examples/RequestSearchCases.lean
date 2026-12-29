import InputSelection.SearchRecord
import InputSelection.Examples.RoundFixtures

/-!
# Examples for the search over the attempts of rounds

The payment of 40,000 in Ironwood of the fixed context `sizedSearch`, for lists of rounds with
transparent outputs that the examples write out. An output of 62,000 alone pays 40,000 and the fee
20,000 in the change mode `ironwoodOne`. The surplus of 2,000 is below the dust threshold of 5,000,
so the search has no result and has a record with this surplus. With one more output of 1,000, no
change mode covers the payment and its fee, so the wallet sets no record. With the note of 100, the
surplus is 2,100, and the attempt sets a record too. The examples show that the record of 2,000
stays when a later round has another set of outputs, in the same group or in another.

The lists and the rounds of this module are for tests of the general functions. The note of 100 is
worth less than the floor of the fee rule, so it is in no oldest-first list that agrees with a view.
The output of 1,000 is worth less than the floor of its class. No request has a round whose set
replaces an output of an earlier set of its group by another output.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.RequestSearchCases

open InputSelection
open InputSelection.Examples.Fixtures
  (note zat ironwoodOne ironwoodAttempt unlockedAlone unlockedFirst)
open InputSelection.Examples.OneSourceFixtures (ironwoodLists)
open InputSelection.Examples.TransparentFixtures (p2pkhCoinbase output)
open InputSelection.Examples.RoundFixtures
  (sizedSearch p2pkhOutput unlockedRound ironwoodPools)

/-- The lists with one Ironwood note worth 100, for both groups of lock classes. The oldest-first
lists hold the note, which is worth less than the floor, so these lists agree with no view. -/
def smallLists : SearchLists := ironwoodLists [note 100 0] [note 100 0]

/-- An output worth 62,000. -/
def dustOutputs : List SpendableOutput := [p2pkhOutput 62_000 0]

/-- The outputs `dustOutputs` with one more output worth 1,000, which is less than the floor
of its class. -/
def moreOutputs : List SpendableOutput := dustOutputs ++ [p2pkhOutput 1_000 1]

/-- The outputs of the attempt and the surplus of a record. -/
def recordFacts (r : AttemptRecord) : List SpendableOutput × Nat :=
  (r.attempt.outputs, r.record.surplus.val)

/-- The records of the search over the attempts of the rounds `rs` in the fixed context `sc`, for
each kind of record, when the search returns no result. The value is `none` for another outcome. -/
def recordsOf (sc : SearchContext) (rs : List Round) :
    Option (Option (List SpendableOutput × Nat) × Option (List SpendableOutput × Nat)) :=
  let run := sc.searchFrom smallLists (sc.attemptsFrom ironwoodPools rs)
  match run.outcome with
  | .noResult =>
    some (run.records.withChange.map recordFacts, run.records.withoutChange.map recordFacts)
  | _ => none

/-- The records of a search without a result whose only record is that of `dustOutputs`. -/
def dustRecord :
    Option (Option (List SpendableOutput × Nat) × Option (List SpendableOutput × Nat)) :=
  some (some (dustOutputs, 2_000), none)

/-! ## The records -/

/-- The attempt with `dustOutputs` and the note by itself, with no record given. Its search has no
result, and it sets a record of a change mode with a change output, with the surplus 2,100. -/
example :
    let run := sizedSearch.attemptSearch smallLists
      { ironwoodAttempt with outputs := dustOutputs } .empty
    run.outcome = .noResult ∧
      run.records.withChange.map SurplusRecord.surplus = some (zat 2_100) ∧
      run.records.withoutChange.map SurplusRecord.surplus = none := by
  decide

/-- The record of an output alone comes before those of the attempts with notes of the same round.
The first attempt of the round sets the record with the surplus 2,000. The attempt with the note
would set the record with the surplus 2,100, and the wallet keeps the first record of each kind. -/
example : recordsOf sizedSearch [unlockedRound dustOutputs true] = dustRecord := by
  decide

/-- The record stays when the next round of the group has a larger set. The set `moreOutputs` sets
no record of its own. -/
example :
    recordsOf sizedSearch [unlockedRound moreOutputs true] = some (none, none) ∧
      recordsOf sizedSearch [unlockedRound dustOutputs false, unlockedRound moreOutputs true] =
        dustRecord := by
  decide

/-- The record stays when the next round is of another group and has another set. -/
example :
    recordsOf sizedSearch
        [unlockedRound dustOutputs true,
          { locks := unlockedFirst, outputs := moreOutputs, withNotes := true }] =
      dustRecord := by
  decide

/-- The fixed context `sizedSearch` with a change strategy that lists no change mode for a source
summary with coinbase outputs. -/
def noCoinbaseModes : SearchContext :=
  { sizedSearch with
    listedModes := fun k src => if src.coinbase then [] else sizedSearch.listedModes k src }

/-- An output worth 62,000 of a coinbase transaction. -/
def coinbaseOutputs : List SpendableOutput := [output p2pkhCoinbase 62_000 1]

/-- The outputs `dustOutputs` with one more output, the one of `coinbaseOutputs`. -/
def withCoinbase : List SpendableOutput := dustOutputs ++ coinbaseOutputs

/-- The record stays when the next round of the group has a larger set and no attempt: the change
strategy lists no change mode for a set with a coinbase output, with or without notes. -/
example :
    noCoinbaseModes.roundAttempts (ironwoodPools unlockedAlone) (unlockedRound withCoinbase true) =
        [] ∧
      recordsOf noCoinbaseModes
          [unlockedRound dustOutputs false, unlockedRound withCoinbase true] =
        dustRecord := by
  decide

/-- The same with a set that replaces the output of the first round by the coinbase output. -/
example :
    recordsOf noCoinbaseModes
        [unlockedRound dustOutputs true, unlockedRound coinbaseOutputs true] =
      dustRecord := by
  decide

/-- The record of a kind of the search of a request is that of the first attempt that sets one, by
`SearchContext.searchFrom_record_eq_some_iff`: the wallet searched the attempt of the record, and
the search within no attempt before it sets a record of that kind. -/
example (sc : SearchContext) (lists : SearchLists) (k : RecordKind) (rec : AttemptRecord)
    (h : (sc.search lists).records.get k = some rec) :
    ∃ pre post, sc.searched lists = pre ++ rec.attempt :: post ∧
      ∀ a ∈ pre, (sc.attemptRecords lists a).get k = none :=
  let ⟨pre, post, hsearched, hpre, _⟩ := (SearchContext.searchFrom_record_eq_some_iff ..).mp h
  ⟨pre, post, hsearched, hpre⟩

/-! ## The outcome -/

/-- An output worth 60,000 pays 40,000 and the fee 20,000, for a request with a change memo. In the
list of a round with 62,000 and a round with 60,000, the search returns the result of the second
round, without a note. The record of the first round stays, and the wallet reads no record of a
search with a result. -/
example :
    let sc := sizedSearch.withMemo true
    let run := sc.searchFrom smallLists (sc.attemptsFrom ironwoodPools
      [unlockedRound dustOutputs false, unlockedRound [p2pkhOutput 60_000 2] true])
    run.outcome =
        .result
          { sources := fun _ => false, locks := unlockedAlone, kind := .general,
            outputs := [p2pkhOutput 60_000 2] }
          (fun _ => []) ironwoodOne { changeValues := [zat 0], feePaid := zat 20_000 } ∧
      run.records.withChange.map recordFacts = some (dustOutputs, 2_000) ∧
      run.records.withoutChange.map recordFacts = none := by
  decide

end InputSelection.Examples.RequestSearchCases
