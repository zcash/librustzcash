import InputSelection.SearchRecord
import InputSelection.Examples.RoundFixtures

/-!
# Examples for the search over rounds

The payment of 40,000 in Ironwood of the fixed context `sizedSearch`, for lists of rounds with
transparent outputs that the examples write out. An output of 62,000 alone pays 40,000 and the fee
20,000 in the change mode `ironwoodOne`. The surplus of 2,000 is below the dust threshold of 5,000,
so the search has no result and has a record with this surplus. With one more output of 1,000, no
change mode covers the payment and its fee, so the wallet sets no record. With the note of 100, the
surplus is 2,100, and the attempt sets a record too. The examples show for which later rounds the
record of 2,000 stays.

The lists and the rounds of this module are for tests of the general functions. The note of 100 is
worth less than the floor of the fee rule, so it is in no oldest-first list that agrees with a view.
The output of 1,000 is worth less than the floor of its class. No request has a round whose set
replaces an output of an earlier set of its group by another output.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.RoundsSearchCases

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

/-- The records of the search over the rounds `rs` in the fixed context `sc`, for each kind of
record, when the search returns no result. The value is `none` for another outcome. -/
def recordsOf (sc : SearchContext) (rs : List Round) :
    Option (Option (List SpendableOutput × Nat) × Option (List SpendableOutput × Nat)) :=
  let run := sc.searchRounds smallLists ironwoodPools rs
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

/-- The record of an output alone stays for the attempts with notes of the same round. The first
attempt of the round sets the record with the surplus 2,000. The attempt with the note would set the
record with the surplus 2,100, and the wallet keeps the first record of each kind. -/
example : recordsOf sizedSearch [unlockedRound dustOutputs true] = dustRecord := by
  decide

/-- The wallet discards the record when the next round of the group has a larger set. The set
`moreOutputs` sets no record, so the search has none. -/
example :
    recordsOf sizedSearch [unlockedRound dustOutputs false, unlockedRound moreOutputs true] =
      some (none, none) := by
  decide

/-- The records of the last round of the first group stay when the second group follows, also when
the round of the second group has another set. -/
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

/-- The wallet discards the record when the next round of the group has a larger set and no attempt:
the change strategy lists no change mode for a set with a coinbase output, with or without notes. -/
example :
    noCoinbaseModes.roundAttempts (ironwoodPools unlockedAlone) (unlockedRound withCoinbase true) =
        [] ∧
      recordsOf noCoinbaseModes [unlockedRound dustOutputs true] = dustRecord ∧
      recordsOf noCoinbaseModes
          [unlockedRound dustOutputs false, unlockedRound withCoinbase true] =
        some (none, none) := by
  decide

/-- The same with a set that replaces the output of the first round by the coinbase output. -/
example :
    recordsOf noCoinbaseModes
        [unlockedRound dustOutputs true, unlockedRound coinbaseOutputs true] =
      some (none, none) := by
  decide

/-! ## The rule -/

/-- Four rounds: the unlocked class alone with `dustOutputs` and then with `moreOutputs`, and both
lock classes with the same two sets. -/
def fourRounds : List Round :=
  [unlockedRound dustOutputs false, unlockedRound moreOutputs true,
    { locks := unlockedFirst, outputs := dustOutputs, withNotes := false },
    { locks := unlockedFirst, outputs := moreOutputs, withNotes := true }]

/-- The records of the last round of each group stay. -/
example :
    Round.lastRounds fourRounds =
      [unlockedRound moreOutputs true,
        { locks := unlockedFirst, outputs := moreOutputs, withNotes := true }] := by
  decide

/-- The wallet keeps the records of a round for every list of later rounds with other lock classes,
by `Round.keepsRecords_eq_true_iff`. -/
example (later : List Round) (h : ∀ r ∈ later, r.locks = unlockedFirst) :
    (unlockedRound dustOutputs true).keepsRecords later = true :=
  (Round.keepsRecords_eq_true_iff _ _).mpr fun r hr hl =>
    absurd (hl.symm.trans (h r hr)) (by decide)

/-- The records of a search without a result over `fourRounds` are those of the search over the
attempts of its second and fourth rounds, by `SearchContext.searchRounds_records`. -/
example (lists : SearchLists)
    (h : (sizedSearch.searchRounds lists ironwoodPools fourRounds).outcome = .noResult) :
    (sizedSearch.searchRounds lists ironwoodPools fourRounds).records =
      (sizedSearch.searchFrom lists (sizedSearch.attemptsFrom ironwoodPools
        [unlockedRound moreOutputs true,
          { locks := unlockedFirst, outputs := moreOutputs, withNotes := true }])).records :=
  SearchContext.searchRounds_records h

/-- Every record of the search over `fourRounds` comes from an attempt that the wallet searched, by
`SearchContext.searchRounds_record`. -/
example (lists : SearchLists) (k : RecordKind) (rec : AttemptRecord)
    (h : (sizedSearch.searchRounds lists ironwoodPools fourRounds).records.get k = some rec) :
    rec.attempt ∈
      sizedSearch.searchedFrom lists (sizedSearch.attemptsFrom ironwoodPools fourRounds) :=
  (SearchContext.searchRounds_record h).1

/-- The rounds of `fourRounds` whose records stay are rounds of `fourRounds` in the same order, by
`Round.lastRounds_sublist`. For a request without a transparent source, the records of every round
stay, by `Round.lastRounds_eq_self` and `SearchContext.rounds_pairwise_eq_of_no_sources`. -/
example (lists : SearchLists) : (Round.lastRounds fourRounds).Sublist fourRounds ∧
    Round.lastRounds (sizedSearch.rounds lists) = sizedSearch.rounds lists :=
  ⟨Round.lastRounds_sublist _, Round.lastRounds_eq_self
    (SearchContext.rounds_pairwise_eq_of_no_sources (fun _ => rfl) lists)⟩

/-- In a list with one group, the records of the last round stay and those of the rounds before it
do not, by `Round.lastRounds_append_cons`. -/
example :
    Round.lastRounds ([unlockedRound [] true, unlockedRound dustOutputs false] ++
        unlockedRound moreOutputs true :: []) = [unlockedRound moreOutputs true] :=
  Round.lastRounds_append_cons (by decide) (by decide)

/-! ## The search over two lists of attempts -/

/-- Let the search over the attempts `l` return no result. Then the search over `l ++ l'` has the
outcome of the search over `l'`, and the records of the search over `l` before those of the search
over `l'`, by `SearchContext.searchFrom_append_outcome` and
`SearchContext.searchFrom_append_records`. -/
example (sc : SearchContext) (lists : SearchLists) (l l' : List Attempt)
    (h : (sc.searchFrom lists l).outcome = .noResult) :
    (sc.searchFrom lists (l ++ l')).outcome = (sc.searchFrom lists l').outcome ∧
      (sc.searchFrom lists (l ++ l')).records =
        (sc.searchFrom lists l).records.or (sc.searchFrom lists l').records :=
  ⟨by rw [SearchContext.searchFrom_append_outcome, h],
    SearchContext.searchFrom_append_records h l'⟩

/-- When the search over `l` ends with an error, the search over `l ++ l'` is the search over `l`,
by `SearchContext.searchFrom_append_of_ne`. -/
example (sc : SearchContext) (lists : SearchLists) (l l' : List Attempt) (e : SearchError)
    (h : (sc.searchFrom lists l).outcome = .error e) :
    sc.searchFrom lists (l ++ l') = sc.searchFrom lists l :=
  (SearchContext.searchFrom_append_of_ne (fun h0 => nomatch h0.symm.trans h) l').1

/-! ## The outcome -/

/-- An output worth 60,000 pays 40,000 and the fee 20,000, for a request with a change memo. In the
list of a round with 62,000 and a round with 60,000, the search returns the result of the second
round, without a note. Its records are none: the wallet discarded that of the first round. -/
example :
    let run := (sizedSearch.withMemo true).searchRounds smallLists ironwoodPools
      [unlockedRound dustOutputs false, unlockedRound [p2pkhOutput 60_000 2] true]
    run.outcome =
        .result
          { sources := fun _ => false, locks := unlockedAlone, kind := .general,
            outputs := [p2pkhOutput 60_000 2] }
          (fun _ => []) ironwoodOne { changeValues := [zat 0], feePaid := zat 20_000 } ∧
      run.records.withChange = none ∧ run.records.withoutChange = none := by
  decide

/-- The search over `fourRounds` has the outcome of the search over the list of all their attempts,
by `SearchContext.searchRounds_outcome`. -/
example (lists : SearchLists) :
    (sizedSearch.searchRounds lists ironwoodPools fourRounds).outcome =
      (sizedSearch.searchFrom lists (sizedSearch.attemptsFrom ironwoodPools fourRounds)).outcome :=
  sizedSearch.searchRounds_outcome lists ironwoodPools fourRounds

/-- For one round in each group, the search over the rounds is the search over the list of all their
attempts, with the same records, by `SearchContext.searchRounds_eq`. -/
example (lists : SearchLists) :
    let rs := [unlockedRound moreOutputs true,
      { locks := unlockedFirst, outputs := moreOutputs, withNotes := true }]
    sizedSearch.searchRounds lists ironwoodPools rs =
      sizedSearch.searchFrom lists (sizedSearch.attemptsFrom ironwoodPools rs) :=
  SearchContext.searchRounds_eq (by decide)

/-- The outcome of the search of a request is that of the search over the list of its attempts, by
`SearchContext.search_outcome`. -/
example (lists : SearchLists) :
    (sizedSearch.search lists).outcome =
      (sizedSearch.searchFrom lists (sizedSearch.attempts lists)).outcome :=
  sizedSearch.search_outcome lists

/-- For a request without a transparent source, the search is the search over the list of its
attempts, with the same records, by `SearchContext.search_of_no_sources`. -/
example (lists : SearchLists) :
    sizedSearch.search lists = sizedSearch.searchFrom lists (sizedSearch.attempts lists) :=
  SearchContext.search_of_no_sources (fun _ => rfl) lists

end InputSelection.Examples.RoundsSearchCases
