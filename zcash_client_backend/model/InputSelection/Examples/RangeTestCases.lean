import InputSelection.RangeTest
import InputSelection.Examples.Fixtures
import InputSelection.Examples.AttemptListFixtures

/-!
# Examples for the counts, the totals and the test of the range

This module uses the view `view` of the module `AttemptListFixtures`, with two value pools and
both lock classes. It holds the counts and the totals from the lists, the numbers of the all-notes
candidate, merged lists that hold every eligible note when the count equals the cap, the test of
the range passing, failing by the sum, and failing by a remainder without a total value, a value
pool with the cap 0, one counterexample each for the hypotheses on the source value pools and on
the lock classes of an attempt, and a value pool with eligible notes in the other lock class
alone.

`List.mergeSort` does not reduce under `decide`. The examples prove each merged list with the
theorems of the model, and each ordered list of an attempt with
`WalletView.eq_attemptOrder_of_perm_of_pairwise`. Lean checks their hypotheses by `decide`. At the
end of the module, `#guard` runs the functions of the wallet on the lists themselves.

The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module.
-/

namespace InputSelection.Examples.RangeTestCases

open InputSelection
open InputSelection.NoteListQuery (oldestFirstQuery)
open InputSelection.Examples.Fixtures (note unlockedAlone unlockedFirst lockedFirst)
open InputSelection.Examples.AttemptListFixtures
  (ironwoodNotes saplingNotes noNotes view saplingAndIronwood params attempt4)

/-! ## Counts, totals and the all-notes candidate -/

/-- From the lists with the cap 4, each lock class of Ironwood has three eligible notes, and the
attempt has six in Ironwood, more than the cap. -/
example :
    (view.searchLists (params 4)).classCount .ironwood .unlocked = 3 ∧
      (view.searchLists (params 4)).classCount .ironwood .admittedLocked = 3 ∧
      (view.searchLists (params 4)).eligibleCount unlockedFirst .ironwood = 6 := by
  rw [WalletView.classCount_searchLists, WalletView.classCount_searchLists,
    WalletView.eligibleCount_searchLists (U := saplingAndIronwood) rfl]
  decide

/-- The all-notes candidate of `attempt4` from the lists with the cap 4: 3 notes worth 15,000 in
Sapling, where the cap is 2, and 6 notes worth 28,000 in Ironwood, where the cap is 4. The wallet
has these numbers without the notes beyond the caps. -/
example :
    (view.searchLists (params 4)).allNotesCandidate? saplingAndIronwood unlockedFirst =
        some attempt4.allNotes.candidate ∧
      attempt4.allNotes.candidate.counts .sapling = 3 ∧
      attempt4.allNotes.candidate.counts .ironwood = 6 ∧
      attempt4.allNotes.candidate.totals .sapling = 15_000 ∧
      attempt4.allNotes.candidate.totals .ironwood = 28_000 := by
  refine ⟨WalletView.allNotesCandidate?_searchLists_of_totalValue_le (by decide), ?_⟩
  decide

/-- The merged lists hold every eligible note when the count from the lists is at most the cap,
also when the count equals the cap. Sapling has two unlocked eligible notes and the cap 2. For the
attempt with the unlocked class alone, the count from the lists is 2, and each merged list of
Sapling is a permutation of the two eligible notes. -/
example :
    (view.searchLists (params 4)).eligibleCount unlockedAlone .sapling = 2 ∧
      ((view.searchLists (params 4)).mergedByValue (params 4) unlockedAlone .sapling).Perm
        ((view.attemptEligible (params 4).floor saplingAndIronwood unlockedAlone).notes
          .sapling) ∧
      ((view.searchLists (params 4)).mergedByAge (params 4) unlockedAlone .sapling).Perm
        ((view.attemptEligible (params 4).floor saplingAndIronwood unlockedAlone).notes
          .sapling) := by
  have hcount : (view.searchLists (params 4)).eligibleCount unlockedAlone .sapling = 2 := by
    rw [WalletView.eligibleCount_searchLists (U := saplingAndIronwood) rfl]
    decide
  have hle : (view.searchLists (params 4)).eligibleCount unlockedAlone .sapling ≤
      (params 4).cap .sapling := by
    rw [hcount]
    decide
  exact ⟨hcount, WalletView.mergedByValue_perm_of_eligibleCount_le rfl hle,
    WalletView.mergedByAge_perm_of_eligibleCount_le rfl hle⟩

/-! ## The test of the range -/

/-- The test of the range passes for `view` under `preferUnlocked`: the eligible notes of Sapling
and Ironwood in both lock classes are worth 43,000 in all. The eligible notes of the attempt with
Sapling alone and the unlocked class alone are then worth at most `MAX_MONEY`. -/
example :
    (view.searchLists (params 4)).passesRange (params 4) = true ∧
      (view.attemptEligible (params 4).floor (PoolSet.ofBools true false false)
        unlockedAlone).totalValue ≤ MAX_MONEY := by
  have h := (WalletView.passesRange_iff view (params 4)).mpr (by decide)
  exact ⟨h, WalletView.totalValue_le_of_passesRange h (by decide) (by decide)⟩

/-- One unlocked note worth `MAX_MONEY`. -/
def bigNotes : SpendableNotes :=
  { notes := fun
      | .unlocked => [note MAX_MONEY 0]
      | .admittedLocked => []
    distinctPositions := by decide }

/-- A view with one unlocked note worth `MAX_MONEY` in Sapling and one in Ironwood. -/
def bigView : WalletView
  | .orchard => noNotes
  | _ => bigNotes

/-- The parameters of a search with the floor 1,000, the cap 1 in every value pool, queries for
Sapling and Ironwood, and the policy `exclude`. -/
def bigParams : SearchParams :=
  { floor := 1_000, cap := fun _ => 1, queried := saplingAndIronwood, policy := .exclude }

/-- The test of the range fails by the sum. Every remainder of `bigView` has a total value, and the
sum of the test is `2 * MAX_MONEY`. -/
example :
    (bigView.searchLists bigParams).rangeTotal? bigParams LockedInputPolicy.exclude.largestLocks =
        some (2 * MAX_MONEY) ∧
      (bigView.searchLists bigParams).passesRange bigParams = false := by
  have hsum := WalletView.rangeTotal?_searchLists_of_valueSum_le (v := bigView)
    (params := bigParams) (L := LockedInputPolicy.exclude.largestLocks) (by
      intro x _ c _
      cases x <;> cases c <;> decide)
  refine ⟨?_, (WalletView.passesRange_eq_false_iff bigView bigParams).mpr (by decide)⟩
  rw [hsum]
  decide

/-- Three unlocked notes, each worth `MAX_MONEY`. -/
def overflowNotes : SpendableNotes :=
  { notes := fun
      | .unlocked => [note MAX_MONEY 0, note MAX_MONEY 1, note MAX_MONEY 2]
      | .admittedLocked => []
    distinctPositions := by decide }

/-- A view with the three notes of `overflowNotes` in Ironwood, and no note elsewhere. -/
def overflowView : WalletView
  | .ironwood => overflowNotes
  | _ => noNotes

/-- The parameters of a search with the floor 1,000, the cap 1 in every value pool, queries for
Ironwood alone, and the policy `exclude`. -/
def overflowParams : SearchParams :=
  { floor := 1_000, cap := fun _ => 1, queried := PoolSet.ofBools false false true,
    policy := .exclude }

/-- The test of the range fails by a remainder without a total value. With the cap 1, the remainder
of the oldest-first list of Ironwood holds two notes worth `2 * MAX_MONEY`, and has no total
value. The sum of the test is absent, and the test fails. -/
example :
    ((overflowView.searchLists overflowParams).oldestFirst .ironwood .unlocked).remainder.totalValue
        = none ∧
      (overflowView.searchLists overflowParams).rangeTotal? overflowParams
          LockedInputPolicy.exclude.largestLocks = none ∧
      (overflowView.searchLists overflowParams).passesRange overflowParams = false := by
  have hnone : ((overflowView.searchLists overflowParams).oldestFirst .ironwood
      .unlocked).remainder.totalValue = none := by
    show (overflowNotes.answer (oldestFirstQuery .unlocked 1_000 1)).remainder.totalValue = none
    rw [SpendableNotes.answer_eq_of_ordered
      (l := [note MAX_MONEY 0, note MAX_MONEY 1, note MAX_MONEY 2]) (by decide) (by decide)]
    decide
  refine ⟨hnone, ?_, ?_⟩
  · exact (SearchLists.rangeTotal?_eq_none_iff _ _ _).mpr
      ⟨.ironwood, rfl, .unlocked, by decide, hnone⟩
  · exact WalletView.passesRange_eq_false_of_totalValue_eq_none (c := .unlocked) rfl (by decide)
      hnone

/-! ## A value pool with the cap 0 -/

/-- The parameters of a search with the floor 1,000, the cap 0 in Sapling and in Orchard, the cap
4 in Ironwood, queries for Ironwood alone, and the policy `preferUnlocked`. -/
def capZeroParams : SearchParams :=
  { floor := 1_000
    cap := fun
      | .ironwood => 4
      | _ => 0
    queried := PoolSet.ofBools false false true
    policy := .preferUnlocked }

/-- With the cap 0 in Sapling, the oldest-first list of the unlocked class of Sapling is empty, and
its remainder counts the two eligible notes. The merged list by value of Sapling is empty. -/
example :
    ((view.searchLists capZeroParams).oldestFirst .sapling .unlocked).notes = [] ∧
      ((view.searchLists capZeroParams).oldestFirst .sapling .unlocked).remainder.count = 2 ∧
      (view.searchLists capZeroParams).mergedByValue capZeroParams unlockedFirst .sapling = [] := by
  obtain ⟨hnotes, hcount, _⟩ := SpendableNotes.answer_of_maxNotes_eq_zero
    (s := view .sapling) (q := oldestFirstQuery .unlocked 1_000 0) rfl
  refine ⟨hnotes, ?_, ?_⟩
  · show ((view .sapling).answer (oldestFirstQuery .unlocked 1_000 0)).remainder.count = 2
    rw [hcount]
    decide
  · rw [WalletView.mergedByValue_searchLists (U := fun _ => true) (x := .sapling) rfl]
    rfl

/-- The view `view` with three notes worth `MAX_MONEY` each in Sapling. -/
def heavySaplingView : WalletView
  | .sapling => overflowNotes
  | x => view x

/-- Sapling has no queries under `capZeroParams`, so its notes do not enter the test of the range.
The test passes for `heavySaplingView` exactly as for `view`, by `SearchLists.passesRange_congr`,
although the Sapling notes of `heavySaplingView` are worth `3 * MAX_MONEY`. -/
example :
    (heavySaplingView.searchLists capZeroParams).passesRange capZeroParams = true := by
  have hview := (WalletView.passesRange_iff view capZeroParams).mpr (by decide)
  rw [← hview]
  apply SearchLists.passesRange_congr
  intro x hx c _
  cases x with
  | sapling => exact absurd hx (by decide)
  | orchard => exact absurd hx (by decide)
  | ironwood => exact ⟨rfl, rfl⟩

/-! ## Counterexamples for the hypotheses on the source value pools and the lock classes -/

/-- A merged list is the first eligible notes of an attempt only in a source value pool of the
attempt. The wallet computes the merged list by value of Sapling from the lists whatever the
attempt is, and the list holds two notes. An attempt with Ironwood as its only source has no
eligible note in Sapling. -/
example :
    (view.searchLists (params 4)).mergedByValue (params 4) unlockedFirst .sapling =
        [note 9_000 2, note 4_000 0] ∧
      (view.attemptEligible (params 4).floor (PoolSet.ofBools false false true)
        unlockedFirst).notes .sapling = [] := by
  have hsap : (view.attemptByValue (params 4).floor saplingAndIronwood unlockedFirst).notes
      .sapling = [note 9_000 2, note 4_000 0, note 2_000 1] := by
    rw [WalletView.attemptByValue_notes]
    exact (WalletView.eq_attemptOrder_of_perm_of_pairwise (by decide) (by decide)).symm
  refine ⟨?_, by decide⟩
  rw [WalletView.mergedByValue_searchLists (U := saplingAndIronwood) (x := .sapling) rfl, hsap]
  decide

/-- The bound from the test of the range holds only for the attempts whose source value pools
have queries. Under `capZeroParams`, the test passes for `heavySaplingView`, and the eligible
notes of the attempt with Sapling as its only source are worth `3 * MAX_MONEY`. -/
example :
    (heavySaplingView.searchLists capZeroParams).passesRange capZeroParams =
        true ∧
      MAX_MONEY < (heavySaplingView.attemptEligible capZeroParams.floor
        (PoolSet.ofBools true false false) unlockedAlone).totalValue :=
  ⟨(WalletView.passesRange_iff heavySaplingView capZeroParams).mpr (by decide),
    by decide⟩

/-- Two admitted-locked notes in Ironwood, each worth `MAX_MONEY`. -/
def lockedOverflowView : WalletView
  | .ironwood =>
    { notes := fun
        | .unlocked => []
        | .admittedLocked => [note MAX_MONEY 0, note MAX_MONEY 1]
      distinctPositions := by decide }
  | _ => noNotes

/-- The bound from the test of the range holds only for the attempts of the policy. Under
`exclude`, the wallet reads no admitted-locked list in the test, and the test passes for
`lockedOverflowView`. The lock classes `unlockedFirst` are not those of an attempt under
`exclude`, and the eligible notes of Ironwood in both lock classes are worth `2 * MAX_MONEY`. -/
example :
    (lockedOverflowView.searchLists overflowParams).passesRange overflowParams = true ∧
      unlockedFirst ∉ LockedInputPolicy.exclude.attemptLocks ∧
      MAX_MONEY < (lockedOverflowView.attemptEligible overflowParams.floor
        (PoolSet.ofBools false false true) unlockedFirst).totalValue :=
  ⟨(WalletView.passesRange_iff lockedOverflowView overflowParams).mpr (by decide),
    by decide, by decide⟩

/-- A value pool with eligible notes in the other lock class alone. Ironwood of
`lockedOverflowView` has two eligible notes, both admitted-locked. Under `preferUnlocked`, the
attempt with the unlocked class alone has no eligible note in Ironwood, and its merged list by
value there is empty, so the range of counts of Ironwood as the last value pool is empty. The
attempt with both lock classes has the two notes. -/
example :
    (lockedOverflowView.attemptEligible 1_000 (PoolSet.ofBools false false true)
        unlockedAlone).notes .ironwood = [] ∧
      (lockedOverflowView.attemptEligible 1_000 (PoolSet.ofBools false false true)
        unlockedFirst).notes .ironwood = [note MAX_MONEY 0, note MAX_MONEY 1] ∧
      (lockedOverflowView.searchLists overflowParams).mergedByValue overflowParams unlockedAlone
        .ironwood = [] := by
  refine ⟨by decide, by decide, ?_⟩
  rw [WalletView.mergedByValue_searchLists_of_not_both rfl]
  show List.take 1 (List.mergeSort [] Note.mostValuableBefore) = []
  rw [List.mergeSort_nil]
  rfl

/-! ## Runs of the functions of the wallet on the lists -/

/- `List.merge` and `List.mergeSort` do not reduce under `decide`. `#guard` runs the functions of
the wallet on the lists of a search when the module is built, and the build fails when a result
differs from the expected value. -/
#guard (view.searchLists (params 4)).rangeTotal? (params 4) unlockedFirst == some 43_000
#guard (view.searchLists (params 4)).passesRange (params 4)
#guard ((view.searchLists (params 4)).allNotesCandidate? saplingAndIronwood unlockedFirst).map
  (fun c => Pool.all.map fun x => (c.counts x, c.totals x)) ==
    some [(3, 15_000), (0, 0), (6, 28_000)]

end InputSelection.Examples.RangeTestCases
