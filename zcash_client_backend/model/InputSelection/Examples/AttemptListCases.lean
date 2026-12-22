import InputSelection.RangeTest
import InputSelection.ListFamilies
import InputSelection.Examples.Fixtures

/-!
# Examples for the note lists of an attempt

A view with two value pools and both lock classes (`view`). Ironwood has two notes worth 5,000,
one in each lock class, and two dust notes: one worth exactly the floor 1,000, and one worth 500.
Sapling has notes at the positions 0, 1 and 2, as Ironwood has. The module holds the eligible
notes of attempts with both lock classes under each choice of the preferred lock class, the
merged lists by value and by age with the caps 3, 4, 6 and 8 (proved from the theorems of the
model, with the sorted lists proved by the uniqueness of a list in an order), an attempt with one
lock class, the merge of the most-valuable lists with their dust notes, the counts and the totals
from the lists, the numbers of the all-notes candidate, merged lists that hold every eligible
note when the count equals the cap, the test of the range passing, failing by the sum, and
failing by a remainder without a total value, a value pool with the cap 0, one counterexample
each for the hypotheses on the source value pools and on the lock classes of an attempt, a value
pool with eligible notes in the other lock class alone, and a family from the lists whose least
sufficient count, computed from the lists alone, is the least sufficient count of the family of
all eligible notes.

`List.mergeSort` and `List.merge` do not reduce under `decide`. The examples prove each merged
list with the theorems of the model, and each sorted list with
`NoteOrder.mergeSort_eq_of_perm_of_ordered`. Lean checks their hypotheses by `decide`. At the end
of the module, `#guard` runs the functions of the wallet on the lists themselves.

The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module.
-/

namespace InputSelection.Examples.AttemptListCases

open InputSelection
open InputSelection.NoteListQuery (oldestFirstQuery)
open InputSelection.Examples.Fixtures (note nu8Context nu8Layout ironwoodOne countsOf)

/-! ## A view with two value pools -/

/-- The spendable notes of Ironwood. The unlocked notes are 5,000 at the position 0, 3,000 at 1,
1,000 at 2, 500 at 3 and 7,000 at 4. The admitted-locked notes are 5,000 at the position 5, 2,000
at 6 and 6,000 at 7. Over the floor 1,000, each lock class has three eligible notes. The note
worth exactly the floor and the note worth 500 are dust notes. -/
def ironwoodNotes : SpendableNotes :=
  { notes := fun
      | .unlocked => [note 5_000 0, note 3_000 1, note 1_000 2, note 500 3, note 7_000 4]
      | .admittedLocked => [note 5_000 5, note 2_000 6, note 6_000 7]
    distinctPositions := by decide }

/-- The spendable notes of Sapling: the unlocked notes 4,000 at the position 0 and 2,000 at 1, and
the admitted-locked note 9,000 at the position 2. -/
def saplingNotes : SpendableNotes :=
  { notes := fun
      | .unlocked => [note 4_000 0, note 2_000 1]
      | .admittedLocked => [note 9_000 2]
    distinctPositions := by decide }

/-- No spendable note. -/
def noNotes : SpendableNotes :=
  { notes := fun _ => [], distinctPositions := by decide }

/-- The view: `saplingNotes` in Sapling, no note in Orchard, and `ironwoodNotes` in Ironwood. -/
def view : WalletView
  | .sapling => saplingNotes
  | .orchard => noNotes
  | .ironwood => ironwoodNotes

/-- The source value pools Sapling and Ironwood. -/
def saplingAndIronwood : PoolSet := PoolSet.ofBools true false true

/-- Both lock classes, the unlocked class first. -/
def unlockedFirst : AttemptLocks := { preferred := .unlocked, both := true }

/-- Both lock classes, the admitted-locked class first. -/
def lockedFirst : AttemptLocks := { preferred := .admittedLocked, both := true }

/-- The unlocked class alone. -/
def unlockedAlone : AttemptLocks := { preferred := .unlocked, both := false }

/-- The parameters of a search with the floor 1,000, the cap 2 in Sapling, the cap 0 in Orchard,
the cap `ironwoodCap` in Ironwood, queries for Sapling and Ironwood, and the policy
`preferUnlocked`. -/
def params (ironwoodCap : Nat) : SearchParams :=
  { floor := 1_000
    cap := fun
      | .sapling => 2
      | .orchard => 0
      | .ironwood => ironwoodCap
    queried := saplingAndIronwood
    policy := .preferUnlocked }

/-- The policies give the lock classes of the attempts: two attempts under `preferLocked`, the
admitted-locked class first, and one attempt under `exclude`. -/
example :
    LockedInputPolicy.preferLocked.attemptLocks =
        [{ preferred := .admittedLocked, both := false }, lockedFirst] ∧
      LockedInputPolicy.exclude.attemptLocks = [unlockedAlone] ∧
      LockedInputPolicy.preferUnlocked.largestLocks = unlockedFirst := by
  decide

/-! ## The eligible notes of an attempt -/

/-- The eligible notes and the dust notes of Ironwood. The note worth exactly the floor is a dust
note. -/
example :
    (view .ironwood).eligible .unlocked 1_000 = [note 5_000 0, note 3_000 1, note 7_000 4] ∧
      (view .ironwood).dust .unlocked 1_000 = [note 1_000 2, note 500 3] ∧
      (view .ironwood).eligible .admittedLocked 1_000 =
        [note 5_000 5, note 2_000 6, note 6_000 7] := by
  decide

/-- The eligible notes of an attempt in Ironwood: those of the preferred lock class first, under
each choice of the preferred lock class. Orchard is not a source and has no eligible note, and
Sapling has none in an attempt with Ironwood as its only source. -/
example :
    (view.attemptEligible 1_000 saplingAndIronwood unlockedFirst).notes .ironwood =
        [note 5_000 0, note 3_000 1, note 7_000 4, note 5_000 5, note 2_000 6, note 6_000 7] ∧
      (view.attemptEligible 1_000 saplingAndIronwood lockedFirst).notes .ironwood =
        [note 5_000 5, note 2_000 6, note 6_000 7, note 5_000 0, note 3_000 1, note 7_000 4] ∧
      (view.attemptEligible 1_000 saplingAndIronwood unlockedFirst).notes .orchard = [] ∧
      (view.attemptEligible 1_000 (PoolSet.ofBools false false true) unlockedFirst).notes
        .sapling = [] := by
  decide

/-! ## The merged lists by value -/

/-- The eligible notes of Ironwood for both lock classes, by value and then by position. The two
notes worth 5,000 are in the order of their positions, whichever lock class is preferred. -/
def ironwoodByValue : List Note :=
  [note 7_000 4, note 6_000 7, note 5_000 0, note 5_000 5, note 3_000 1, note 2_000 6]

/-- The order by value of the eligible notes of Ironwood, the unlocked class first. -/
theorem byValue_unlockedFirst :
    (view.attemptEligible 1_000 saplingAndIronwood unlockedFirst).byValue.notes .ironwood =
      ironwoodByValue :=
  NoteOrder.mergeSort_eq_of_perm_of_ordered (o := .mostValuableFirst) (by decide) (by decide)
    (by decide)

/-- The order by value of the eligible notes of Ironwood, the admitted-locked class first. -/
theorem byValue_lockedFirst :
    (view.attemptEligible 1_000 saplingAndIronwood lockedFirst).byValue.notes .ironwood =
      ironwoodByValue :=
  NoteOrder.mergeSort_eq_of_perm_of_ordered (o := .mostValuableFirst) (by decide) (by decide)
    (by decide)

/-- With the cap 3, below the number 6 of eligible notes, the merged list by value holds the three
most valuable notes under either choice of the preferred lock class. Under the admitted-locked
class first, the list holds the unlocked note worth 5,000 at the position 0, and not the
admitted-locked note of the same value at the position 5. -/
example :
    (view.searchLists (params 3)).mergedByValue (params 3) unlockedFirst .ironwood =
        [note 7_000 4, note 6_000 7, note 5_000 0] ∧
      (view.searchLists (params 3)).mergedByValue (params 3) lockedFirst .ironwood =
        [note 7_000 4, note 6_000 7, note 5_000 0] := by
  constructor
  · rw [WalletView.mergedByValue_searchLists (U := saplingAndIronwood) (x := .ironwood) rfl,
      show (params 3).floor = 1_000 from rfl, byValue_unlockedFirst]
    decide
  · rw [WalletView.mergedByValue_searchLists (U := saplingAndIronwood) (x := .ironwood) rfl,
      show (params 3).floor = 1_000 from rfl, byValue_lockedFirst]
    decide

/-- The merged list by value with the cap 4. -/
theorem mergedByValue_four :
    (view.searchLists (params 4)).mergedByValue (params 4) unlockedFirst .ironwood =
      [note 7_000 4, note 6_000 7, note 5_000 0, note 5_000 5] := by
  rw [WalletView.mergedByValue_searchLists (U := saplingAndIronwood) (x := .ironwood) rfl,
    show (params 4).floor = 1_000 from rfl, byValue_unlockedFirst]
  decide

/-- With the cap 6, equal to the number of eligible notes, and with the cap 8, above it, the merged
list by value holds every eligible note. With the cap 8, the list is shorter than the cap, so it
holds every eligible note of the attempt in Ironwood by
`WalletView.mem_mergedByValue_of_length_lt`. -/
example :
    (view.searchLists (params 6)).mergedByValue (params 6) unlockedFirst .ironwood =
        ironwoodByValue ∧
      (view.searchLists (params 8)).mergedByValue (params 8) unlockedFirst .ironwood =
        ironwoodByValue := by
  constructor
  · rw [WalletView.mergedByValue_searchLists (U := saplingAndIronwood) (x := .ironwood) rfl,
      show (params 6).floor = 1_000 from rfl, byValue_unlockedFirst]
    decide
  · rw [WalletView.mergedByValue_searchLists (U := saplingAndIronwood) (x := .ironwood) rfl,
      show (params 8).floor = 1_000 from rfl, byValue_unlockedFirst]
    decide

/-! ## The merged lists by age -/

/-- The order by age of the eligible notes of Ironwood, the unlocked class first: the unlocked
notes by position, then the admitted-locked notes by position. -/
theorem byAge_unlockedFirst :
    view.attemptByAge 1_000 saplingAndIronwood unlockedFirst .ironwood =
      [note 5_000 0, note 3_000 1, note 7_000 4, note 5_000 5, note 2_000 6, note 6_000 7] := by
  have hU : saplingAndIronwood .ironwood = true := rfl
  have hb : unlockedFirst.both = true := rfl
  have hp : ((view .ironwood).eligible unlockedFirst.preferred 1_000).mergeSort
      NoteOrder.oldestFirst.before = [note 5_000 0, note 3_000 1, note 7_000 4] :=
    NoteOrder.mergeSort_eq_of_perm_of_ordered (by decide) (by decide) (by decide)
  have ho : ((view .ironwood).eligible unlockedFirst.preferred.other 1_000).mergeSort
      NoteOrder.oldestFirst.before = [note 5_000 5, note 2_000 6, note 6_000 7] :=
    NoteOrder.mergeSort_eq_of_perm_of_ordered (by decide) (by decide) (by decide)
  unfold WalletView.attemptByAge SpendableNotes.byAgeFor
  rw [ite_eq_left hU, ite_eq_left hb, hp, ho]
  rfl

/-- The order by age of the eligible notes of Ironwood, the admitted-locked class first: a note
at the position 7 comes before the note at the position 0. -/
theorem byAge_lockedFirst :
    view.attemptByAge 1_000 saplingAndIronwood lockedFirst .ironwood =
      [note 5_000 5, note 2_000 6, note 6_000 7, note 5_000 0, note 3_000 1, note 7_000 4] := by
  have hU : saplingAndIronwood .ironwood = true := rfl
  have hb : lockedFirst.both = true := rfl
  have hp : ((view .ironwood).eligible lockedFirst.preferred 1_000).mergeSort
      NoteOrder.oldestFirst.before = [note 5_000 5, note 2_000 6, note 6_000 7] :=
    NoteOrder.mergeSort_eq_of_perm_of_ordered (by decide) (by decide) (by decide)
  have ho : ((view .ironwood).eligible lockedFirst.preferred.other 1_000).mergeSort
      NoteOrder.oldestFirst.before = [note 5_000 0, note 3_000 1, note 7_000 4] :=
    NoteOrder.mergeSort_eq_of_perm_of_ordered (by decide) (by decide) (by decide)
  unfold WalletView.attemptByAge SpendableNotes.byAgeFor
  rw [ite_eq_left hU, ite_eq_left hb, hp, ho]
  rfl

/-- With the cap 3, the merged list by age, the unlocked class first, holds the three unlocked
eligible notes. With the cap 4, it also holds the oldest admitted-locked eligible note. With the
admitted-locked class first and the cap 4, it holds the three admitted-locked eligible notes and
the oldest unlocked eligible note. -/
example :
    (view.searchLists (params 3)).mergedByAge (params 3) unlockedFirst .ironwood =
        [note 5_000 0, note 3_000 1, note 7_000 4] ∧
      (view.searchLists (params 4)).mergedByAge (params 4) unlockedFirst .ironwood =
        [note 5_000 0, note 3_000 1, note 7_000 4, note 5_000 5] ∧
      (view.searchLists (params 4)).mergedByAge (params 4) lockedFirst .ironwood =
        [note 5_000 5, note 2_000 6, note 6_000 7, note 5_000 0] := by
  refine ⟨?_, ?_, ?_⟩
  · rw [WalletView.mergedByAge_searchLists (U := saplingAndIronwood) (x := .ironwood) rfl,
      show (params 3).floor = 1_000 from rfl, byAge_unlockedFirst]
    decide
  · rw [WalletView.mergedByAge_searchLists (U := saplingAndIronwood) (x := .ironwood) rfl,
      show (params 4).floor = 1_000 from rfl, byAge_unlockedFirst]
    decide
  · rw [WalletView.mergedByAge_searchLists (U := saplingAndIronwood) (x := .ironwood) rfl,
      show (params 4).floor = 1_000 from rfl, byAge_lockedFirst]
    decide

/-! ## An attempt with one lock class -/

/-- With the unlocked class alone and the cap 4, the merged list by value holds the three unlocked
eligible notes by value, and the merged list by age holds them by position. -/
example :
    (view.searchLists (params 4)).mergedByValue (params 4) unlockedAlone .ironwood =
        [note 7_000 4, note 5_000 0, note 3_000 1] ∧
      (view.searchLists (params 4)).mergedByAge (params 4) unlockedAlone .ironwood =
        [note 5_000 0, note 3_000 1, note 7_000 4] := by
  have hv : ((view .ironwood).eligible unlockedAlone.preferred (params 4).floor).mergeSort
      Note.mostValuableBefore = [note 7_000 4, note 5_000 0, note 3_000 1] :=
    NoteOrder.mergeSort_eq_of_perm_of_ordered (o := .mostValuableFirst) (by decide) (by decide)
      (by decide)
  have ha : ((view .ironwood).eligible unlockedAlone.preferred (params 4).floor).mergeSort
      NoteOrder.oldestFirst.before = [note 5_000 0, note 3_000 1, note 7_000 4] :=
    NoteOrder.mergeSort_eq_of_perm_of_ordered (by decide) (by decide) (by decide)
  constructor
  · rw [WalletView.mergedByValue_searchLists_of_not_both rfl, hv]
    decide
  · rw [WalletView.mergedByAge_searchLists_of_not_both rfl, ha]
    decide

/-! ## The merge of the most-valuable lists with their dust notes -/

/-- With the cap 8, the merge of the two most-valuable lists of Ironwood holds the six eligible
notes, then the two dust notes. Its eligible notes are the merged list by value, by
`WalletView.filter_mergedRawByValue_searchLists`. -/
example :
    (view.searchLists (params 8)).mergedRawByValue (params 8) unlockedFirst .ironwood =
        ironwoodByValue ++ [note 1_000 2, note 500 3] ∧
      ((view.searchLists (params 8)).mergedRawByValue (params 8) unlockedFirst .ironwood).filter
          (fun note => decide (1_000 < note.value)) =
        ironwoodByValue := by
  have hraw : ((unlockedFirst.classes.flatMap fun c =>
      (view .ironwood).qualifying (NoteListQuery.mostValuableQuery c ((params 8).cap .ironwood)))
        ).mergeSort Note.mostValuableBefore = ironwoodByValue ++ [note 1_000 2, note 500 3] :=
    NoteOrder.mergeSort_eq_of_perm_of_ordered (o := .mostValuableFirst) (by decide) (by decide)
      (by decide)
  have hmerged : (view.searchLists (params 8)).mergedRawByValue (params 8) unlockedFirst
      .ironwood = ironwoodByValue ++ [note 1_000 2, note 500 3] := by
    rw [WalletView.mergedRawByValue_searchLists, hraw]
    decide
  refine ⟨hmerged, ?_⟩
  rw [hmerged]
  decide

/-! ## Counts, totals and the all-notes candidate -/

/-- The eligible notes of the attempt with Sapling and Ironwood as sources, both lock classes and
the unlocked class first, over the floor of `params 4`. -/
abbrev attempt4 : EligibleNotes (params 4).floor :=
  view.attemptEligible (params 4).floor saplingAndIronwood unlockedFirst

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
  have hsap : (view.attemptEligible (params 4).floor saplingAndIronwood unlockedFirst).byValue.notes
      .sapling = [note 9_000 2, note 4_000 0, note 2_000 1] :=
    NoteOrder.mergeSort_eq_of_perm_of_ordered (o := .mostValuableFirst) (by decide) (by decide)
      (by decide)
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

/-! ## A family from the lists -/

/-- The fixed rule with the fee 10,000. -/
def fixedRule : FeeRule := .fixed 10_000

/-- The context `nu8Context` with a transparent payment of 15,000 and no payment in a value pool,
the dust action `allowDustChange`, and the mode fee under `fixedRule`. The change strategy lists
one change output in Ironwood. -/
def familyContext : RuleContext :=
  ({ nu8Context with
      payouts :=
        { payments := fun _ => [], transparentPayments := [15_000], ephemeralOutput := none,
          zip233Amount := 0 } }
    |>.withDustAction .allowDustChange).withModeFee nu8Layout fixedRule

/-- The family from the merged list by value of Ironwood with the cap 4, with one Sapling note as
the notes of the earlier value pools. -/
def listFamily : Family attempt4 :=
  view.valueListFamily (params 4) saplingAndIronwood unlockedFirst (countsOf 1 0 0) .ironwood rfl

/-- The most valuable Sapling note of `attempt4` as the notes of the earlier value pools. -/
def explicitEarlier : Selection attempt4 :=
  { notes := fun
      | .sapling => [note 9_000 2]
      | _ => []
    distinctPositions := by decide
    mem_eligible := by decide }

/-- A family with the notes of `listFamily`, written out: the Sapling note 9,000, and the four most
valuable Ironwood notes. -/
def explicitFamily : Family attempt4 :=
  { earlier := explicitEarlier
    last := .ironwood
    order := [note 7_000 4, note 6_000 7, note 5_000 0, note 5_000 5]
    distinctPositions := by decide
    mem_eligible := by decide }

/-- The family `listFamily` has the members of `explicitFamily`. -/
theorem member_listFamily (a : Nat) : listFamily.member a = explicitFamily.member a := by
  have hsap : attempt4.byValue.notes .sapling = [note 9_000 2, note 4_000 0, note 2_000 1] :=
    NoteOrder.mergeSort_eq_of_perm_of_ordered (o := .mostValuableFirst) (by decide) (by decide)
      (by decide)
  refine Family.member_eq_of_earlier_eq_off_last (G := listFamily) (F := explicitFamily) rfl ?_
    mergedByValue_four a
  intro y hy
  cases y with
  | sapling =>
    show (view.listEarlier (params 4) saplingAndIronwood unlockedFirst (countsOf 1 0 0)).notes
      .sapling = [note 9_000 2]
    rw [WalletView.listEarlier_notes (by decide)]
    show (attempt4.byValue.notes .sapling).take 1 = _
    rw [hsap]
    rfl
  | orchard => rfl
  | ironwood => exact absurd rfl hy

/-- The members of `explicitFamily` with the counts 1 to 4 hold 16,000, 22,000, 27,000 and 32,000.
The payment and the fee are worth 25,000, so the least sufficient count is 3. The family from the
lists has the same least sufficient count, the list-only least count of the wallet is that count
by `WalletView.valueListFamily_leastCount`, and the family of all eligible notes by value has it
too, by `WalletView.leastCount_valueListFamily`. -/
example :
    (List.range 5).map (fun a => sumPools (explicitFamily.member a).candidate.totals) =
        [9_000, 16_000, 22_000, 27_000, 32_000] ∧
      explicitFamily.leastCount nu8Layout fixedRule familyContext ironwoodOne 4 = some 3 ∧
      listFamily.leastCount nu8Layout fixedRule familyContext ironwoodOne 4 = some 3 ∧
      (view.searchLists (params 4)).valueLeastCount (params 4) saplingAndIronwood unlockedFirst
        (countsOf 1 0 0) .ironwood nu8Layout fixedRule familyContext ironwoodOne = some 3 ∧
      (attempt4.byValue.family (countsOf 1 0 0) .ironwood).leastCount nu8Layout fixedRule
        familyContext ironwoodOne 4 = some 3 := by
  have hexplicit : explicitFamily.leastCount nu8Layout fixedRule familyContext ironwoodOne 4 =
      some 3 := by
    decide
  have hlist : listFamily.leastCount nu8Layout fixedRule familyContext ironwoodOne 4 = some 3 := by
    rw [Family.leastCount_eq_of_member_eq (F := explicitFamily) (fun a _ _ => member_listFamily a)]
    exact hexplicit
  refine ⟨by decide, hexplicit, hlist, ?_, ?_⟩
  · rw [← WalletView.valueListFamily_leastCount (U := saplingAndIronwood) (x := .ironwood) rfl,
      mergedByValue_four]
    exact hlist
  · rw [← WalletView.leastCount_valueListFamily (v := view) (params := params 4) rfl (by decide)
      (Nat.le_refl 4)]
    exact hlist

/-! ## Runs of the functions of the wallet on the lists -/

/- `List.merge` and `List.mergeSort` do not reduce under `decide`. `#guard` runs the functions of
the wallet on the lists of a search when the module is built, and the build fails when a result
differs from the expected value. -/
#guard (view.searchLists (params 3)).mergedByValue (params 3) lockedFirst .ironwood ==
  [note 7_000 4, note 6_000 7, note 5_000 0]
#guard (view.searchLists (params 4)).mergedByAge (params 4) lockedFirst .ironwood ==
  [note 5_000 5, note 2_000 6, note 6_000 7, note 5_000 0]
#guard (view.searchLists (params 8)).mergedRawByValue (params 8) unlockedFirst .ironwood ==
  ironwoodByValue ++ [note 1_000 2, note 500 3]
#guard (view.searchLists (params 4)).mergedByValue (params 4) unlockedAlone .sapling ==
  [note 4_000 0, note 2_000 1]
#guard (view.searchLists (params 4)).rangeTotal? (params 4) unlockedFirst == some 43_000
#guard (view.searchLists (params 4)).passesRange (params 4)
#guard ((view.searchLists (params 4)).allNotesCandidate? saplingAndIronwood unlockedFirst).map
  (fun c => Pool.all.map fun x => (c.counts x, c.totals x)) ==
    some [(3, 15_000), (0, 0), (6, 28_000)]
#guard (view.searchLists (params 4)).valueLeastCount (params 4) saplingAndIronwood unlockedFirst
  (countsOf 1 0 0) .ironwood nu8Layout fixedRule familyContext ironwoodOne == some 3

end InputSelection.Examples.AttemptListCases
