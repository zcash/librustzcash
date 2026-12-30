import InputSelection.ListFamilyFacts
import InputSelection.Examples.Fixtures
import InputSelection.Examples.AttemptListFixtures

/-!
# Examples for the note lists of an attempt

This module uses the view `view` of the module `AttemptListFixtures`, with two value pools and both
lock classes. It holds the lock classes of the attempts of the policies, the eligible notes of
attempts with both lock classes under each choice of the preferred lock class, the lists by value
with the caps 3, 4, 6 and 8 and the lists by age with the caps 3 and 4, with the unlocked lock class
first, and the list by value with the cap 3 and the list by age with the cap 4 also with the
admitted-locked lock class first (proved from the theorems of the model, with the ordered lists
proved by the uniqueness of the order of the eligible notes of an attempt), the note worth
5,000 of the preferred lock class before the note of the same value of the other lock class in the
order by value, whichever position is lower, an attempt with one lock class, the most-valuable list
with its dust notes, a family from the lists whose least sufficient count, computed from the lists
alone, is the least sufficient count of the family of all eligible notes, and the note lists of the
attempt with both lock classes as the notes of `NoteList.mergeLockClasses` of the answers for each
lock class. The counts, the totals and the test of the range are in the module `RangeTestCases`.

`List.mergeSort` and `List.merge` do not reduce under `decide`. The examples prove each note list of
the attempt with the theorems of the model, each ordered list of an attempt with
`WalletView.eq_attemptOrder_of_perm_of_pairwise` or
`SpendableNotes.eq_orderWhere_of_perm_of_pairwise`, and each sorted list of one lock class with
`NoteOrder.mergeSort_eq_of_perm_of_ordered`. Lean checks their hypotheses by `decide`. At the end of
the module, `#guard` runs the functions of the wallet on the lists themselves.

The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module.
-/

namespace InputSelection.Examples.AttemptListCases

open InputSelection
open InputSelection.NoteListQuery (oldestFirstQuery)
open InputSelection.Examples.Fixtures
  (note nu8Context nu8Layout fixedRule ironwoodOne noteCountsOf unlockedAlone unlockedFirst
    lockedFirst)
open InputSelection.Examples.AttemptListFixtures
  (ironwoodNotes saplingNotes noNotes view saplingAndIronwood params attempt4)

/-! ## The lock classes of the attempts -/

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

/-! ## The lists by value -/

/-- The eligible notes of Ironwood for both lock classes, the unlocked class first: by value, and
of the two notes worth 5,000 the unlocked note at the position 0 first. -/
def ironwoodByValue : List Note :=
  [note 7_000 4, note 6_000 7, note 5_000 0, note 5_000 5, note 3_000 1, note 2_000 6]

/-- The eligible notes of Ironwood for both lock classes, the admitted-locked class first: by
value, and of the two notes worth 5,000 the admitted-locked note at the position 5 first, although
the unlocked note of the same value has the lower position 0. -/
def ironwoodByValueLocked : List Note :=
  [note 7_000 4, note 6_000 7, note 5_000 5, note 5_000 0, note 3_000 1, note 2_000 6]

/-- The order by value of the eligible notes of Ironwood, the unlocked class first. -/
theorem byValue_unlockedFirst :
    (view.attemptByValue 1_000 saplingAndIronwood unlockedFirst).notes .ironwood =
      ironwoodByValue := by
  rw [WalletView.attemptByValue_notes]
  exact (WalletView.eq_attemptOrder_of_perm_of_pairwise (by decide) (by decide)).symm

/-- The order by value of the eligible notes of Ironwood, the admitted-locked class first. -/
theorem byValue_lockedFirst :
    (view.attemptByValue 1_000 saplingAndIronwood lockedFirst).notes .ironwood =
      ironwoodByValueLocked := by
  rw [WalletView.attemptByValue_notes]
  exact (WalletView.eq_attemptOrder_of_perm_of_pairwise (by decide) (by decide)).symm

/-- With the cap 3, below the number 6 of eligible notes, the list by value holds the three
most valuable notes. Of the two notes worth 5,000, the list holds the note of the preferred lock
class: the unlocked note at the position 0 under the unlocked class first, and the admitted-locked
note at the position 5 under the admitted-locked class first. -/
example :
    (view.searchLists (params 3)).eligibleByValue (params 3) unlockedFirst .ironwood =
        [note 7_000 4, note 6_000 7, note 5_000 0] ∧
      (view.searchLists (params 3)).eligibleByValue (params 3) lockedFirst .ironwood =
        [note 7_000 4, note 6_000 7, note 5_000 5] := by
  constructor
  · rw [WalletView.eligibleByValue_searchLists (U := saplingAndIronwood) (x := .ironwood) rfl,
      show (params 3).floor = 1_000 from rfl, byValue_unlockedFirst]
    decide
  · rw [WalletView.eligibleByValue_searchLists (U := saplingAndIronwood) (x := .ironwood) rfl,
      show (params 3).floor = 1_000 from rfl, byValue_lockedFirst]
    decide

/-- The list by value with the cap 4. -/
theorem eligibleByValue_four :
    (view.searchLists (params 4)).eligibleByValue (params 4) unlockedFirst .ironwood =
      [note 7_000 4, note 6_000 7, note 5_000 0, note 5_000 5] := by
  rw [WalletView.eligibleByValue_searchLists (U := saplingAndIronwood) (x := .ironwood) rfl,
    show (params 4).floor = 1_000 from rfl, byValue_unlockedFirst]
  decide

/-- With the cap 6, equal to the number of eligible notes, and with the cap 8, above it, the list
by value holds every eligible note. With the cap 8, the list is shorter than the cap, so it
holds every eligible note of the attempt in Ironwood by
`WalletView.mem_eligibleByValue_of_length_lt`. -/
example :
    (view.searchLists (params 6)).eligibleByValue (params 6) unlockedFirst .ironwood =
        ironwoodByValue ∧
      (view.searchLists (params 8)).eligibleByValue (params 8) unlockedFirst .ironwood =
        ironwoodByValue := by
  constructor
  · rw [WalletView.eligibleByValue_searchLists (U := saplingAndIronwood) (x := .ironwood) rfl,
      show (params 6).floor = 1_000 from rfl, byValue_unlockedFirst]
    decide
  · rw [WalletView.eligibleByValue_searchLists (U := saplingAndIronwood) (x := .ironwood) rfl,
      show (params 8).floor = 1_000 from rfl, byValue_unlockedFirst]
    decide

/-! ## The lists by age -/

/-- The order by age of the eligible notes of Ironwood, the unlocked class first: the unlocked
notes by position, then the admitted-locked notes by position. -/
theorem byAge_unlockedFirst :
    view.attemptByAge 1_000 saplingAndIronwood unlockedFirst .ironwood =
      [note 5_000 0, note 3_000 1, note 7_000 4, note 5_000 5, note 2_000 6, note 6_000 7] :=
  (WalletView.eq_attemptOrder_of_perm_of_pairwise (by decide) (by decide)).symm

/-- The order by age of the eligible notes of Ironwood, the admitted-locked class first: a note
at the position 7 comes before the note at the position 0. -/
theorem byAge_lockedFirst :
    view.attemptByAge 1_000 saplingAndIronwood lockedFirst .ironwood =
      [note 5_000 5, note 2_000 6, note 6_000 7, note 5_000 0, note 3_000 1, note 7_000 4] :=
  (WalletView.eq_attemptOrder_of_perm_of_pairwise (by decide) (by decide)).symm

/-- With the cap 3, the list by age, the unlocked class first, holds the three unlocked
eligible notes. With the cap 4, it also holds the oldest admitted-locked eligible note. With the
admitted-locked class first and the cap 4, it holds the three admitted-locked eligible notes and
the oldest unlocked eligible note. -/
example :
    (view.searchLists (params 3)).eligibleByAge unlockedFirst .ironwood =
        [note 5_000 0, note 3_000 1, note 7_000 4] ∧
      (view.searchLists (params 4)).eligibleByAge unlockedFirst .ironwood =
        [note 5_000 0, note 3_000 1, note 7_000 4, note 5_000 5] ∧
      (view.searchLists (params 4)).eligibleByAge lockedFirst .ironwood =
        [note 5_000 5, note 2_000 6, note 6_000 7, note 5_000 0] := by
  refine ⟨?_, ?_, ?_⟩
  · rw [WalletView.eligibleByAge_searchLists (U := saplingAndIronwood) (x := .ironwood) rfl,
      show (params 3).floor = 1_000 from rfl, byAge_unlockedFirst]
    decide
  · rw [WalletView.eligibleByAge_searchLists (U := saplingAndIronwood) (x := .ironwood) rfl,
      show (params 4).floor = 1_000 from rfl, byAge_unlockedFirst]
    decide
  · rw [WalletView.eligibleByAge_searchLists (U := saplingAndIronwood) (x := .ironwood) rfl,
      show (params 4).floor = 1_000 from rfl, byAge_lockedFirst]
    decide

/-! ## An attempt with one lock class -/

/-- With the unlocked class alone and the cap 4, the list by value holds the three unlocked
eligible notes by value, and the list by age holds them by position. -/
example :
    (view.searchLists (params 4)).eligibleByValue (params 4) unlockedAlone .ironwood =
        [note 7_000 4, note 5_000 0, note 3_000 1] ∧
      (view.searchLists (params 4)).eligibleByAge unlockedAlone .ironwood =
        [note 5_000 0, note 3_000 1, note 7_000 4] := by
  have hv : ((view .ironwood).eligible unlockedAlone.preferred (params 4).floor).mergeSort
      Note.mostValuableBefore = [note 7_000 4, note 5_000 0, note 3_000 1] :=
    NoteOrder.mergeSort_eq_of_perm_of_ordered (o := .mostValuableFirst) (by decide) (by decide)
      (by decide)
  have ha : ((view .ironwood).eligible unlockedAlone.preferred (params 4).floor).mergeSort
      NoteOrder.oldestFirst.before = [note 5_000 0, note 3_000 1, note 7_000 4] :=
    NoteOrder.mergeSort_eq_of_perm_of_ordered (by decide) (by decide) (by decide)
  constructor
  · rw [WalletView.eligibleByValue_searchLists_of_not_both rfl, hv]
    decide
  · rw [WalletView.eligibleByAge_searchLists_of_not_both rfl, ha]
    decide

/-! ## The most-valuable list with its dust notes -/

/-- With the cap 8, the merge of the two most-valuable lists of Ironwood holds the six eligible
notes, then the two dust notes. Its eligible notes are the list by value, by
`WalletView.filter_byValueWithDust_searchLists`. -/
example :
    (view.searchLists (params 8)).byValueWithDust unlockedFirst .ironwood =
        ironwoodByValue ++ [note 1_000 2, note 500 3] ∧
      ((view.searchLists (params 8)).byValueWithDust unlockedFirst .ironwood).filter
          (fun note => decide (1_000 < note.value)) =
        ironwoodByValue := by
  have hraw : (view .ironwood).orderWhere .mostValuableFirst unlockedFirst
      (fun note => decide (0 < note.value)) = ironwoodByValue ++ [note 1_000 2, note 500 3] :=
    (SpendableNotes.eq_orderWhere_of_perm_of_pairwise (by decide) (by decide)).symm
  have hmerged : (view.searchLists (params 8)).byValueWithDust unlockedFirst
      .ironwood = ironwoodByValue ++ [note 1_000 2, note 500 3] := by
    rw [WalletView.byValueWithDust_searchLists, hraw]
    decide
  refine ⟨hmerged, ?_⟩
  rw [hmerged]
  decide

/-- The arrangement by value of the eligible notes of `attempt4`. -/
abbrev attempt4ByValue : MostValuableArrangement attempt4 :=
  view.attemptByValue (params 4).floor saplingAndIronwood unlockedFirst

/-! ## A family from the lists -/

/-- The context `nu8Context` with a transparent payment of 15,000 and no payment in a value pool,
the dust action `allowDustChange`, and the mode fee under `fixedRule`. The change strategy lists
one change output in Ironwood. -/
def familyContext : RuleContext :=
  ({ nu8Context with
      payouts :=
        { payments := fun _ => [],
          transparentPayments := [{ value := 15_000, size := p2pkhOutputSize }],
          ephemeralOutput := none, zip233Amount := 0 } }
    |>.withDustAction .allowDustChange).withModeFee nu8Layout fixedRule

/-- The family from the list by value of Ironwood with the cap 4, with one Sapling note as
the notes of the earlier value pools. -/
def listFamily : Family attempt4 :=
  view.valueListFamily (params 4) saplingAndIronwood unlockedFirst [] (noteCountsOf 1 0 0)
    .ironwood rfl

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
  have hsap : attempt4ByValue.notes .sapling = [note 9_000 2, note 4_000 0, note 2_000 1] := by
    rw [WalletView.attemptByValue_notes]
    exact (WalletView.eq_attemptOrder_of_perm_of_pairwise (by decide) (by decide)).symm
  refine Family.member_eq_of_earlier_eq_off_last (G := listFamily) (F := explicitFamily) rfl ?_
    eligibleByValue_four a
  intro y hy
  cases y with
  | sapling =>
    show (view.listEarlier (params 4) saplingAndIronwood unlockedFirst []
      (noteCountsOf 1 0 0)).notes
      .sapling = [note 9_000 2]
    rw [WalletView.listEarlier_notes (by decide)]
    show (attempt4ByValue.notes .sapling).take 1 = _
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
    (List.range 5).map (fun a => sumClasses (explicitFamily.member a).candidate.totals) =
        [9_000, 16_000, 22_000, 27_000, 32_000] ∧
      explicitFamily.leastCount nu8Layout fixedRule familyContext ironwoodOne 4 = some 3 ∧
      listFamily.leastCount nu8Layout fixedRule familyContext ironwoodOne 4 = some 3 ∧
      (view.searchLists (params 4)).valueLeastCount (params 4) saplingAndIronwood unlockedFirst []
        (noteCountsOf 1 0 0) .ironwood nu8Layout fixedRule familyContext ironwoodOne = some 3 ∧
      (attempt4ByValue.family (noteCountsOf 1 0 0) .ironwood).leastCount nu8Layout fixedRule
        familyContext ironwoodOne 4 = some 3 := by
  have hexplicit : explicitFamily.leastCount nu8Layout fixedRule familyContext ironwoodOne 4 =
      some 3 := by
    decide
  have hlist : listFamily.leastCount nu8Layout fixedRule familyContext ironwoodOne 4 = some 3 := by
    rw [Family.leastCount_eq_of_member_eq (F := explicitFamily) (fun a _ _ => member_listFamily a)]
    exact hexplicit
  refine ⟨by decide, hexplicit, hlist, ?_, ?_⟩
  · rw [← WalletView.valueListFamily_leastCount (U := saplingAndIronwood) (x := .ironwood) rfl,
      eligibleByValue_four]
    exact hlist
  · rw [← WalletView.leastCount_valueListFamily (v := view) (params := params 4) rfl (by decide)
      (Nat.le_refl 4)]
    exact hlist

/-! ## The lists of an attempt as the merge of the answers for each lock class -/

/-- The list by value with both lock classes and the cap 3 is the notes of the function
`NoteList.mergeLockClasses` of the answers by value for each lock class alone, and the list by age
with the cap 4 is the notes of that function of the oldest-first answers for each lock class alone.
-/
example :
    (view.searchLists (params 3)).eligibleByValue (params 3) lockedFirst .ironwood =
        (NoteList.mergeLockClasses .mostValuableFirst 3
          ((view .ironwood).answer (NoteListQuery.forSearch (AttemptLocks.alone .admittedLocked)
            .mostValuableFirst 1_000 3))
          ((view .ironwood).answer (NoteListQuery.forSearch (AttemptLocks.alone .unlocked)
            .mostValuableFirst 1_000 3))).notes ∧
      (view.searchLists (params 4)).eligibleByAge lockedFirst .ironwood =
        (NoteList.mergeLockClasses .oldestFirst 4
          ((view .ironwood).answer (oldestFirstQuery (AttemptLocks.alone .admittedLocked) 1_000 4))
          ((view .ironwood).answer
            (oldestFirstQuery (AttemptLocks.alone .unlocked) 1_000 4))).notes :=
  ⟨WalletView.eligibleByValue_searchLists_eq_mergeLockClasses rfl view (params 3) .ironwood,
    WalletView.eligibleByAge_searchLists_eq_mergeLockClasses rfl view (params 4) .ironwood⟩

/-! ## Runs of the functions of the wallet on the lists -/

/- `List.merge` and `List.mergeSort` do not reduce under `decide`. `#guard` runs the functions of
the wallet on the lists of a search when the module is built, and the build fails when a result
differs from the expected value. -/
#guard (view.searchLists (params 3)).eligibleByValue (params 3) lockedFirst .ironwood ==
  [note 7_000 4, note 6_000 7, note 5_000 5]
#guard (view.searchLists (params 4)).eligibleByAge lockedFirst .ironwood ==
  [note 5_000 5, note 2_000 6, note 6_000 7, note 5_000 0]
#guard (view.searchLists (params 8)).byValueWithDust unlockedFirst .ironwood ==
  ironwoodByValue ++ [note 1_000 2, note 500 3]
#guard (view.searchLists (params 4)).eligibleByValue (params 4) unlockedAlone .sapling ==
  [note 4_000 0, note 2_000 1]
#guard (view.searchLists (params 4)).valueLeastCount (params 4) saplingAndIronwood unlockedFirst []
  (noteCountsOf 1 0 0) .ironwood nu8Layout fixedRule familyContext ironwoodOne == some 3

end InputSelection.Examples.AttemptListCases
