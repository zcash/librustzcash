import InputSelection.ListFamilies
import InputSelection.Examples.Fixtures
import InputSelection.Examples.AttemptListFixtures

/-!
# Examples for the note lists of an attempt

This module uses the view `view` of the module `AttemptListFixtures`, with two value pools and
both lock classes. It holds the lock classes of the attempts of the policies, the eligible notes of
attempts with both lock classes under each choice of the preferred lock class, the merged lists by
value and by age with the caps 3, 4, 6 and 8 (proved from the theorems of the model, with the sorted
lists proved by the uniqueness of a list in an order), an attempt with one lock class, the merge of
the most-valuable lists with their dust notes, and a family from the lists whose least sufficient
count, computed from the lists alone, is the least sufficient count of the family of all eligible
notes. The counts, the totals and the test of the range are in the module `RangeTestCases`.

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
open InputSelection.Examples.Fixtures
  (note nu8Context nu8Layout ironwoodOne countsOf unlockedAlone unlockedFirst lockedFirst)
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
#guard (view.searchLists (params 4)).valueLeastCount (params 4) saplingAndIronwood unlockedFirst
  (countsOf 1 0 0) .ironwood nu8Layout fixedRule familyContext ironwoodOne == some 3

end InputSelection.Examples.AttemptListCases
